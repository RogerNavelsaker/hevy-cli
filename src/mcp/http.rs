//! Streamable HTTP transport (POST/DELETE `/mcp`, `/healthz`), optionally over rustls.
//! One request per connection (`Connection: close`); a thread per connection, bounded.
//! Replies are single `application/json` bodies; there is no server-initiated SSE stream, so
//! `GET /mcp` answers 405 as the spec allows.

use super::server::{
    rpc_error, Core, INVALID_REQUEST, PARSE_ERROR, SESSION_VERSIONS, STATELESS_VERSION,
};
use super::tokens::{AuthError, Client, TokenStore};
use crate::oauth;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_HEADER: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(15);
pub const SESSION_HEADER: &str = "mcp-session-id";

pub struct HttpConfig {
    pub allow_origins: Vec<String>,
    /// Extra accepted `Host` names (besides loopback names and the bind address).
    pub allow_hosts: Vec<String>,
    pub max_clients: usize,
    pub max_body: usize,
    pub max_connections: usize,
    pub idle_secs: u64,
    pub tls: Option<Arc<rustls::ServerConfig>>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        HttpConfig {
            allow_origins: Vec::new(),
            allow_hosts: Vec::new(),
            max_clients: 16,
            max_body: 1 << 20,
            max_connections: 64,
            idle_secs: 900,
            tls: None,
        }
    }
}

/// Refuse to expose the server beyond loopback without TLS or an explicit opt-out.
/// `Ok(Some(warning))` = proceed but print the warning.
pub fn check_bind(
    addr: &SocketAddr,
    tls: bool,
    insecure_plaintext: bool,
) -> Result<Option<String>, String> {
    if tls || addr.ip().is_loopback() {
        return Ok(None);
    }
    if insecure_plaintext {
        return Ok(Some(format!(
            "WARNING: serving PLAINTEXT HTTP on {addr}; bearer tokens cross the network unencrypted. \
             Use only behind a TLS-terminating reverse proxy or on a trusted tailnet."
        )));
    }
    Err(format!(
        "refusing to bind {addr}: it is not loopback. Pass --tls-cert/--tls-key, or \
         --insecure-allow-plaintext behind a trusted reverse proxy / tailnet"
    ))
}

pub fn load_tls(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> Result<Arc<rustls::ServerConfig>, String> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("cannot read {}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("bad certificate in {}: {e}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| format!("cannot read key {}: {e}", key.display()))?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .map_err(|e| format!("invalid certificate/key pair: {e}"))?;
    Ok(Arc::new(cfg))
}

struct Session {
    fingerprint: String,
    last: u64,
}

#[derive(Default)]
struct Sessions(Mutex<HashMap<String, Session>>);

impl Sessions {
    fn create(&self, fp: &str, now: u64, cfg: &HttpConfig) -> Option<String> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, s| s.last + cfg.idle_secs > now);
        if g.len() >= cfg.max_clients {
            return None;
        }
        let mut raw = [0u8; 24];
        getrandom::fill(&mut raw).ok()?;
        let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
        g.insert(
            id.clone(),
            Session {
                fingerprint: fp.to_string(),
                last: now,
            },
        );
        Some(id)
    }

    /// A session is only visible to the token that created it; anything else looks unknown.
    fn touch(&self, id: &str, fp: &str, now: u64, cfg: &HttpConfig) -> bool {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        match g.get_mut(id) {
            Some(s) if s.fingerprint == fp && s.last + cfg.idle_secs > now => {
                s.last = now;
                true
            }
            Some(s) if s.fingerprint == fp => {
                g.remove(id);
                false
            }
            _ => false,
        }
    }

    fn remove(&self, id: &str) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    }
}

struct Req {
    method: String,
    path: String,
    query: bool,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

struct Resp {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
}

fn resp(status: u16, body: Value) -> Resp {
    Resp {
        status,
        headers: vec![("Content-Type", "application/json".into())],
        body: body.to_string().into_bytes(),
    }
}

fn empty(status: u16) -> Resp {
    Resp {
        status,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

fn reason(s: u16) -> &'static str {
    match s {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        501 => "Not Implemented",
        _ => "Service Unavailable",
    }
}

fn write_resp(s: &mut impl Write, r: Resp) {
    let mut head = format!("HTTP/1.1 {} {}\r\n", r.status, reason(r.status));
    for (k, v) in &r.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        r.body.len()
    ));
    let _ = s
        .write_all(head.as_bytes())
        .and_then(|()| s.write_all(&r.body))
        .and_then(|()| s.flush());
}

/// Read one request. `Err(response)` for anything malformed or over limits.
fn read_req(s: &mut impl Read, max_body: usize) -> Result<Req, Resp> {
    let bad = |c: u16, m: &str| resp(c, json!({"error": m}));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEADER {
            return Err(bad(400, "headers too large"));
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(bad(400, "incomplete request")),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head =
        String::from_utf8(buf[..end].to_vec()).map_err(|_| bad(400, "bad header encoding"))?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or_default().split(' ');
    let (method, target) = (
        first.next().unwrap_or_default(),
        first.next().unwrap_or_default(),
    );
    if method.is_empty() || !target.starts_with('/') {
        return Err(bad(400, "bad request line"));
    }
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let (path, query) = target
        .split_once('?')
        .map_or((target, false), |(p, _)| (p, true));
    let mut req = Req {
        method: method.to_string(),
        path: path.to_string(),
        query,
        headers,
        body: Vec::new(),
    };
    if req.header("transfer-encoding").is_some() {
        return Err(bad(
            501,
            "chunked bodies are not supported; send Content-Length",
        ));
    }
    let len = match req.header("content-length") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| bad(400, "bad Content-Length"))?,
        None if method == "POST" => return Err(bad(411, "Content-Length required")),
        None => 0,
    };
    if len > max_body {
        return Err(bad(413, "request body too large"));
    }
    let mut body = buf[end + 4..].to_vec();
    if body.len() > len {
        body.truncate(len);
    }
    while body.len() < len {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(bad(400, "incomplete body")),
            Ok(n) => body.extend_from_slice(&chunk[..n.min(len - body.len())]),
        }
    }
    req.body = body;
    Ok(req)
}

fn host_name(h: &str) -> String {
    let h = h.trim().to_ascii_lowercase();
    if h.starts_with('[') {
        return h
            .split_once(']')
            .map_or(h.clone(), |(a, _)| format!("{a}]"));
    }
    h.rsplit_once(':').map_or(h.clone(), |(a, _)| a.to_string())
}

fn origin_key(o: &str) -> String {
    o.trim().trim_end_matches('/').to_ascii_lowercase()
}

struct Ctx<'a, 'c> {
    core: &'a Core<'c>,
    tokens: &'a TokenStore,
    cfg: &'a HttpConfig,
    bind: IpAddr,
    sessions: &'a Sessions,
}

fn bearer(req: &Req) -> Option<&str> {
    let v = req.header("authorization")?;
    let (scheme, tok) = v.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(tok.trim())
}

fn unauthorized(msg: &str) -> Resp {
    let mut r = resp(401, json!({"error": msg}));
    r.headers
        .push(("WWW-Authenticate", "Bearer realm=\"hevy-mcp\"".into()));
    r
}

fn route(cx: &Ctx, req: &Req) -> Resp {
    // DNS rebinding defence: the Host must be one we expect, and a browser Origin must be listed.
    let Some(host) = req.header("host").map(host_name) else {
        return resp(400, json!({"error": "missing Host"}));
    };
    let bind = cx.bind.to_string();
    let host_ok = ["localhost", "127.0.0.1", "[::1]"].contains(&host.as_str())
        || host == bind
        || host == format!("[{bind}]")
        || cx.cfg.allow_hosts.iter().any(|h| host_name(h) == host);
    if !host_ok {
        return resp(403, json!({"error": "Host not allowed"}));
    }
    if let Some(o) = req.header("origin") {
        if !cx
            .cfg
            .allow_origins
            .iter()
            .any(|a| origin_key(a) == origin_key(o))
        {
            return resp(403, json!({"error": "Origin not allowed"}));
        }
    }
    if req.path == "/healthz" {
        return if req.method == "GET" {
            resp(200, json!({"status": "ok"}))
        } else {
            empty(405)
        };
    }
    if req.path != "/mcp" {
        return resp(404, json!({"error": "not found"}));
    }
    // Tokens are accepted only in the Authorization header, never in the URL.
    let _ = req.query;
    let now = oauth::now();
    let client = match cx.tokens.authenticate(bearer(req), now) {
        Ok(c) => c,
        Err(AuthError::Missing) => return unauthorized("missing bearer token"),
        Err(AuthError::Invalid) => return unauthorized("invalid token"),
        Err(AuthError::Expired) => return unauthorized("token expired"),
    };
    match req.method.as_str() {
        "POST" => post(cx, req, &client, now),
        "DELETE" => match req.header(SESSION_HEADER) {
            Some(id) if cx.sessions.touch(id, &client.fingerprint, now, cx.cfg) => {
                cx.sessions.remove(id);
                empty(204)
            }
            _ => empty(404),
        },
        "GET" => {
            let mut r = empty(405);
            r.headers.push(("Allow", "POST, DELETE".into()));
            r
        }
        _ => empty(405),
    }
}

fn post(cx: &Ctx, req: &Req, client: &Client, now: u64) -> Resp {
    if !req
        .header("content-type")
        .is_some_and(|c| c.to_ascii_lowercase().starts_with("application/json"))
    {
        return resp(
            415,
            json!({"error": "Content-Type must be application/json"}),
        );
    }
    if let Some(v) = req.header("mcp-protocol-version") {
        if v != STATELESS_VERSION && !SESSION_VERSIONS.contains(&v) {
            return resp(
                400,
                json!({"error": format!("unsupported MCP-Protocol-Version `{v}`")}),
            );
        }
    }
    let msg: Value = match serde_json::from_slice(&req.body) {
        Ok(Value::Array(_)) => {
            return resp(
                400,
                rpc_error(&Value::Null, INVALID_REQUEST, "batches are not supported"),
            );
        }
        Ok(m) => m,
        Err(_) => return resp(400, rpc_error(&Value::Null, PARSE_ERROR, "parse error")),
    };
    let method = msg.get("method").and_then(Value::as_str);
    let stateless = msg
        .pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion")
        .is_some();
    let is_init = method == Some("initialize");
    let sid = req.header(SESSION_HEADER);
    if !is_init && !stateless {
        match sid {
            None => {
                return resp(
                    400,
                    json!({"error": "missing Mcp-Session-Id; send initialize first"}),
                )
            }
            Some(id) if !cx.sessions.touch(id, &client.fingerprint, now, cx.cfg) => {
                return resp(404, json!({"error": "unknown or expired session"}));
            }
            Some(_) => {}
        }
    }
    let Some(out) = cx.core.handle(client, &msg) else {
        return empty(202);
    };
    let mut r = resp(200, out.clone());
    if is_init && out.get("result").is_some() {
        match cx.sessions.create(&client.fingerprint, now, cx.cfg) {
            Some(id) => r.headers.push(("Mcp-Session-Id", id)),
            None => return resp(503, json!({"error": "too many active sessions"})),
        }
    }
    r
}

fn handle_conn<S: Read + Write>(mut s: S, cx: &Ctx) {
    let r = match read_req(&mut s, cx.cfg.max_body) {
        Ok(req) => route(cx, &req),
        Err(r) => r,
    };
    write_resp(&mut s, r);
}

/// Accept connections until `stop` is set; in-flight requests finish before this returns.
pub fn serve(
    listener: &TcpListener,
    core: &Core,
    tokens: &TokenStore,
    cfg: &HttpConfig,
    stop: &AtomicBool,
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    let bind = listener.local_addr()?.ip();
    let sessions = Sessions::default();
    let cx = Ctx {
        core,
        tokens,
        cfg,
        bind,
        sessions: &sessions,
    };
    let active = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        while !stop.load(Ordering::Relaxed) {
            let tcp = match listener.accept() {
                Ok((t, _)) => t,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                    continue;
                }
                Err(_) => continue,
            };
            if active.load(Ordering::SeqCst) >= cfg.max_connections {
                write_resp(&mut &tcp, empty(503));
                continue;
            }
            let _ = tcp.set_nonblocking(false);
            let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
            active.fetch_add(1, Ordering::SeqCst);
            let (cx, active) = (&cx, &active);
            scope.spawn(move || {
                match &cx.cfg.tls {
                    None => handle_conn(tcp, cx),
                    Some(t) => {
                        if let Ok(conn) = rustls::ServerConnection::new(t.clone()) {
                            handle_conn(rustls::StreamOwned::new(conn, tcp), cx);
                        }
                    }
                }
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(())
}
