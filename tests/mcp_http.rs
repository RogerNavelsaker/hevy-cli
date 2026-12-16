//! MCP Streamable HTTP transport: authentication, origin/host checks, sessions, limits, TLS,
//! concurrent clients sharing one rotating OAuth grant.
mod common;
use common::*;
use hevy_cli::credstore::{CredentialStore, Kind, MemStore, Secret};
use hevy_cli::mcp::budget::Limits;
use hevy_cli::mcp::http::{self, HttpConfig};
use hevy_cli::mcp::server::Core;
use hevy_cli::mcp::tokens::{Grant, TokenStore};
use hevy_cli::mcp::upstream::{KeyringCred, KeyringUpstream};
use hevy_cli::oauth::{now, TokenBlob};
use hevy_cli::refresh::Refresher;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const KEY: &str = "KEY-SECRET-123";

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Resp {
    fn header(&self, n: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
}

fn parse(raw: &[u8]) -> Resp {
    let text = String::from_utf8_lossy(raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split(' ').nth(1)?.parse().ok())
        .unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Resp {
        status,
        headers,
        body: body.to_string(),
    }
}

fn raw_request(
    addr: SocketAddr,
    host: Option<&str>,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Resp {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\n");
    if let Some(h) = host {
        req.push_str(&format!("Host: {h}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    parse(&out)
}

struct Rig {
    addr: SocketAddr,
    tokens: Arc<TokenStore>,
    dir: std::path::PathBuf,
}

impl Rig {
    fn req(
        &self,
        method: &str,
        target: &str,
        token: Option<&str>,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Resp {
        let host = format!("127.0.0.1:{}", self.addr.port());
        let auth = token.map(|t| format!("Bearer {t}"));
        let mut h: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
        if let Some(a) = &auth {
            h.push(("Authorization", a));
        }
        h.extend_from_slice(extra);
        raw_request(self.addr, Some(&host), method, target, &h, body)
    }

    fn rpc(&self, token: &str, sid: Option<&str>, method: &str, params: Value) -> Resp {
        let body =
            json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let mut extra = vec![];
        if let Some(s) = sid {
            extra.push(("Mcp-Session-Id", s));
        }
        self.req("POST", "/mcp", Some(token), &extra, body.as_bytes())
    }

    fn init(&self, token: &str) -> String {
        let r = self.rpc(
            token,
            None,
            "initialize",
            json!({"protocolVersion": "2025-06-18"}),
        );
        assert_eq!(r.status, 200, "{}", r.body);
        r.header("mcp-session-id").expect("session id").to_string()
    }

    fn token(&self, name: &str, grant: Grant) -> String {
        self.tokens.create(name, grant, None).unwrap()
    }
}

fn tmp(tag: &str) -> std::path::PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!(
        "hevy-mcp-http-{}-{tag}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn api_key_upstream(origin: &str) -> KeyringUpstream<'static> {
    KeyringUpstream {
        name: "p".into(),
        origin: url::Url::parse(origin).unwrap(),
        declared_scopes: vec![],
        cred: KeyringCred::Key(Secret::new(KEY)),
    }
}

/// Run `f` against a live server on a loopback port.
fn serve<R>(
    up: &KeyringUpstream,
    cfg: HttpConfig,
    allow_write: bool,
    limits: Limits,
    f: impl FnOnce(&Rig) -> R,
) -> R {
    let dir = tmp("srv");
    let tokens = Arc::new(TokenStore::new(dir.join("mcp-tokens.json")));
    let t2 = tokens.clone();
    let core = Core::new(
        up,
        allow_write,
        limits,
        Box::new(move || t2.active_clients(now()).len()),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        let tk = tokens.clone();
        let (core, listener, cfg, stop) = (&core, &listener, &cfg, &stop);
        s.spawn(move || http::serve(listener, core, &tk, cfg, stop).unwrap());
        struct Stop<'a>(&'a AtomicBool);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let _guard = Stop(stop);
        let rig = Rig { addr, tokens, dir };
        f(&rig)
    })
}

fn ok_upstream() -> (Mock, KeyringUpstream<'static>) {
    let m = Mock::start(|_| Reply::json(r#"{"workout_count":3}"#));
    let up = api_key_upstream(&m.origin);
    (m, up)
}

#[test]
fn every_mcp_request_needs_a_valid_token() {
    let (m, up) = ok_upstream();
    serve(
        &up,
        HttpConfig::default(),
        false,
        Limits::default(),
        |rig| {
            let good = rig.token("good", Grant::All);
            let call =
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string();
            // none, wrong, malformed scheme, empty
            for h in [
                vec![],
                vec![("Authorization", "Bearer nope")],
                vec![("Authorization", good.as_str())],
                vec![("Authorization", "Basic abc")],
                vec![("Authorization", "Bearer ")],
            ] {
                let mut hh = vec![("Content-Type", "application/json")];
                hh.extend(h);
                let r = raw_request(
                    rig.addr,
                    Some(&format!("127.0.0.1:{}", rig.addr.port())),
                    "POST",
                    "/mcp",
                    &hh,
                    call.as_bytes(),
                );
                assert_eq!(r.status, 401, "{:?}", r.body);
                assert!(r.header("www-authenticate").unwrap().starts_with("Bearer"));
            }
            // a valid token in the query string is not accepted
            let r = rig.req(
                "POST",
                &format!("/mcp?access_token={good}&token={good}"),
                None,
                &[],
                call.as_bytes(),
            );
            assert_eq!(r.status, 401);
            for method in ["GET", "DELETE"] {
                assert_eq!(rig.req(method, "/mcp", None, &[], b"").status, 401);
            }
            assert_eq!(
                rig.req("POST", "/mcp", Some(&good), &[], call.as_bytes())
                    .status,
                200
            );
            assert!(m.requests().is_empty());
        },
    );
}

#[test]
fn expired_and_revoked_tokens_are_rejected_immediately() {
    let (_m, up) = ok_upstream();
    serve(
        &up,
        HttpConfig::default(),
        false,
        Limits::default(),
        |rig| {
            // Zero-duration tokens are rejected deterministically without relying on wall-clock
            // sleeps or the CI scheduler to let a short-lived token expire.
            let expired = rig.tokens.create("expired", Grant::All, Some(0)).unwrap();
            let gone = rig.token("gone", Grant::All);
            let r = rig.rpc(&expired, None, "initialize", json!({}));
            assert_eq!(r.status, 401);
            assert!(r.body.contains("expired"));
            assert_eq!(rig.rpc(&gone, None, "initialize", json!({})).status, 200);
            assert!(rig.tokens.revoke("gone").unwrap());
            assert_eq!(rig.rpc(&gone, None, "initialize", json!({})).status, 401);
        },
    );
}

#[test]
fn token_file_holds_hashes_only_and_logs_never_contain_tokens() {
    let (_m, up) = ok_upstream();
    serve(
        &up,
        HttpConfig::default(),
        false,
        Limits::default(),
        |rig| {
            let t = rig.token("agent", Grant::Read);
            let sid = rig.init(&t);
            rig.rpc(
                &t,
                Some(&sid),
                "tools/call",
                json!({"name": "count-workouts", "arguments": {}}),
            );
            rig.tokens.flush_last_used();
            let text = std::fs::read_to_string(rig.dir.join("mcp-tokens.json")).unwrap();
            assert!(!text.contains(&t) && !text.contains(&sid));
            assert!(text.contains("\"last_used\": "), "{text}");
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(rig.dir.join("mcp-tokens.json"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        },
    );
}

#[test]
fn origin_and_host_are_validated_against_dns_rebinding() {
    let (_m, up) = ok_upstream();
    let cfg = HttpConfig {
        allow_origins: vec!["https://app.example".into()],
        allow_hosts: vec!["mcp.internal".into()],
        ..Default::default()
    };
    serve(&up, cfg, false, Limits::default(), |rig| {
        let t = rig.token("a", Grant::All);
        let body = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string();
        let mut h = vec![("Content-Type", "application/json"), ("Authorization", "")];
        let auth = format!("Bearer {t}");
        h[1].1 = &auth;
        let go = |host: Option<&str>, origin: Option<&str>| {
            let mut hh = h.clone();
            if let Some(o) = origin {
                hh.push(("Origin", o));
            }
            raw_request(rig.addr, host, "POST", "/mcp", &hh, body.as_bytes()).status
        };
        let local = format!("localhost:{}", rig.addr.port());
        assert_eq!(go(Some(&local), None), 200);
        assert_eq!(go(Some("mcp.internal:8787"), None), 200, "--allow-host");
        assert_eq!(go(Some("evil.example"), None), 403, "rebinding Host");
        assert_eq!(go(None, None), 400, "no Host");
        assert_eq!(go(Some(&local), Some("https://evil.example")), 403);
        assert_eq!(go(Some(&local), Some("null")), 403);
        assert_eq!(
            go(Some(&local), Some("https://app.example/")),
            200,
            "--allow-origin"
        );
        // the health check is subject to the same Host rule
        assert_eq!(
            raw_request(rig.addr, Some("evil.example"), "GET", "/healthz", &[], b"").status,
            403
        );
    });
}

#[test]
fn sessions_are_bound_to_the_token_that_created_them() {
    let (_m, up) = ok_upstream();
    serve(
        &up,
        HttpConfig::default(),
        false,
        Limits::default(),
        |rig| {
            let (a, b) = (rig.token("a", Grant::All), rig.token("b", Grant::All));
            let sa = rig.init(&a);
            let sb = rig.init(&b);
            assert_ne!(sa, sb);
            assert_eq!(rig.rpc(&a, Some(&sa), "tools/list", json!({})).status, 200);
            // b cannot use or end a's session, and a cannot use b's
            assert_eq!(rig.rpc(&b, Some(&sa), "tools/list", json!({})).status, 404);
            assert_eq!(
                rig.req("DELETE", "/mcp", Some(&b), &[("Mcp-Session-Id", &sa)], b"")
                    .status,
                404
            );
            assert_eq!(rig.rpc(&a, Some(&sb), "tools/list", json!({})).status, 404);
            // missing and unknown ids
            assert_eq!(rig.rpc(&a, None, "tools/list", json!({})).status, 400);
            assert_eq!(
                rig.rpc(&a, Some("bogus"), "tools/list", json!({})).status,
                404
            );
            // a still works, then ends its session
            assert_eq!(rig.rpc(&a, Some(&sa), "ping", json!({})).status, 200);
            assert_eq!(
                rig.req("DELETE", "/mcp", Some(&a), &[("Mcp-Session-Id", &sa)], b"")
                    .status,
                204
            );
            assert_eq!(rig.rpc(&a, Some(&sa), "ping", json!({})).status, 404);
        },
    );
}

#[test]
fn clients_do_not_see_each_others_grants_and_cannot_exceed_the_server() {
    let (m, up) = ok_upstream();
    serve(
        &up,
        HttpConfig::default(),
        false,
        Limits::default(),
        |rig| {
            let one = rig.token("one", Grant::Ops(vec!["count-workouts".into()]));
            let all = rig.token("all", Grant::All);
            let s1 = rig.init(&one);
            let s2 = rig.init(&all);
            let l1 = rig.rpc(&one, Some(&s1), "tools/list", json!({})).json();
            assert_eq!(l1["result"]["tools"].as_array().unwrap().len(), 2);
            let l2 = rig.rpc(&all, Some(&s2), "tools/list", json!({})).json();
            assert_eq!(
                l2["result"]["tools"].as_array().unwrap().len(),
                16,
                "server is read-only"
            );
            let r = rig
                .rpc(
                    &all,
                    Some(&s2),
                    "tools/call",
                    json!({"name": "create-workout", "arguments": {"body": {}}}),
                )
                .json();
            assert_eq!(r["result"]["structuredContent"]["error"]["kind"], "scope");
            let r = rig
                .rpc(
                    &one,
                    Some(&s1),
                    "tools/call",
                    json!({"name": "count-workouts", "arguments": {}}),
                )
                .json();
            assert_eq!(r["result"]["structuredContent"]["workout_count"], 3);
            let sent = m.requests();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].header("api-key"), Some(KEY));
            // the client's own bearer token never goes upstream
            assert!(sent[0].header("authorization").is_none());
            assert!(!format!("{:?}", sent[0].headers).contains(&one));
            let info = rig
                .rpc(
                    &one,
                    Some(&s1),
                    "tools/call",
                    json!({"name": "server_info", "arguments": {}}),
                )
                .json();
            let text = info.to_string();
            assert!(!text.contains(KEY) && !text.contains(&one) && !text.contains(&all));
            assert_eq!(info["result"]["structuredContent"]["client"], "one");
        },
    );
}

#[test]
fn request_shape_limits_and_methods() {
    let (_m, up) = ok_upstream();
    let cfg = HttpConfig {
        max_body: 200,
        ..Default::default()
    };
    serve(&up, cfg, false, Limits::default(), |rig| {
        let t = rig.token("a", Grant::All);
        let big = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"pad":"{}"}}}}"#,
            "x".repeat(300)
        );
        assert_eq!(
            rig.req("POST", "/mcp", Some(&t), &[], big.as_bytes())
                .status,
            413
        );
        assert_eq!(rig.req("POST", "/mcp", Some(&t), &[], b"{nope").status, 400);
        let r = rig.req("POST", "/mcp", Some(&t), &[], b"[1]");
        assert_eq!(r.status, 400);
        assert_eq!(r.json()["error"]["code"], -32600);
        let host = format!("127.0.0.1:{}", rig.addr.port());
        let auth = format!("Bearer {t}");
        let r = raw_request(
            rig.addr,
            Some(&host),
            "POST",
            "/mcp",
            &[("Content-Type", "text/plain"), ("Authorization", &auth)],
            b"{}",
        );
        assert_eq!(r.status, 415);
        let r = rig.req(
            "POST",
            "/mcp",
            Some(&t),
            &[("MCP-Protocol-Version", "1999-01-01")],
            br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        );
        assert_eq!(r.status, 400);
        assert!(r.body.contains("MCP-Protocol-Version"));
        // notifications are accepted with no body (inside a session)
        let sid = rig.init(&t);
        let r = rig.req(
            "POST",
            "/mcp",
            Some(&t),
            &[("Mcp-Session-Id", &sid)],
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        );
        assert_eq!((r.status, r.body.as_str()), (202, ""));
        // no server-initiated stream
        let r = rig.req("GET", "/mcp", Some(&t), &[], b"");
        assert_eq!(r.status, 405);
        assert!(r.header("allow").unwrap().contains("POST"));
        assert_eq!(rig.req("PUT", "/mcp", Some(&t), &[], b"").status, 405);
        assert_eq!(rig.req("GET", "/elsewhere", Some(&t), &[], b"").status, 404);
        // Content-Length missing / chunked
        let host = format!("127.0.0.1:{}", rig.addr.port());
        let mut s = TcpStream::connect(rig.addr).unwrap();
        s.write_all(format!("POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {t}\r\nContent-Type: application/json\r\n\r\n").as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        assert_eq!(parse(&out).status, 411);
        let mut s = TcpStream::connect(rig.addr).unwrap();
        s.write_all(
            format!("POST /mcp HTTP/1.1\r\nHost: {host}\r\nTransfer-Encoding: chunked\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        assert_eq!(parse(&out).status, 501);
        // garbage request line
        let mut s = TcpStream::connect(rig.addr).unwrap();
        s.write_all(b"nonsense\r\n\r\n").unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        assert_eq!(parse(&out).status, 400);
    });
}

#[test]
fn healthz_is_minimal_and_session_count_is_capped() {
    let (_m, up) = ok_upstream();
    let cfg = HttpConfig {
        max_clients: 2,
        ..Default::default()
    };
    serve(&up, cfg, false, Limits::default(), |rig| {
        let h = rig.req("GET", "/healthz", None, &[], b"");
        assert_eq!((h.status, h.json()), (200, json!({"status": "ok"})));
        assert_eq!(rig.req("POST", "/healthz", None, &[], b"").status, 405);
        let t = rig.token("a", Grant::All);
        rig.init(&t);
        rig.init(&t);
        let r = rig.rpc(&t, None, "initialize", json!({}));
        assert_eq!(r.status, 503);
    });
}

#[test]
fn idle_sessions_expire_and_free_their_slot() {
    let (_m, up) = ok_upstream();
    let cfg = HttpConfig {
        max_clients: 1,
        idle_secs: 1,
        ..Default::default()
    };
    serve(&up, cfg, false, Limits::default(), |rig| {
        let t = rig.token("a", Grant::All);
        let s = rig.init(&t);
        assert_eq!(rig.rpc(&t, None, "initialize", json!({})).status, 503);
        std::thread::sleep(std::time::Duration::from_millis(2100));
        assert_eq!(rig.rpc(&t, Some(&s), "ping", json!({})).status, 404);
        assert_eq!(rig.rpc(&t, None, "initialize", json!({})).status, 200);
    });
}

#[test]
fn stateless_requests_need_no_session_but_still_need_a_token() {
    let (_m, up) = ok_upstream();
    serve(
        &up,
        HttpConfig::default(),
        false,
        Limits::default(),
        |rig| {
            let t = rig.token("a", Grant::All);
            let meta = json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}});
            let r = rig.rpc(&t, None, "tools/list", meta.clone());
            assert_eq!(r.status, 200);
            assert_eq!(r.json()["result"]["resultType"], "complete");
            assert!(r.header("mcp-session-id").is_none());
            assert_eq!(rig.rpc("bad", None, "tools/list", meta).status, 401);
        },
    );
}

#[test]
fn concurrent_clients_with_an_expired_grant_trigger_exactly_one_refresh() {
    const CID: &str = "0ce18678a6b8dd4faff3417f99336e03";
    const SECRET: &str = "oauth-client-secret-ZZZ";
    let refreshes = Arc::new(AtomicUsize::new(0));
    let state = Arc::new(Mutex::new((
        "REFRESH-0".to_string(),
        "ACCESS-0".to_string(),
    )));
    let (r2, st2) = (refreshes.clone(), state.clone());
    let mock = Mock::start(move |r| {
        let mut st = st2.lock().unwrap();
        if r.target == "/api/token" {
            let body = String::from_utf8_lossy(&r.body).into_owned();
            if !body.contains(&format!("refresh_token={}", st.0)) {
                return Reply::status(400, r#"{"error":"invalid_grant"}"#);
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
            let n = r2.fetch_add(1, Ordering::SeqCst) + 1;
            *st = (format!("REFRESH-{n}"), format!("ACCESS-{n}"));
            return Reply::json(&format!(
                r#"{{"access_token":"{}","token_type":"Bearer","expires_in":3600,"refresh_token":"{}"}}"#,
                st.1, st.0
            ));
        }
        if r.header("authorization") != Some(&format!("Bearer {}", st.1)) {
            return Reply::status(401, "{}");
        }
        Reply::json(r#"{"ok":1}"#)
    });
    let machine = Machine::new("conc");
    let store: Arc<MemStore> = machine.store.clone();
    let blob = TokenBlob {
        access_token: "ACCESS-0".into(),
        refresh_token: "REFRESH-0".into(),
        expires_at: now() + 30,
        user_id: None,
        username: None,
        client_id: CID.into(),
        origin: mock.origin.clone(),
    };
    store
        .put(Kind::ClientSecret, &mock.origin, "p", &Secret::new(SECRET))
        .unwrap();
    store
        .put(
            Kind::Tokens,
            &mock.origin,
            "p",
            &Secret::new(serde_json::to_string(&blob).unwrap()),
        )
        .unwrap();
    std::fs::create_dir_all(&machine.config_dir).unwrap();
    let url = url::Url::parse(&mock.origin).unwrap();
    let up = KeyringUpstream {
        name: "p".into(),
        origin: url.clone(),
        declared_scopes: vec!["read-workout".into(), "read-profile".into()],
        cred: KeyringCred::Oauth(Box::new(Refresher {
            store: &*store,
            origin: url.clone(),
            oauth_origin: url,
            name: "p".into(),
            client_id: CID.into(),
            lock_dir: machine.config_dir.clone(),
        })),
    };
    let limits = Limits {
        cache_ttl_secs: 0,
        ..Limits::default()
    };
    serve(&up, HttpConfig::default(), false, limits, |rig| {
        let a = rig.token("a", Grant::All);
        let b = rig.token("b", Grant::All);
        let (sa, sb) = (rig.init(&a), rig.init(&b));
        std::thread::scope(|s| {
            for i in 0..6 {
                let (rig, tok, sid) = if i % 2 == 0 {
                    (rig, &a, &sa)
                } else {
                    (rig, &b, &sb)
                };
                s.spawn(move || {
                    let args = json!({"name": "list-workouts", "arguments": {"page": i + 1}});
                    let r = rig.rpc(tok, Some(sid), "tools/call", args).json();
                    assert_eq!(r["result"]["isError"], false, "{r}");
                });
            }
        });
        let info = rig
            .rpc(
                &a,
                Some(&sa),
                "tools/call",
                json!({"name": "server_info", "arguments": {}}),
            )
            .json();
        let text = info.to_string();
        assert!(!text.contains("ACCESS-") && !text.contains("REFRESH-") && !text.contains(SECRET));
        assert_eq!(info["result"]["structuredContent"]["auth_mode"], "oauth");
    });
    assert_eq!(
        refreshes.load(Ordering::SeqCst),
        1,
        "one refresh for all clients"
    );
    let stored: TokenBlob = serde_json::from_str(
        store
            .fetch(Kind::Tokens, &mock.origin, "p")
            .unwrap()
            .unwrap()
            .expose(),
    )
    .unwrap();
    assert_eq!(stored.refresh_token, "REFRESH-1");
}

#[test]
fn tls_listener_serves_over_https_and_rejects_plaintext_clients() {
    use rustls::pki_types::ServerName;
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = tmp("tls");
    let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    assert!(http::load_tls(&dir.join("missing.pem"), &key).is_err());
    assert!(http::load_tls(&cert, &cert).is_err(), "cert is not a key");
    let cfg = HttpConfig {
        tls: Some(http::load_tls(&cert, &key).unwrap()),
        ..Default::default()
    };
    let (_m, up) = ok_upstream();
    serve(&up, cfg, false, Limits::default(), |rig| {
        let t = rig.token("a", Grant::All);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ck.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let conf = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let conn = rustls::ClientConnection::new(
            Arc::new(conf),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut tls = rustls::StreamOwned::new(conn, TcpStream::connect(rig.addr).unwrap());
        let body = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string();
        write!(tls, "POST /mcp HTTP/1.1\r\nHost: localhost:{}\r\nAuthorization: Bearer {t}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", rig.addr.port(), body.len()).unwrap();
        let mut out = Vec::new();
        let _ = tls.read_to_end(&mut out);
        let r = parse(&out);
        assert_eq!(r.status, 200);
        assert_eq!(r.json()["result"]["serverInfo"]["name"], "hevy-cli");
        // a plaintext client gets nothing usable (and the token is never accepted)
        let plain = raw_request(rig.addr, Some("localhost"), "GET", "/healthz", &[], b"");
        assert_ne!(plain.status, 200);
    });
}

#[test]
fn many_connections_beyond_the_cap_get_503() {
    let (_m, up) = ok_upstream();
    let cfg = HttpConfig {
        max_connections: 1,
        ..Default::default()
    };
    serve(&up, cfg, false, Limits::default(), |rig| {
        // hold one connection open without sending a request
        let _held = TcpStream::connect(rig.addr).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        let r = raw_request(rig.addr, Some("localhost"), "GET", "/healthz", &[], b"");
        assert_eq!(r.status, 503);
    });
}
