//! Transport-independent MCP core: JSON-RPC dispatch, tool listing/calling, policy, audit.

use super::budget::{Budget, Cache, Limits, Reply};
use super::tokens::{Client, Grant};
use super::tools::{self, Tool, SERVER_INFO};
use super::upstream::{scope_allows, ToolError, Upstream};
use crate::oauth;
use crate::registry;
use crate::request;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::Mutex;
use std::time::Instant;

/// Revisions that use the `initialize` handshake (and, over HTTP, `Mcp-Session-Id`).
pub const SESSION_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// The stateless revision: no handshake or sessions, version carried in each request's `_meta`.
pub const STATELESS_VERSION: &str = "2026-07-28";
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;

pub fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// JSON-lines audit sink: client, tool, operation id, status, duration. Never bodies or tokens.
#[derive(Default)]
pub struct Audit {
    sinks: Mutex<Vec<Box<dyn Write + Send>>>,
}

impl Audit {
    pub fn add(&self, w: Box<dyn Write + Send>) {
        self.sinks.lock().unwrap_or_else(|e| e.into_inner()).push(w);
    }

    /// Append to `path`, created 0600.
    pub fn add_file(&self, path: &std::path::Path) -> Result<(), String> {
        let mut o = std::fs::OpenOptions::new();
        o.create(true).append(true);
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let f = o
            .open(path)
            .map_err(|e| format!("cannot open audit file {}: {e}", path.display()))?;
        self.add(Box::new(f));
        Ok(())
    }

    pub fn record(&self, client: &str, tool: &str, status: &str, ms: u128) {
        let line = json!({"ts": oauth::now(), "client": client, "tool": tool, "operation": tool,
            "status": status, "duration_ms": ms});
        for s in self
            .sinks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter_mut()
        {
            let _ = writeln!(s, "{line}").and_then(|()| s.flush());
        }
    }
}

pub struct Core<'a> {
    up: &'a dyn Upstream,
    tools: Vec<Tool>,
    allow_write: bool,
    budget: Budget,
    cache: Cache<ToolError>,
    clients: Box<dyn Fn() -> usize + Send + Sync + 'a>,
    pub audit: Audit,
}

fn text_result(v: &Value, is_error: bool) -> Value {
    let mut r = json!({"content": [{"type": "text", "text": v.to_string()}], "isError": is_error});
    r["structuredContent"] = if v.is_object() {
        v.clone()
    } else {
        json!({"result": v})
    };
    r
}

impl<'a> Core<'a> {
    pub fn new(
        up: &'a dyn Upstream,
        allow_write: bool,
        limits: Limits,
        clients: Box<dyn Fn() -> usize + Send + Sync + 'a>,
    ) -> Self {
        Core {
            up,
            tools: tools::build(registry::load()),
            allow_write,
            cache: Cache::new(limits.cache_ttl_secs),
            budget: Budget::new(limits),
            clients,
            audit: Audit::default(),
        }
    }

    fn permitted(&self, client: &Client, t: &Tool) -> bool {
        let write = tools::is_write(&t.op);
        (!write || self.allow_write)
            && client.grant.permits(&t.op)
            && scope_allows(&self.up.scopes(), &t.op)
    }

    /// Tool definitions this client may see (and call).
    pub fn visible(&self, client: &Client) -> Vec<Value> {
        let mut v: Vec<Value> = self
            .tools
            .iter()
            .filter(|t| self.permitted(client, t))
            .map(|t| t.definition.clone())
            .collect();
        v.push(tools::server_info_definition());
        v
    }

    fn server_info(&self, client: &Client) -> Value {
        let now = oauth::now();
        json!({
            "profile": self.up.profile(),
            "auth_mode": self.up.mode(),
            "access": if self.allow_write { "read-write" } else { "read-only" },
            "granted_scopes": self.up.scopes(),
            "client": client.name,
            "client_tools": client.grant.describe(),
            "tools_visible": self.visible(client).len() - 1,
            "rate_limit": self.budget.status(now, (self.clients)()),
            "cache_ttl_seconds": self.budget.limits().cache_ttl_secs,
        })
    }

    fn upstream_call(
        &self,
        client: &Client,
        t: &Tool,
        prepared: &request::Prepared,
    ) -> Result<Reply, ToolError> {
        let now = oauth::now();
        if let Err(secs) = self.budget.acquire(&client.name, now, (self.clients)()) {
            let mut e = ToolError::new(
                "rate_limit",
                "the shared Hevy request budget (or this client's fair share) is used up",
            );
            e.retry_after = Some(secs);
            return Err(e);
        }
        match self.up.call(&t.op, prepared) {
            Ok(r) => Ok(Reply {
                content_type: r.content_type,
                body: r.body,
            }),
            Err(e) => {
                if e.kind == "rate_limit" {
                    self.budget.block(oauth::now(), e.retry_after.unwrap_or(60));
                }
                Err(e)
            }
        }
    }

    fn run_tool(&self, client: &Client, t: &Tool, args: &Value) -> Result<Reply, ToolError> {
        let (params, body) =
            tools::to_request(&t.op, args).map_err(|m| ToolError::new("usage", m))?;
        let prepared = request::prepare_operation(&t.op, &params, &body)
            .map_err(|m| ToolError::new("usage", m))?;
        if t.op.method == "GET" {
            self.cache.get_or_fetch(&prepared.target, oauth::now, || {
                self.upstream_call(client, t, &prepared)
            })
        } else {
            let r = self.upstream_call(client, t, &prepared);
            self.cache.clear();
            r
        }
    }

    fn call_tool(&self, client: &Client, name: &str, args: &Value) -> Option<Value> {
        let started = Instant::now();
        let outcome = if name == SERVER_INFO {
            Ok(text_result(&self.server_info(client), false))
        } else {
            let t = self.tools.iter().find(|t| t.op.id == name)?;
            let res = if self.permitted(client, t) {
                self.run_tool(client, t, args)
            } else {
                Err(ToolError::new(
                    "scope",
                    format!("`{name}` is not permitted for this client or server policy"),
                ))
            };
            res.map(|r| {
                let text = String::from_utf8_lossy(&r.body);
                match serde_json::from_str::<Value>(&text) {
                    Ok(v) => text_result(&v, false),
                    Err(_) => {
                        let mut out =
                            json!({"content": [{"type": "text", "text": text}], "isError": false});
                        out["structuredContent"] = json!({"text": text});
                        out
                    }
                }
            })
        };
        let (status, result) = match outcome {
            Ok(r) => ("ok", r),
            Err(e) => (
                e.kind,
                text_result(&json!({"ok": false, "error": e.to_json()}), true),
            ),
        };
        self.audit
            .record(&client.name, name, status, started.elapsed().as_millis());
        Some(result)
    }

    /// Handle one JSON-RPC message. `None` = nothing to send back (notification or client reply).
    pub fn handle(&self, client: &Client, msg: &Value) -> Option<Value> {
        let Some(obj) = msg
            .as_object()
            .filter(|o| o.get("jsonrpc") == Some(&json!("2.0")))
        else {
            return Some(rpc_error(
                &Value::Null,
                INVALID_REQUEST,
                "not a JSON-RPC 2.0 message",
            ));
        };
        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            // A response from the client (we send no requests) or garbage.
            return match (&id, obj.contains_key("result") || obj.contains_key("error")) {
                (_, true) => None,
                (i, false) => Some(rpc_error(
                    i.as_ref().unwrap_or(&Value::Null),
                    INVALID_REQUEST,
                    "missing method",
                )),
            };
        };
        let Some(id) = id else {
            return None; // notification (initialized, cancelled, ...): accepted, no reply
        };
        if !matches!(id, Value::String(_) | Value::Number(_)) {
            return Some(rpc_error(
                &Value::Null,
                INVALID_REQUEST,
                "id must be a string or number",
            ));
        }
        let params = obj.get("params").cloned().unwrap_or(Value::Null);
        let stateless = params
            .pointer("/_meta")
            .and_then(|m| m.get(META_VERSION))
            .and_then(Value::as_str);
        if let Some(v) = stateless {
            if v != STATELESS_VERSION {
                return Some(
                    json!({"jsonrpc": "2.0", "id": id, "error": {"code": INVALID_PARAMS,
                    "message": format!("unsupported protocol version `{v}`"),
                    "data": {"supported": [STATELESS_VERSION]}}}),
                );
            }
        }
        let result = match method {
            "initialize" => {
                let want = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let v = SESSION_VERSIONS
                    .iter()
                    .find(|s| **s == want)
                    .unwrap_or(&SESSION_VERSIONS[0]);
                Ok(
                    json!({"protocolVersion": v, "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": Self::identity(),
                    "instructions": "Hevy API tools. Read-only unless the server operator enabled writes; write tools you cannot call are not listed."}),
                )
            }
            "server/discover" => Ok(json!({"supportedVersions": [STATELESS_VERSION],
                "capabilities": {"tools": {}}, "serverInfo": Self::identity(),
                "ttlMs": 60_000, "cacheScope": "private"})),
            "ping" if stateless.is_none() => Ok(json!({})),
            "tools/list" => {
                let mut r = json!({"tools": self.visible(client)});
                if stateless.is_some() {
                    r["ttlMs"] = json!(60_000);
                    r["cacheScope"] = json!("private");
                }
                Ok(r)
            }
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str);
                let args = params.get("arguments").cloned().unwrap_or(Value::Null);
                name.and_then(|n| self.call_tool(client, n, &args))
                    .ok_or((INVALID_PARAMS, "unknown tool"))
            }
            _ => Err((METHOD_NOT_FOUND, "method not found")),
        };
        Some(match result {
            Ok(mut r) => {
                if stateless.is_some() {
                    r["resultType"] = json!("complete");
                }
                json!({"jsonrpc": "2.0", "id": id, "result": r})
            }
            Err((code, m)) => rpc_error(&id, code, m),
        })
    }

    fn identity() -> Value {
        json!({"name": "hevy-cli", "title": "Hevy MCP server", "version": env!("CARGO_PKG_VERSION")})
    }

    /// A stand-in client for the stdio transport (the process owner; server policy still applies).
    pub fn local_client() -> Client {
        Client {
            name: "stdio".into(),
            grant: Grant::All,
            fingerprint: "stdio".into(),
        }
    }
}
