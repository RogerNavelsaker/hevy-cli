//! The server's single Hevy grant: keyring profile or robot-mode env/state. Everything a tool
//! call returns passes through here so credentials are scrubbed and failures are typed.

use crate::credstore::Secret;
use crate::refresh::Refresher;
use crate::registry::Operation;
use crate::request::Prepared;
use crate::robot::{self, Scrubber};
use crate::scopes;
use crate::transport::{self, Auth, Response};
use serde_json::{json, Value};
use std::collections::HashMap;
use url::Url;

/// A failed tool call. `kind` is one of auth, scope, not_found, rate_limit, server, transport,
/// usage.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolError {
    pub kind: &'static str,
    pub message: String,
    pub status: Option<u16>,
    pub retry_after: Option<u64>,
}

impl ToolError {
    pub fn new(kind: &'static str, message: impl Into<String>) -> Self {
        ToolError {
            kind,
            message: message.into(),
            status: None,
            retry_after: None,
        }
    }

    pub fn retryable(&self) -> bool {
        matches!(self.kind, "rate_limit" | "server" | "transport")
    }

    pub fn to_json(&self) -> Value {
        let mut e =
            json!({"kind": self.kind, "message": self.message, "retryable": self.retryable()});
        if let Some(s) = self.status {
            e["http_status"] = json!(s);
        }
        if let Some(r) = self.retry_after {
            e["retry_after"] = json!(r);
        }
        e
    }
}

/// What the server needs from its Hevy credential.
pub trait Upstream: Send + Sync {
    fn profile(&self) -> &str;
    /// `api_key` or `oauth`.
    fn mode(&self) -> &'static str;
    /// OAuth scopes the grant is known to carry; `None` = unknown or not applicable (API key).
    fn scopes(&self) -> Option<Vec<String>>;
    fn call(&self, op: &Operation, req: &Prepared) -> Result<Response, ToolError>;
}

fn retry_after(r: &Response) -> Option<u64> {
    r.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, v)| v.trim().parse::<u64>().ok())
}

/// Map a non-2xx response to a typed error with a scrubbed, truncated detail.
pub fn classify(
    r: &Response,
    op: &Operation,
    oauth: bool,
    scrub: &dyn Fn(&str) -> String,
) -> ToolError {
    let detail: String = scrub(&String::from_utf8_lossy(&r.body))
        .chars()
        .take(300)
        .collect();
    let (kind, hint) = match r.status {
        401 => (
            "auth",
            "the server's Hevy credential was rejected; the operator must log in again",
        ),
        403 if oauth => (
            "scope",
            "the server's OAuth grant lacks a scope this operation needs",
        ),
        403 => ("scope", "forbidden (the Hevy API needs Hevy Pro)"),
        404 => ("not_found", "no such resource"),
        429 => (
            "rate_limit",
            "Hevy rate limit hit; retry after the given delay",
        ),
        500..=599 => ("server", "Hevy server error"),
        _ => ("usage", "Hevy rejected the request"),
    };
    let mut e = ToolError::new(
        kind,
        format!("{hint}: HTTP {} for {} {detail}", r.status, op.id),
    );
    e.status = Some(r.status);
    if r.status == 429 {
        e.retry_after = Some(retry_after(r).unwrap_or(60).clamp(1, 3600));
    }
    e
}

fn transport_err(e: transport::Error, scrub: &dyn Fn(&str) -> String) -> ToolError {
    match e {
        transport::Error::Usage(m) => ToolError::new("usage", scrub(&m)),
        e => ToolError::new("transport", scrub(&e.to_string())),
    }
}

/// Send with `Auth`; on 401 renew once via `renew` and retry.
fn run(
    origin: &Url,
    op: &Operation,
    req: &Prepared,
    oauth: bool,
    token: impl Fn() -> Result<String, ToolError>,
    renew: impl Fn(&str) -> Result<String, ToolError>,
    extra_secrets: &[String],
) -> Result<Response, ToolError> {
    let scrub = |s: &str| {
        extra_secrets
            .iter()
            .fold(s.to_string(), |a, x| a.replace(x.as_str(), "[REDACTED]"))
    };
    let mut t = token()?;
    let mut secrets: Vec<String> = vec![t.clone()];
    let scrub_all = |s: &str, ex: &[String]| {
        ex.iter()
            .fold(scrub(s), |a, x| a.replace(x.as_str(), "[REDACTED]"))
    };
    let mut resp = transport::execute_auth(origin, req, Some(Auth::Bearer(&t)))
        .map_err(|e| transport_err(e, &|m| scrub_all(m, &secrets)))?;
    if resp.status == 401 && oauth {
        t = renew(&t)?;
        secrets.push(t.clone());
        resp = transport::execute_auth(origin, req, Some(Auth::Bearer(&t)))
            .map_err(|e| transport_err(e, &|m| scrub_all(m, &secrets)))?;
    }
    if (200..300).contains(&resp.status) {
        Ok(resp)
    } else {
        Err(classify(&resp, op, oauth, &|m| scrub_all(m, &secrets)))
    }
}

fn api_key_call(
    origin: &Url,
    op: &Operation,
    req: &Prepared,
    key: &Secret,
) -> Result<Response, ToolError> {
    let scrub = |s: &str| key.redact(s);
    let resp = transport::execute_auth(origin, req, Some(Auth::ApiKey(key.expose())))
        .map_err(|e| transport_err(e, &scrub))?;
    if (200..300).contains(&resp.status) {
        Ok(resp)
    } else {
        Err(classify(&resp, op, false, &scrub))
    }
}

fn auth_err(m: String) -> ToolError {
    ToolError::new("auth", m)
}

/// Keyring-backed profile (normal mode).
pub enum KeyringCred<'a> {
    Key(Secret),
    Oauth(Box<Refresher<'a>>),
}

pub struct KeyringUpstream<'a> {
    pub name: String,
    pub origin: Url,
    pub declared_scopes: Vec<String>,
    pub cred: KeyringCred<'a>,
}

impl Upstream for KeyringUpstream<'_> {
    fn profile(&self) -> &str {
        &self.name
    }
    fn mode(&self) -> &'static str {
        match self.cred {
            KeyringCred::Key(_) => "api_key",
            KeyringCred::Oauth(_) => "oauth",
        }
    }
    fn scopes(&self) -> Option<Vec<String>> {
        Some(self.declared_scopes.clone()).filter(|s| !s.is_empty())
    }
    fn call(&self, op: &Operation, req: &Prepared) -> Result<Response, ToolError> {
        match &self.cred {
            KeyringCred::Key(k) => api_key_call(&self.origin, op, req, k),
            KeyringCred::Oauth(r) => run(
                &self.origin,
                op,
                req,
                true,
                || r.access_token().map_err(auth_err),
                |stale| r.force_refresh(stale).map_err(auth_err),
                &[],
            ),
        }
    }
}

/// Robot-mode credentials (namespaced env + state file); never touches the keyring.
pub struct RobotUpstream {
    pub creds: robot::Creds,
    pub env: HashMap<String, String>,
    pub scrubber: Scrubber,
    pub declared_scopes: Vec<String>,
}

impl Upstream for RobotUpstream {
    fn profile(&self) -> &str {
        &self.creds.name
    }
    fn mode(&self) -> &'static str {
        match self.creds.method {
            robot::Method::ApiKey(_) => "api_key",
            robot::Method::Oauth(_) => "oauth",
        }
    }
    fn scopes(&self) -> Option<Vec<String>> {
        Some(self.declared_scopes.clone()).filter(|s| !s.is_empty())
    }
    fn call(&self, op: &Operation, req: &Prepared) -> Result<Response, ToolError> {
        let origin = &self.creds.origin;
        match &self.creds.method {
            robot::Method::ApiKey(k) => api_key_call(origin, op, req, k),
            robot::Method::Oauth(_) => {
                let to_err = |e: robot::RobotErr| {
                    let mut t = ToolError::new(
                        match e.kind {
                            "auth" => "auth",
                            "transport" => "transport",
                            _ => "usage",
                        },
                        self.scrubber.apply(&e.message),
                    );
                    t.status = e.http_status;
                    t
                };
                let r = robot::RobotRefresher::new(&self.creds, &self.env, &self.scrubber)
                    .map_err(to_err)?;
                run(
                    origin,
                    op,
                    req,
                    true,
                    || r.access_token().map_err(to_err),
                    |stale| r.force_refresh(stale).map_err(to_err),
                    &[],
                )
            }
        }
    }
}

/// Whether the grant can call `op`: always for API keys / unknown scopes, else a covering scope.
pub fn scope_allows(granted: &Option<Vec<String>>, op: &Operation) -> bool {
    match granted {
        None => true,
        Some(g) => scopes::satisfied(g, scopes::for_operation(&op.id)),
    }
}
