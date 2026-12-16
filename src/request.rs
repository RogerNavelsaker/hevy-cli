//! Pure request construction: path/query encoding, body serialization, validation.

use crate::registry::Operation;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use std::collections::HashSet;

/// Everything except RFC 3986 unreserved characters is percent-encoded.
const ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Headers the caller may not set: managed by the transport or carrying credentials.
const FORBIDDEN_HEADERS: [&str; 8] = [
    "host",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "authorization",
    "api-key",
    "cookie",
];

const METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];

pub const JSON: &str = "application/json";

pub fn encode(s: &str) -> String {
    utf8_percent_encode(s, ENCODE).to_string()
}

#[derive(Debug, Clone, PartialEq)]
pub enum Body {
    None,
    Json(Vec<u8>),
    /// Raw bytes with an explicit content type (image uploads).
    Raw {
        content_type: String,
        data: Vec<u8>,
    },
}

#[derive(Debug, Default, Clone)]
pub struct Params {
    pub path: Vec<(String, String)>,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
}

/// A fully serialized request, relative to the Hevy origin.
#[derive(Debug, Clone, PartialEq)]
pub struct Prepared {
    pub method: String,
    /// Absolute path plus optional `?query`, always starting with `/v1`.
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

pub fn parse_kv(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .filter(|(k, _)| !k.is_empty())
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .ok_or_else(|| format!("expected NAME=VALUE, got `{s}`"))
}

pub fn parse_header(s: &str) -> Result<(String, String), String> {
    let (k, v) = s
        .split_once(':')
        .ok_or_else(|| format!("expected `Name: value`, got `{s}`"))?;
    Ok((k.trim().to_string(), v.trim().to_string()))
}

/// Content type for an image file name, by extension.
pub fn image_type_for(path: &str) -> Option<&'static str> {
    match path.rsplit_once('.')?.1.to_ascii_lowercase().as_str() {
        "jpg" | "jpeg" => Some("image/jpeg"),
        "png" => Some("image/png"),
        "webp" => Some("image/webp"),
        _ => None,
    }
}

fn validate_headers(headers: &[(String, String)]) -> Result<(), String> {
    for (k, v) in headers {
        let token = !k.is_empty()
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        if !token {
            return Err(format!("invalid header name `{k}`"));
        }
        if v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(format!("invalid header value for `{k}`"));
        }
        if FORBIDDEN_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
            return Err(format!("header `{k}` is managed by hevy and cannot be set"));
        }
    }
    Ok(())
}

fn query_string(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn serialize_body(body: &Body) -> Result<(Option<String>, Vec<u8>), String> {
    match body {
        Body::None => Ok((None, Vec::new())),
        Body::Json(bytes) => {
            serde_json::from_slice::<serde_json::Value>(bytes)
                .map_err(|e| format!("body is not valid JSON: {e}"))?;
            Ok((Some(JSON.to_string()), bytes.clone()))
        }
        Body::Raw { content_type, data } => {
            if content_type
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err("invalid content type".into());
            }
            Ok((Some(content_type.clone()), data.clone()))
        }
    }
}

/// Build a request for a registry operation. Rejects unknown/missing path params, unknown
/// query/header params, missing required query params, and bodies the operation does not accept.
pub fn prepare_operation(op: &Operation, params: &Params, body: &Body) -> Result<Prepared, String> {
    for (k, _) in &params.path {
        if !op.path_params.contains(k) {
            return Err(format!("`{}` has no path parameter `{k}`", op.id));
        }
    }
    let mut path = String::new();
    let mut rest = op.path.as_str();
    while let Some(start) = rest.find('{') {
        let end = rest[start..]
            .find('}')
            .map(|e| start + e)
            .ok_or_else(|| format!("registry path `{}` has an unclosed brace", op.path))?;
        let name = &rest[start + 1..end];
        let mut vals = params.path.iter().filter(|(k, _)| k == name);
        let value = vals
            .next()
            .ok_or_else(|| format!("missing path parameter `{name}`"))?;
        if vals.next().is_some() {
            return Err(format!("path parameter `{name}` given more than once"));
        }
        if value.1.is_empty() || value.1 == "." || value.1 == ".." {
            return Err(format!(
                "path parameter `{name}` must not be empty, `.` or `..`"
            ));
        }
        path.push_str(&rest[..start]);
        path.push_str(&encode(&value.1));
        rest = &rest[end + 1..];
    }
    path.push_str(rest);

    for (k, _) in &params.query {
        if !op.query_params.contains(k) {
            return Err(format!(
                "`{}` has no query parameter `{k}` (known: {})",
                op.id,
                op.query_params.join(", ")
            ));
        }
    }
    let given: HashSet<&str> = params.query.iter().map(|(k, _)| k.as_str()).collect();
    for req in &op.required_query_params {
        if !given.contains(req.as_str()) {
            return Err(format!(
                "missing required query parameter `{req}` (use --query {req}=VALUE)"
            ));
        }
    }
    validate_headers(&params.headers)?;
    let mut headers = Vec::new();
    for (k, v) in &params.headers {
        let known = op.header_params.iter().any(|h| h.eq_ignore_ascii_case(k));
        if known || k.to_ascii_lowercase().starts_with("x-") || k.eq_ignore_ascii_case("accept") {
            headers.push((k.clone(), v.clone()));
        } else {
            return Err(format!("`{}` does not declare header `{k}`", op.id));
        }
    }

    let (content_type, bytes) = serialize_body(body)?;
    match body {
        Body::None if op.request_body_required => {
            return Err(format!(
                "`{}` requires a request body ({})",
                op.id,
                op.request_content_types.join(", ")
            ))
        }
        Body::None => {}
        Body::Json(_) | Body::Raw { .. } => {
            let wanted = content_type.as_deref().unwrap_or_default();
            if !op.request_content_types.iter().any(|c| c == wanted) {
                return Err(format!(
                    "`{}` does not accept a {wanted} body (accepts: {})",
                    op.id,
                    if op.request_content_types.is_empty() {
                        "no body".to_string()
                    } else {
                        op.request_content_types.join(", ")
                    }
                ));
            }
        }
    }

    let q = query_string(&params.query);
    Ok(Prepared {
        method: op.method.clone(),
        target: if q.is_empty() {
            path
        } else {
            format!("{path}?{q}")
        },
        headers,
        content_type,
        body: bytes,
    })
}

/// Build a request for an arbitrary same-origin `/v1/...` path. `path` may carry its own
/// `?query` which is passed through verbatim; `params.query` is appended encoded.
pub fn prepare_raw(
    method: &str,
    path: &str,
    params: &Params,
    body: &Body,
) -> Result<Prepared, String> {
    let method = method.to_ascii_uppercase();
    if !METHODS.contains(&method.as_str()) {
        return Err(format!(
            "unsupported method `{method}` (use {})",
            METHODS.join(", ")
        ));
    }
    if !(path == "/v1" || path.starts_with("/v1/") || path.starts_with("/v1?")) {
        return Err(format!(
            "path must be a same-origin path starting with /v1, got `{path}`"
        ));
    }
    if !path.bytes().all(|b| (0x21..0x7f).contains(&b)) || path.contains(['#', '\\']) {
        return Err("path must be printable ASCII without spaces, `#` or `\\`; percent-encode special characters".into());
    }
    let (p, q) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    for seg in p.split('/') {
        let dec = seg.to_ascii_lowercase().replace("%2e", ".");
        if dec == "." || dec == ".." {
            return Err("path must not contain `.` or `..` segments".into());
        }
    }
    validate_headers(&params.headers)?;
    let (content_type, bytes) = serialize_body(body)?;
    let mut query: Vec<String> = Vec::new();
    if let Some(q) = q.filter(|q| !q.is_empty()) {
        query.push(q.to_string());
    }
    if !params.query.is_empty() {
        query.push(query_string(&params.query));
    }
    Ok(Prepared {
        method,
        target: if query.is_empty() {
            p.to_string()
        } else {
            format!("{p}?{}", query.join("&"))
        },
        headers: params.headers.clone(),
        content_type,
        body: bytes,
    })
}
