//! MCP tool definitions: one tool per registry operation (name = operationId), `inputSchema`
//! generated from the pinned OpenAPI spec, plus `server_info`.

use crate::registry::{Operation, Registry};
use crate::request::{Body, Params};
use base64::Engine;
use serde_json::{json, Map, Value};

const SPEC: &str = include_str!("../../spec/openapi.json");
pub const SERVER_INFO: &str = "server_info";
/// Largest decoded image accepted by the upload tools (Hevy itself caps at 10 MB).
pub const MAX_IMAGE: usize = 10 * 1024 * 1024;
const IMAGE_TYPES: [&str; 3] = ["image/jpeg", "image/png", "image/webp"];

pub fn is_write(op: &Operation) -> bool {
    op.method != "GET"
}

fn is_upload(op: &Operation) -> bool {
    op.request_content_types
        .iter()
        .any(|c| c.starts_with("image/"))
}

pub struct Tool {
    pub op: Operation,
    pub definition: Value,
}

fn resolve(spec: &Value, v: &Value, depth: usize) -> Value {
    match v {
        Value::Object(m) => {
            if let Some(r) = m.get("$ref").and_then(Value::as_str) {
                // Recursive or unresolvable references degrade to "any value".
                let target = r
                    .strip_prefix('#')
                    .and_then(|p| spec.pointer(p))
                    .filter(|_| depth < 12);
                return target.map_or_else(|| json!({}), |t| resolve(spec, t, depth + 1));
            }
            Value::Object(
                m.iter()
                    .map(|(k, x)| (k.clone(), resolve(spec, x, depth)))
                    .collect(),
            )
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| resolve(spec, x, depth)).collect()),
        other => other.clone(),
    }
}

fn operation_schema(spec: &Value, op: &Operation) -> Value {
    let node = spec
        .pointer(&format!(
            "/paths/{}/{}",
            op.path.replace('~', "~0").replace('/', "~1"),
            op.method.to_lowercase()
        ))
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut props = Map::new();
    let mut required: Vec<Value> = Vec::new();
    for p in node
        .get("parameters")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
        let place = p.get("in").and_then(Value::as_str).unwrap_or_default();
        if name.is_empty() || !matches!(place, "path" | "query") {
            continue;
        }
        let mut s = resolve(
            spec,
            p.get("schema").unwrap_or(&json!({"type": "string"})),
            0,
        );
        if let (Some(m), Some(d)) = (s.as_object_mut(), p.get("description")) {
            m.insert("description".into(), d.clone());
        }
        props.insert(name.to_string(), s);
        if p.get("required").and_then(Value::as_bool) == Some(true) {
            required.push(json!(name));
        }
    }
    if is_upload(op) {
        props.insert(
            "image_base64".into(),
            json!({"type": "string", "description": "The image file, base64-encoded (max 10 MB decoded)"}),
        );
        props.insert(
            "content_type".into(),
            json!({"type": "string", "enum": IMAGE_TYPES, "description": "Image media type"}),
        );
        required.push(json!("image_base64"));
        required.push(json!("content_type"));
    } else if op.has_request_body {
        let schema = node
            .pointer("/requestBody/content/application~1json/schema")
            .map_or_else(|| json!({"type": "object"}), |s| resolve(spec, s, 0));
        props.insert("body".into(), schema);
        if op.request_body_required {
            required.push(json!("body"));
        }
    }
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

fn annotations(op: &Operation) -> Value {
    let (read_only, destructive, idempotent) = match op.method.as_str() {
        "GET" => (true, false, true),
        "POST" => (false, false, false),
        "PUT" => (false, true, true),
        _ => (false, true, true),
    };
    json!({
        "readOnlyHint": read_only, "destructiveHint": destructive,
        "idempotentHint": idempotent, "openWorldHint": true,
    })
}

/// All operation tools, in registry order.
pub fn build(reg: Registry) -> Vec<Tool> {
    let spec: Value = serde_json::from_str(SPEC).expect("embedded spec is valid JSON");
    reg.operations
        .into_iter()
        .map(|op| {
            let definition = json!({
                "name": op.id,
                "title": op.id,
                "description": format!("{} ({} {})", op.summary, op.method, op.path),
                "inputSchema": operation_schema(&spec, &op),
                "annotations": annotations(&op),
            });
            Tool { op, definition }
        })
        .collect()
}

pub fn server_info_definition() -> Value {
    json!({
        "name": SERVER_INFO,
        "title": SERVER_INFO,
        "description": "Profile name, access mode, granted scopes and rate-limit status of this MCP server (no credentials).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": false},
        "annotations": {"readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
    })
}

fn scalar(name: &str, v: &Value) -> Result<String, String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Err(format!(
            "argument `{name}` must be a string, number or boolean"
        )),
    }
}

/// Translate tool arguments into request parameters and body.
pub fn to_request(op: &Operation, args: &Value) -> Result<(Params, Body), String> {
    let obj = match args {
        Value::Null => &Map::new(),
        Value::Object(m) => m,
        _ => return Err("arguments must be an object".into()),
    };
    let mut params = Params::default();
    let mut body = Body::None;
    let mut image: (Option<&Value>, Option<&Value>) = (None, None);
    for (k, v) in obj {
        if op.path_params.contains(k) {
            params.path.push((k.clone(), scalar(k, v)?));
        } else if op.query_params.contains(k) {
            if !v.is_null() {
                params.query.push((k.clone(), scalar(k, v)?));
            }
        } else if k == "body" && op.has_request_body && !is_upload(op) {
            body = Body::Json(serde_json::to_vec(v).map_err(|e| e.to_string())?);
        } else if is_upload(op) && k == "image_base64" {
            image.0 = Some(v);
        } else if is_upload(op) && k == "content_type" {
            image.1 = Some(v);
        } else {
            return Err(format!("unknown argument `{k}` for `{}`", op.id));
        }
    }
    if is_upload(op) {
        let (data, ct) = match image {
            (Some(d), Some(c)) => (d, c),
            _ => return Err("`image_base64` and `content_type` are required".into()),
        };
        let ct = ct
            .as_str()
            .filter(|c| IMAGE_TYPES.contains(c))
            .ok_or_else(|| format!("`content_type` must be one of {}", IMAGE_TYPES.join(", ")))?;
        let text = data.as_str().ok_or("`image_base64` must be a string")?;
        if text.len() > MAX_IMAGE / 3 * 4 + 8 {
            return Err("image exceeds the 10 MB limit".into());
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .map_err(|_| "`image_base64` is not valid base64")?;
        if bytes.len() > MAX_IMAGE {
            return Err("image exceeds the 10 MB limit".into());
        }
        body = Body::Raw {
            content_type: ct.to_string(),
            data: bytes,
        };
    }
    Ok((params, body))
}
