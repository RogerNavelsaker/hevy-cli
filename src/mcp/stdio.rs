//! stdio transport: newline-delimited JSON-RPC on stdin/stdout. Only JSON-RPC ever reaches
//! stdout; diagnostics go to stderr.

use super::server::{rpc_error, Core, INVALID_REQUEST, PARSE_ERROR};
use serde_json::Value;
use std::io::{BufRead, Write};

/// Serve one client until EOF. Messages are handled strictly in order.
pub fn serve(core: &Core, input: &mut dyn BufRead, out: &mut dyn Write) -> std::io::Result<()> {
    let client = Core::local_client();
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Ok(());
        }
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Err(_) => Some(rpc_error(&Value::Null, PARSE_ERROR, "parse error")),
            Ok(Value::Array(_)) => Some(rpc_error(
                &Value::Null,
                INVALID_REQUEST,
                "batches are not supported",
            )),
            Ok(msg) => core.handle(&client, &msg),
        };
        if let Some(r) = reply {
            writeln!(out, "{r}")?;
            out.flush()?;
        }
    }
}
