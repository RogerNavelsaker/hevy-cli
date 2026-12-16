//! MCP server: protocol, tools, error kinds, policy, budget/cache, stdio framing, CLI wiring.
mod common;
use common::*;
use hevy_cli::credstore::Secret;
use hevy_cli::credstore::{CredentialStore, Kind};
use hevy_cli::mcp::budget::{Budget, Cache, Limits, Reply as CReply};
use hevy_cli::mcp::server::Core;
use hevy_cli::mcp::tokens::{ct_eq, Client, Grant};
use hevy_cli::mcp::upstream::{KeyringCred, KeyringUpstream, ToolError};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const KEY: &str = "KEY-SECRET-123";

fn upstream(origin: &str, scopes: &[&str]) -> KeyringUpstream<'static> {
    KeyringUpstream {
        name: "p".into(),
        origin: url::Url::parse(origin).unwrap(),
        declared_scopes: scopes.iter().map(|s| s.to_string()).collect(),
        cred: KeyringCred::Key(Secret::new(KEY)),
    }
}

fn client(name: &str, grant: Grant) -> Client {
    Client {
        name: name.into(),
        grant,
        fingerprint: format!("fp-{name}"),
    }
}

fn rpc(core: &Core, c: &Client, method: &str, params: Value) -> Value {
    core.handle(
        c,
        &json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
    )
    .expect("a reply")
}

fn call(core: &Core, c: &Client, tool: &str, args: Value) -> Value {
    rpc(
        core,
        c,
        "tools/call",
        json!({"name": tool, "arguments": args}),
    )["result"]
        .clone()
}

fn ok_mock() -> Mock {
    Mock::start(|r| match r.target.split('?').next().unwrap() {
        "/v1/workouts/count" => Reply::json(r#"{"workout_count":7}"#),
        _ => Reply::json(r#"{"page":1,"page_count":1,"workouts":[]}"#),
    })
}

fn names(list: &Value) -> Vec<String> {
    list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn initialize_negotiates_and_notifications_get_no_reply() {
    let m = ok_mock();
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, false, Limits::default(), Box::new(|| 1));
    let c = client("a", Grant::All);
    let r = rpc(
        &core,
        &c,
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    );
    assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
    assert!(r["result"]["capabilities"]["tools"].is_object());
    assert_eq!(r["result"]["serverInfo"]["name"], "hevy-cli");
    let r = rpc(
        &core,
        &c,
        "initialize",
        json!({"protocolVersion": "1999-01-01"}),
    );
    assert_eq!(r["result"]["protocolVersion"], "2025-11-25");
    assert!(core
        .handle(
            &c,
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .is_none());
    assert!(core
        .handle(&c, &json!({"jsonrpc": "2.0", "id": 9, "result": {}}))
        .is_none());
    assert_eq!(rpc(&core, &c, "ping", json!({}))["result"], json!({}));
}

#[test]
fn malformed_and_unknown_requests_get_jsonrpc_errors() {
    let m = ok_mock();
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, false, Limits::default(), Box::new(|| 1));
    let c = client("a", Grant::All);
    assert_eq!(
        rpc(&core, &c, "nope/nothing", json!({}))["error"]["code"],
        -32601
    );
    let r = rpc(&core, &c, "tools/call", json!({"name": "no-such-tool"}));
    assert_eq!(r["error"]["code"], -32602);
    let r = core
        .handle(&c, &json!({"id": 1, "method": "ping"}))
        .unwrap();
    assert_eq!(r["error"]["code"], -32600);
    let r = core
        .handle(&c, &json!({"jsonrpc": "2.0", "id": 1}))
        .unwrap();
    assert_eq!(r["error"]["code"], -32600);
    let r = core
        .handle(&c, &json!({"jsonrpc": "2.0", "id": [1], "method": "ping"}))
        .unwrap();
    assert_eq!(r["error"]["code"], -32600);
}

#[test]
fn stateless_revision_requests_are_served_without_handshake() {
    let m = ok_mock();
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, false, Limits::default(), Box::new(|| 1));
    let c = client("a", Grant::All);
    let meta = json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}});
    let r = rpc(&core, &c, "tools/list", meta.clone());
    assert_eq!(r["result"]["resultType"], "complete");
    assert!(r["result"]["ttlMs"].is_number());
    let d = rpc(&core, &c, "server/discover", meta);
    assert_eq!(d["result"]["supportedVersions"][0], "2026-07-28");
    let bad = rpc(
        &core,
        &c,
        "tools/list",
        json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2020-01-01"}}),
    );
    assert_eq!(bad["error"]["code"], -32602);
}

#[test]
fn tools_list_covers_every_operation_with_schemas_and_hints() {
    let m = ok_mock();
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, true, Limits::default(), Box::new(|| 1));
    let c = client("a", Grant::All);
    let list = rpc(&core, &c, "tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 29, "28 operations + server_info");
    for t in tools {
        assert_eq!(t["inputSchema"]["type"], "object", "{}", t["name"]);
        assert!(t["description"].as_str().is_some_and(|d| !d.is_empty()));
        assert!(t["annotations"]["readOnlyHint"].is_boolean());
    }
    let by = |n: &str| tools.iter().find(|t| t["name"] == n).unwrap();
    assert_eq!(by("list-workouts")["annotations"]["readOnlyHint"], true);
    assert_eq!(
        by("delete-pinned-note")["annotations"]["destructiveHint"],
        true
    );
    assert_eq!(by("create-workout")["annotations"]["readOnlyHint"], false);
    assert_eq!(by("create-workout")["annotations"]["idempotentHint"], false);
    assert_eq!(by("update-workout")["annotations"]["idempotentHint"], true);
    let gw = &by("get-workout")["inputSchema"];
    assert_eq!(gw["required"], json!(["workoutId"]));
    let cw = &by("create-workout")["inputSchema"];
    assert_eq!(cw["required"], json!(["body"]));
    assert!(
        cw["properties"]["body"]["properties"].is_object(),
        "$ref inlined: {cw}"
    );
    assert!(by("upload-workout-image")["inputSchema"]["properties"]["image_base64"].is_object());
}

#[test]
fn server_defaults_to_read_only_and_clients_cannot_exceed_it() {
    let m = ok_mock();
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, false, Limits::default(), Box::new(|| 1));
    let all = client("a", Grant::All);
    let n = names(&rpc(&core, &all, "tools/list", json!({})));
    assert!(n.contains(&"list-workouts".to_string()) && n.contains(&"server_info".to_string()));
    assert!(!n.contains(&"create-workout".to_string()));
    assert_eq!(n.len(), 15 + 1, "{n:?}");
    let r = call(&core, &all, "create-workout", json!({"body": {}}));
    assert_eq!(r["isError"], true);
    assert_eq!(r["structuredContent"]["error"]["kind"], "scope");
    assert!(m.requests().is_empty(), "rejected before any upstream call");
}

#[test]
fn token_grants_narrow_the_tool_list_and_gate_writes() {
    let m = Mock::start(|_| Reply::json(r#"{"id":"x"}"#));
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, true, Limits::default(), Box::new(|| 1));
    let reader = client("r", Grant::Read);
    let n = names(&rpc(&core, &reader, "tools/list", json!({})));
    assert!(!n.contains(&"create-workout".to_string()));
    let r = call(
        &core,
        &reader,
        "update-workout",
        json!({"workoutId": "w", "body": {}}),
    );
    assert_eq!(r["structuredContent"]["error"]["kind"], "scope");
    let one = client("o", Grant::Ops(vec!["delete-pinned-note".into()]));
    let n = names(&rpc(&core, &one, "tools/list", json!({})));
    assert_eq!(n, vec!["delete-pinned-note", "server_info"]);
    let r = call(&core, &one, "delete-pinned-note", json!({"noteId": "n1"}));
    assert_eq!(r["isError"], false);
    let rec = &m.requests()[0];
    assert_eq!(
        (rec.method.as_str(), rec.target.as_str()),
        ("DELETE", "/v1/pinned_notes/n1")
    );
}

#[test]
fn oauth_scopes_hide_tools_the_grant_cannot_call() {
    let m = ok_mock();
    let up = upstream(&m.origin, &["read-workout", "read-profile"]);
    let core = Core::new(&up, true, Limits::default(), Box::new(|| 1));
    let c = client("a", Grant::All);
    let n = names(&rpc(&core, &c, "tools/list", json!({})));
    assert!(n.contains(&"list-workouts".to_string()));
    assert!(n.contains(&"get-user-info".to_string()));
    assert!(!n.contains(&"list-routines".to_string()));
    assert!(
        !n.contains(&"create-workout".to_string()),
        "read-workout does not cover writes"
    );
    let info = call(&core, &c, "server_info", json!({}))["structuredContent"].clone();
    assert_eq!(
        info["granted_scopes"],
        json!(["read-workout", "read-profile"])
    );
    let r = call(&core, &c, "list-routines", json!({}));
    assert_eq!(r["structuredContent"]["error"]["kind"], "scope");
    assert!(m.requests().is_empty());
}

#[test]
fn call_success_returns_text_and_structured_content_with_key_only_upstream() {
    let m = ok_mock();
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, false, Limits::default(), Box::new(|| 1));
    let c = client("a", Grant::Read);
    let r = call(
        &core,
        &c,
        "list-workouts",
        json!({"page": 2, "pageSize": 5}),
    );
    assert_eq!(r["isError"], false);
    assert_eq!(r["structuredContent"]["page"], 1);
    let text: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(text, r["structuredContent"]);
    let rec = &m.requests()[0];
    assert_eq!(rec.target, "/v1/workouts?page=2&pageSize=5");
    assert_eq!(rec.header("api-key"), Some(KEY));
    assert!(rec.header("authorization").is_none());
    assert!(rec.header("mcp-session-id").is_none());
}

#[test]
fn bad_arguments_are_usage_errors_and_never_reach_hevy() {
    let m = ok_mock();
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, true, Limits::default(), Box::new(|| 1));
    let c = client("a", Grant::All);
    for (tool, args) in [
        ("list-workouts", json!({"bogus": 1})),
        ("get-workout", json!({})),
        ("get-workout", json!({"workoutId": ["x"]})),
        ("create-workout", json!({})),
        ("upload-workout-image", json!({"workoutId": "w"})),
        (
            "upload-workout-image",
            json!({"workoutId": "w", "image_base64": "!!!", "content_type": "image/png"}),
        ),
        (
            "upload-workout-image",
            json!({"workoutId": "w", "image_base64": "AAAA", "content_type": "text/html"}),
        ),
        ("list-workouts", json!([1])),
    ] {
        let r = call(&core, &c, tool, args.clone());
        assert_eq!(
            r["structuredContent"]["error"]["kind"], "usage",
            "{tool} {args}"
        );
        assert_eq!(r["structuredContent"]["error"]["retryable"], false);
    }
    assert!(m.requests().is_empty());
}

#[test]
fn image_upload_sends_raw_bytes_with_the_declared_type() {
    let m = Mock::start(|_| Reply::json(r#"{"id":"w"}"#));
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, true, Limits::default(), Box::new(|| 1));
    let c = client("a", Grant::All);
    let r = call(
        &core,
        &c,
        "upload-workout-image",
        json!({"workoutId": "w1", "image_base64": "iVBORw0K", "content_type": "image/png"}),
    );
    assert_eq!(r["isError"], false, "{r}");
    let rec = &m.requests()[0];
    assert_eq!(rec.method, "POST");
    assert_eq!(rec.header("content-type"), Some("image/png"));
    assert_eq!(rec.body, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]);
}

#[test]
fn every_upstream_failure_maps_to_a_typed_error_without_secrets() {
    for (status, kind, retry) in [
        (401, "auth", false),
        (403, "scope", false),
        (404, "not_found", false),
        (429, "rate_limit", true),
        (500, "server", true),
        (418, "usage", false),
    ] {
        let m = Mock::start(move |_| {
            let mut r = Reply::status(status, &format!("boom {KEY}"));
            r.headers.push(("Retry-After".into(), "42".into()));
            r
        });
        let up = upstream(&m.origin, &[]);
        let core = Core::new(&up, false, Limits::default(), Box::new(|| 1));
        let c = client("a", Grant::All);
        let r = call(&core, &c, "get-user-info", json!({}));
        let e = &r["structuredContent"]["error"];
        assert_eq!(r["isError"], true);
        assert_eq!(r["structuredContent"]["ok"], false);
        assert_eq!(e["kind"], kind, "status {status}");
        assert_eq!(e["retryable"], retry);
        assert_eq!(e["http_status"], status);
        assert!(!r.to_string().contains(KEY), "secret leaked: {r}");
        if status == 429 {
            assert_eq!(e["retry_after"], 42);
        }
    }
}

#[test]
fn upstream_error_details_are_bounded_and_retry_delays_are_safe() {
    use hevy_cli::mcp::upstream::classify;
    use hevy_cli::transport::Response;

    let op = hevy_cli::registry::load()
        .operations
        .into_iter()
        .find(|op| op.id == "get-user-info")
        .unwrap();
    let origin = url::Url::parse("https://api.hevyapp.com").unwrap();
    let make_response = |status, retry_after: Option<&str>, body: &str| Response {
        status,
        content_type: None,
        body: body.as_bytes().to_vec(),
        final_url: origin.clone(),
        headers: retry_after
            .map(|value| vec![("Retry-After".into(), value.into())])
            .unwrap_or_default(),
    };

    let forbidden = classify(
        &make_response(403, None, "no scope"),
        &op,
        true,
        &str::to_owned,
    );
    assert_eq!(forbidden.kind, "scope");
    assert!(forbidden.message.contains("OAuth grant lacks a scope"));

    for (header, expected) in [
        (None, 60),
        (Some("invalid"), 60),
        (Some("0"), 1),
        (Some("9999"), 3600),
    ] {
        let response = make_response(429, header, &"x".repeat(400));
        let error = classify(&response, &op, false, &str::to_owned);
        assert_eq!(error.retry_after, Some(expected));
        assert_eq!(
            error.message.chars().count(),
            300 + "Hevy rate limit hit; retry after the given delay: HTTP 429 for get-user-info "
                .chars()
                .count()
        );
    }
}

#[test]
fn rate_limit_blocks_every_client_until_retry_after_without_calling_upstream() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let m = Mock::start(move |_| {
        h.fetch_add(1, Ordering::SeqCst);
        let mut r = Reply::status(429, "slow down");
        r.headers.push(("Retry-After".into(), "30".into()));
        r
    });
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, false, Limits::default(), Box::new(|| 2));
    let (a, b) = (client("a", Grant::All), client("b", Grant::All));
    assert_eq!(
        call(&core, &a, "get-user-info", json!({}))["structuredContent"]["error"]["kind"],
        "rate_limit"
    );
    let r = call(&core, &b, "list-workouts", json!({}));
    assert_eq!(r["structuredContent"]["error"]["kind"], "rate_limit");
    assert!(
        r["structuredContent"]["error"]["retry_after"]
            .as_u64()
            .unwrap()
            <= 30
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    let info = call(&core, &a, "server_info", json!({}))["structuredContent"].clone();
    assert!(info["rate_limit"]["blocked_for_seconds"].as_u64().unwrap() > 0);
}

#[test]
fn transport_failure_is_retryable() {
    let up = upstream("http://127.0.0.1:1", &[]);
    let core = Core::new(&up, false, Limits::default(), Box::new(|| 1));
    let r = call(&core, &client("a", Grant::All), "get-user-info", json!({}));
    assert_eq!(r["structuredContent"]["error"]["kind"], "transport");
    assert_eq!(r["structuredContent"]["error"]["retryable"], true);
}

#[test]
fn identical_concurrent_gets_share_one_upstream_call_and_then_the_cache() {
    let m = Mock::start(|_| {
        std::thread::sleep(std::time::Duration::from_millis(300));
        Reply::json(r#"{"workout_count":1}"#)
    });
    let up = upstream(&m.origin, &[]);
    let limits = Limits {
        cache_ttl_secs: 30,
        ..Limits::default()
    };
    let core = Core::new(&up, false, limits, Box::new(|| 4));
    std::thread::scope(|s| {
        for i in 0..4 {
            let core = &core;
            s.spawn(move || {
                let c = client(&format!("c{i}"), Grant::All);
                let r = call(core, &c, "count-workouts", json!({}));
                assert_eq!(r["structuredContent"]["workout_count"], 1);
            });
        }
    });
    assert_eq!(m.requests().len(), 1);
    call(
        &core,
        &client("late", Grant::All),
        "count-workouts",
        json!({}),
    );
    assert_eq!(m.requests().len(), 1, "served from cache");
    call(
        &core,
        &client("late", Grant::All),
        "get-user-info",
        json!({}),
    );
    assert_eq!(m.requests().len(), 2, "different request is not cached");
}

#[test]
fn writes_invalidate_the_cache() {
    let m = Mock::start(|_| Reply::json(r#"{"id":"x"}"#));
    let up = upstream(&m.origin, &[]);
    let limits = Limits {
        cache_ttl_secs: 60,
        ..Limits::default()
    };
    let core = Core::new(&up, true, limits, Box::new(|| 1));
    let c = client("a", Grant::All);
    call(&core, &c, "get-workout", json!({"workoutId": "w"}));
    call(&core, &c, "get-workout", json!({"workoutId": "w"}));
    assert_eq!(m.requests().len(), 1);
    call(
        &core,
        &c,
        "update-workout",
        json!({"workoutId": "w", "body": {}}),
    );
    call(&core, &c, "get-workout", json!({"workoutId": "w"}));
    assert_eq!(m.requests().len(), 3);
}

#[test]
fn budget_is_shared_and_split_fairly_between_clients() {
    let b = Budget::new(Limits {
        per_window: 4,
        window_secs: 100,
        per_day: 1000,
        cache_ttl_secs: 0,
    });
    // two clients: each may use half the window
    assert!(b.acquire("a", 1000, 2).is_ok());
    assert!(b.acquire("a", 1001, 2).is_ok());
    let wait = b.acquire("a", 1002, 2).unwrap_err();
    assert!((1..=100).contains(&wait), "retry after {wait}");
    assert!(
        b.acquire("b", 1003, 2).is_ok(),
        "b's share is untouched by a"
    );
    assert!(b.acquire("b", 1004, 2).is_ok());
    assert!(b.acquire("b", 1005, 2).is_err());
    // the window slides
    assert!(b.acquire("a", 1101, 2).is_ok());
    // one active client may use everything left
    let b = Budget::new(Limits {
        per_window: 3,
        window_secs: 100,
        per_day: 1000,
        cache_ttl_secs: 0,
    });
    for t in 0..3 {
        assert!(b.acquire("solo", 50 + t, 1).is_ok());
    }
    assert!(b.acquire("solo", 60, 1).is_err());
    // daily cap and upstream 429 block
    let b = Budget::new(Limits {
        per_window: 100,
        window_secs: 10,
        per_day: 2,
        cache_ttl_secs: 0,
    });
    assert!(b.acquire("x", 1, 1).is_ok() && b.acquire("x", 20, 1).is_ok());
    assert!(b.acquire("x", 40, 1).unwrap_err() > 1000);
    let b = Budget::new(Limits::default());
    b.block(10, 30);
    assert_eq!(b.acquire("x", 15, 1), Err(25));
    assert!(b.acquire("x", 41, 1).is_ok());
    assert_eq!(b.status(41, 2)["per_client_share"]["window"], 50);
}

#[test]
fn budget_exhaustion_is_a_retryable_error_through_the_server() {
    let m = ok_mock();
    let up = upstream(&m.origin, &[]);
    let limits = Limits {
        per_window: 2,
        window_secs: 900,
        per_day: 1000,
        cache_ttl_secs: 0,
    };
    let core = Core::new(&up, false, limits, Box::new(|| 2));
    let (a, b) = (client("a", Grant::All), client("b", Grant::All));
    assert_eq!(
        call(&core, &a, "get-user-info", json!({}))["isError"],
        false
    );
    let r = call(&core, &a, "get-user-info", json!({}));
    assert_eq!(r["structuredContent"]["error"]["kind"], "rate_limit");
    assert_eq!(r["structuredContent"]["error"]["retryable"], true);
    assert!(r["structuredContent"]["error"]["retry_after"].is_number());
    assert_eq!(
        call(&core, &b, "get-user-info", json!({}))["isError"],
        false
    );
    assert_eq!(m.requests().len(), 2);
}

#[test]
fn cache_does_not_store_errors_and_single_flight_shares_failures() {
    let c: Cache<ToolError> = Cache::new(60);
    let n = AtomicUsize::new(0);
    let fail = || -> Result<CReply, ToolError> {
        n.fetch_add(1, Ordering::SeqCst);
        Err(ToolError::new("server", "x"))
    };
    assert!(c.get_or_fetch("k", || 0, fail).is_err());
    assert!(c.get_or_fetch("k", || 0, fail).is_err());
    assert_eq!(n.load(Ordering::SeqCst), 2);
}

#[test]
fn audit_lines_name_client_tool_status_and_duration_only() {
    let m = ok_mock();
    let up = upstream(&m.origin, &[]);
    let core = Core::new(&up, false, Limits::default(), Box::new(|| 1));
    let sink = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    struct W(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for W {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    core.audit.add(Box::new(W(sink.clone())));
    let c = client("alice", Grant::All);
    call(
        &core,
        &c,
        "get-workout",
        json!({"workoutId": "SECRET-ID-777"}),
    );
    call(
        &core,
        &c,
        "create-workout",
        json!({"body": {"title": "PRIVATE"}}),
    );
    let text = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["client"], "alice");
    assert_eq!(lines[0]["tool"], "get-workout");
    assert_eq!(lines[0]["status"], "ok");
    assert!(lines[0]["duration_ms"].is_number());
    assert_eq!(lines[1]["status"], "scope");
    assert!(!text.contains("SECRET-ID-777") && !text.contains("PRIVATE") && !text.contains(KEY));
}

#[test]
fn constant_time_compare_helper() {
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"abcd"));
    assert!(ct_eq(b"", b""));
}

// ---------------- through the CLI: stdio framing, tokens, robot mode ----------------

fn api_key_machine(tag: &str, origin: &str) -> Machine {
    let m = Machine::new(tag);
    let o = m.run(&["auth", "create", "p", "--base-url", origin], None);
    assert_eq!(o.code, 0, "{}", o.err());
    let o = m.run(&["auth", "login", "p"], Some(format!("{KEY}\n").as_bytes()));
    assert_eq!(o.code, 0, "{}", o.err());
    m
}

fn lines(input: &[Value]) -> Vec<u8> {
    input
        .iter()
        .map(|v| format!("{v}\n"))
        .collect::<String>()
        .into_bytes()
}

#[test]
fn stdio_stdout_carries_only_jsonrpc_and_logs_go_to_stderr() {
    let mock = ok_mock();
    let m = api_key_machine("stdio", &mock.origin);
    let mut input = lines(&[
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "count-workouts", "arguments": {}}}),
    ]);
    input.extend_from_slice(b"\nnot json\n[1,2]\n");
    let audit = m.config_dir.join("audit.jsonl");
    let o = m.run(
        &[
            "--profile",
            "p",
            "mcp",
            "serve",
            "--read-only",
            "--audit-file",
            audit.to_str().unwrap(),
        ],
        Some(&input),
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let out: Vec<Value> = o
        .out()
        .lines()
        .map(|l| serde_json::from_str(l).expect(l))
        .collect();
    assert_eq!(out.len(), 5, "initialized produced no reply: {out:?}");
    assert_eq!(out[0]["id"], 1);
    assert_eq!(out[1]["result"]["tools"].as_array().unwrap().len(), 16);
    assert_eq!(out[2]["result"]["structuredContent"]["workout_count"], 7);
    assert_eq!(out[3]["error"]["code"], -32700);
    assert_eq!(out[4]["error"]["code"], -32600);
    assert!(o.err().contains("serving profile `p` on stdio"));
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("\"tool\":\"count-workouts\"") && !log.contains(KEY));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&audit).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!o.out().contains(KEY) && !o.err().contains(KEY));
}

#[test]
fn stdio_allow_write_exposes_write_tools() {
    let mock = ok_mock();
    let m = api_key_machine("stdiow", &mock.origin);
    let input = lines(&[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})]);
    let o = m.run(
        &["--profile", "p", "mcp", "serve", "--allow-write"],
        Some(&input),
    );
    let v: Value = serde_json::from_str(o.out().lines().next().unwrap()).unwrap();
    assert_eq!(v["result"]["tools"].as_array().unwrap().len(), 29);
    let o = m.run(
        &[
            "--profile",
            "p",
            "mcp",
            "serve",
            "--allow-write",
            "--read-only",
        ],
        None,
    );
    assert_eq!(o.code, 2);
}

#[test]
fn serve_fails_fast_without_a_usable_profile() {
    let m = Machine::new("noprof");
    let o = m.run(&["mcp", "serve"], None);
    assert_eq!(o.code, 2);
    assert!(o.err().contains("no profile selected"));
    let o = m.run(&["--robot-mode", "--profile", "p", "mcp", "serve"], None);
    assert_ne!(o.code, 0);
    let v: Value = serde_json::from_str(o.out().trim()).unwrap();
    assert_eq!(v["ok"], false);
}

#[test]
fn robot_mode_serves_from_env_credentials() {
    let mock = ok_mock();
    let m = Machine::new("robot");
    let input = lines(&[json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "get-user-info", "arguments": {}}})]);
    let o = m.run_env(
        &["--robot-mode", "--profile", "p", "mcp", "serve"],
        Some(&input),
        &[
            ("HEVY_API_KEY_P", KEY),
            ("HEVY_BASE_URL_P", &mock.origin),
            ("HEVY_SCOPES_P", "read-profile"),
        ],
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let v: Value = serde_json::from_str(o.out().lines().next().unwrap()).unwrap();
    assert_eq!(v["result"]["isError"], false);
    assert_eq!(mock.requests()[0].header("api-key"), Some(KEY));
}

#[test]
fn token_commands_create_list_revoke_and_never_store_plaintext() {
    let m = Machine::new("tok");
    let o = m.run(
        &[
            "mcp",
            "token",
            "create",
            "agent-1",
            "--tools",
            "read",
            "--expires",
            "30d",
        ],
        None,
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let token = o.out().trim().to_string();
    assert_eq!(token.len(), 43, "256 bits as base64url");
    let file = m.config_dir.join("mcp-tokens.json");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(!text.contains(&token), "plaintext token on disk");
    assert!(!o.err().contains(&token));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["tokens"][0]["hash"].as_str().unwrap().len(), 64);
    assert_eq!(v["tokens"][0]["tools"], "read");
    assert!(v["tokens"][0]["expires_at"].is_number());

    let o = m.run(&["mcp", "token", "create", "agent-1"], None);
    assert_eq!(o.code, 2, "duplicate name");
    let o = m.run(
        &["mcp", "token", "create", "w", "--tools", "no-such-op"],
        None,
    );
    assert!(o.err().contains("unknown operation"));
    let o = m.run(&["mcp", "token", "create", "w", "--expires", "soon"], None);
    assert_eq!(o.code, 2);
    let o = m.run(
        &[
            "mcp",
            "token",
            "create",
            "ops",
            "--tools",
            "get-workout, list-workouts",
        ],
        None,
    );
    assert_eq!(o.code, 0);

    let o = m.run(&["mcp", "token", "list"], None);
    assert!(o.out().contains("agent-1") && o.out().contains("get-workout,list-workouts"));
    assert!(!o.out().contains(&token));
    let o = m.run(&["--robot-mode", "mcp", "token", "list"], None);
    let v: Value = serde_json::from_str(o.out().trim()).unwrap();
    assert_eq!(v["data"]["tokens"].as_array().unwrap().len(), 2);

    assert_eq!(m.run(&["mcp", "token", "revoke", "agent-1"], None).code, 0);
    assert_eq!(m.run(&["mcp", "token", "revoke", "agent-1"], None).code, 2);
    let o = m.run(&["mcp", "token", "list"], None);
    assert!(!o.out().contains("agent-1"));
}

#[test]
fn token_file_with_loose_permissions_is_refused() {
    let m = Machine::new("perm");
    assert_eq!(m.run(&["mcp", "token", "create", "a"], None).code, 0);
    use std::os::unix::fs::PermissionsExt;
    let file = m.config_dir.join("mcp-tokens.json");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let o = m.run(&["mcp", "token", "list"], None);
    assert_eq!(o.code, 2);
    assert!(o.err().contains("chmod 600"));
}

#[test]
fn network_bind_policy() {
    use hevy_cli::mcp::http::check_bind;
    let lo = "127.0.0.1:8787".parse().unwrap();
    let any = "0.0.0.0:8787".parse().unwrap();
    let v6 = "[::1]:8787".parse().unwrap();
    assert_eq!(check_bind(&lo, false, false), Ok(None));
    assert_eq!(check_bind(&v6, false, false), Ok(None));
    assert!(check_bind(&any, false, false)
        .unwrap_err()
        .contains("refusing"));
    assert_eq!(check_bind(&any, true, false), Ok(None));
    assert!(check_bind(&any, false, true)
        .unwrap()
        .unwrap()
        .contains("PLAINTEXT"));

    let mock = ok_mock();
    let m = api_key_machine("bind", &mock.origin);
    let o = m.run(
        &["--profile", "p", "mcp", "serve", "--listen", "0.0.0.0:0"],
        None,
    );
    assert_eq!(o.code, 2);
    assert!(o.err().contains("refusing to bind"), "{}", o.err());
}

#[test]
fn token_store_tracks_usage_and_rejects_corrupt_state() {
    use hevy_cli::mcp::tokens::{AuthError, TokenStore};

    let path = std::env::temp_dir().join(format!(
        "hevy-token-coverage-{}-{}.json",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    let _ = std::fs::remove_file(&path);
    let store = TokenStore::new(path.clone());
    assert!(store.active_clients(0).is_empty());
    assert!(matches!(
        store.authenticate(None, 0),
        Err(AuthError::Missing)
    ));

    let now = hevy_cli::oauth::now();
    let token = store.create("coverage-client", Grant::Read, None).unwrap();
    let client = store.authenticate(Some(&token), now).unwrap();
    assert_eq!(client.name, "coverage-client");
    assert!(matches!(
        store.authenticate(Some("wrong-token"), now),
        Err(AuthError::Invalid)
    ));
    store.flush_last_used();
    assert_eq!(store.list().unwrap()[0].last_used, Some(now));

    let expiring = store
        .create("expiring-client", Grant::All, Some(1))
        .unwrap();
    assert!(matches!(
        store.authenticate(Some(&expiring), u64::MAX),
        Err(AuthError::Expired)
    ));
    assert_eq!(store.active_clients(u64::MAX), vec!["coverage-client"]);

    std::fs::write(&path, "not valid JSON".repeat(500)).unwrap();
    assert!(matches!(
        store.authenticate(Some(&token), now),
        Err(AuthError::Invalid)
    ));
    assert!(store.active_clients(now).is_empty());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("json.lock"));
}

#[test]
fn upstream_error_json_and_scope_policy_are_explicit() {
    let reg = hevy_cli::registry::load();
    let read = reg
        .operations
        .iter()
        .find(|op| op.id == "list-workouts")
        .unwrap();
    let write = reg
        .operations
        .iter()
        .find(|op| op.id == "create-workout")
        .unwrap();
    assert!(hevy_cli::mcp::upstream::scope_allows(&None, write));
    assert!(hevy_cli::mcp::upstream::scope_allows(
        &Some(vec!["read-workout".into()]),
        read
    ));
    assert!(!hevy_cli::mcp::upstream::scope_allows(
        &Some(vec!["read-profile".into()]),
        read
    ));
    assert!(!hevy_cli::mcp::upstream::scope_allows(
        &Some(vec!["read-workout".into()]),
        write
    ));

    for (kind, retryable) in [
        ("rate_limit", true),
        ("server", true),
        ("transport", true),
        ("auth", false),
        ("scope", false),
        ("not_found", false),
        ("usage", false),
    ] {
        let mut error = ToolError::new(kind, "safe message");
        error.status = Some(429);
        error.retry_after = Some(30);
        let json = error.to_json();
        assert_eq!(json["kind"], kind);
        assert_eq!(json["message"], "safe message");
        assert_eq!(json["retryable"], retryable);
        assert_eq!(json["http_status"], 429);
        assert_eq!(json["retry_after"], 30);
    }
    let no_metadata = ToolError::new("usage", "invalid request").to_json();
    assert!(no_metadata.get("http_status").is_none());
    assert!(no_metadata.get("retry_after").is_none());
}

#[test]
fn token_duration_units_and_invalid_grants_are_checked() {
    use hevy_cli::mcp::tokens::{parse_duration, Grant};

    assert_eq!(parse_duration(" 2h ").unwrap(), 7_200);
    assert_eq!(parse_duration("15m").unwrap(), 900);
    assert_eq!(parse_duration("90s").unwrap(), 90);
    assert_eq!(parse_duration("25").unwrap(), 25);
    assert!(parse_duration("0m").is_err());
    assert!(parse_duration("18446744073709551615d").is_err());
    assert!(Grant::parse(" ,  ", &hevy_cli::registry::load()).is_err());
    assert!(serde_json::from_str::<Grant>("\"admin\"").is_err());
}

#[test]
fn robot_oauth_upstream_without_tokens_fails_closed_as_auth_error() {
    use hevy_cli::mcp::upstream::{RobotUpstream, Upstream};
    use hevy_cli::request::{Body, Params};
    use hevy_cli::robot::{Creds, Scrubber};
    use std::collections::HashMap;

    let mock = ok_mock();
    let state_dir = std::env::temp_dir().join(format!("hevy-mcp-missing-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    let env = HashMap::from([
        ("HEVY_CLIENT_ID_P".into(), "test-client".into()),
        (
            "HEVY_CLIENT_SECRET_P".into(),
            "client-secret-do-not-print".into(),
        ),
        ("HEVY_BASE_URL_P".into(), mock.origin.clone()),
        ("HEVY_STATE_DIR_P".into(), state_dir.display().to_string()),
    ]);
    let scrubber = Scrubber::default();
    let creds = Creds::load(&env, "p", &scrubber).unwrap();
    let up = RobotUpstream {
        creds,
        env,
        scrubber,
        declared_scopes: vec![],
    };
    assert_eq!(up.profile(), "p");
    assert_eq!(up.mode(), "oauth");
    assert_eq!(up.scopes(), None);

    let reg = hevy_cli::registry::load();
    let op = hevy_cli::registry::find(&reg, "get-user-info").unwrap();
    let req = hevy_cli::request::prepare_operation(op, &Params::default(), &Body::None).unwrap();
    let error = up.call(op, &req).unwrap_err();
    assert_eq!(error.kind, "auth");
    assert!(error.message.contains("not authorized"));
    assert!(!error.message.contains("client-secret-do-not-print"));
    assert!(
        mock.requests().is_empty(),
        "no access token means no request"
    );
    let _ = std::fs::remove_dir_all(state_dir);
}

#[test]
fn oauth_upstream_retries_once_and_scrubs_old_and_rotated_tokens() {
    use hevy_cli::credstore::Secret;
    use hevy_cli::mcp::upstream::{KeyringCred, KeyringUpstream, Upstream};
    use hevy_cli::oauth::TokenBlob;
    use hevy_cli::refresh::Refresher;
    use hevy_cli::request::{Body, Params};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let api_hits = Arc::new(AtomicUsize::new(0));
    let hits = api_hits.clone();
    let mock = Mock::start(move |request| {
        if request.target == "/api/token" {
            assert!(String::from_utf8_lossy(&request.body).contains("refresh_token=REFRESH-OLD"));
            return Reply::json(
                r#"{"access_token":"ACCESS-NEW","token_type":"Bearer","expires_in":3600,"refresh_token":"REFRESH-NEW"}"#,
            );
        }
        let n = hits.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            assert_eq!(request.header("authorization"), Some("Bearer ACCESS-OLD"));
            Reply::status(401, "stale ACCESS-OLD")
        } else {
            assert_eq!(request.header("authorization"), Some("Bearer ACCESS-NEW"));
            Reply::status(403, "ACCESS-OLD and ACCESS-NEW must not leak")
        }
    });
    let machine = Machine::new("mcp-oauth-upstream");
    let origin = url::Url::parse(&mock.origin).unwrap();
    let blob = TokenBlob {
        access_token: "ACCESS-OLD".into(),
        refresh_token: "REFRESH-OLD".into(),
        expires_at: hevy_cli::oauth::now() + 3_600,
        user_id: None,
        username: None,
        client_id: "test-client".into(),
        origin: origin.origin().ascii_serialization(),
    };
    machine
        .store
        .put(
            Kind::Tokens,
            &blob.origin,
            "p",
            &Secret::new(serde_json::to_string(&blob).unwrap()),
        )
        .unwrap();
    machine
        .store
        .put(
            Kind::ClientSecret,
            &blob.origin,
            "p",
            &Secret::new("client-secret"),
        )
        .unwrap();
    let refresher = Refresher {
        store: &*machine.store,
        origin: origin.clone(),
        oauth_origin: origin.clone(),
        name: "p".into(),
        client_id: "test-client".into(),
        lock_dir: machine.config_dir.join("locks"),
    };
    let up = KeyringUpstream {
        name: "p".into(),
        origin,
        declared_scopes: vec![],
        cred: KeyringCred::Oauth(Box::new(refresher)),
    };
    let reg = hevy_cli::registry::load();
    let op = hevy_cli::registry::find(&reg, "get-user-info").unwrap();
    let req = hevy_cli::request::prepare_operation(op, &Params::default(), &Body::None).unwrap();

    let error = up.call(op, &req).unwrap_err();
    assert_eq!(error.kind, "scope");
    assert_eq!(error.status, Some(403));
    assert!(error.message.contains("[REDACTED] and [REDACTED]"));
    assert!(!error.message.contains("ACCESS-OLD"));
    assert!(!error.message.contains("ACCESS-NEW"));
    assert_eq!(api_hits.load(Ordering::SeqCst), 2);
    let stored: TokenBlob = serde_json::from_str(
        machine
            .store
            .fetch(Kind::Tokens, &blob.origin, "p")
            .unwrap()
            .unwrap()
            .expose(),
    )
    .unwrap();
    assert_eq!(stored.refresh_token, "REFRESH-NEW");
}

#[test]
fn mcp_serve_limits_clamp_zero_window_and_preserve_configured_caps() {
    let args = hevy_cli::mcp::ServeArgs {
        listen: None,
        tls_cert: None,
        tls_key: None,
        insecure_allow_plaintext: false,
        max_clients: 16,
        allow_origin: vec![],
        allow_host: vec![],
        read_only: false,
        allow_write: false,
        token_file: None,
        audit_file: None,
        max_body: 1 << 20,
        session_idle: 900,
        rate_window_limit: 7,
        rate_window_secs: 0,
        rate_daily_limit: 41,
        cache_ttl: 0,
    };
    let limits = args.limits();
    assert_eq!(limits.per_window, 7);
    assert_eq!(limits.window_secs, 1);
    assert_eq!(limits.per_day, 41);
    assert_eq!(limits.cache_ttl_secs, 0);
}

#[test]
fn token_store_reports_unusable_parent_directory_without_fallback() {
    use hevy_cli::mcp::tokens::{Grant, TokenStore};

    let path = std::env::temp_dir().join(format!("hevy-mcp-parent-file-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    std::fs::write(&path, "not a directory").unwrap();
    let store = TokenStore::new(path.join("tokens.json"));
    let error = store.create("agent", Grant::Read, None).unwrap_err();
    assert!(
        !error.is_empty(),
        "expected a descriptive store error, got {error:?}"
    );
    assert!(!path.join("tokens.json").exists());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn keyring_oauth_upstream_without_login_returns_auth_error_before_network() {
    use hevy_cli::mcp::upstream::{KeyringCred, KeyringUpstream, Upstream};
    use hevy_cli::refresh::Refresher;
    use hevy_cli::request::{Body, Params};

    let mock = ok_mock();
    let machine = Machine::new("mcp-oauth-missing");
    let origin = url::Url::parse(&mock.origin).unwrap();
    let refresher = Refresher {
        store: &*machine.store,
        origin: origin.clone(),
        oauth_origin: origin.clone(),
        name: "p".into(),
        client_id: "test-client".into(),
        lock_dir: machine.config_dir.join("locks"),
    };
    let up = KeyringUpstream {
        name: "p".into(),
        origin,
        declared_scopes: vec![],
        cred: KeyringCred::Oauth(Box::new(refresher)),
    };
    let reg = hevy_cli::registry::load();
    let op = hevy_cli::registry::find(&reg, "get-user-info").unwrap();
    let req = hevy_cli::request::prepare_operation(op, &Params::default(), &Body::None).unwrap();
    let error = up.call(op, &req).unwrap_err();
    assert_eq!(error.kind, "auth");
    assert!(error.message.contains("not logged in"));
    assert!(
        mock.requests().is_empty(),
        "missing credentials must fail before network"
    );
}

#[test]
fn malformed_internal_http_method_is_a_usage_error_without_network_access() {
    use hevy_cli::mcp::upstream::Upstream;
    use hevy_cli::request::Prepared;

    let mock = ok_mock();
    let up = upstream(&mock.origin, &[]);
    let reg = hevy_cli::registry::load();
    let op = hevy_cli::registry::find(&reg, "get-user-info").unwrap();
    let req = Prepared {
        method: "invalid method".into(),
        target: "/v1/user/info".into(),
        headers: vec![],
        content_type: None,
        body: vec![],
    };
    let error = up.call(op, &req).unwrap_err();
    assert_eq!(error.kind, "usage");
    assert!(error.message.contains("cannot build request"));
    assert!(!error.message.contains(KEY));
    assert!(mock.requests().is_empty());
}
