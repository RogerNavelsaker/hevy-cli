mod common;

use common::{Machine, Mock, Reply};

const KEY: &str = "hevy-key-0123456789";

fn setup(handler: impl Fn(&common::Recorded) -> Reply + Send + 'static) -> (Mock, Machine) {
    let srv = Mock::start(handler);
    let m = Machine::new("cli");
    m.create("main", &srv.origin, KEY);
    (srv, m)
}

fn json(o: &common::Output) -> serde_json::Value {
    serde_json::from_str(&o.out()).unwrap_or_else(|e| panic!("{e}: {}", o.out()))
}

#[test]
fn api_list_and_describe_make_no_requests() {
    let (srv, m) = setup(|_| Reply::json("{}"));
    let o = m.run(&["api", "list"], None);
    assert_eq!(o.code, 0);
    assert_eq!(o.out().lines().count(), 28);
    assert!(o.out().contains("list-workouts"));
    let o = m.run(
        &["api", "list", "--tag", "workouts", "--output", "json"],
        None,
    );
    let v = json(&o);
    assert_eq!(v.as_array().unwrap().len(), 7);
    let o = m.run(&["api", "describe", "get-workout"], None);
    assert!(
        o.out().contains("GET /v1/workouts/{workoutId}"),
        "{}",
        o.out()
    );
    let v = json(&m.run(
        &["api", "describe", "create-workout", "--output", "json"],
        None,
    ));
    assert_eq!(v["request_body_required"], true);
    assert_eq!(m.run(&["api", "describe", "nope"], None).code, 2);
    assert!(srv.requests().is_empty());
}

#[test]
fn api_call_injects_key_header_and_encodes_path_and_query() {
    let (srv, m) = setup(|_| Reply::json(r#"{"workout_count":7}"#));
    let o = m.run(&["--profile", "main", "api", "count-workouts"], None);
    assert_eq!(o.code, 0, "{}", o.err());
    assert_eq!(o.out(), r#"{"workout_count":7}"#);
    let o = m.run(
        &[
            "api",
            "list-workouts",
            "--page",
            "2",
            "--page-size",
            "5",
            "--profile",
            "main",
        ],
        None,
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let o = m.run(&["--profile", "main", "api", "get-workout", "a/b c"], None);
    assert_eq!(o.code, 0);
    let o = m.run(
        &[
            "--profile",
            "main",
            "api",
            "get-workout",
            "--path",
            "workoutId=x y",
        ],
        None,
    );
    assert_eq!(o.code, 0);
    let o = m.run(
        &[
            "--profile",
            "main",
            "api",
            "list-pinned-notes",
            "-q",
            "exercise_template_id=A B",
        ],
        None,
    );
    assert_eq!(o.code, 0);
    let t: Vec<_> = srv.requests().iter().map(|r| r.target.clone()).collect();
    assert_eq!(
        t,
        [
            "/v1/workouts/count",
            "/v1/workouts?page=2&pageSize=5",
            "/v1/workouts/a%2Fb%20c",
            "/v1/workouts/x%20y",
            "/v1/pinned_notes?exercise_template_id=A%20B",
        ]
    );
    assert!(srv
        .requests()
        .iter()
        .all(|r| r.header("api-key") == Some(KEY) && r.header("authorization").is_none()));
}

#[test]
fn api_call_usage_errors_send_nothing() {
    let (srv, m) = setup(|_| Reply::json("{}"));
    let p = ["--profile", "main", "api"];
    let run = |extra: &[&str]| {
        let mut a = p.to_vec();
        a.extend(extra);
        m.run(&a, None)
    };
    assert_eq!(run(&["nope"]).code, 2);
    assert_eq!(run(&["get-workout"]).code, 2, "missing path param");
    assert_eq!(
        run(&["count-workouts", "extra"]).code,
        2,
        "too many positionals"
    );
    assert_eq!(
        run(&["count-workouts", "--page", "1"]).code,
        2,
        "page not declared"
    );
    assert_eq!(run(&["list-workouts", "-q", "bogus=1"]).code, 2);
    assert_eq!(run(&["create-workout"]).code, 2, "body required");
    assert_eq!(run(&["create-workout", "--json", "{"]).code, 2);
    assert_eq!(run(&["list-workouts", "--bogus-flag"]).code, 2);
    assert_eq!(run(&["list-workouts", "-H", "api-key: x"]).code, 2);
    assert_eq!(
        run(&["create-workout", "--json", "{}", "--file", "x.png"]).code,
        2
    );
    assert!(srv.requests().is_empty());
    let o = run(&["--help"]);
    assert_eq!(o.code, 0);
}

#[test]
fn json_body_from_literal_file_and_stdin() {
    let (srv, m) = setup(|_| Reply::json("{}"));
    let f = m.config_dir.join("body.json");
    std::fs::create_dir_all(&m.config_dir).unwrap();
    std::fs::write(&f, r#"{"from":"file"}"#).unwrap();
    let at = format!("@{}", f.display());
    for (arg, stdin) in [
        (r#"{"a":1}"#, None),
        (at.as_str(), None),
        ("-", Some(&br#"{"s":2}"#[..])),
    ] {
        let o = m.run(
            &["--profile", "main", "api", "create-routine", "--json", arg],
            stdin,
        );
        assert_eq!(o.code, 0, "{}", o.err());
    }
    let o = m.run(
        &[
            "--profile",
            "main",
            "request",
            "PUT",
            "/v1/pinned_notes/9",
            "--json",
            "@/nonexistent",
        ],
        None,
    );
    assert_eq!(o.code, 2);
    let bodies: Vec<_> = srv
        .requests()
        .iter()
        .map(|r| String::from_utf8(r.body.clone()).unwrap())
        .collect();
    assert_eq!(bodies, [r#"{"a":1}"#, r#"{"from":"file"}"#, r#"{"s":2}"#]);
    assert!(srv
        .requests()
        .iter()
        .all(|r| r.method == "POST" && r.header("content-type") == Some("application/json")));
}

#[test]
fn image_upload_sends_raw_bytes_with_inferred_content_type() {
    let (srv, m) = setup(|_| Reply::json("{}"));
    std::fs::create_dir_all(&m.config_dir).unwrap();
    let img = m.config_dir.join("pic.PNG");
    std::fs::write(&img, [0x89, b'P', 0, 255]).unwrap();
    let o = m.run(
        &[
            "--profile",
            "main",
            "api",
            "upload-workout-image",
            "w1",
            "--file",
            img.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let r = &srv.requests()[0];
    assert_eq!(
        (r.method.as_str(), r.target.as_str()),
        ("POST", "/v1/workouts/w1/images")
    );
    assert_eq!(r.header("content-type"), Some("image/png"));
    assert_eq!(r.body, [0x89, b'P', 0, 255]);
    // unknown extension needs explicit type; wrong type is rejected
    let raw = m.config_dir.join("blob.bin");
    std::fs::write(&raw, [1]).unwrap();
    let a = |ct: &[&str]| {
        let mut v = vec![
            "--profile",
            "main",
            "api",
            "upload-body-measurement-image",
            "2024-01-01",
            "--file",
            raw.to_str().unwrap(),
        ];
        v.extend(ct);
        m.run(&v, None)
    };
    assert_eq!(a(&[]).code, 2);
    assert_eq!(a(&["--content-type", "text/plain"]).code, 2);
    assert_eq!(a(&["--content-type", "image/webp"]).code, 0);
    assert_eq!(
        srv.requests()[1].target,
        "/v1/body_measurements/2024-01-01/image"
    );
}

#[test]
fn request_command_hits_arbitrary_v1_path_and_writes_out_file() {
    let (srv, m) = setup(|_| Reply::json(r#"{"x":1}"#));
    let o = m.run(
        &[
            "--profile",
            "main",
            "request",
            "get",
            "/v1/workouts?page=1",
            "-q",
            "pageSize=3",
        ],
        None,
    );
    assert_eq!(o.code, 0);
    assert_eq!(srv.requests()[0].target, "/v1/workouts?page=1&pageSize=3");
    std::fs::create_dir_all(&m.config_dir).unwrap();
    let out = m.config_dir.join("out.json");
    let o = m.run(
        &[
            "--profile",
            "main",
            "request",
            "GET",
            "/v1/user/info",
            "--out-file",
            out.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(o.code, 0);
    assert!(o.stdout.is_empty());
    assert_eq!(std::fs::read_to_string(&out).unwrap(), r#"{"x":1}"#);
    for bad in ["/api/x", "https://evil.test/v1/x", "/v1/../x"] {
        assert_eq!(
            m.run(&["--profile", "main", "request", "GET", bad], None)
                .code,
            2,
            "{bad}"
        );
    }
    assert_eq!(srv.requests().len(), 2);
}

#[test]
fn exit_codes_are_typed_by_failure_class() {
    for (status, code, kind) in [
        (401, 4, "auth"),
        (403, 5, "permission"),
        (404, 6, "not_found"),
        (429, 7, "rate_limit"),
        (500, 8, "server"),
        (503, 8, "server"),
        (400, 9, "http"),
        (409, 9, "http"),
    ] {
        let (_srv, m) = setup(move |_| Reply::status(status, r#"{"error":"boom"}"#));
        let o = m.run(&["--profile", "main", "api", "count-workouts"], None);
        assert_eq!(o.code, code, "{status}");
        assert!(o.err().contains(&format!("HTTP {status}")) && o.err().contains("boom"));
        assert!(o.stdout.is_empty());
        let o = m.run(
            &[
                "--profile",
                "main",
                "api",
                "count-workouts",
                "--output",
                "json",
            ],
            None,
        );
        let v: serde_json::Value = serde_json::from_str(o.err().trim()).unwrap();
        assert_eq!(v["error"]["kind"], kind);
        assert_eq!(v["error"]["status"], status);
        assert_eq!(v["error"]["body"]["error"], "boom");
    }
}

#[test]
fn transport_failure_cross_origin_redirect_and_non_json_error_bodies() {
    let m = Machine::new("transport");
    m.create("dead", "http://127.0.0.1:1", KEY);
    let o = m.run(&["--profile", "dead", "api", "count-workouts"], None);
    assert_eq!(o.code, 3);
    assert!(!o.err().contains(KEY));
    let o = m.run(
        &[
            "--profile",
            "dead",
            "api",
            "count-workouts",
            "--output",
            "json",
        ],
        None,
    );
    let v: serde_json::Value = serde_json::from_str(o.err().trim()).unwrap();
    assert_eq!(v["error"]["kind"], "transport");

    let foreign = Mock::start(|_| Reply::json("{}"));
    let target = format!("{}/x", foreign.origin);
    let (_srv, m) = setup(move |_| Reply::redirect(302, &target));
    let o = m.run(&["--profile", "main", "api", "count-workouts"], None);
    assert_eq!(o.code, 3);
    assert!(o.err().contains("cross-origin"));
    assert!(foreign.requests().is_empty());

    let (_srv, m) = setup(|_| Reply::status(502, "<html>bad gateway</html>"));
    let o = m.run(
        &[
            "--profile",
            "main",
            "api",
            "count-workouts",
            "--output",
            "json",
        ],
        None,
    );
    let v: serde_json::Value = serde_json::from_str(o.err().trim()).unwrap();
    assert_eq!(v["error"]["body"], "<html>bad gateway</html>");
}

#[test]
fn binary_responses_pass_through_files_unmodified() {
    let (_srv, m) = setup(|_| Reply::binary("image/jpeg", &[0, 255, 7]));
    let o = m.run(&["--profile", "main", "request", "GET", "/v1/img"], None);
    assert_eq!(o.stdout, [0, 255, 7]);
    // refuse to dump binary to a terminal
    let store: &dyn hevy_cli::credstore::CredentialStore = &*m.store;
    let mut env = std::collections::HashMap::new();
    env.insert(
        "HEVY_CONFIG_DIR".to_string(),
        m.config_dir.to_string_lossy().into_owned(),
    );
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let mut ctx = hevy_cli::cli::Ctx {
        env,
        store,
        stdin: &mut std::io::empty(),
        browser: None,
        interactive: false,
        stdout_is_tty: true,
        out: &mut out,
        err: &mut err,
    };
    let argv = ["hevy", "--profile", "main", "request", "GET", "/v1/img"]
        .map(Into::into)
        .to_vec();
    assert_eq!(hevy_cli::cli::run(argv, &mut ctx), 2);
    assert!(out.is_empty());
}

#[test]
fn help_and_version_exit_zero_and_bad_args_exit_two() {
    let m = Machine::new("help");
    for a in [
        &["--help"][..],
        &["--version"],
        &["api", "--help"],
        &["auth", "--help"],
    ] {
        assert_eq!(m.run(a, None).code, 0, "{a:?}");
    }
    assert_eq!(m.run(&["bogus"], None).code, 2);
    assert_eq!(
        m.run(&["--profile", "bad name", "api", "list"], None).code,
        2
    );
    let o = m.run(&["--output", "xml", "api", "list"], None);
    assert_eq!(o.code, 2);
}
