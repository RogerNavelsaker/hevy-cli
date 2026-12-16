mod common;

use common::{Mock, Reply};
use hevy_cli::registry;
use hevy_cli::request::{self, Body, Params};
use hevy_cli::transport::{self, Error};

const TRICKY: &str = "a b/c%é?#&=+";
const TRICKY_ENCODED: &str = "a%20b%2Fc%25%C3%A9%3F%23%26%3D%2B";

fn origin(m: &Mock) -> url::Url {
    transport::parse_origin(&m.origin).unwrap()
}

#[test]
fn every_registry_operation_executes_with_correct_wire_format() {
    let reg = registry::load();
    let m = Mock::start(|_| Reply::json("{}"));
    for op in &reg.operations {
        let params = Params {
            path: op
                .path_params
                .iter()
                .map(|n| (n.clone(), TRICKY.into()))
                .collect(),
            query: op
                .required_query_params
                .iter()
                .map(|n| (n.clone(), TRICKY.into()))
                .collect(),
            headers: vec![],
        };
        let body = match op.request_content_types.first().map(String::as_str) {
            None => Body::None,
            Some("application/json") => Body::Json(br#"{"k":"v"}"#.to_vec()),
            Some(ct) => Body::Raw {
                content_type: ct.into(),
                data: vec![0, 255, 1, 2],
            },
        };
        let prep = request::prepare_operation(op, &params, &body).unwrap_or_else(|e| {
            panic!("{} {}: {e}", op.method, op.path);
        });
        let before = m.requests().len();
        let r = transport::execute(&origin(&m), &prep, Some("sekrit")).unwrap();
        assert_eq!(r.status, 200);
        let rec = m.requests().remove(before);
        let mut want = op.path.clone();
        for n in &op.path_params {
            want = want.replace(&format!("{{{n}}}"), TRICKY_ENCODED);
        }
        assert_eq!(rec.method, op.method, "{}", op.id);
        assert_eq!(rec.target, want, "{}", op.id);
        assert_eq!(rec.header("api-key"), Some("sekrit"), "{}", op.id);
        assert!(rec.header("authorization").is_none(), "{}", op.id);
        match &body {
            Body::None => assert!(rec.body.is_empty()),
            Body::Json(b) => {
                assert_eq!(rec.body, *b);
                assert_eq!(rec.header("content-type"), Some("application/json"));
            }
            Body::Raw { content_type, data } => {
                assert_eq!(rec.body, *data);
                assert_eq!(rec.header("content-type"), Some(content_type.as_str()));
            }
        }
    }
    assert_eq!(m.requests().len(), reg.operations.len());
}

#[test]
fn query_values_and_names_are_percent_encoded_and_pagination_passes_through() {
    let reg = registry::load();
    let op = registry::find(&reg, "list-workouts").unwrap();
    let params = Params {
        query: vec![
            ("page".into(), "2".into()),
            ("pageSize".into(), "10".into()),
        ],
        ..Default::default()
    };
    let p = request::prepare_operation(op, &params, &Body::None).unwrap();
    assert_eq!(p.target, "/v1/workouts?page=2&pageSize=10");
    let raw = request::prepare_raw(
        "get",
        "/v1/workouts?x=1",
        &Params {
            query: vec![(TRICKY.into(), TRICKY.into())],
            ..Default::default()
        },
        &Body::None,
    )
    .unwrap();
    assert_eq!(
        raw.target,
        format!("/v1/workouts?x=1&{TRICKY_ENCODED}={TRICKY_ENCODED}")
    );
}

#[test]
fn http_errors_are_returned_with_status_and_body() {
    let m = Mock::start(|_| Reply::status(404, "nope"));
    let p = request::prepare_raw("GET", "/v1/x", &Params::default(), &Body::None).unwrap();
    let r = transport::execute(&origin(&m), &p, Some("k")).unwrap();
    assert_eq!((r.status, r.body.as_slice()), (404, &b"nope"[..]));
}

#[test]
fn connection_failure_is_a_transport_error() {
    let o = transport::parse_origin("http://127.0.0.1:1").unwrap();
    let p = request::prepare_raw("GET", "/v1/x", &Params::default(), &Body::None).unwrap();
    assert!(matches!(
        transport::execute(&o, &p, Some("k")),
        Err(Error::Transport(_))
    ));
}

#[test]
fn key_is_refused_over_remote_plain_http() {
    let o = transport::parse_origin("http://example.com").unwrap();
    let p = request::prepare_raw("GET", "/v1/x", &Params::default(), &Body::None).unwrap();
    assert!(matches!(
        transport::execute(&o, &p, Some("k")),
        Err(Error::Usage(_))
    ));
}

#[test]
fn same_origin_redirect_is_followed_and_keeps_key() {
    let m = Mock::start(|r| {
        if r.target == "/v1/old" {
            Reply::redirect(307, "/v1/new")
        } else {
            Reply::json("{}")
        }
    });
    let p = request::prepare_raw("GET", "/v1/old", &Params::default(), &Body::None).unwrap();
    let r = transport::execute(&origin(&m), &p, Some("k")).unwrap();
    assert_eq!(r.final_url.path(), "/v1/new");
    let log = m.requests();
    assert_eq!(log.len(), 2);
    assert!(log.iter().all(|r| r.header("api-key") == Some("k")));
}

#[test]
fn cross_origin_redirect_is_refused_and_never_contacted() {
    let foreign = Mock::start(|_| Reply::json("{}"));
    let target = format!("{}/steal", foreign.origin);
    let m = Mock::start(move |_| Reply::redirect(302, &target));
    let p = request::prepare_raw("GET", "/v1/x", &Params::default(), &Body::None).unwrap();
    let e = transport::execute(&origin(&m), &p, Some("k")).unwrap_err();
    assert!(matches!(e, Error::Redirect(_)), "{e}");
    assert!(foreign.requests().is_empty());
}

#[test]
fn redirect_loops_are_bounded() {
    let m = Mock::start(|_| Reply::redirect(302, "/v1/loop"));
    let p = request::prepare_raw("GET", "/v1/loop", &Params::default(), &Body::None).unwrap();
    assert!(matches!(
        transport::execute(&origin(&m), &p, Some("k")),
        Err(Error::Redirect(_))
    ));
}

#[test]
fn redirect_303_downgrades_post_to_get_without_body() {
    let m = Mock::start(|r| {
        if r.method == "POST" {
            Reply::redirect(303, "/v1/next")
        } else {
            Reply::json("{}")
        }
    });
    let p = request::prepare_raw(
        "POST",
        "/v1/x",
        &Params::default(),
        &Body::Json(b"{}".to_vec()),
    )
    .unwrap();
    transport::execute(&origin(&m), &p, Some("k")).unwrap();
    let log = m.requests();
    assert_eq!(log[1].method, "GET");
    assert!(log[1].body.is_empty());
}

#[test]
fn operation_validation_errors() {
    let reg = registry::load();
    let get = |id| registry::find(&reg, id).unwrap();
    let none = Params::default();
    let e = |op, params: &Params, body: &Body| {
        request::prepare_operation(get(op), params, body).unwrap_err()
    };
    assert!(e("get-workout", &none, &Body::None).contains("missing path parameter"));
    let p = |k: &str, v: &str| Params {
        path: vec![(k.into(), v.into())],
        ..Default::default()
    };
    assert!(e("get-workout", &p("nope", "1"), &Body::None).contains("no path parameter"));
    assert!(e("get-workout", &p("workoutId", ".."), &Body::None).contains("must not be empty"));
    assert!(e("get-workout", &p("workoutId", ""), &Body::None).contains("must not be empty"));
    let dup = Params {
        path: vec![
            ("workoutId".into(), "a".into()),
            ("workoutId".into(), "b".into()),
        ],
        ..Default::default()
    };
    assert!(e("get-workout", &dup, &Body::None).contains("more than once"));
    let q = Params {
        query: vec![("bogus".into(), "1".into())],
        ..Default::default()
    };
    assert!(e("list-workouts", &q, &Body::None).contains("no query parameter"));
    assert!(e("create-workout", &none, &Body::None).contains("requires a request body"));
    assert!(e("create-workout", &none, &Body::Json(b"{".to_vec())).contains("not valid JSON"));
    assert!(e("list-workouts", &none, &Body::Json(b"{}".to_vec())).contains("no body"));
    let raw = Body::Raw {
        content_type: "text/plain".into(),
        data: vec![],
    };
    assert!(e("upload-workout-image", &p("workoutId", "1"), &raw).contains("does not accept"));
    let hdr = |k: &str, v: &str| Params {
        headers: vec![(k.into(), v.into())],
        ..Default::default()
    };
    for bad in ["api-key", "Authorization", "Cookie", "Host", "Content-Type"] {
        assert!(
            e("list-workouts", &hdr(bad, "x"), &Body::None).contains("cannot be set"),
            "{bad}"
        );
    }
    assert!(e("list-workouts", &hdr("bad name", "x"), &Body::None).contains("invalid header name"));
    assert!(e("list-workouts", &hdr("X-A", "a\nb"), &Body::None).contains("invalid header value"));
    assert!(e("list-workouts", &hdr("Foo", "a"), &Body::None).contains("does not declare"));
    assert!(
        request::prepare_operation(get("list-workouts"), &hdr("X-Trace", "1"), &Body::None).is_ok()
    );
    // required query param (exercise history takes only optional ones; events: none required)
    assert!(request::prepare_operation(get("list-workout-events"), &none, &Body::None).is_ok());
}

#[test]
fn raw_request_validation() {
    let ok = |m: &str, p: &str| request::prepare_raw(m, p, &Params::default(), &Body::None);
    assert!(ok("get", "/v1/workouts").is_ok());
    assert!(ok("get", "/v1").is_ok());
    assert!(ok("TRACE", "/v1/x")
        .unwrap_err()
        .contains("unsupported method"));
    for bad in [
        "/api/x",
        "v1/x",
        "/v1x",
        "https://evil.test/v1/x",
        "//evil.test/v1/x",
    ] {
        assert!(ok("GET", bad).is_err(), "{bad}");
    }
    for bad in [
        "/v1/a b",
        "/v1/a#b",
        "/v1/a\\b",
        "/v1/../x",
        "/v1/%2e%2E/x",
        "/v1/./x",
    ] {
        assert!(ok("GET", bad).is_err(), "{bad}");
    }
    let hdr = Params {
        headers: vec![("api-key".into(), "x".into())],
        ..Default::default()
    };
    assert!(request::prepare_raw("GET", "/v1/x", &hdr, &Body::None).is_err());
    let bad_ct = Body::Raw {
        content_type: "a\r\nb".into(),
        data: vec![],
    };
    assert!(request::prepare_raw("POST", "/v1/x", &Params::default(), &bad_ct).is_err());
    assert_eq!(request::image_type_for("a.JPG"), Some("image/jpeg"));
    assert_eq!(request::image_type_for("a.png"), Some("image/png"));
    assert_eq!(request::image_type_for("a.webp"), Some("image/webp"));
    assert_eq!(request::image_type_for("a.gif"), None);
    assert_eq!(request::image_type_for("noext"), None);
    assert!(request::parse_kv("noequals").is_err());
    assert!(request::parse_kv("=v").is_err());
    assert!(request::parse_header("nocolon").is_err());
}

#[test]
fn origin_validation() {
    for good in [
        "https://api.hevyapp.com",
        "http://127.0.0.1:8080",
        "http://localhost",
    ] {
        assert!(hevy_cli::profile::normalize_origin(good).is_ok(), "{good}");
    }
    for bad in [
        "http://api.hevyapp.com",
        "https://api.hevyapp.com/v1",
        "https://u:p@api.hevyapp.com",
        "https://api.hevyapp.com?x=1",
        "ftp://x",
        "nonsense",
    ] {
        assert!(hevy_cli::profile::normalize_origin(bad).is_err(), "{bad}");
    }
    assert_eq!(
        hevy_cli::profile::normalize_origin("HTTPS://API.HEVYAPP.COM/").unwrap(),
        "https://api.hevyapp.com"
    );
    assert!(transport::is_loopback(
        &url::Url::parse("http://[::1]/").unwrap()
    ));
}
