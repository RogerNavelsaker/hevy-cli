//! Robot mode: JSON envelopes, env credentials (API key or OAuth), state file, in-mode login.
mod common;
use common::*;
use hevy_cli::cli::{self, Ctx};
use hevy_cli::credstore::{CredentialStore, Kind, Secret};
use serde_json::Value;
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const CID: &str = "0ce18678a6b8dd4faff3417f99336e03";
const CSECRET: &str = "robot-client-secret-QQQ";
const APIKEY: &str = "robot-api-key-KKK-1234";
const CODE: &str = "GOODCODE9";

/// Keyring that must never be touched in robot mode.
#[derive(Default)]
struct FailStore(AtomicUsize);
impl CredentialStore for FailStore {
    fn put(&self, _: Kind, _: &str, _: &str, _: &Secret) -> Result<(), String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("keyring touched".into())
    }
    fn fetch(&self, _: Kind, _: &str, _: &str) -> Result<Option<Secret>, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("keyring touched".into())
    }
    fn remove(&self, _: Kind, _: &str, _: &str) -> Result<bool, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err("keyring touched".into())
    }
}

type Env = Vec<(String, String)>;

struct Rig {
    dir: PathBuf,
    store: FailStore,
}

fn rig() -> Rig {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "hevy-robot-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    Rig {
        dir,
        store: FailStore::default(),
    }
}

impl Rig {
    fn state_file(&self, suffix: &str) -> PathBuf {
        self.dir
            .join("state")
            .join(format!("{}.json", suffix.to_lowercase()))
    }
    fn base(&self) -> Env {
        vec![(
            "HEVY_CONFIG_DIR".into(),
            self.dir.join("cfg").display().to_string(),
        )]
    }
    fn state_env(&self, suffix: &str) -> (String, String) {
        (
            format!("HEVY_STATE_DIR_{suffix}"),
            self.dir.join("state").display().to_string(),
        )
    }
    /// OAuth profile env.
    fn env(&self, origin: &str, suffix: &str) -> Env {
        let mut e = self.base();
        e.extend([
            (format!("HEVY_CLIENT_ID_{suffix}"), CID.into()),
            (format!("HEVY_CLIENT_SECRET_{suffix}"), CSECRET.into()),
            (format!("HEVY_BASE_URL_{suffix}"), origin.into()),
            self.state_env(suffix),
        ]);
        e
    }
    /// API-key profile env.
    fn key_env(&self, origin: &str, suffix: &str) -> Env {
        let mut e = self.base();
        e.extend([
            (format!("HEVY_API_KEY_{suffix}"), APIKEY.into()),
            (format!("HEVY_BASE_URL_{suffix}"), origin.into()),
        ]);
        e
    }
    fn run(&self, env: &[(String, String)], args: &[&str], stdin: &str) -> Output {
        let env: HashMap<String, String> = env.iter().cloned().collect();
        let mut input = stdin.as_bytes();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let argv: Vec<std::ffi::OsString> = std::iter::once("hevy")
            .chain(args.iter().copied())
            .map(Into::into)
            .collect();
        let code = {
            let mut ctx = Ctx {
                env,
                store: &self.store,
                interactive: false,
                stdout_is_tty: false,
                browser: None,
                stdin: &mut input,
                out: &mut out,
                err: &mut err,
            };
            cli::run(argv, &mut ctx)
        };
        Output {
            code,
            stdout: out,
            stderr: err,
        }
    }
    /// Run with `--robot-mode` and assert stdout is exactly one JSON document.
    fn json(&self, env: &[(String, String)], args: &[&str], stdin: &str) -> (u8, Value, Output) {
        let mut a = vec!["--robot-mode"];
        a.extend_from_slice(args);
        let o = self.run(env, &a, stdin);
        let text = o.out();
        assert_eq!(text.trim().lines().count(), 1, "not one line: {text}");
        let v: Value = serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("{e}: {text}"));
        (o.code, v, o)
    }
    fn call(&self, env: &[(String, String)], args: &[&str]) -> (u8, Value, Output) {
        let mut a = vec!["--profile", "p"];
        a.extend_from_slice(args);
        self.json(env, &a, "")
    }
}

fn form(body: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn query_param(u: &str, k: &str) -> Option<String> {
    url::Url::parse(u)
        .ok()?
        .query_pairs()
        .find(|(n, _)| n == k)
        .map(|(_, v)| v.into_owned())
}

struct Hevy {
    mock: Mock,
    refreshes: Arc<AtomicUsize>,
    persisted_ok: Arc<AtomicBool>,
}

/// Rotating-token Hevy stand-in (also accepts the API key). `state_file` is checked at API time:
/// the newest refresh token must already be on disk when its access token is first used.
fn hevy(state_file: Option<PathBuf>) -> Hevy {
    let cur = Arc::new(Mutex::new((0usize, false)));
    let refreshes = Arc::new(AtomicUsize::new(0));
    let persisted_ok = Arc::new(AtomicBool::new(true));
    let (r2, p2) = (refreshes.clone(), persisted_ok.clone());
    let mock = Mock::start(move |r| {
        let mut s = cur.lock().unwrap();
        if r.target == "/api/token" {
            let f = form(&r.body);
            let get = |k: &str| f.get(k).cloned().unwrap_or_default();
            if get("client_secret") != CSECRET || get("client_id") != CID {
                return Reply::status(401, r#"{"error":"invalid_client"}"#);
            }
            if get("grant_type") == "authorization_code" {
                if get("code") == CODE && !s.1 {
                    s.1 = true;
                    return Reply::json(
                        r#"{"access_token":"AT-0","refresh_token":"RT-0","expires_in":3600,"user_id":"uid-1","username":"lifter"}"#,
                    );
                }
                return Reply::status(400, r#"{"error":"invalid_grant"}"#);
            }
            if get("refresh_token") == format!("RT-{}", s.0) {
                r2.fetch_add(1, Ordering::SeqCst);
                s.0 += 1;
                return Reply::json(&format!(
                    r#"{{"access_token":"AT-{n}","refresh_token":"RT-{n}","expires_in":3600}}"#,
                    n = s.0
                ));
            }
            return Reply::status(400, r#"{"error":"invalid_grant"}"#);
        }
        let key_ok = r.header("api-key") == Some(APIKEY);
        let bearer_ok = r.header("authorization") == Some(&format!("Bearer AT-{}", s.0));
        if !key_ok && !bearer_ok {
            return Reply::status(401, r#"{"error":"Unauthorized"}"#);
        }
        if bearer_ok {
            if let Some(f) = &state_file {
                let disk = std::fs::read_to_string(f).unwrap_or_default();
                if !disk.contains(&format!("RT-{}", s.0)) {
                    p2.store(false, Ordering::SeqCst);
                }
            }
        }
        match r.target.as_str() {
            "/v1/user/info" => Reply::json(r#"{"data":{"name":"lifter"}}"#),
            "/v1/workouts/count" => Reply::json(r#"{"workout_count":3}"#),
            "/v1/workouts?page=2&pageSize=5" => {
                Reply::json(r#"{"page":2,"page_count":9,"workouts":[]}"#)
            }
            "/v1/bin" => Reply::binary("application/octet-stream", &[0xff, 0xfe, 0x00, 0x01]),
            "/v1/workouts/404" => Reply::status(404, r#"{"error":"Workout not found"}"#),
            "/v1/workouts/403" => Reply::status(403, r#"{"error":"Pro needed"}"#),
            "/v1/workouts/429" => {
                let mut r = Reply::status(429, "{}");
                r.headers.push(("Retry-After".into(), "7".into()));
                r
            }
            "/v1/workouts/500" => Reply::status(500, &format!(r#"{{"error":"boom {APIKEY}"}}"#)),
            "/v1/workouts/400" => Reply::status(400, r#"{"error":"bad"}"#),
            _ => Reply::status(404, "{}"),
        }
    });
    Hevy {
        mock,
        refreshes,
        persisted_ok,
    }
}

fn state_json(rig: &Rig, suffix: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(rig.state_file(suffix)).unwrap()).unwrap()
}

fn mode(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn no_secrets(o: &Output) {
    let all = format!("{}{}", o.out(), o.err());
    for s in [CSECRET, APIKEY, CODE, "AT-", "RT-"] {
        assert!(!all.contains(s), "leaked {s}: {all}");
    }
}

/// Plant tokens directly in the state file (as if login had happened).
fn plant(rig: &Rig, origin: &str, suffix: &str, at: &str, rt: &str, exp_in: i64) {
    let blob = serde_json::json!({"tokens": {"access_token": at, "refresh_token": rt,
        "expires_at": (hevy_cli::oauth::now() as i64 + exp_in) as u64, "user_id": "uid-1",
        "username": "lifter", "client_id": CID, "origin": origin}});
    std::fs::create_dir_all(rig.dir.join("state")).unwrap();
    let f = rig.state_file(suffix);
    std::fs::write(&f, blob.to_string()).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
}

const CB: &str = "http://127.0.0.1:8765/callback";

fn begin(rig: &Rig, env: &[(String, String)]) -> String {
    let (c, v, _) = rig.json(env, &["auth", "login", "p", "--no-listen"], "");
    assert_eq!(c, 0, "{v}");
    query_param(v["data"]["authorize_url"].as_str().unwrap(), "state").unwrap()
}

fn complete(rig: &Rig, env: &[(String, String)], url: &str) -> (u8, Value, Output) {
    rig.json(env, &["auth", "complete", "p", "--redirect-url-stdin"], url)
}

#[test]
fn api_key_profile_success_envelope() {
    let h = hevy(None);
    let rig = rig();
    let env = rig.key_env(&h.mock.origin, "P");
    let (c, v, o) = rig.call(&env, &["api", "get-user-info"]);
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["ok"], true);
    assert_eq!(v["data"]["data"]["name"], "lifter");
    assert_eq!(v["meta"]["http_status"], 200);
    assert_eq!(v["meta"]["operation"], "get-user-info");
    assert_eq!(v["meta"]["profile"], "p");
    assert!(v["meta"]["rate_limit"].is_object());
    no_secrets(&o);
    assert!(o.err().is_empty(), "stderr: {}", o.err());
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0, "keyring touched");
    assert_eq!(
        h.mock.requests()[0].header("api-key"),
        Some(APIKEY),
        "key goes to the validated origin"
    );
    // no state file for API-key profiles
    assert!(!rig.dir.join("state").exists());

    // pagination meta, trailing --robot-mode after the operation id, and `request`
    let (c, v, _) = rig.call(
        &env,
        &["api", "list-workouts", "--page", "2", "--page-size", "5"],
    );
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["meta"]["pagination"]["page"], 2);
    assert_eq!(v["meta"]["pagination"]["page_count"], 9);
    let o = rig.run(
        &env,
        &["--profile", "p", "api", "count-workouts", "--robot-mode"],
        "",
    );
    let v: Value = serde_json::from_str(o.out().trim()).unwrap();
    assert_eq!((o.code, v["data"]["workout_count"].as_u64()), (0, Some(3)));
    let (c, v, _) = rig.call(&env, &["request", "GET", "/v1/workouts/count"]);
    assert_eq!((c, &v["meta"]["operation"]), (0, &Value::from("request")));
}

#[test]
fn error_kinds_and_exit_codes() {
    let rig = rig();
    let h = hevy(None);
    let env = rig.key_env(&h.mock.origin, "P");
    type Case<'a> = (&'a str, &'a str, u8, Option<u64>, bool);
    let cases: [Case; 6] = [
        ("404", "not_found", 6, Some(404), false),
        ("403", "scope", 5, Some(403), false),
        ("429", "rate_limit", 7, Some(429), true),
        ("500", "server", 8, Some(500), true),
        ("400", "usage", 9, Some(400), false),
        ("x", "not_found", 6, Some(404), false),
    ];
    for (id, kind, code, http, retry) in cases {
        let (c, v, o) = rig.call(&env, &["api", "get-workout", id]);
        let e = &v["error"];
        assert_eq!(v["ok"], false);
        assert_eq!(
            (c, e["kind"].as_str(), e["exit_code"].as_u64()),
            (code, Some(kind), Some(code as u64)),
            "{v}"
        );
        assert_eq!(e["http_status"].as_u64(), http);
        assert_eq!(e["retryable"], retry);
        assert!(e["hint"].as_str().is_some() && e["message"].as_str().is_some());
        no_secrets(&o); // the 500 body echoes the API key
    }
    let (_, v, _) = rig.call(&env, &["api", "get-workout", "429"]);
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("retry-after 7"));
    let (c, v, _) = rig.call(&env, &["api", "no-such-operation"]);
    assert_eq!((c, v["error"]["kind"].as_str()), (2, Some("usage")));
    // wrong key -> 401 auth, hint names the variable
    let mut bad = env.clone();
    bad.retain(|(k, _)| !k.starts_with("HEVY_API_KEY"));
    bad.push(("HEVY_API_KEY_P".into(), "wrong-key-ZZZ".into()));
    let (c, v, o) = rig.call(&bad, &["api", "get-user-info"]);
    assert_eq!((c, v["error"]["kind"].as_str()), (4, Some("auth")));
    assert!(v["error"]["hint"]
        .as_str()
        .unwrap()
        .contains("HEVY_API_KEY_P"));
    assert!(!o.out().contains("wrong-key-ZZZ"));
    // transport: nothing listening
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://127.0.0.1:{}", l.local_addr().unwrap().port())
    };
    let (c, v, _) = rig.call(&rig.key_env(&dead, "P"), &["api", "get-user-info"]);
    assert_eq!(
        (
            c,
            v["error"]["kind"].as_str(),
            v["error"]["retryable"].as_bool()
        ),
        (3, Some("transport"), Some(true))
    );
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0);
}

#[test]
fn oauth_scope_hint_and_stale_401() {
    let rig = rig();
    let h = hevy(None);
    let env = rig.env(&h.mock.origin, "P");
    plant(&rig, &h.mock.origin, "P", "AT-0", "RT-0", 3600);
    let (c, v, _) = rig.call(&env, &["api", "get-workout", "403"]);
    assert_eq!((c, v["error"]["kind"].as_str()), (5, Some("scope")));
    assert!(v["error"]["hint"]
        .as_str()
        .unwrap()
        .contains("read-workout"));
    // long-lived but wrong access token: one forced refresh, then success
    plant(&rig, &h.mock.origin, "P", "OLD", "RT-0", 3600);
    let (c, v, _) = rig.call(&env, &["api", "get-user-info"]);
    assert_eq!(c, 0, "{v}");
    assert_eq!(h.refreshes.load(Ordering::SeqCst), 1);
    // refresh token rejected -> auth
    plant(&rig, &h.mock.origin, "P", "OLD", "RT-9", 3600);
    let (c, v, o) = rig.call(&env, &["api", "get-user-info"]);
    assert_eq!((c, v["error"]["kind"].as_str()), (4, Some("auth")));
    no_secrets(&o);
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0);
}

#[test]
fn missing_ambiguous_and_normalized_env() {
    let rig = rig();
    let h = hevy(None);
    let base = rig.base();
    let (c, v, _) = rig.json(&base, &["--profile", "my-main", "api", "get-user-info"], "");
    assert_eq!((c, v["error"]["kind"].as_str()), (10, Some("config")));
    let m = v["error"]["message"].as_str().unwrap();
    assert!(
        m.contains("HEVY_API_KEY_MY_MAIN")
            && m.contains("HEVY_CLIENT_ID_MY_MAIN")
            && m.contains("HEVY_CLIENT_SECRET_MY_MAIN"),
        "{m}"
    );
    // generic un-namespaced variables are never read
    let mut env = base.clone();
    for (k, v) in [
        ("API_KEY", APIKEY),
        ("HEVY_API_KEY", APIKEY),
        ("CLIENT_ID", CID),
        ("CLIENT_SECRET", CSECRET),
    ] {
        env.push((k.into(), v.into()));
    }
    let (c, _, _) = rig.json(&env, &["--profile", "my-main", "api", "get-user-info"], "");
    assert_eq!(c, 10);
    assert!(h.mock.requests().is_empty());

    // only one of the client pair: names the missing one
    let mut e = base.clone();
    e.push(("HEVY_CLIENT_ID_P".into(), CID.into()));
    let (c, v, _) = rig.call(&e, &["api", "get-user-info"]);
    assert_eq!(c, 10);
    let m = v["error"]["message"].as_str().unwrap();
    assert!(
        m.contains("HEVY_CLIENT_SECRET_P")
            && !m.contains("missing environment variable(s): HEVY_CLIENT_ID_P")
    );

    // both credential sets present: config error, no silent precedence, status too
    let mut both = rig.key_env(&h.mock.origin, "P");
    both.push(("HEVY_CLIENT_ID_P".into(), CID.into()));
    both.push(("HEVY_CLIENT_SECRET_P".into(), CSECRET.into()));
    for args in [&["api", "get-user-info"][..], &["auth", "status"][..]] {
        let (c, v, o) = rig.call(&both, args);
        assert_eq!((c, v["error"]["kind"].as_str()), (10, Some("config")));
        assert!(v["error"]["message"].as_str().unwrap().contains("both"));
        no_secrets(&o);
    }
    assert!(h.mock.requests().is_empty());

    // normalized name works end to end
    let env = rig.key_env(&h.mock.origin, "MY_MAIN");
    let (c, _, _) = rig.json(&env, &["--profile", "my-main", "api", "get-user-info"], "");
    assert_eq!(c, 0);
    // no profile at all
    assert_eq!(rig.json(&env, &["api", "get-user-info"], "").0, 10);
    // invalid profile name is a usage error envelope
    let (c, v, _) = rig.json(&env, &["--profile", "bad name", "api", "list"], "");
    assert_eq!((c, v["error"]["kind"].as_str()), (2, Some("usage")));
    // empty values count as absent
    let mut empty = base.clone();
    empty.push(("HEVY_API_KEY_P".into(), "  ".into()));
    assert_eq!(rig.call(&empty, &["api", "get-user-info"]).0, 10);
}

#[test]
fn profile_normalization_collision_is_rejected() {
    let rig = rig();
    let h = hevy(None);
    let env = rig.key_env(&h.mock.origin, "MY_MAIN");
    std::fs::create_dir_all(rig.dir.join("cfg")).unwrap();
    std::fs::write(
        rig.dir.join("cfg/profiles.json"),
        r#"{"profiles":{"my-main":{"base_url":"https://api.hevyapp.com"},"my_main":{"base_url":"https://api.hevyapp.com"}}}"#,
    )
    .unwrap();
    let (c, v, _) = rig.json(&env, &["--profile", "my-main", "auth", "status"], "");
    assert_eq!((c, v["error"]["kind"].as_str()), (10, Some("config")));
    assert!(v["error"]["message"].as_str().unwrap().contains("MY_MAIN"));
    // flag vs HEVY_PROFILE collide too
    std::fs::remove_file(rig.dir.join("cfg/profiles.json")).unwrap();
    let mut env2 = env.clone();
    env2.push(("HEVY_PROFILE".into(), "my_main".into()));
    assert_eq!(
        rig.json(&env2, &["--profile", "my-main", "auth", "status"], "")
            .0,
        10
    );
    // a corrupt profile file is a config error, a good default is honoured
    std::fs::write(rig.dir.join("cfg/profiles.json"), "{").unwrap();
    assert_eq!(rig.json(&env, &["auth", "status"], "").0, 10);
    std::fs::write(
        rig.dir.join("cfg/profiles.json"),
        r#"{"default_profile":"my-main","profiles":{}}"#,
    )
    .unwrap();
    assert_eq!(rig.json(&env, &["auth", "status"], "").0, 0);
}

#[test]
fn origin_is_validated_and_cross_origin_redirect_refused() {
    let rig = rig();
    for bad in [
        "http://example.com",
        "https://api.hevyapp.com/v1",
        "ftp://x",
        "not a url",
    ] {
        let env = rig.key_env(bad, "P");
        let (c, v, o) = rig.call(&env, &["api", "get-user-info"]);
        assert_eq!(
            (c, v["error"]["kind"].as_str()),
            (10, Some("config")),
            "{bad}"
        );
        no_secrets(&o);
    }
    // OAuth profiles accept only the Hevy origin (or loopback)
    let env = rig.env("https://evil.example.com", "P");
    assert_eq!(rig.call(&env, &["auth", "login", "p", "--no-listen"]).0, 10);
    let other = Mock::start(|_| Reply::json("{}"));
    let target = other.origin.clone();
    let s = Mock::start(move |_| Reply::redirect(302, &format!("{target}/steal")));
    let env = rig.key_env(&s.origin, "P");
    let (c, v, o) = rig.call(&env, &["api", "get-user-info"]);
    assert_eq!((c, v["error"]["kind"].as_str()), (3, Some("transport")));
    assert!(other.requests().is_empty(), "key must not follow redirects");
    no_secrets(&o);
}

#[test]
fn login_no_listen_then_complete_round_trip() {
    let h = hevy(None);
    let rig = rig();
    let env = rig.env(&h.mock.origin, "P");
    let (c, v, o) = rig.json(&env, &["auth", "login", "p", "--no-listen"], "");
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["ok"], true);
    assert_eq!(v["data"]["mode"], "manual");
    assert_eq!(v["data"]["expires_in"], 300);
    assert_eq!(v["data"]["redirect_uri"], CB);
    let url = url::Url::parse(v["data"]["authorize_url"].as_str().unwrap()).unwrap();
    assert_eq!(url.path(), "/oauth/authorize");
    assert_eq!(url.origin().ascii_serialization(), h.mock.origin);
    let state = query_param(url.as_str(), "state").unwrap();
    assert_eq!(state.len(), 64);
    for (k, want) in [("client_id", CID), ("redirect_uri", CB)] {
        assert_eq!(query_param(url.as_str(), k).as_deref(), Some(want), "{k}");
    }
    assert_eq!(url.query_pairs().count(), 3, "{url}");
    assert!(!url.as_str().contains(CSECRET));
    assert_eq!(mode(&rig.state_file("P")), 0o600);
    assert_eq!(mode(&rig.dir.join("state")), 0o700);
    assert_eq!(state_json(&rig, "P")["pending"]["state"], state.as_str());
    assert!(o.err().is_empty());

    let status = rig.call(&env, &["auth", "status"]).1;
    assert_eq!(status["data"]["state"], "pending-authorization");
    assert_eq!(status["data"]["credential_source"], "env");
    assert_eq!(status["data"]["mode"], "oauth");

    let redirect = format!("{CB}?state={state}&code={CODE}");
    let (c, v, o2) = complete(&rig, &env, &redirect);
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["data"]["authenticated"], true);
    assert_eq!(v["data"]["username"], "lifter");
    let st = state_json(&rig, "P");
    assert!(st["pending"].is_null());
    assert_eq!(st["tokens"]["refresh_token"], "RT-0");
    assert_eq!(mode(&rig.state_file("P")), 0o600);
    no_secrets(&o);
    no_secrets(&o2);

    let (c, v, o3) = rig.call(&env, &["api", "get-user-info"]);
    assert_eq!((c, &v["meta"]["http_status"]), (0, &Value::from(200)));
    no_secrets(&o3);
    let st = rig.call(&env, &["auth", "status"]).1;
    assert_eq!(st["data"]["state"], "logged-in");
    assert_eq!(st["data"]["username"], "lifter");
    assert!(!st.to_string().contains("AT-"));
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0, "keyring touched");
}

#[test]
fn complete_rejections() {
    let h = hevy(None);
    let rig = rig();
    let env = rig.env(&h.mock.origin, "P");

    // no pending attempt
    let (c, v, _) = complete(&rig, &env, &format!("{CB}?state=x&code={CODE}"));
    assert_eq!((c, v["error"]["kind"].as_str()), (4, Some("auth")));

    // state mismatch consumes the attempt
    let _state = begin(&rig, &env);
    let (c, v, o) = complete(&rig, &env, &format!("{CB}?state=WRONG&code={CODE}"));
    assert_eq!((c, v["error"]["kind"].as_str()), (4, Some("auth")));
    assert!(v["error"]["message"].as_str().unwrap().contains("state"));
    no_secrets(&o);
    assert!(state_json(&rig, "P")["pending"].is_null());

    // access_denied
    let state = begin(&rig, &env);
    let (c, v, _) = complete(
        &rig,
        &env,
        &format!("{CB}?state={state}&error=access_denied"),
    );
    assert_eq!(c, 4);
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("access_denied"));

    // wrong port / host / path / scheme: usage, attempt NOT consumed
    let state = begin(&rig, &env);
    for bad in [
        format!("http://127.0.0.1:9999/callback?state={state}&code={CODE}"),
        format!("http://evil.example:8765/callback?state={state}&code={CODE}"),
        format!("http://127.0.0.1:8765/other?state={state}&code={CODE}"),
        format!("https://127.0.0.1:8765/callback?state={state}&code={CODE}"),
        "not a url".to_string(),
    ] {
        let (c, v, o) = complete(&rig, &env, &bad);
        assert_eq!(
            (c, v["error"]["kind"].as_str()),
            (2, Some("usage")),
            "{bad}"
        );
        no_secrets(&o);
    }
    assert!(state_json(&rig, "P")["pending"].is_object());
    assert!(h.mock.requests().is_empty(), "nothing may reach the server");

    // a redirect with no code
    let (c, v, _) = complete(&rig, &env, &format!("{CB}?state={state}"));
    assert_eq!((c, v["error"]["kind"].as_str()), (4, Some("auth")));
    let state = begin(&rig, &env);

    // good completion, then replay of the same URL
    let url = format!("{CB}?state={state}&code={CODE}");
    assert_eq!(complete(&rig, &env, &url).0, 0);
    let (c, v, _) = complete(&rig, &env, &url);
    assert_eq!((c, v["error"]["kind"].as_str()), (4, Some("auth")));

    // replayed code under a fresh attempt: the server rejects it
    let state = begin(&rig, &env);
    let (c, v, o) = complete(&rig, &env, &format!("{CB}?state={state}&code={CODE}"));
    assert_eq!((c, v["error"]["kind"].as_str()), (4, Some("auth")));
    no_secrets(&o);

    // expired attempt
    let state = begin(&rig, &env);
    let mut st = state_json(&rig, "P");
    st["pending"]["expires_at"] = 1.into();
    std::fs::write(rig.state_file("P"), st.to_string()).unwrap();
    let (c, v, _) = complete(&rig, &env, &format!("{CB}?state={state}&code=NEW"));
    assert_eq!(c, 4);
    assert!(v["error"]["message"].as_str().unwrap().contains("expired"));

    // neither/both sources, and the code is never accepted as a flag value
    let (c, v, _) = rig.json(&env, &["auth", "complete", "p"], "");
    assert_eq!((c, v["error"]["kind"].as_str()), (2, Some("usage")));
    let (c, v, o) = rig.json(
        &env,
        &[
            "auth",
            "complete",
            "p",
            "--redirect-url",
            &format!("{CB}?code={CODE}"),
        ],
        "",
    );
    assert_eq!((c, v["error"]["kind"].as_str()), (2, Some("usage")));
    no_secrets(&o);
    // API-key profiles have nothing to log in to
    let kenv = rig.key_env(&h.mock.origin, "P");
    assert_eq!(
        rig.call(&kenv, &["auth", "login", "p", "--no-listen"]).0,
        10
    );
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0);
}

#[test]
fn complete_reads_redirect_url_from_file() {
    let h = hevy(None);
    let rig = rig();
    let env = rig.env(&h.mock.origin, "P");
    let state = begin(&rig, &env);
    let f = rig.dir.join("redirect.txt");
    std::fs::write(&f, format!("{CB}?state={state}&code={CODE}\n")).unwrap();
    let (c, v, _) = rig.json(
        &env,
        &[
            "auth",
            "complete",
            "p",
            "--redirect-url-file",
            f.to_str().unwrap(),
        ],
        "",
    );
    assert_eq!(c, 0, "{v}");
    let (c, _, _) = rig.json(
        &env,
        &[
            "auth",
            "complete",
            "p",
            "--redirect-url-file",
            "/nonexistent/x",
        ],
        "",
    );
    assert_eq!(c, 2);
}

#[test]
fn login_listen_mode_with_mock_callback() {
    let h = hevy(None);
    let rig = rig();
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut env = rig.env(&h.mock.origin, "P");
    env.push(("HEVY_REDIRECT_PORT_P".into(), port.to_string()));
    let sf = rig.state_file("P");
    let browser = std::thread::spawn(move || {
        for _ in 0..400 {
            if let Ok(t) = std::fs::read_to_string(&sf) {
                if let Some(state) = serde_json::from_str::<Value>(&t)
                    .ok()
                    .and_then(|v| v["pending"]["state"].as_str().map(String::from))
                {
                    std::thread::sleep(std::time::Duration::from_millis(400));
                    let u = format!("http://127.0.0.1:{port}/callback?state={state}&code={CODE}");
                    let _ = ureq::get(&u).call();
                    return;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    });
    let (c, v, o) = rig.json(&env, &["auth", "login", "p", "--timeout", "20"], "");
    browser.join().unwrap();
    assert_eq!(c, 0, "{v} {}", o.err());
    assert_eq!(v["data"]["authenticated"], true);
    assert_eq!(v["data"]["mode"], "listen");
    assert_eq!(
        v["data"]["redirect_uri"],
        format!("http://127.0.0.1:{port}/callback")
    );
    assert!(o.err().starts_with("authorize_url: "));
    no_secrets(&o);
    assert_eq!(state_json(&rig, "P")["tokens"]["refresh_token"], "RT-0");
    assert_eq!(mode(&rig.state_file("P")), 0o600);

    // timeout without a callback: auth error, attempt cleared
    let (c, v, _) = rig.json(&env, &["auth", "login", "p", "--timeout", "1"], "");
    assert_eq!((c, v["error"]["kind"].as_str()), (4, Some("auth")));
    assert!(state_json(&rig, "P")["pending"].is_null());

    // port already taken: config error, attempt cleared
    let _held = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let (c, v, _) = rig.json(&env, &["auth", "login", "p", "--timeout", "1"], "");
    assert_eq!((c, v["error"]["kind"].as_str()), (10, Some("config")));
    assert!(state_json(&rig, "P")["pending"].is_null());
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0);
}

#[test]
fn refresh_rotation_is_persisted_before_use_and_state_survives() {
    let rig = rig();
    let h = hevy(Some(rig.state_file("P")));
    let env = rig.env(&h.mock.origin, "P");
    plant(&rig, &h.mock.origin, "P", "AT-0", "RT-0", 30);
    let (c, v, o) = rig.call(&env, &["api", "get-user-info"]);
    assert_eq!(c, 0, "{v}");
    assert_eq!(h.refreshes.load(Ordering::SeqCst), 1);
    assert!(
        h.persisted_ok.load(Ordering::SeqCst),
        "new refresh token not on disk before use"
    );
    assert_eq!(state_json(&rig, "P")["tokens"]["refresh_token"], "RT-1");
    assert_eq!(mode(&rig.state_file("P")), 0o600);
    let leftovers: Vec<_> = std::fs::read_dir(rig.dir.join("state"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());
    no_secrets(&o);
    // still valid: no second refresh
    assert_eq!(rig.call(&env, &["api", "get-user-info"]).0, 0);
    assert_eq!(h.refreshes.load(Ordering::SeqCst), 1);
}

#[test]
fn concurrent_processes_refresh_exactly_once() {
    let rig = rig();
    let h = hevy(None);
    plant(&rig, &h.mock.origin, "P", "AT-0", "RT-0", 30);
    let env = rig.env(&h.mock.origin, "P");
    let children: Vec<_> = (0..5)
        .map(|_| {
            let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_hevy"));
            c.env_clear()
                .args(["--robot-mode", "--profile", "p", "api", "get-user-info"])
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            for (k, v) in &env {
                c.env(k, v);
            }
            c.spawn().unwrap()
        })
        .collect();
    for ch in children {
        let o = ch.wait_with_output().unwrap();
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["ok"], true, "{v} {}", String::from_utf8_lossy(&o.stderr));
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(!all.contains("AT-") && !all.contains("RT-") && !all.contains(CSECRET));
    }
    assert_eq!(h.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(state_json(&rig, "P")["tokens"]["refresh_token"], "RT-1");
}

#[test]
fn binary_download_goes_to_output_file() {
    let rig = rig();
    let h = hevy(None);
    let env = rig.key_env(&h.mock.origin, "P");
    let (c, v, _) = rig.call(&env, &["request", "GET", "/v1/bin"]);
    assert_eq!((c, v["error"]["kind"].as_str()), (2, Some("usage")));
    let out = rig.dir.join("dl.bin");
    let (c, v, _) = rig.call(
        &env,
        &[
            "request",
            "GET",
            "/v1/bin",
            "--output-file",
            out.to_str().unwrap(),
        ],
    );
    assert_eq!(c, 0, "{v}");
    assert_eq!(v["data"]["size"], 4);
    assert_eq!(v["data"]["path"], out.to_str().unwrap());
    assert_eq!(v["data"]["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(std::fs::read(&out).unwrap(), [0xff, 0xfe, 0, 1]);
    // unwritable path
    let (c, v, _) = rig.call(
        &env,
        &[
            "request",
            "GET",
            "/v1/bin",
            "--output-file",
            "/nonexistent/dir/x",
        ],
    );
    assert_eq!((c, v["error"]["kind"].as_str()), (10, Some("config")));
}

#[test]
fn loose_or_foreign_state_files_are_refused() {
    let rig = rig();
    let h = hevy(None);
    let env = rig.env(&h.mock.origin, "P");
    plant(&rig, &h.mock.origin, "P", "AT-0", "RT-0", 3600);
    for m in [0o640, 0o604, 0o666] {
        std::fs::set_permissions(rig.state_file("P"), std::fs::Permissions::from_mode(m)).unwrap();
        let (c, v, o) = rig.call(&env, &["api", "get-user-info"]);
        assert_eq!(
            (c, v["error"]["kind"].as_str()),
            (10, Some("config")),
            "{m:o}"
        );
        assert!(v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("group/world"));
        no_secrets(&o);
        assert_eq!(rig.call(&env, &["auth", "status"]).0, 10);
    }
    // symlink refused
    std::fs::set_permissions(rig.state_file("P"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(rig.state_file("P"), rig.dir.join("state/q.json")).unwrap();
    let env_q = rig.env(&h.mock.origin, "Q");
    assert_eq!(
        rig.json(&env_q, &["--profile", "q", "api", "get-user-info"], "")
            .0,
        10
    );
    // garbage and mismatched-origin state
    std::fs::write(rig.state_file("P"), "garbage").unwrap();
    assert_eq!(rig.call(&env, &["api", "get-user-info"]).0, 10);
    plant(&rig, "http://127.0.0.1:1", "P", "AT-0", "RT-0", 3600);
    assert_eq!(rig.call(&env, &["api", "get-user-info"]).0, 10);
    // never authorized -> auth error naming login
    std::fs::remove_file(rig.state_file("P")).unwrap();
    let (c, v, _) = rig.call(&env, &["api", "get-user-info"]);
    assert_eq!((c, v["error"]["kind"].as_str()), (4, Some("auth")));
    assert!(v["error"]["hint"]
        .as_str()
        .unwrap()
        .contains("auth login p"));
}

#[test]
fn state_path_defaults_follow_xdg_then_home() {
    let rig = rig();
    let mut e = rig.base();
    e.push((
        "XDG_STATE_HOME".into(),
        rig.dir.join("xdg").display().to_string(),
    ));
    e.push(("HEVY_CLIENT_ID_P".into(), CID.into()));
    let (_, v, _) = rig.call(&e, &["auth", "status"]);
    assert_eq!(
        v["data"]["state_file"],
        rig.dir.join("xdg/hevy/robot/p.json").display().to_string()
    );
    let mut e = rig.base();
    e.push(("HOME".into(), rig.dir.join("home").display().to_string()));
    e.push(("HEVY_CLIENT_ID_P".into(), CID.into()));
    let (_, v, _) = rig.call(&e, &["auth", "status"]);
    assert_eq!(
        v["data"]["state_file"],
        rig.dir
            .join("home/.local/state/hevy/robot/p.json")
            .display()
            .to_string()
    );
    // neither: config error
    let mut e = rig.base();
    e.push(("HEVY_CLIENT_ID_P".into(), CID.into()));
    e.push(("HEVY_CLIENT_SECRET_P".into(), CSECRET.into()));
    let (c, _, _) = rig.call(&e, &["auth", "status"]);
    assert_eq!(c, 10);
}

#[test]
fn robot_mode_refuses_keyring_commands_and_never_prompts() {
    let rig = rig();
    let h = hevy(None);
    let env = rig.env(&h.mock.origin, "P");
    for args in [
        vec!["auth", "create", "p"],
        vec!["auth", "list"],
        vec!["auth", "logout", "p"],
        vec!["auth", "use", "p"],
    ] {
        let (c, v, _) = rig.json(&env, &args, "");
        assert_eq!(
            (c, v["error"]["kind"].as_str()),
            (10, Some("config")),
            "{args:?}"
        );
    }
    // login with missing creds: config error naming variables, no prompt, no browser
    let (c, v, _) = rig.json(&rig.base(), &["auth", "login", "p"], "");
    assert_eq!(c, 10);
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("HEVY_API_KEY_P"));
    // --replace-secret does not apply
    assert_eq!(
        rig.json(&env, &["auth", "login", "p", "--replace-secret"], "")
            .0,
        2
    );
    // bad redirect port
    let mut e = env.clone();
    e.push(("HEVY_REDIRECT_PORT_P".into(), "abc".into()));
    assert_eq!(
        rig.json(&e, &["auth", "login", "p", "--no-listen"], "").0,
        10
    );
    // a different registered port is honoured in the URL
    let mut e = env.clone();
    e.push(("HEVY_REDIRECT_PORT_P".into(), "9911".into()));
    let (_, v, _) = rig.json(&e, &["auth", "login", "p", "--no-listen"], "");
    assert_eq!(v["data"]["redirect_uri"], "http://127.0.0.1:9911/callback");
    // bad client id and bad BASE_URL point at the exact variable
    let mut e = env.clone();
    e.push(("HEVY_CLIENT_ID_P".into(), "bad id!".into()));
    let (c, v, _) = rig.json(&e, &["auth", "login", "p", "--no-listen"], "");
    assert_eq!(c, 10);
    assert!(v["error"]["hint"]
        .as_str()
        .unwrap()
        .contains("HEVY_CLIENT_ID_P"));
    assert_eq!(rig.store.0.load(Ordering::SeqCst), 0);
}

#[test]
fn api_list_describe_and_parse_errors_are_envelopes() {
    let rig = rig();
    let env = rig.base();
    let (c, v, _) = rig.json(&env, &["api", "list"], "");
    assert_eq!((c, v["ok"].as_bool()), (0, Some(true)));
    assert_eq!(v["data"].as_array().unwrap().len(), 28);
    let (_, v, _) = rig.json(&env, &["api", "list", "--tag", "Workouts"], "");
    assert!(!v["data"].as_array().unwrap().is_empty());
    let (c, v, _) = rig.json(&env, &["api", "describe", "get-workout"], "");
    assert_eq!((c, v["data"]["id"].as_str()), (0, Some("get-workout")));
    assert_eq!(rig.json(&env, &["api", "describe", "nope"], "").0, 2);
    let (c, v, _) = rig.json(&env, &["--bogus-flag", "api", "list"], "");
    assert_eq!((c, v["error"]["kind"].as_str()), (2, Some("usage")));
    let (c, v, _) = rig.json(&env, &["--help"], "");
    assert_eq!((c, v["ok"].as_bool()), (0, Some(true)));
    let o = rig.run(&env, &["api", "get-workout", "--bogus", "--robot-mode"], "");
    let v: Value = serde_json::from_str(o.out().trim()).unwrap();
    assert_eq!((o.code, v["ok"].as_bool()), (2, Some(false)));
    let o = rig.run(&env, &["api", "get-workout", "--help", "--robot-mode"], "");
    let v: Value = serde_json::from_str(o.out().trim()).unwrap();
    assert_eq!((o.code, v["ok"].as_bool()), (0, Some(true)));
    assert_eq!(rig.json(&env, &["request", "BAD METHOD", "/v1/x"], "").0, 2);
    assert_eq!(
        rig.json(
            &env,
            &["--profile", "p", "request", "GET", "/v1/x", "--json", "{"],
            ""
        )
        .0,
        2
    );
}

#[test]
fn status_reports_missing_env_and_never_secrets() {
    let rig = rig();
    let mut cfg = rig.base();
    cfg.push(rig.state_env("P"));
    cfg.push(("HEVY_CLIENT_SECRET_P".into(), CSECRET.into()));
    let (c, v, o) = rig.call(&cfg, &["auth", "status"]);
    assert_eq!(c, 0);
    assert_eq!(v["data"]["state"], "not-authorized");
    assert_eq!(
        v["data"]["missing_env"],
        serde_json::json!(["HEVY_CLIENT_ID_P"])
    );
    no_secrets(&o);
    // nothing configured
    let (c, v, _) = rig.call(&rig.base(), &["auth", "status"]);
    assert_eq!(
        (c, v["data"]["state"].as_str()),
        (0, Some("not-configured"))
    );
    // API key profile
    let h = hevy(None);
    let (c, v, o) = rig.call(&rig.key_env(&h.mock.origin, "P"), &["auth", "status"]);
    assert_eq!((c, v["data"]["mode"].as_str()), (0, Some("api-key")));
    assert_eq!(v["data"]["credential_source"], "env");
    no_secrets(&o);
    assert!(h.mock.requests().is_empty(), "status makes no network call");
}

#[test]
fn normal_mode_ignores_env_credentials_and_keyring_is_separate() {
    let h = hevy(None);
    let m = Machine::new("robot-normal");
    let o = m.run_env(
        &["--profile", "p", "api", "get-user-info"],
        None,
        &[
            ("HEVY_API_KEY_P", APIKEY),
            ("HEVY_CLIENT_ID_P", CID),
            ("HEVY_CLIENT_SECRET_P", CSECRET),
            ("HEVY_BASE_URL_P", &h.mock.origin),
        ],
    );
    assert_ne!(o.code, 0);
    assert!(!o.out().contains("\"ok\""));
    assert!(h.mock.requests().is_empty());
    // a keyring profile also never sees env credentials
    m.create("p", &h.mock.origin, "keyring-key-111");
    let o = m.run_env(
        &["--profile", "p", "api", "get-user-info"],
        None,
        &[("HEVY_API_KEY_P", APIKEY)],
    );
    assert_ne!(o.code, 0);
    assert_eq!(
        h.mock.requests()[0].header("api-key"),
        Some("keyring-key-111")
    );
    // env alone cannot enable robot mode
    let o = m.run_env(&["auth", "list"], None, &[("HEVY_ROBOT_MODE", "1")]);
    assert!(!o.out().contains("\"ok\""));
    // normal-mode-only guards
    assert_eq!(
        m.run(&["auth", "complete", "p", "--redirect-url-stdin"], None)
            .code,
        2
    );
    assert_eq!(m.run(&["auth", "login", "p", "--no-listen"], None).code, 2);
}
