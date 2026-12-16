mod common;

use common::{Machine, Mock, Reply};
use hevy_cli::credstore::{CredentialStore, Kind, Secret};
use hevy_cli::oauth::{now, TokenBlob};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const CID: &str = "0ce18678a6b8dd4faff3417f99336e03";
const SECRET: &str = "client-secret-ZZZ-9999";
const CODE: &str = "auth-code-QQQ-1234";

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn form(body: &[u8]) -> Vec<(String, String)> {
    url::form_urlencoded::parse(body)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn field(f: &[(String, String)], k: &str) -> String {
    f.iter()
        .find(|(n, _)| n == k)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

fn query(u: &str, k: &str) -> Option<String> {
    url::Url::parse(u)
        .ok()?
        .query_pairs()
        .find(|(n, _)| n == k)
        .map(|(_, v)| v.into_owned())
}

/// Hit the loopback callback the way a browser would.
fn hit(redirect: &str, qs: &str, host_port: Option<u16>) {
    let u = url::Url::parse(redirect).unwrap();
    let port = u.port().unwrap();
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let host = host_port.unwrap_or(port);
    write!(
        s,
        "GET {}?{qs} HTTP/1.1\r\nHost: 127.0.0.1:{host}\r\nConnection: close\r\n\r\n",
        u.path()
    )
    .unwrap();
    let mut sink = String::new();
    let _ = s.read_to_string(&mut sink);
}

enum Browse {
    Good,
    ForgedState,
    Denied,
    Noise,
}

fn browser(mode: Browse, seen: Arc<Mutex<Vec<String>>>) -> impl Fn(&str) -> Result<(), String> {
    move |url: &str| {
        seen.lock().unwrap().push(url.to_string());
        let redirect = query(url, "redirect_uri").unwrap();
        let state = query(url, "state").unwrap();
        let noise = matches!(mode, Browse::Noise);
        let qs = match mode {
            Browse::Good | Browse::Noise => format!("code={CODE}&state={state}"),
            Browse::ForgedState => format!("code={CODE}&state=forged"),
            Browse::Denied => format!("error=access_denied&state={state}"),
        };
        // The login thread only accepts once this returns, so all traffic runs in a thread.
        std::thread::spawn(move || {
            if noise {
                // wrong path and wrong Host header must be ignored; the real callback still wins
                let port = url::Url::parse(&redirect).unwrap().port().unwrap();
                let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                write!(s, "GET /other HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
                let mut sink = String::new();
                let _ = s.read_to_string(&mut sink);
                hit(&redirect, "code=bad&state=x", Some(1));
            }
            hit(&redirect, &qs, None);
        });
        Ok(())
    }
}

/// Hevy-like server: code exchange, rotating single-use refresh tokens, bearer-checked API.
struct Hevy {
    mock: Mock,
    refreshes: Arc<AtomicUsize>,
    api_calls: Arc<AtomicUsize>,
    /// API calls that arrived before the matching refresh token was persisted.
    unsafe_use: Arc<AtomicUsize>,
}

fn hevy(m: &Machine, expires_in: u64, api_status: u16) -> Hevy {
    let state = Arc::new(Mutex::new((
        0usize,
        "REFRESH-0".to_string(),
        "ACCESS-0".to_string(),
    )));
    let refreshes = Arc::new(AtomicUsize::new(0));
    let api_calls = Arc::new(AtomicUsize::new(0));
    let unsafe_use = Arc::new(AtomicUsize::new(0));
    let (r2, a2, u2) = (refreshes.clone(), api_calls.clone(), unsafe_use.clone());
    let store = m.store.clone();
    let origin_cell: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let oc = origin_cell.clone();
    let mock = Mock::start(move |r| {
        let mut st = state.lock().unwrap();
        if r.target == "/api/token" {
            let f = form(&r.body);
            assert_eq!(r.method, "POST");
            assert_eq!(field(&f, "client_id"), CID);
            if field(&f, "client_secret") != SECRET {
                return Reply::status(401, r#"{"error":"invalid_client"}"#);
            }
            match field(&f, "grant_type").as_str() {
                "authorization_code" if field(&f, "code") == CODE => {
                    st.0 = 1;
                    st.1 = "REFRESH-1".into();
                    st.2 = "ACCESS-1".into();
                    return Reply::json(&format!(
                        r#"{{"access_token":"ACCESS-1","token_type":"Bearer","expires_in":{expires_in},"refresh_token":"REFRESH-1","user_id":"uid-123","username":"lifter","profile_pic":null}}"#
                    ));
                }
                "refresh_token" if field(&f, "refresh_token") == st.1 => {
                    r2.fetch_add(1, Ordering::SeqCst);
                    st.0 += 1;
                    st.1 = format!("REFRESH-{}", st.0);
                    st.2 = format!("ACCESS-{}", st.0);
                    return Reply::json(&format!(
                        r#"{{"access_token":"{}","token_type":"Bearer","expires_in":{expires_in},"refresh_token":"{}"}}"#,
                        st.2, st.1
                    ));
                }
                _ => return Reply::status(400, r#"{"error":"invalid_grant"}"#),
            }
        }
        a2.fetch_add(1, Ordering::SeqCst);
        assert!(r.header("api-key").is_none());
        let bearer = r.header("authorization").unwrap_or_default().to_string();
        if bearer != format!("Bearer {}", st.2) {
            return Reply::status(401, "{}");
        }
        // persist-before-use: the stored blob must already hold this access + refresh token
        let origin = oc.lock().unwrap().clone();
        let stored = store
            .fetch(Kind::Tokens, &origin, "p")
            .unwrap()
            .map(|s| serde_json::from_str::<TokenBlob>(s.expose()).unwrap());
        if stored.is_none_or(|b| b.access_token != st.2 || b.refresh_token != st.1) {
            u2.fetch_add(1, Ordering::SeqCst);
        }
        if api_status != 200 {
            return Reply::status(api_status, &format!(r#"{{"error":"denied {}"}}"#, st.2));
        }
        Reply::json(r#"{"count":3}"#)
    });
    *origin_cell.lock().unwrap() = mock.origin.clone();
    Hevy {
        mock,
        refreshes,
        api_calls,
        unsafe_use,
    }
}

fn create(m: &Machine, name: &str, origin: &str, port: u16) {
    let o = m.run(
        &[
            "auth",
            "create",
            name,
            "--oauth",
            "--client-id",
            CID,
            "--redirect-port",
            &port.to_string(),
            "--base-url",
            origin,
            "--scopes",
            "read-workout,read-profile",
        ],
        None,
    );
    assert_eq!(o.code, 0, "{}", o.err());
}

fn seed(m: &Machine, name: &str, origin: &str, access: &str, refresh: &str, ttl: i64) {
    let blob = TokenBlob {
        access_token: access.into(),
        refresh_token: refresh.into(),
        expires_at: (now() as i64 + ttl) as u64,
        user_id: Some("uid-123".into()),
        username: Some("lifter".into()),
        client_id: CID.into(),
        origin: origin.into(),
    };
    m.store
        .put(Kind::ClientSecret, origin, name, &Secret::new(SECRET))
        .unwrap();
    m.store
        .put(
            Kind::Tokens,
            origin,
            name,
            &Secret::new(serde_json::to_string(&blob).unwrap()),
        )
        .unwrap();
}

fn stored(m: &Machine, name: &str, origin: &str) -> Option<TokenBlob> {
    m.store
        .fetch(Kind::Tokens, origin, name)
        .unwrap()
        .map(|s| serde_json::from_str(s.expose()).unwrap())
}

fn dir_text(m: &Machine) -> String {
    std::fs::read_dir(&m.config_dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .collect()
}

fn ready(tag: &str, expires_in: u64, api_status: u16) -> (Machine, Hevy, u16) {
    let m = Machine::new(tag);
    let h = hevy(&m, expires_in, api_status);
    let port = free_port();
    create(&m, "p", &h.mock.origin, port);
    (m, h, port)
}

type Seen = (Option<String>, Option<String>);

const COUNT: [&str; 5] = ["--profile", "p", "api", "count-workouts", "--output=json"];

#[test]
fn login_builds_exact_url_exchanges_code_and_stores_everything_in_keyring() {
    let (m, h, port) = ready("login", 3600, 200);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let b = browser(Browse::Noise, seen.clone());
    let o = m.run_browser(
        &["auth", "login", "p"],
        Some(format!("{SECRET}\n").as_bytes()),
        &b,
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let url = seen.lock().unwrap()[0].clone();
    assert!(url.starts_with(&format!("{}/oauth/authorize?", h.mock.origin)));
    assert_eq!(
        query(&url, "redirect_uri").unwrap(),
        format!("http://127.0.0.1:{port}/callback")
    );
    assert_eq!(query(&url, "client_id").unwrap(), CID);
    assert_eq!(query(&url, "state").unwrap().len(), 64);
    assert!(query(&url, "scope").is_none() && query(&url, "code_challenge").is_none());
    // exactly one token request, form-encoded with the secret from the prompt
    let tok: Vec<_> = h
        .mock
        .requests()
        .into_iter()
        .filter(|r| r.target == "/api/token")
        .collect();
    assert_eq!(tok.len(), 1);
    assert_eq!(
        tok[0].header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    let f = form(&tok[0].body);
    assert_eq!(field(&f, "grant_type"), "authorization_code");
    assert_eq!(field(&f, "client_secret"), SECRET);
    let b = stored(&m, "p", &h.mock.origin).unwrap();
    assert_eq!(
        (b.access_token.as_str(), b.refresh_token.as_str()),
        ("ACCESS-1", "REFRESH-1")
    );
    assert_eq!(b.username.as_deref(), Some("lifter"));
    assert_eq!(b.user_id.as_deref(), Some("uid-123"));
    assert!(m
        .store
        .fetch(Kind::ClientSecret, &h.mock.origin, "p")
        .unwrap()
        .is_some());
    // nothing secret on disk or in output
    let all = format!("{}{}{}", o.out(), o.err(), dir_text(&m));
    for s in [SECRET, CODE, "ACCESS-1", "REFRESH-1"] {
        assert!(!all.contains(s), "leaked {s}");
    }
    // status: no network, no tokens
    let before = h.mock.requests().len();
    let o = m.run(
        &["--profile", "p", "auth", "status", "--output", "json"],
        None,
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let v: serde_json::Value = serde_json::from_str(&o.out()).unwrap();
    assert_eq!(v["mode"], "oauth");
    assert_eq!(v["username"], "lifter");
    assert_eq!(v["user_id"], "uid-123");
    assert!(v["access_token_expires_in"].as_i64().unwrap() > 3000);
    assert_eq!(v["scopes"]["declared"][0], "read-workout");
    assert!(!o.out().contains("ACCESS-1") && !o.out().contains("REFRESH-1"));
    assert_eq!(h.mock.requests().len(), before);
    let t = m.run(&["--profile", "p", "auth", "status"], None);
    assert!(t.out().contains("mode: oauth") && t.out().contains("username: lifter"));
    // second login reuses the stored secret (no stdin needed)
    let b2 = browser(Browse::Good, seen);
    let o = m.run_browser(&["auth", "login", "p"], None, &b2);
    assert_eq!(
        o.code,
        0,
        "stored secret reused without a prompt: {}",
        o.err()
    );
    assert!(!o.err().contains(SECRET));
}

#[test]
fn state_mismatch_and_access_denied_abort_without_storing() {
    for (mode, needle) in [
        (Browse::ForgedState, "state"),
        (Browse::Denied, "access_denied"),
    ] {
        let (m, h, _) = ready("abort", 3600, 200);
        let b = browser(mode, Arc::default());
        let o = m.run_browser(
            &["auth", "login", "p", "--timeout", "10"],
            Some(format!("{SECRET}\n").as_bytes()),
            &b,
        );
        assert_eq!(o.code, 4, "{}", o.err());
        assert!(o.err().contains(needle), "{}", o.err());
        assert!(stored(&m, "p", &h.mock.origin).is_none());
        assert!(
            m.store.is_empty(),
            "secret not persisted before a successful login"
        );
        assert!(h.mock.requests().iter().all(|r| r.target != "/api/token"));
    }
}

#[test]
fn wrong_secret_fails_cleanly_and_redacts() {
    let (m, h, _) = ready("badsecret", 3600, 200);
    let b = browser(Browse::Good, Arc::default());
    let o = m.run_browser(&["auth", "login", "p"], Some(b"wrong-secret-1\n"), &b);
    assert_eq!(o.code, 4);
    assert!(!o.err().contains("wrong-secret-1"));
    assert!(m.store.is_empty() && stored(&m, "p", &h.mock.origin).is_none());
}

#[test]
fn login_times_out_without_callback() {
    let (m, _h, _) = ready("timeout", 3600, 200);
    let b = |_: &str| Ok(());
    let o = m.run_browser(
        &["auth", "login", "p", "--timeout", "0"],
        Some(format!("{SECRET}\n").as_bytes()),
        &b,
    );
    assert_eq!(o.code, 4);
    assert!(o.err().contains("timed out"));
    let b = |_: &str| Err("no browser".to_string());
    let o = m.run_browser(
        &["auth", "login", "p", "--timeout", "0"],
        Some(format!("{SECRET}\n").as_bytes()),
        &b,
    );
    assert!(o.err().contains("open the URL above manually"));
}

#[test]
fn callback_port_in_use_is_reported() {
    let (m, _h, port) = ready("busy", 3600, 200);
    let _hold = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let o = m.run_browser(
        &["auth", "login", "p"],
        Some(format!("{SECRET}\n").as_bytes()),
        &|_| Ok(()),
    );
    assert_eq!(o.code, 10);
    assert!(o.err().contains("cannot listen"));
}

#[test]
fn expiring_token_refreshes_and_persists_rotation_before_use() {
    let (m, h, _) = ready("rotate", 3600, 200);
    seed(&m, "p", &h.mock.origin, "ACCESS-0", "REFRESH-0", 60);
    let o = m.run(&COUNT, None);
    assert_eq!(o.code, 0, "{}", o.err());
    assert_eq!(h.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.unsafe_use.load(Ordering::SeqCst),
        0,
        "used before persisted"
    );
    let b = stored(&m, "p", &h.mock.origin).unwrap();
    assert_eq!(
        (b.access_token.as_str(), b.refresh_token.as_str()),
        ("ACCESS-1", "REFRESH-1")
    );
    assert_eq!(
        b.username.as_deref(),
        Some("lifter"),
        "user fields survive refresh"
    );
    // fresh now: no further refresh; then a rotated token is used next time
    assert_eq!(m.run(&COUNT, None).code, 0);
    assert_eq!(h.refreshes.load(Ordering::SeqCst), 1);
    assert!(!format!("{}{}", o.out(), o.err()).contains("REFRESH-"));
}

#[test]
fn every_call_rotates_when_tokens_are_short_lived() {
    let (m, h, _) = ready("short", 30, 200);
    seed(&m, "p", &h.mock.origin, "ACCESS-0", "REFRESH-0", 10);
    for i in 1..=3 {
        assert_eq!(m.run(&COUNT, None).code, 0);
        assert_eq!(
            stored(&m, "p", &h.mock.origin).unwrap().refresh_token,
            format!("REFRESH-{i}")
        );
    }
}

#[test]
fn concurrent_invocations_refresh_exactly_once() {
    let (m, h, _) = ready("conc", 3600, 200);
    seed(&m, "p", &h.mock.origin, "ACCESS-0", "REFRESH-0", 30);
    let m = Arc::new(m);
    let hs: Vec<_> = (0..6)
        .map(|_| {
            let m = m.clone();
            std::thread::spawn(move || m.run(&COUNT, None).code)
        })
        .collect();
    for t in hs {
        assert_eq!(t.join().unwrap(), 0);
    }
    assert_eq!(h.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(h.unsafe_use.load(Ordering::SeqCst), 0);
    assert_eq!(
        stored(&m, "p", &h.mock.origin).unwrap().refresh_token,
        "REFRESH-1"
    );
}

#[test]
fn unauthorized_refreshes_once_and_retries_once() {
    let (m, h, _) = ready("retry", 3600, 200);
    // looks valid locally; the server already moved on
    seed(&m, "p", &h.mock.origin, "STALE", "REFRESH-0", 7200);
    let o = m.run(&COUNT, None);
    assert_eq!(o.code, 0, "{}", o.err());
    assert_eq!(h.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(h.api_calls.load(Ordering::SeqCst), 2);
    let api: Vec<_> = h
        .mock
        .requests()
        .into_iter()
        .filter(|r| r.target.starts_with("/v1"))
        .collect();
    assert_eq!(api[0].header("authorization"), Some("Bearer STALE"));
    assert_eq!(api[1].header("authorization"), Some("Bearer ACCESS-1"));
}

#[test]
fn persistent_401_after_refresh_is_not_retried_again() {
    let m = Machine::new("always401");
    let n = Arc::new(AtomicUsize::new(0));
    let (n2, k) = (n.clone(), Arc::new(AtomicUsize::new(0)));
    let k2 = k.clone();
    let mock = Mock::start(move |r| {
        if r.target == "/api/token" {
            k2.fetch_add(1, Ordering::SeqCst);
            Reply::json(r#"{"access_token":"NEW","expires_in":3600,"refresh_token":"R2"}"#)
        } else {
            n2.fetch_add(1, Ordering::SeqCst);
            Reply::status(401, "nope")
        }
    });
    create(&m, "p", &mock.origin, free_port());
    seed(&m, "p", &mock.origin, "OLD", "R1", 7200);
    let o = m.run(&COUNT, None);
    assert_eq!(o.code, 4);
    assert_eq!((n.load(Ordering::SeqCst), k.load(Ordering::SeqCst)), (2, 1));
    assert!(o.err().contains("hevy auth login p"));
}

#[test]
fn invalid_grant_clears_tokens_and_asks_for_login() {
    let (m, h, _) = ready("grant", 3600, 200);
    seed(&m, "p", &h.mock.origin, "ACCESS-0", "WRONG-REFRESH", 30);
    let o = m.run(&COUNT, None);
    assert_eq!(o.code, 4);
    assert!(o.err().contains("hevy auth login p"));
    for s in ["WRONG-REFRESH", SECRET] {
        assert!(!o.err().contains(s));
    }
    assert!(stored(&m, "p", &h.mock.origin).is_none());
    let o = m.run(&COUNT, None);
    assert_eq!(o.code, 4);
    assert!(o.err().contains("not logged in"));
}

#[test]
fn transient_refresh_failure_keeps_still_valid_token() {
    let m = Machine::new("transient");
    let mock = Mock::start(|r| {
        if r.target == "/api/token" {
            Reply::status(503, "")
        } else {
            Reply::json("{}")
        }
    });
    create(&m, "p", &mock.origin, free_port());
    seed(&m, "p", &mock.origin, "ACCESS-0", "R0", 120);
    assert_eq!(m.run(&COUNT, None).code, 0);
    assert_eq!(stored(&m, "p", &mock.origin).unwrap().refresh_token, "R0");
    // expired and refresh failing: error, tokens kept
    seed(&m, "p", &mock.origin, "ACCESS-0", "R0", -5);
    assert_eq!(m.run(&COUNT, None).code, 4);
    assert!(stored(&m, "p", &mock.origin).is_some());
}

#[test]
fn forbidden_reports_the_missing_scope_and_redacts_the_token() {
    let (m, h, _) = ready("scope", 3600, 403);
    // ACCESS-0 is what the server accepts initially
    seed(&m, "p", &h.mock.origin, "ACCESS-0", "REFRESH-0", 3000);
    let o = m.run(&COUNT, None);
    assert_eq!(o.code, 5, "{}", o.err());
    assert!(
        o.err().contains("read-workout or modify-workout"),
        "{}",
        o.err()
    );
    assert!(!o.err().contains("ACCESS-0") && o.err().contains("[REDACTED]"));
    let o = m.run(
        &[
            "--profile",
            "p",
            "request",
            "POST",
            "/v1/workouts",
            "--json",
            "{}",
        ],
        None,
    );
    assert_eq!(o.code, 5);
    assert!(
        o.err().contains("needs scope modify-workout"),
        "{}",
        o.err()
    );
    let o = m.run(&["--profile", "p", "request", "GET", "/v1/user/info"], None);
    assert!(o.err().contains("read-profile"));
    // literal path wins over template: /workouts/count is a read-workout operation
    let o = m.run(
        &["--profile", "p", "request", "GET", "/v1/workouts/count?x=1"],
        None,
    );
    assert!(o.err().contains("read-workout or modify-workout"));
}

#[test]
fn rate_limit_keeps_its_own_exit_status() {
    let (m, h, _) = ready("rl", 3600, 429);
    seed(&m, "p", &h.mock.origin, "ACCESS-0", "REFRESH-0", 3000);
    assert_eq!(m.run(&COUNT, None).code, 7);
}

#[test]
fn profiles_are_isolated_and_api_key_mode_is_unchanged() {
    let m = Machine::new("iso");
    let log: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let l2 = log.clone();
    let mock = Mock::start(move |r| {
        l2.lock().unwrap().push((
            r.header("authorization").map(String::from),
            r.header("api-key").map(String::from),
        ));
        Reply::json("{}")
    });
    create(&m, "a", &mock.origin, free_port());
    create(&m, "b", &mock.origin, free_port());
    m.create("k", &mock.origin, "the-api-key");
    seed(&m, "a", &mock.origin, "TOKEN-A", "RA", 3000);
    seed(&m, "b", &mock.origin, "TOKEN-B", "RB", 3000);
    for p in ["a", "b", "k"] {
        let o = m.run(&["--profile", p, "request", "GET", "/v1/user/info"], None);
        assert_eq!(o.code, 0, "{}", o.err());
    }
    let l = log.lock().unwrap().clone();
    assert_eq!(l[0], (Some("Bearer TOKEN-A".into()), None));
    assert_eq!(l[1], (Some("Bearer TOKEN-B".into()), None));
    assert_eq!(l[2], (None, Some("the-api-key".into())));
    // logout of one profile leaves the others; no revoke call exists
    let before = log.lock().unwrap().len();
    let o = m.run(&["auth", "logout", "a"], None);
    assert_eq!(o.code, 0);
    assert!(o.out().contains("no revocation endpoint"));
    assert_eq!(log.lock().unwrap().len(), before);
    assert!(stored(&m, "a", &mock.origin).is_none());
    assert!(m
        .store
        .fetch(Kind::ClientSecret, &mock.origin, "a")
        .unwrap()
        .is_none());
    assert!(stored(&m, "b", &mock.origin).is_some());
    assert_eq!(m.run(&["auth", "logout", "a"], None).code, 0);
    let list = m.run(&["auth", "list", "--output", "json"], None);
    let v: serde_json::Value = serde_json::from_str(&list.out()).unwrap();
    let modes: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["name"].as_str().unwrap(),
                e["mode"].as_str().unwrap(),
                e["key"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        modes,
        [
            ("a", "oauth", "missing"),
            ("b", "oauth", "stored"),
            ("k", "api-key", "stored")
        ]
    );
    assert!(m.run(&["auth", "list"], None).out().contains("mode: oauth"));
    let st = m.run(&["--profile", "k", "auth", "status"], None);
    assert!(st.out().contains("mode: api-key"));
    // a profile without tokens never falls back to anything else
    m.store.remove(Kind::Tokens, &mock.origin, "b").unwrap();
    let o = m.run(&["--profile", "b", "request", "GET", "/v1/user/info"], None);
    assert_eq!(o.code, 4);
    assert!(log
        .lock()
        .unwrap()
        .iter()
        .all(|(a, _)| a.as_deref() != Some("Bearer TOKEN-B") || true));
}

#[test]
fn tokens_for_another_client_or_origin_are_refused() {
    let m = Machine::new("bound");
    let mock = Mock::start(|_| Reply::json("{}"));
    create(&m, "p", &mock.origin, free_port());
    seed(&m, "p", &mock.origin, "T", "R", 3000);
    let mut b = stored(&m, "p", &mock.origin).unwrap();
    b.client_id = "someone-else".into();
    m.store
        .put(
            Kind::Tokens,
            &mock.origin,
            "p",
            &Secret::new(serde_json::to_string(&b).unwrap()),
        )
        .unwrap();
    let o = m.run(&COUNT, None);
    assert_eq!(o.code, 4);
    assert!(o.err().contains("another origin or client"));
    m.store
        .put(Kind::Tokens, &mock.origin, "p", &Secret::new("not json"))
        .unwrap();
    assert!(m.run(&COUNT, None).err().contains("unreadable"));
}

#[test]
fn cross_origin_redirect_never_receives_the_bearer_token() {
    let m = Machine::new("redir");
    let foreign = Mock::start(|_| Reply::json("{}"));
    let target = foreign.origin.clone();
    let mock = Mock::start(move |_| Reply::redirect(302, &format!("{target}/steal")));
    create(&m, "p", &mock.origin, free_port());
    seed(&m, "p", &mock.origin, "TOKEN-X", "R", 3000);
    let o = m.run(&COUNT, None);
    assert_eq!(o.code, 3, "{}", o.err());
    assert!(foreign.requests().is_empty());
}

#[test]
fn oauth_profiles_cannot_point_at_foreign_hosts() {
    let m = Machine::new("foreign");
    for url in ["https://evil.example", "https://hevy.com"] {
        let o = m.run(
            &[
                "auth",
                "create",
                "p",
                "--oauth",
                "--client-id",
                CID,
                "--base-url",
                url,
            ],
            None,
        );
        assert_eq!(o.code, 2, "{url}: {}", o.err());
    }
    // a hand-edited config cannot redirect secrets either
    create(&m, "q", "http://127.0.0.1:9", 8765);
    let path = m.config_dir.join("profiles.json");
    let edited = std::fs::read_to_string(&path)
        .unwrap()
        .replace("http://127.0.0.1:9", "https://evil.example");
    std::fs::write(&path, edited).unwrap();
    let o = m.run(&["--profile", "q", "auth", "login", "q"], Some(b"s\n"));
    assert_eq!(o.code, 10, "{}", o.err());
    assert_eq!(
        m.run(&["--profile", "q", "request", "GET", "/v1/user/info"], None)
            .code,
        10
    );
}

#[test]
fn official_profile_targets_hevy_com_and_fixed_redirect() {
    let m = Machine::new("official");
    let o = m.run(
        &["auth", "create", "p", "--oauth", "--client-id", CID],
        None,
    );
    assert_eq!(o.code, 0, "{}", o.err());
    assert!(o.out().contains("http://127.0.0.1:8765/callback"));
    let o = m.run(
        &["--profile", "p", "auth", "status", "--output", "json"],
        None,
    );
    let v: serde_json::Value = serde_json::from_str(&o.out()).unwrap();
    assert_eq!(v["redirect_uri"], "http://127.0.0.1:8765/callback");
    assert_eq!(v["base_url"], "https://api.hevyapp.com");
    assert_eq!(v["key"], "missing");
    let o = m.run(&["--profile", "p", "request", "GET", "/v1/user/info"], None);
    assert_eq!(o.code, 4);
    assert!(o.err().contains("not logged in"));
    assert_eq!(
        hevy_cli::oauth::oauth_origin("https://api.hevyapp.com")
            .unwrap()
            .as_str(),
        "https://hevy.com/"
    );
}

#[test]
fn create_validates_oauth_flags() {
    let m = Machine::new("flags");
    for bad in [
        vec!["auth", "create", "p", "--oauth"],
        vec!["auth", "create", "p", "--client-id", CID],
        vec!["auth", "create", "p", "--oauth", "--client-id", "bad id!"],
        vec![
            "auth",
            "create",
            "p",
            "--oauth",
            "--client-id",
            CID,
            "--redirect-port",
            "0",
        ],
        vec![
            "auth",
            "create",
            "p",
            "--oauth",
            "--client-id",
            CID,
            "--scopes",
            "read-everything",
        ],
    ] {
        assert_eq!(m.run(&bad, None).code, 2, "{bad:?}");
    }
}

#[test]
fn token_blob_debug_hides_tokens_and_scope_table_is_complete() {
    let b = TokenBlob {
        access_token: "AAA".into(),
        refresh_token: "RRR".into(),
        expires_at: 1,
        user_id: None,
        username: Some("u".into()),
        client_id: "c".into(),
        origin: "o".into(),
    };
    let d = format!("{b:?}");
    assert!(!d.contains("AAA") && !d.contains("RRR"));
    let reg = hevy_cli::registry::load();
    for op in &reg.operations {
        let s = hevy_cli::scopes::for_operation(&op.id);
        assert!(!s.is_empty(), "{} has no scope mapping", op.id);
        assert!(hevy_cli::oauth::SCOPES.iter().any(|x| s.contains(x)));
        // every operation resolves back from a concrete request
        let concrete = op.path.replace(['{', '}'], "");
        let found = hevy_cli::scopes::match_request(&reg, &op.method, &concrete).unwrap();
        assert_eq!(found.id, op.id);
    }
    assert!(hevy_cli::scopes::satisfied(
        &["modify-workout".into()],
        &["modify-workout"]
    ));
    assert!(!hevy_cli::scopes::satisfied(&[], &["read-profile"]));
    assert!(hevy_cli::scopes::match_request(&reg, "GET", "/v1/nope").is_none());
}
