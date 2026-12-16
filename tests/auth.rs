mod common;

use common::{Machine, Mock, Reply};
use hevy_cli::credstore::{CredentialStore, Kind, MemStore, Secret};

const KEY: &str = "hevy-key-0123456789";

fn ok() -> Mock {
    Mock::start(|_| Reply::json(r#"{"ok":true}"#))
}

fn dir_text(m: &Machine) -> String {
    let mut s = String::new();
    if let Ok(rd) = std::fs::read_dir(&m.config_dir) {
        for e in rd.flatten() {
            s.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
        }
    }
    s
}

#[test]
fn lifecycle_never_prints_or_persists_key() {
    let srv = ok();
    let m = Machine::new("life");
    let o = m.run(&["auth", "create", "main", "--base-url", &srv.origin], None);
    assert_eq!(o.code, 0, "{}", o.err());
    assert!(m.store.is_empty(), "create stores no key");
    let o = m.run(
        &["auth", "login", "main"],
        Some(format!("{KEY}\n").as_bytes()),
    );
    assert_eq!(o.code, 0, "{}", o.err());
    assert_eq!(m.store.len(), 1);
    let o = m.run(&["auth", "list"], None);
    assert!(o.out().contains("main") && o.out().contains("key: stored"));
    let o = m.run(
        &["--profile", "main", "auth", "status", "--output", "json"],
        None,
    );
    assert_eq!(o.code, 0, "{}", o.err());
    let v: serde_json::Value = serde_json::from_str(&o.out()).unwrap();
    assert_eq!(v["key"], "stored");
    let o = m.run(&["auth", "logout", "main"], None);
    assert_eq!(o.code, 0);
    assert!(m.store.is_empty());
    assert!(m
        .run(&["auth", "list"], None)
        .out()
        .contains("key: missing"));
    assert!(m
        .run(&["auth", "logout", "main"], None)
        .out()
        .contains("no stored key"));
    // nothing anywhere contains the key
    assert!(!dir_text(&m).contains(KEY));
    let o = m.run(&["auth", "list", "--output", "json"], None);
    assert!(!o.out().contains(KEY) && !o.err().contains(KEY));
}

#[test]
fn create_defaults_to_official_origin_and_rejects_unsafe_input() {
    let m = Machine::new("create");
    assert_eq!(m.run(&["auth", "create", "p"], None).code, 0);
    assert!(dir_text(&m).contains("https://api.hevyapp.com"));
    assert_eq!(m.run(&["auth", "create", "p"], None).code, 2, "duplicate");
    for bad in ["", "a b", "a/b", "../x"] {
        assert_eq!(m.run(&["auth", "create", bad], None).code, 2, "{bad:?}");
    }
    for url in ["http://api.hevyapp.com", "https://x/v1", "nonsense"] {
        let o = m.run(&["auth", "create", "q", "--base-url", url], None);
        assert_eq!(o.code, 2, "{url}");
    }
    assert_eq!(m.run(&["auth", "login", "ghost"], Some(b"k\n")).code, 2);
    assert_eq!(m.run(&["auth", "logout", "ghost"], None).code, 2);
    assert_eq!(m.run(&["auth", "use", "ghost"], None).code, 2);
}

#[test]
fn key_input_is_never_argv_or_env_and_is_validated() {
    let m = Machine::new("input");
    m.run(&["auth", "create", "p"], None);
    // no flag carrying the key exists
    assert_eq!(m.run(&["auth", "login", "p", "--key", KEY], None).code, 2);
    assert_eq!(
        m.run(&["auth", "login", "p", "--api-key", KEY], None).code,
        2
    );
    // env is not a key source for login
    let o = m.run_env(&["auth", "login", "p"], Some(b""), &[("HEVY_API_KEY", KEY)]);
    assert_eq!(o.code, 2);
    assert!(m.store.is_empty());
    for bad in ["\n", "   \n", "a\u{1}b\n"] {
        assert_eq!(m.run(&["auth", "login", "p"], Some(bad.as_bytes())).code, 2);
    }
    // only the first line is consumed and whitespace trimmed
    assert_eq!(
        m.run(&["auth", "login", "p"], Some(b"  k1  \nrest")).code,
        0
    );
}

#[test]
fn profile_precedence_flag_then_env_then_explicit_default_and_unknown_fails() {
    let (a, b, c) = (ok(), ok(), ok());
    let m = Machine::new("prec");
    m.create("a", &a.origin, "key-a");
    m.create("b", &b.origin, "key-b");
    m.create("c", &c.origin, "key-c");
    let hit = |o: &Mock| o.requests().len();
    // nothing selected -> usage error, no request anywhere
    let o = m.run(&["request", "GET", "/v1/workouts/count"], None);
    assert_eq!(o.code, 2);
    assert!(o.err().contains("no profile selected"));
    assert_eq!((hit(&a), hit(&b), hit(&c)), (0, 0, 0));
    // explicit default
    assert_eq!(m.run(&["auth", "use", "c"], None).code, 0);
    assert!(m.run(&["auth", "list"], None).out().contains("c (default)"));
    m.run(&["request", "GET", "/v1/workouts/count"], None);
    assert_eq!((hit(&a), hit(&b), hit(&c)), (0, 0, 1));
    // env beats default
    m.run_env(
        &["request", "GET", "/v1/workouts/count"],
        None,
        &[("HEVY_PROFILE", "b")],
    );
    assert_eq!((hit(&a), hit(&b), hit(&c)), (0, 1, 1));
    // flag beats env
    m.run_env(
        &["--profile", "a", "request", "GET", "/v1/workouts/count"],
        None,
        &[("HEVY_PROFILE", "b")],
    );
    assert_eq!((hit(&a), hit(&b), hit(&c)), (1, 1, 1));
    // each server saw only its own key
    for (srv, key) in [(&a, "key-a"), (&b, "key-b"), (&c, "key-c")] {
        assert!(srv
            .requests()
            .iter()
            .all(|r| r.header("api-key") == Some(key)));
    }
    // unknown profile fails, even via env or default, with no fallback
    let o = m.run(
        &["--profile", "nope", "request", "GET", "/v1/workouts/count"],
        None,
    );
    assert_eq!(o.code, 2);
    assert!(o.err().contains("unknown profile"));
    let o = m.run_env(
        &["request", "GET", "/v1/workouts/count"],
        None,
        &[("HEVY_PROFILE", "nope")],
    );
    assert_eq!(o.code, 2);
    assert_eq!((hit(&a), hit(&b), hit(&c)), (1, 1, 1));
}

#[test]
fn profile_isolation_same_name_other_config_or_origin_never_gets_the_key() {
    let (s1, s2) = (ok(), ok());
    let m = Machine::new("iso");
    m.create("main", &s1.origin, KEY);
    // same profile name, other config dir, same credential store, different origin
    let other = m.sibling("iso2");
    assert_eq!(
        other
            .run(&["auth", "create", "main", "--base-url", &s2.origin], None)
            .code,
        0
    );
    let o = other.run(
        &["--profile", "main", "request", "GET", "/v1/workouts/count"],
        None,
    );
    assert_eq!(o.code, 10, "{}", o.err());
    assert!(s2.requests().is_empty());
    // hand-edited origin metadata does not release the stored key
    let path = m.config_dir.join("profiles.json");
    let edited = std::fs::read_to_string(&path)
        .unwrap()
        .replace(&s1.origin, &s2.origin);
    std::fs::write(&path, edited).unwrap();
    let o = m.run(
        &["--profile", "main", "request", "GET", "/v1/workouts/count"],
        None,
    );
    assert_eq!(o.code, 10);
    assert!(s2.requests().is_empty());
    assert!(!o.err().contains(KEY));
}

#[test]
fn env_api_key_is_ignored_and_missing_key_sends_nothing() {
    let srv = ok();
    let m = Machine::new("env");
    m.run(&["auth", "create", "p", "--base-url", &srv.origin], None);
    let o = m.run_env(
        &["--profile", "p", "request", "GET", "/v1/workouts/count"],
        None,
        &[("HEVY_API_KEY", "from-env"), ("HEVY_TOKEN", "from-env")],
    );
    assert_eq!(o.code, 10);
    assert!(o.err().contains("no stored key"));
    assert!(srv.requests().is_empty());
}

#[test]
fn server_echoed_key_is_redacted_from_errors() {
    let srv = Mock::start(|r| {
        let k = r.header("api-key").unwrap_or("").to_string();
        Reply::status(401, &format!(r#"{{"error":"bad key {k}"}}"#))
    });
    let m = Machine::new("redact");
    m.create("p", &srv.origin, KEY);
    for fmt in ["text", "json"] {
        let o = m.run(
            &[
                "--profile",
                "p",
                "request",
                "GET",
                "/v1/user/info",
                "--output",
                fmt,
            ],
            None,
        );
        assert_eq!(o.code, 4);
        assert!(!o.err().contains(KEY) && !o.out().contains(KEY), "{fmt}");
        assert!(o.err().contains("[REDACTED]"), "{fmt}");
    }
    assert_eq!(format!("{:?}", Secret::new(KEY)), "Secret([REDACTED])");
    assert_eq!(Secret::new("").redact("abc"), "abc");
}

struct Broken;
impl CredentialStore for Broken {
    fn put(&self, _: Kind, _: &str, _: &str, _: &Secret) -> Result<(), String> {
        Err("OS credential store unavailable".into())
    }
    fn fetch(&self, _: Kind, _: &str, _: &str) -> Result<Option<Secret>, String> {
        Err("OS credential store unavailable".into())
    }
    fn remove(&self, _: Kind, _: &str, _: &str) -> Result<bool, String> {
        Err("OS credential store unavailable".into())
    }
}

#[test]
fn unavailable_credential_store_fails_closed_with_no_plaintext_fallback() {
    let srv = ok();
    let m = Machine::new("broken");
    m.run(&["auth", "create", "p", "--base-url", &srv.origin], None);
    let o = m.run_with_store(&Broken, &["auth", "login", "p"], Some(b"k\n"), &[]);
    assert_eq!(o.code, 10);
    assert!(!dir_text(&m).contains("\"k\""));
    let o = m.run_with_store(
        &Broken,
        &["--profile", "p", "request", "GET", "/v1/user/info"],
        None,
        &[],
    );
    assert_eq!(o.code, 10);
    assert!(srv.requests().is_empty());
    assert!(m
        .run_with_store(&Broken, &["auth", "list"], None, &[])
        .out()
        .contains("key: unavailable"));
    assert_eq!(
        m.run_with_store(&Broken, &["auth", "logout", "p"], None, &[])
            .code,
        10
    );
}

#[test]
fn corrupt_or_unknown_config_fields_fail_loudly() {
    let m = Machine::new("corrupt");
    std::fs::create_dir_all(&m.config_dir).unwrap();
    let path = m.config_dir.join("profiles.json");
    for bad in [
        "{not json",
        r#"{"profiles":{},"extra":1}"#,
        r#"{"profiles":{"a":{"base_url":"https://x","auth":"oauth"}}}"#,
    ] {
        std::fs::write(&path, bad).unwrap();
        let o = m.run(&["auth", "list"], None);
        assert_eq!(o.code, 10, "{bad}");
        assert!(o.err().contains("corrupt profile file"));
    }
}

#[test]
fn config_dir_resolution_prefers_explicit_then_xdg_then_home() {
    use hevy_cli::profile::config_path;
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |k: &str| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        }
    };
    let p = config_path(env(&[
        ("HEVY_CONFIG_DIR", "/c"),
        ("XDG_CONFIG_HOME", "/x"),
        ("HOME", "/h"),
    ]))
    .unwrap();
    assert_eq!(p, std::path::PathBuf::from("/c/profiles.json"));
    let p = config_path(env(&[("XDG_CONFIG_HOME", "/x"), ("HOME", "/h")])).unwrap();
    assert_eq!(p, std::path::PathBuf::from("/x/hevy-cli/profiles.json"));
    let p = config_path(env(&[("HOME", "/h")])).unwrap();
    assert_eq!(
        p,
        std::path::PathBuf::from("/h/.config/hevy-cli/profiles.json")
    );
    assert!(config_path(env(&[])).is_err());
}

#[test]
fn memstore_bindings_are_per_origin_and_profile() {
    let s = MemStore::default();
    s.set("https://a", "p", &Secret::new("1")).unwrap();
    assert!(s.get("https://b", "p").unwrap().is_none());
    assert!(s.get("https://a", "q").unwrap().is_none());
    assert_eq!(s.get("https://a", "p").unwrap().unwrap().expose(), "1");
    assert!(s.delete("https://a", "p").unwrap());
    assert!(!s.delete("https://a", "p").unwrap());
}
