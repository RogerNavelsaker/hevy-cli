//! Robot mode: namespaced env credentials (API key OR OAuth client) plus a file-backed state for
//! the rotating OAuth tokens. Never touches the OS keyring. Env values are read once and held as
//! `Secret`s.

use crate::cli::exit;
use crate::credstore::Secret;
use crate::oauth::{self, RefreshError, TokenBlob};
use crate::profile;
use crate::refresh::SKEW_SECS;
use crate::transport;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use url::Url;

const PREFIX: &str = "HEVY";
const LOCK_WAIT: Duration = Duration::from_secs(30);

/// Typed failure rendered as the JSON error envelope.
#[derive(Debug)]
pub struct RobotErr {
    pub kind: &'static str,
    pub code: u8,
    pub message: String,
    pub http_status: Option<u16>,
    pub hint: String,
}

impl RobotErr {
    pub fn new(
        kind: &'static str,
        code: u8,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        RobotErr {
            kind,
            code,
            message: message.into(),
            http_status: None,
            hint: hint.into(),
        }
    }
    pub fn config(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new("config", exit::CREDENTIALS, message, hint)
    }
    pub fn usage(message: impl Into<String>, hint: impl Into<String>) -> Self {
        Self::new("usage", exit::USAGE, message, hint)
    }
    pub fn retryable(&self) -> bool {
        matches!(self.kind, "rate_limit" | "server" | "transport")
    }
}

/// Collects every secret seen so the final output can be scrubbed of all of them.
#[derive(Default)]
pub struct Scrubber(std::sync::Mutex<Vec<String>>);

impl Scrubber {
    pub fn add(&self, s: &str) {
        if !s.is_empty() {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(s.to_string());
        }
    }
    pub fn apply(&self, text: &str) -> String {
        let mut out = text.to_string();
        for s in self.0.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            out = out.replace(s.as_str(), "[REDACTED]");
            // also the JSON-escaped spelling, for text that is already serialized
            let esc = serde_json::to_string(s).unwrap_or_default();
            let esc = esc.trim_matches('"');
            if esc != s {
                out = out.replace(esc, "[REDACTED]");
            }
        }
        out
    }
}

/// Uppercase; every char outside `[A-Z0-9]` becomes `_`.
pub fn normalize_profile(name: &str) -> String {
    name.chars()
        .map(|c| {
            let u = c.to_ascii_uppercase();
            if u.is_ascii_uppercase() || u.is_ascii_digit() {
                u
            } else {
                '_'
            }
        })
        .collect()
}

pub fn var_name(field: &str, suffix: &str) -> String {
    format!("{PREFIX}_{field}_{suffix}")
}

pub fn get(env: &HashMap<String, String>, field: &str, suffix: &str) -> Option<String> {
    env.get(&var_name(field, suffix))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Reject a profile whose normalized suffix equals that of a different known profile name.
pub fn check_collision<'a>(
    name: &str,
    known: impl IntoIterator<Item = &'a str>,
) -> Result<(), RobotErr> {
    let suffix = normalize_profile(name);
    match known
        .into_iter()
        .find(|o| *o != name && normalize_profile(o) == suffix)
    {
        Some(o) => Err(RobotErr::config(
            format!("profiles `{name}` and `{o}` both normalize to env suffix `{suffix}`"),
            "rename one profile so the normalized names differ",
        )),
        None => Ok(()),
    }
}

/// An authorization started by `auth login` and not yet completed.
#[derive(Clone, Serialize, Deserialize)]
pub struct Pending {
    pub state: String,
    pub redirect_uri: String,
    pub expires_at: u64,
    pub client_id: String,
    pub origin: String,
}

/// Contents of the 0600 state file: the only token store in robot mode.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct StateFile {
    #[serde(default)]
    pub tokens: Option<TokenBlob>,
    #[serde(default)]
    pub pending: Option<Pending>,
}

/// OAuth half of a profile's credentials.
pub struct OauthCreds {
    pub client_id: String,
    pub client_secret: Secret,
    /// Authorize/token origin derived from the API origin (fixed hevy.com, or loopback mock).
    pub oauth_origin: Url,
}

pub enum Method {
    ApiKey(Secret),
    Oauth(OauthCreds),
}

pub struct Creds {
    pub suffix: String,
    pub name: String,
    /// API origin, validated like normal mode (https, or loopback http; bare origin).
    pub origin: Url,
    pub method: Method,
}

/// Which credential set the environment carries for a profile.
#[derive(Debug, PartialEq, Eq)]
pub enum Mode {
    ApiKey,
    Oauth,
    None,
}

/// API-key OR OAuth, by which variables are present. Both sets present is a config error.
pub fn detect(env: &HashMap<String, String>, suffix: &str) -> Result<Mode, RobotErr> {
    let key = get(env, "API_KEY", suffix).is_some();
    let oauth =
        get(env, "CLIENT_ID", suffix).is_some() || get(env, "CLIENT_SECRET", suffix).is_some();
    match (key, oauth) {
        (true, true) => Err(RobotErr::config(
            format!(
                "both API-key and OAuth variables are set for this profile ({} and {}/{})",
                var_name("API_KEY", suffix),
                var_name("CLIENT_ID", suffix),
                var_name("CLIENT_SECRET", suffix)
            ),
            "set only one credential set per profile; there is no silent precedence",
        )),
        (true, false) => Ok(Mode::ApiKey),
        (false, true) => Ok(Mode::Oauth),
        (false, false) => Ok(Mode::None),
    }
}

/// Origin from `HEVY_BASE_URL_<P>` (default Hevy), same validation as normal mode.
pub fn origin(env: &HashMap<String, String>, suffix: &str) -> Result<(String, Url), RobotErr> {
    let s = get(env, "BASE_URL", suffix).unwrap_or_else(|| profile::DEFAULT_BASE_URL.to_string());
    let bad = |e: String| RobotErr::config(e, format!("fix {}", var_name("BASE_URL", suffix)));
    let norm = profile::normalize_origin(&s).map_err(bad)?;
    let url = transport::parse_origin(&norm)
        .map_err(|e| RobotErr::config(e.to_string(), "fix the base URL"))?;
    Ok((norm, url))
}

impl Creds {
    pub fn load(
        env: &HashMap<String, String>,
        name: &str,
        sc: &Scrubber,
    ) -> Result<Creds, RobotErr> {
        let suffix = normalize_profile(name);
        let key = get(env, "API_KEY", &suffix);
        let id = get(env, "CLIENT_ID", &suffix);
        let secret = get(env, "CLIENT_SECRET", &suffix);
        for s in [&key, &secret].into_iter().flatten() {
            sc.add(s);
        }
        let (norm, origin) = origin(env, &suffix)?;
        let method = match detect(env, &suffix)? {
            Mode::ApiKey => Method::ApiKey(Secret::new(key.unwrap_or_default())),
            Mode::Oauth => {
                let missing: Vec<String> = [("CLIENT_ID", &id), ("CLIENT_SECRET", &secret)]
                    .iter()
                    .filter(|(_, v)| v.is_none())
                    .map(|(f, _)| var_name(f, &suffix))
                    .collect();
                if !missing.is_empty() {
                    return Err(RobotErr::config(
                        format!("missing environment variable(s): {}", missing.join(", ")),
                        "an OAuth profile needs both client variables",
                    ));
                }
                let client_id = id.unwrap_or_default();
                oauth::validate_client_id(&client_id).map_err(|m| {
                    RobotErr::config(m, format!("fix {}", var_name("CLIENT_ID", &suffix)))
                })?;
                let oauth_origin = oauth::oauth_origin(&norm).map_err(|m| {
                    RobotErr::config(m, format!("fix {}", var_name("BASE_URL", &suffix)))
                })?;
                Method::Oauth(OauthCreds {
                    client_id,
                    client_secret: Secret::new(secret.unwrap_or_default()),
                    oauth_origin,
                })
            }
            Mode::None => {
                return Err(RobotErr::config(
                    format!(
                        "missing environment variable(s): {} (API key) or {} and {} (OAuth)",
                        var_name("API_KEY", &suffix),
                        var_name("CLIENT_ID", &suffix),
                        var_name("CLIENT_SECRET", &suffix)
                    ),
                    format!(
                        "export one credential set for profile `{name}` (names are normalized: uppercase, non-alphanumerics become `_`)"
                    ),
                ))
            }
        };
        Ok(Creds {
            origin,
            name: name.to_string(),
            method,
            suffix,
        })
    }

    pub fn bound(&self) -> String {
        self.origin.origin().ascii_serialization()
    }

    pub fn oauth(&self) -> Result<&OauthCreds, RobotErr> {
        match &self.method {
            Method::Oauth(o) => Ok(o),
            Method::ApiKey(_) => Err(RobotErr::config(
                format!("profile `{}` uses an API key, not OAuth", self.name),
                "auth login/complete only apply to OAuth profiles (HEVY_CLIENT_ID_/HEVY_CLIENT_SECRET_)",
            )),
        }
    }
}

/// `<STATE_DIR_P>/<p>.json`, else `$XDG_STATE_HOME/hevy/robot/<p>.json`, else
/// `$HOME/.local/state/hevy/robot/<p>.json` (`<p>` = normalized suffix, lowercase).
pub fn state_path(env: &HashMap<String, String>, suffix: &str) -> Result<PathBuf, RobotErr> {
    let file = format!("{}.json", suffix.to_lowercase());
    let non_empty = |k: &str| env.get(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(d) = non_empty(&var_name("STATE_DIR", suffix)) {
        Ok(d.join(file))
    } else if let Some(x) = non_empty("XDG_STATE_HOME") {
        Ok(x.join("hevy").join("robot").join(file))
    } else if let Some(h) = non_empty("HOME") {
        Ok(h.join(".local/state/hevy/robot").join(file))
    } else {
        Err(RobotErr::config(
            "cannot locate state directory",
            format!("set {}", var_name("STATE_DIR", suffix)),
        ))
    }
}

fn perm_err(path: &Path, why: String) -> RobotErr {
    RobotErr::config(
        format!("refusing state file {}: {why}", path.display()),
        format!(
            "run `chmod 600 {}` as its owner, or delete it and log in again",
            path.display()
        ),
    )
}

/// Read the state file. `None` when absent. Refuses symlinks, non-files, group/world access and
/// files owned by another user.
pub fn read_state(path: &Path) -> Result<Option<StateFile>, RobotErr> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(perm_err(path, "it is a symlink".into()))
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(RobotErr::config(
                format!("cannot stat {}: {e}", path.display()),
                "check the state directory",
            ))
        }
    }
    let mut f = std::fs::File::open(path).map_err(|e| {
        RobotErr::config(
            format!("cannot open {}: {e}", path.display()),
            "check permissions",
        )
    })?;
    let md = f.metadata().map_err(|e| perm_err(path, e.to_string()))?;
    if !md.is_file() {
        return Err(perm_err(path, "not a regular file".into()));
    }
    if md.mode() & 0o077 != 0 {
        return Err(perm_err(
            path,
            format!("mode {:o} allows group/world access", md.mode() & 0o777),
        ));
    }
    // SAFETY: geteuid has no preconditions.
    if md.uid() != unsafe { libc::geteuid() } {
        return Err(perm_err(path, "owned by another user".into()));
    }
    let mut s = String::new();
    f.read_to_string(&mut s)
        .map_err(|e| perm_err(path, e.to_string()))?;
    serde_json::from_str(&s).map(Some).map_err(|_| {
        RobotErr::config(
            format!("state file {} is unreadable", path.display()),
            "delete it and run `auth login` again",
        )
    })
}

/// Atomic 0600 write: temp file created 0600 before any byte is written, fsync, rename, fsync dir.
pub fn write_state(path: &Path, blob: &StateFile) -> Result<(), RobotErr> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let fail = |e: std::io::Error| {
        RobotErr::config(
            format!("cannot write state file {}: {e}", path.display()),
            "the rotated refresh token may be lost; run `auth login` again",
        )
    };
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(fail)?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state"),
        std::process::id()
    ));
    let write = || -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&serde_json::to_vec(blob).map_err(std::io::Error::other)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        fail(e)
    })
}

pub fn lock(path: &Path) -> Result<std::fs::File, RobotErr> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let fail = |e: &dyn std::fmt::Display| {
        RobotErr::config(
            format!("cannot lock token state: {e}"),
            "check the state directory is writable",
        )
    };
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| fail(&e))?;
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".lock");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join(name))
        .map_err(|e| fail(&e))?;
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(f),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(RobotErr::new(
                    "transport",
                    exit::TRANSPORT,
                    "another process is refreshing the token",
                    "retry shortly",
                ))
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(fail(&e)),
        }
    }
}

pub struct RobotRefresher<'a> {
    creds: &'a Creds,
    oauth: &'a OauthCreds,
    pub path: PathBuf,
    sc: &'a Scrubber,
}

impl<'a> RobotRefresher<'a> {
    pub fn new(
        creds: &'a Creds,
        env: &HashMap<String, String>,
        sc: &'a Scrubber,
    ) -> Result<Self, RobotErr> {
        Ok(RobotRefresher {
            path: state_path(env, &creds.suffix)?,
            oauth: creds.oauth()?,
            creds,
            sc,
        })
    }

    fn load(&self) -> Result<StateFile, RobotErr> {
        let st = read_state(&self.path)?.unwrap_or_default();
        let t = st.tokens.as_ref().ok_or_else(|| {
            RobotErr::new(
                "auth",
                exit::AUTH,
                format!(
                    "profile `{}` is not authorized (no tokens in {})",
                    self.creds.name,
                    self.path.display()
                ),
                format!("run `hevy auth login {} --robot-mode`", self.creds.name),
            )
        })?;
        if t.origin != self.creds.bound() || t.client_id != self.oauth.client_id {
            return Err(RobotErr::config(
                format!(
                    "state file {} belongs to another origin or client",
                    self.path.display()
                ),
                "delete it and run `auth login` again",
            ));
        }
        self.sc.add(&t.access_token);
        self.sc.add(&t.refresh_token);
        Ok(st)
    }

    fn needs_refresh(t: &TokenBlob) -> bool {
        oauth::now().saturating_add(SKEW_SECS) >= t.expires_at
    }

    fn tokens(st: StateFile) -> TokenBlob {
        st.tokens.expect("load() guarantees tokens")
    }

    pub fn access_token(&self) -> Result<String, RobotErr> {
        let t = Self::tokens(self.load()?);
        if !Self::needs_refresh(&t) {
            return Ok(t.access_token);
        }
        self.renew_locked(None)
    }

    pub fn force_refresh(&self, stale: &str) -> Result<String, RobotErr> {
        self.renew_locked(Some(stale))
    }

    fn renew_locked(&self, stale: Option<&str>) -> Result<String, RobotErr> {
        let _lock = lock(&self.path)?;
        // reload: another process may have rotated while we waited
        let mut st = self.load()?;
        let t = Self::tokens(st.clone());
        match stale {
            Some(s) if t.access_token != s => return Ok(t.access_token),
            None if !Self::needs_refresh(&t) => return Ok(t.access_token),
            _ => {}
        }
        match oauth::refresh(
            &self.oauth.oauth_origin,
            &self.oauth.client_id,
            &self.oauth.client_secret,
            &t.refresh_token,
        ) {
            Ok(r) => {
                let mut next = t.clone();
                next.access_token = r.access_token;
                next.expires_at = r.expires_at;
                if let Some(rt) = r.refresh_token {
                    next.refresh_token = rt;
                }
                self.sc.add(&next.access_token);
                self.sc.add(&next.refresh_token);
                // persist the rotated refresh token BEFORE the new access token is used
                st.tokens = Some(next.clone());
                write_state(&self.path, &st)?;
                Ok(next.access_token)
            }
            Err(RefreshError::InvalidGrant) => Err(RobotErr::new(
                "auth",
                exit::AUTH,
                "refresh token rejected by Hevy",
                format!(
                    "delete {} and run `hevy auth login {} --robot-mode` again",
                    self.path.display(),
                    self.creds.name
                ),
            )),
            Err(RefreshError::Other(m)) => {
                if stale.is_none() && oauth::now() < t.expires_at {
                    return Ok(t.access_token);
                }
                Err(RobotErr::new(
                    "transport",
                    exit::TRANSPORT,
                    self.sc.apply(&m),
                    "retry later",
                ))
            }
        }
    }
}

/// Registered redirect URI: `http://127.0.0.1:<HEVY_REDIRECT_PORT_P | 8765>/callback`.
pub fn redirect_port(env: &HashMap<String, String>, suffix: &str) -> Result<u16, RobotErr> {
    match get(env, "REDIRECT_PORT", suffix) {
        None => Ok(oauth::DEFAULT_REDIRECT_PORT),
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| {
            RobotErr::config(
                format!(
                    "{} must be a port number",
                    var_name("REDIRECT_PORT", suffix)
                ),
                "set a fixed port that matches your registered redirect URI",
            )
        }),
    }
}

fn denied(m: impl Into<String>) -> RobotErr {
    RobotErr::new(
        "auth",
        exit::AUTH,
        m,
        "run `auth login` again to start a new attempt",
    )
}

/// Validate a pasted redirect URL against the pending attempt; returns the code.
pub fn parse_redirect(raw: &str, pending: &Pending, sc: &Scrubber) -> Result<Secret, RobotErr> {
    let expected = Url::parse(&pending.redirect_uri).map_err(|e| denied(e.to_string()))?;
    let u = Url::parse(raw.trim()).map_err(|_| {
        RobotErr::usage(
            "redirect URL is not a valid URL",
            "pass the full URL the browser was sent to",
        )
    })?;
    for p in u.query_pairs() {
        if p.0 == "code" {
            sc.add(&p.1);
        }
    }
    if u.scheme() != expected.scheme()
        || u.host_str() != expected.host_str()
        || u.port_or_known_default() != expected.port_or_known_default()
        || u.path() != expected.path()
    {
        return Err(RobotErr::usage(
            format!(
                "redirect URL does not match the registered redirect URI {}",
                pending.redirect_uri
            ),
            "paste the exact URL from the browser address bar",
        ));
    }
    let q = |k: &str| {
        u.query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    };
    if q("state").as_deref() != Some(pending.state.as_str()) {
        return Err(denied(
            "redirect `state` does not match the pending attempt",
        ));
    }
    if let Some(e) = q("error") {
        return Err(denied(format!(
            "authorization denied: {}",
            oauth::sanitize(&e)
        )));
    }
    q("code")
        .filter(|c| !c.is_empty())
        .map(Secret::new)
        .ok_or_else(|| denied("redirect URL carried no authorization code"))
}

/// Start an attempt: persist `pending` (keeping any existing tokens) under the lock.
pub fn begin(path: &Path, creds: &Creds, redirect: &str, ttl: u64) -> Result<Pending, RobotErr> {
    let oauth = creds.oauth()?;
    let state = oauth::random_token().map_err(|m| RobotErr::config(m, "check the OS RNG"))?;
    let _l = lock(path)?;
    let mut st = read_state(path)?.unwrap_or_default();
    let p = Pending {
        state,
        redirect_uri: redirect.to_string(),
        expires_at: oauth::now() + ttl,
        client_id: oauth.client_id.clone(),
        origin: creds.bound(),
    };
    st.pending = Some(p.clone());
    write_state(path, &st)?;
    Ok(p)
}

/// Take the pending attempt out of the state (single use), check expiry and binding.
/// The caller holds the state lock.
pub fn take_pending(path: &Path, creds: &Creds) -> Result<Pending, RobotErr> {
    let oauth = creds.oauth()?;
    let mut st = read_state(path)?.unwrap_or_default();
    let p = st.pending.take().ok_or_else(|| {
        denied("no pending authorization (never started, or already completed or replayed)")
    })?;
    write_state(path, &st)?; // consumed whatever happens next: codes are single-use
    if oauth::now() >= p.expires_at {
        return Err(denied("the authorization attempt expired"));
    }
    if p.client_id != oauth.client_id || p.origin != creds.bound() {
        return Err(denied(
            "pending attempt belongs to another client or origin",
        ));
    }
    Ok(p)
}

/// Exchange the code and persist the tokens (pending already consumed). Caller holds the lock.
pub fn finish(path: &Path, creds: &Creds, code: &Secret) -> Result<TokenBlob, RobotErr> {
    let oauth = creds.oauth()?;
    let t = oauth::exchange(
        &oauth.oauth_origin,
        &oauth.client_id,
        &oauth.client_secret,
        code,
    )
    .map_err(|m| denied(oauth.client_secret.redact(&m)))?;
    let blob = TokenBlob {
        access_token: t.access_token,
        refresh_token: t.refresh_token.unwrap_or_default(),
        expires_at: t.expires_at,
        user_id: t.user_id,
        username: t.username,
        client_id: oauth.client_id.clone(),
        origin: creds.bound(),
    };
    let mut st = read_state(path)?.unwrap_or_default();
    st.tokens = Some(blob.clone());
    write_state(path, &st)?;
    Ok(blob)
}
