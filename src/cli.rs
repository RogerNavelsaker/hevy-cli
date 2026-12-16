//! Command-line front end. All I/O and credential access is injected via [`Ctx`] so the
//! whole CLI can be driven against a mock credential store and loopback servers.

use crate::credstore::{CredentialStore, Kind, Secret};
use crate::mcp::{self, McpAction};
use crate::oauth::{self, TokenBlob};
use crate::profile::{self, Config, OauthMeta, Profile};
use crate::refresh::Refresher;
use crate::registry::{self, Operation};
use crate::request::{self, Body, Params, Prepared};
use crate::robot::{self, RobotErr, Scrubber};
use crate::scopes;
use crate::transport::{self, Auth, Error};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};

pub type BrowserFn = dyn Fn(&str) -> Result<(), String>;

/// Everything the CLI touches outside its own process state.
pub struct Ctx<'a> {
    pub env: HashMap<String, String>,
    pub store: &'a dyn CredentialStore,
    pub stdin: &'a mut dyn Read,
    /// Opens a URL in the user's browser; `None` = system default. Tests inject a stand-in.
    pub browser: Option<&'a BrowserFn>,
    /// True when a human is at the terminal: keys are then read with echo disabled.
    pub interactive: bool,
    /// Whether stdout is a terminal (blocks dumping binary bodies there).
    pub stdout_is_tty: bool,
    pub out: &'a mut dyn Write,
    pub err: &'a mut dyn Write,
}

/// Process exit statuses.
pub mod exit {
    pub const USAGE: u8 = 2;
    pub const TRANSPORT: u8 = 3;
    /// HTTP 401: key missing, wrong or revoked.
    pub const AUTH: u8 = 4;
    /// HTTP 403: key valid but not allowed (e.g. no Hevy Pro).
    pub const PERMISSION: u8 = 5;
    pub const NOT_FOUND: u8 = 6;
    /// HTTP 429.
    pub const RATE_LIMIT: u8 = 7;
    /// HTTP 5xx.
    pub const SERVER: u8 = 8;
    /// Any other non-2xx HTTP status.
    pub const HTTP: u8 = 9;
    /// Local profile / credential store problem.
    pub const CREDENTIALS: u8 = 10;
}

#[derive(Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
enum Format {
    #[default]
    Text,
    Json,
}

#[derive(Parser)]
#[command(
    name = "hevy",
    version,
    about = "Hevy CLI (registry-driven REST access to the Hevy public API, API-key and OAuth profiles)"
)]
struct Cli {
    /// Profile to use; also HEVY_PROFILE, else the default set by `auth use`
    #[arg(long, global = true)]
    profile: Option<String>,
    /// Output format for list/describe/status and error reports
    #[arg(long, value_enum, global = true)]
    output: Option<Format>,
    /// Machine mode: exactly one JSON envelope on stdout, no prompts or browser, credentials from
    /// namespaced HEVY_*_<PROFILE> env vars, rotating OAuth tokens in a state file (never the keyring)
    #[arg(long, global = true)]
    robot_mode: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List/describe registered operations, or execute one: `hevy api <operation-id> [args]`
    Api {
        #[command(subcommand)]
        action: ApiAction,
    },
    /// Manage profiles (API keys live only in the OS credential store)
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Serve the Hevy API to MCP clients (stdio or Streamable HTTP) and manage client tokens
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
    /// Send `METHOD /v1/...` to the profile's origin
    Request {
        method: String,
        /// Absolute path starting with /v1 (may include ?query)
        path: String,
        #[command(flatten)]
        io: IoArgs,
    },
}

#[derive(clap::Args, Default)]
struct IoArgs {
    /// Query parameter NAME=VALUE (repeatable; value is percent-encoded)
    #[arg(long = "query", short = 'q')]
    query: Vec<String>,
    /// Extra header `Name: value` (repeatable)
    #[arg(long = "header", short = 'H')]
    header: Vec<String>,
    /// JSON body: literal, @file, or - for stdin
    #[arg(long, conflicts_with = "file")]
    json: Option<String>,
    /// Raw body from this file (image uploads); type from extension unless --content-type
    #[arg(long)]
    file: Option<std::path::PathBuf>,
    /// Content type for --file
    #[arg(long, requires = "file")]
    content_type: Option<String>,
    /// Write the response body to this file instead of stdout
    #[arg(long, visible_alias = "output-file")]
    out_file: Option<std::path::PathBuf>,
}

#[derive(Subcommand)]
enum AuthAction {
    /// Create a profile (no key yet; run `auth login`)
    Create {
        name: String,
        /// Origin of the Hevy API (https, or http on loopback)
        #[arg(long, default_value = profile::DEFAULT_BASE_URL)]
        base_url: String,
        /// OAuth profile (instead of an API key); needs --client-id
        #[arg(long, requires = "client_id")]
        oauth: bool,
        /// OAuth app client ID (not secret) from developers.hevy.com/apps
        #[arg(long, requires = "oauth")]
        client_id: Option<String>,
        /// Loopback callback port; must match the app's registered redirect URI
        #[arg(long, requires = "oauth", default_value_t = oauth::DEFAULT_REDIRECT_PORT)]
        redirect_port: u16,
        /// Scopes the app was registered with (informational, comma separated)
        #[arg(long, requires = "oauth")]
        scopes: Option<String>,
    },
    /// API-key profile: store (or replace) the key (hidden prompt, or first stdin line when
    /// piped). OAuth profile: browser login (client secret via hidden prompt on first use)
    Login {
        name: String,
        /// OAuth: prompt for the client secret again even if one is stored
        #[arg(long)]
        replace_secret: bool,
        /// OAuth: seconds to wait for the browser callback
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// Robot mode: print the authorize URL and exit; finish with `auth complete`
        #[arg(long)]
        no_listen: bool,
    },
    /// Robot mode: finish a `login --no-listen` from the redirect URL (read from a file or stdin)
    Complete {
        name: String,
        #[arg(long, conflicts_with = "redirect_url_stdin")]
        redirect_url_file: Option<std::path::PathBuf>,
        #[arg(long)]
        redirect_url_stdin: bool,
    },
    /// List profiles (never shows keys)
    List,
    /// Show the selected profile and whether its key is stored (no network)
    Status,
    /// Delete the profile's stored credentials (the profile itself is kept)
    Logout { name: String },
    /// Make a profile the default used when neither --profile nor HEVY_PROFILE is set
    Use { name: String },
}

#[derive(Subcommand)]
enum ApiAction {
    /// List registered operations
    List {
        /// Only operations with this tag
        #[arg(long)]
        tag: Option<String>,
    },
    /// Describe one operation by id
    Describe { id: String },
    /// `<operation-id> [PATH_PARAM...] [flags]`: execute a registered operation
    #[command(external_subcommand)]
    Call(Vec<String>),
}

/// Flags of `hevy api <operation-id>`. `--profile` and `--output` are accepted here too because
/// clap cannot apply global flags after an external subcommand.
#[derive(Parser)]
#[command(name = "hevy api")]
struct CallCli {
    /// Operation id (see `hevy api list`)
    id: String,
    /// Path parameter values, in the order of the operation's path
    values: Vec<String>,
    /// Path parameter NAME=VALUE (repeatable; value is percent-encoded)
    #[arg(long = "path", short = 'p')]
    path: Vec<String>,
    /// Page number (operations with a `page` parameter)
    #[arg(long)]
    page: Option<u32>,
    /// Items per page (operations with a `pageSize` parameter)
    #[arg(long)]
    page_size: Option<u32>,
    #[arg(long)]
    profile: Option<String>,
    #[arg(long, value_enum)]
    output: Option<Format>,
    #[arg(long)]
    robot_mode: bool,
    #[command(flatten)]
    io: IoArgs,
}

/// A failed command: exit status plus a machine-readable kind.
struct Failure {
    code: u8,
    kind: &'static str,
    status: Option<u16>,
    message: String,
    body: Option<String>,
}

type Res<T = ()> = Result<T, Failure>;

fn fail(code: u8, kind: &'static str, message: impl std::fmt::Display) -> Failure {
    Failure {
        code,
        kind,
        status: None,
        message: message.to_string(),
        body: None,
    }
}

fn usage(message: impl std::fmt::Display) -> Failure {
    fail(exit::USAGE, "usage", message)
}

fn creds(message: impl std::fmt::Display) -> Failure {
    fail(exit::CREDENTIALS, "credentials", message)
}

fn http_failure(status: u16, method: &str, path: &str, body: String) -> Failure {
    let (code, kind) = match status {
        401 => (exit::AUTH, "auth"),
        403 => (exit::PERMISSION, "permission"),
        404 => (exit::NOT_FOUND, "not_found"),
        429 => (exit::RATE_LIMIT, "rate_limit"),
        500..=599 => (exit::SERVER, "server"),
        _ => (exit::HTTP, "http"),
    };
    Failure {
        code,
        kind,
        status: Some(status),
        message: format!("HTTP {status} for {method} {path}"),
        body: Some(body),
    }
}

fn report(c: &mut Ctx, fmt: Format, f: &Failure) {
    match fmt {
        Format::Text => {
            let _ = writeln!(c.err, "error: {}", f.message);
            if let Some(b) = &f.body {
                let _ = writeln!(c.err, "{b}");
            }
        }
        Format::Json => {
            let body = f.body.as_ref().map(|b| {
                serde_json::from_str::<serde_json::Value>(b)
                    .unwrap_or_else(|_| serde_json::Value::String(b.clone()))
            });
            let v = json!({"error": {
                "kind": f.kind, "status": f.status, "message": f.message, "body": body,
            }});
            let _ = writeln!(c.err, "{v}");
        }
    }
}

fn print_json(c: &mut Ctx, v: &serde_json::Value) -> Res {
    writeln!(c.out, "{}", serde_json::to_string_pretty(v).unwrap())
        .map_err(|e| fail(exit::TRANSPORT, "io", format!("writing output: {e}")))
}

fn say(c: &mut Ctx, line: impl std::fmt::Display) -> Res {
    writeln!(c.out, "{line}")
        .map_err(|e| fail(exit::TRANSPORT, "io", format!("writing output: {e}")))
}

fn read_json(c: &mut Ctx, arg: &str) -> Result<Vec<u8>, String> {
    if arg == "-" {
        let mut buf = Vec::new();
        c.stdin
            .read_to_end(&mut buf)
            .map_err(|e| format!("reading stdin: {e}"))?;
        Ok(buf)
    } else if let Some(path) = arg.strip_prefix('@') {
        std::fs::read(path).map_err(|e| format!("cannot read `{path}`: {e}"))
    } else {
        Ok(arg.as_bytes().to_vec())
    }
}

fn build_body(c: &mut Ctx, io: &IoArgs) -> Result<Body, String> {
    if let Some(j) = &io.json {
        return Ok(Body::Json(read_json(c, j)?));
    }
    let Some(path) = &io.file else {
        return Ok(Body::None);
    };
    let name = path.to_string_lossy();
    let content_type = match &io.content_type {
        Some(t) => t.clone(),
        None => request::image_type_for(&name)
            .ok_or_else(|| {
                format!("cannot infer content type of `{name}`; pass --content-type MIME")
            })?
            .to_string(),
    };
    let data = std::fs::read(path).map_err(|e| format!("cannot read `{name}`: {e}"))?;
    Ok(Body::Raw { content_type, data })
}

fn build_params(io: &IoArgs, path: Vec<(String, String)>) -> Result<Params, String> {
    Ok(Params {
        path,
        query: io
            .query
            .iter()
            .map(|s| request::parse_kv(s))
            .collect::<Result<_, _>>()?,
        headers: io
            .header
            .iter()
            .map(|s| request::parse_header(s))
            .collect::<Result<_, _>>()?,
    })
}

fn is_textual(content_type: Option<&str>) -> bool {
    content_type.is_none_or(|c| {
        let c = c.to_ascii_lowercase();
        c.starts_with("text/") || c.contains("json") || c.contains("xml")
    })
}

fn config_file(c: &Ctx) -> Result<std::path::PathBuf, String> {
    profile::config_path(|k| c.env.get(k).cloned())
}

fn load_config(c: &Ctx) -> Res<(std::path::PathBuf, Config)> {
    let path = config_file(c).map_err(creds)?;
    let cfg = Config::load(&path).map_err(creds)?;
    Ok((path, cfg))
}

/// Origin used to bind credentials, re-normalized from the config so hand-edited
/// metadata cannot alias another server's key.
fn bound_origin(name: &str, p: &Profile) -> Res<String> {
    profile::normalize_origin(&p.base_url).map_err(|e| creds(format!("profile `{name}`: {e}")))
}

/// Precedence: `--profile`, `HEVY_PROFILE`, explicit default. Never guessed.
fn select_profile(c: &Ctx, flag: &Option<String>, cfg: &Config) -> Res<String> {
    let name = flag
        .clone()
        .or_else(|| c.env.get("HEVY_PROFILE").filter(|s| !s.is_empty()).cloned())
        .or_else(|| cfg.default_profile.clone())
        .ok_or_else(|| {
            usage("no profile selected; pass --profile NAME, set HEVY_PROFILE, or run `hevy auth use NAME`")
        })?;
    profile::validate_name(&name).map_err(usage)?;
    if !cfg.profiles.contains_key(&name) {
        return Err(usage(format!(
            "unknown profile `{name}`; see `hevy auth list`"
        )));
    }
    Ok(name)
}

/// How a session authenticates.
enum Cred<'a> {
    Key(Secret),
    Oauth(Box<Refresher<'a>>),
}

/// A resolved profile plus its credential, ready to make requests.
struct Session<'a> {
    origin: url::Url,
    name: String,
    declared_scopes: Vec<String>,
    cred: Cred<'a>,
}

fn oauth_origin(name: &str, bound: &str) -> Res<url::Url> {
    oauth::oauth_origin(bound).map_err(|e| creds(format!("profile `{name}`: {e}")))
}

fn refresher<'a>(c: &Ctx<'a>, name: &str, bound: &str, meta: &OauthMeta) -> Res<Refresher<'a>> {
    let dir = profile::config_dir(|k| c.env.get(k).cloned()).map_err(creds)?;
    Ok(Refresher {
        store: c.store,
        origin: transport::parse_origin(bound).map_err(|e| creds(e.to_string()))?,
        oauth_origin: oauth_origin(name, bound)?,
        name: name.to_string(),
        client_id: meta.client_id.clone(),
        lock_dir: dir,
    })
}

fn open_session<'a>(c: &Ctx<'a>, flag: &Option<String>) -> Res<Session<'a>> {
    let (_, cfg) = load_config(c)?;
    let name = select_profile(c, flag, &cfg)?;
    let p = &cfg.profiles[&name];
    let bound = bound_origin(&name, p)?;
    let origin = transport::parse_origin(&bound).map_err(|e| creds(e.to_string()))?;
    if let Some(meta) = &p.oauth {
        let r = refresher(c, &name, &bound, meta)?;
        return Ok(Session {
            origin,
            declared_scopes: meta.scopes.clone(),
            name,
            cred: Cred::Oauth(Box::new(r)),
        });
    }
    // The HEVY_API_KEY-style env var is deliberately never consulted.
    let key = c.store.get(&bound, &name).map_err(creds)?.ok_or_else(|| {
        creds(format!(
            "profile `{name}` has no stored key for {bound}; run `hevy auth login {name}`"
        ))
    })?;
    Ok(Session {
        origin,
        name,
        declared_scopes: Vec::new(),
        cred: Cred::Key(key),
    })
}

fn exec(
    origin: &url::Url,
    prepared: &Prepared,
    auth: Auth,
    secret: &str,
) -> Res<transport::Response> {
    transport::execute_auth(origin, prepared, Some(auth)).map_err(|e| {
        let scrub = |m: String| m.replace(secret, "[REDACTED]");
        match e {
            Error::Usage(m) => usage(scrub(m)),
            e => fail(exit::TRANSPORT, "transport", scrub(e.to_string())),
        }
    })
}

fn scope_hint(needed: &[&str], sess: &Session) -> String {
    let known = if sess.declared_scopes.is_empty() {
        String::new()
    } else {
        format!(
            " (declared for this profile: {})",
            sess.declared_scopes.join(", ")
        )
    };
    format!(
        "; this operation needs scope {}{known}. Scopes are fixed when the OAuth app is created at developers.hevy.com/apps",
        needed.join(" or ")
    )
}

fn send(c: &mut Ctx, sess: &Session, io: &IoArgs, prepared: Prepared) -> Res {
    // Credentials are only ever attached to requests on the profile's own origin.
    let (resp, secret) = match &sess.cred {
        Cred::Key(k) => (
            exec(
                &sess.origin,
                &prepared,
                Auth::ApiKey(k.expose()),
                k.expose(),
            )?,
            k.expose().to_string(),
        ),
        Cred::Oauth(r) => {
            let auth = |m: String| fail(exit::AUTH, "auth", m);
            let mut token = r.access_token().map_err(auth)?;
            let mut resp = exec(&sess.origin, &prepared, Auth::Bearer(&token), &token)?;
            if resp.status == 401 {
                // Single retry: a token another process rotated is picked up without refreshing.
                token = r.force_refresh(&token).map_err(auth)?;
                resp = exec(&sess.origin, &prepared, Auth::Bearer(&token), &token)?;
            }
            (resp, token)
        }
    };
    let redact = |s: &str| s.replace(&secret, "[REDACTED]");
    if !(200..300).contains(&resp.status) {
        let mut f = http_failure(
            resp.status,
            &prepared.method,
            resp.final_url.path(),
            redact(&String::from_utf8_lossy(&resp.body)),
        );
        if matches!(sess.cred, Cred::Oauth(_)) {
            match (resp.status, scopes_needed(&prepared)) {
                (403, Some(n)) if !n.is_empty() => f.message.push_str(&scope_hint(&n, sess)),
                (401, _) => f.message.push_str(&format!(
                    "; token rejected even after refresh, run `hevy auth login {}`",
                    sess.name
                )),
                _ => {}
            }
        }
        return Err(f);
    }
    let written = match &io.out_file {
        Some(p) => std::fs::write(p, &resp.body),
        None if !is_textual(resp.content_type.as_deref()) && c.stdout_is_tty => {
            let ct = resp.content_type.as_deref().unwrap_or("unknown type");
            return Err(usage(format!(
                "binary response ({ct}) not written to a terminal; use --out-file FILE or redirect stdout"
            )));
        }
        None => c.out.write_all(&resp.body),
    };
    written.map_err(|e| fail(exit::TRANSPORT, "io", format!("writing output: {e}")))
}

fn scopes_needed(prepared: &Prepared) -> Option<Vec<&'static str>> {
    let reg = registry::load();
    let op = scopes::match_request(&reg, &prepared.method, &prepared.target)?;
    Some(scopes::for_operation(&op.id).to_vec())
}

/// Read a key without echo (tty) or as the first stdin line (piped). Never from argv or env.
fn read_key(c: &mut Ctx, label: &str) -> Res<Secret> {
    read_secret(
        c,
        "API key",
        &format!("Hevy API key for `{label}` (input hidden): "),
    )
}

fn read_secret(c: &mut Ctx, what: &str, prompt: &str) -> Res<Secret> {
    let raw = if c.interactive {
        rpassword::prompt_password(prompt).map_err(|e| usage(format!("reading {what}: {e}")))?
    } else {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        // Byte-wise so we never consume past the first line.
        while c
            .stdin
            .read(&mut byte)
            .map_err(|e| usage(format!("reading {what} from stdin: {e}")))?
            == 1
        {
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        String::from_utf8(line).map_err(|_| usage(format!("{what} is not valid UTF-8")))?
    };
    let key = raw.trim();
    if key.is_empty() || key.chars().any(char::is_control) {
        return Err(usage(format!(
            "{what} is empty or contains control characters"
        )));
    }
    Ok(Secret::new(key))
}

fn key_state(c: &Ctx, name: &str, p: &Profile) -> &'static str {
    let Ok(origin) = bound_origin(name, p) else {
        return "unavailable";
    };
    let r = match &p.oauth {
        Some(_) => c.store.fetch(Kind::Tokens, &origin, name),
        None => c.store.get(&origin, name),
    };
    match r {
        Ok(Some(_)) => "stored",
        Ok(None) => "missing",
        Err(_) => "unavailable",
    }
}

fn mode(p: &Profile) -> &'static str {
    if p.oauth.is_some() {
        "oauth"
    } else {
        "api-key"
    }
}

fn load_blob(c: &Ctx, origin: &str, name: &str) -> Option<TokenBlob> {
    let s = c.store.fetch(Kind::Tokens, origin, name).ok()??;
    serde_json::from_str(s.expose()).ok()
}

fn open_browser(c: &Ctx, url: &str) -> Result<(), String> {
    if let Some(b) = c.browser {
        return b(url);
    }
    let (prog, args): (&str, Vec<&str>) = if cfg!(target_os = "macos") {
        ("open", vec![url])
    } else if cfg!(windows) {
        ("rundll32", vec!["url.dll,FileProtocolHandler", url])
    } else {
        ("xdg-open", vec![url])
    };
    std::process::Command::new(prog)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("cannot launch {prog}: {e}"))
}

fn login_oauth(
    c: &mut Ctx,
    fmt: Format,
    name: &str,
    bound: &str,
    meta: &OauthMeta,
    replace_secret: bool,
    timeout: u64,
) -> Res {
    let oauth_o = oauth_origin(name, bound)?;
    let secret = match c
        .store
        .fetch(Kind::ClientSecret, bound, name)
        .map_err(creds)?
    {
        Some(s) if !replace_secret => s,
        _ => read_secret(
            c,
            "client secret",
            &format!("Hevy OAuth client secret for `{name}` (input hidden): "),
        )?,
    };
    let listener = oauth::bind_callback(meta.redirect_port).map_err(creds)?;
    let redirect = oauth::redirect_uri(listener.port);
    let state = oauth::random_token().map_err(creds)?;
    let url = oauth::authorization_url(&oauth_o, &meta.client_id, &redirect, &state);
    let _ = writeln!(c.err, "Opening browser. If it does not open, visit:\n{url}");
    if let Err(m) = open_browser(c, url.as_str()) {
        let _ = writeln!(c.err, "warning: {m}; open the URL above manually");
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    let cb = listener
        .wait(&state, deadline)
        .map_err(|m| fail(exit::AUTH, "auth", m))?;
    let tokens = match oauth::exchange(&oauth_o, &meta.client_id, &secret, &cb.code) {
        Ok(t) => t,
        Err(m) => {
            cb.finish(false);
            return Err(fail(exit::AUTH, "auth", secret.redact(&m)));
        }
    };
    let blob = TokenBlob {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token.unwrap_or_default(),
        expires_at: tokens.expires_at,
        user_id: tokens.user_id,
        username: tokens.username,
        client_id: meta.client_id.clone(),
        origin: bound.to_string(),
    };
    let json_blob = serde_json::to_string(&blob).map_err(creds)?;
    c.store
        .put(Kind::ClientSecret, bound, name, &secret)
        .map_err(creds)?;
    c.store
        .put(Kind::Tokens, bound, name, &Secret::new(json_blob))
        .map_err(creds)?;
    cb.finish(true);
    if fmt == Format::Json {
        return print_json(
            c,
            &json!({"profile": name, "mode": "oauth", "username": blob.username,
                "user_id": blob.user_id, "access_token_expires_at": blob.expires_at}),
        );
    }
    say(
        c,
        format!(
            "logged in `{name}` as {} (user id {}); tokens saved to OS credential store",
            blob.username.as_deref().unwrap_or("?"),
            blob.user_id.as_deref().unwrap_or("?")
        ),
    )
}

fn existing<'a>(cfg: &'a Config, name: &str) -> Res<&'a Profile> {
    profile::validate_name(name).map_err(usage)?;
    cfg.profiles
        .get(name)
        .ok_or_else(|| usage(format!("unknown profile `{name}`; see `hevy auth list`")))
}

fn run_auth(c: &mut Ctx, fmt: Format, flag: &Option<String>, action: AuthAction) -> Res {
    match action {
        AuthAction::Create {
            name,
            base_url,
            oauth: is_oauth,
            client_id,
            redirect_port,
            scopes,
        } => {
            profile::validate_name(&name).map_err(usage)?;
            let base_url = profile::normalize_origin(&base_url).map_err(usage)?;
            let oauth_meta = if is_oauth {
                let client_id = client_id.unwrap_or_default();
                oauth::validate_client_id(&client_id).map_err(usage)?;
                oauth::oauth_origin(&base_url).map_err(usage)?;
                if redirect_port == 0 {
                    return Err(usage("--redirect-port must be 1-65535"));
                }
                Some(OauthMeta {
                    client_id,
                    redirect_port,
                    scopes: oauth::parse_scopes(scopes.as_deref().unwrap_or("")).map_err(usage)?,
                })
            } else {
                None
            };
            let (path, mut cfg) = load_config(c)?;
            if cfg.profiles.contains_key(&name) {
                return Err(usage(format!(
                    "profile `{name}` exists; use `hevy auth login {name}` to replace its key"
                )));
            }
            let extra = oauth_meta.as_ref().map_or(String::new(), |m| {
                format!(
                    " (OAuth; redirect URI {} must be registered for the app)",
                    oauth::redirect_uri(m.redirect_port)
                )
            });
            cfg.profiles.insert(
                name.clone(),
                Profile {
                    base_url,
                    oauth: oauth_meta,
                },
            );
            cfg.save(&path).map_err(creds)?;
            say(
                c,
                format!("created profile `{name}`{extra}; run `hevy auth login {name}`"),
            )
        }
        AuthAction::Complete { .. } => {
            Err(usage("`auth complete` is only available with --robot-mode"))
        }
        AuthAction::Login {
            name,
            replace_secret,
            timeout,
            no_listen,
        } => {
            if no_listen {
                return Err(usage("--no-listen is only available with --robot-mode"));
            }
            let (_, cfg) = load_config(c)?;
            let p = existing(&cfg, &name)?;
            let origin = bound_origin(&name, p)?;
            if let Some(meta) = &p.oauth {
                return login_oauth(c, fmt, &name, &origin, meta, replace_secret, timeout);
            }
            let key = read_key(c, &name)?;
            c.store.set(&origin, &name, &key).map_err(creds)?;
            say(c, format!("key for `{name}` saved to OS credential store"))
        }
        AuthAction::List => {
            let (_, cfg) = load_config(c)?;
            let rows: Vec<_> = cfg
                .profiles
                .iter()
                .map(|(n, p)| {
                    (
                        n.clone(),
                        p.base_url.clone(),
                        key_state(c, n, p),
                        cfg.default_profile.as_deref() == Some(n),
                        mode(p),
                    )
                })
                .collect();
            if fmt == Format::Json {
                let v: Vec<_> = rows
                    .iter()
                    .map(|(n, u, k, d, m)| {
                        json!({"name": n, "base_url": u, "key": k, "default": d, "mode": m})
                    })
                    .collect();
                return print_json(c, &json!(v));
            }
            for (n, u, k, d, m) in rows {
                say(
                    c,
                    format!(
                        "{n}{}\t{u}\tkey: {k}\tmode: {m}",
                        if d { " (default)" } else { "" }
                    ),
                )?;
            }
            Ok(())
        }
        AuthAction::Status => {
            let (_, cfg) = load_config(c)?;
            let name = select_profile(c, flag, &cfg)?;
            let p = &cfg.profiles[&name];
            let state = key_state(c, &name, p);
            let default = cfg.default_profile.as_deref() == Some(name.as_str());
            let mut v = json!({"name": name, "base_url": p.base_url, "key": state,
                "default": default, "mode": mode(p)});
            let mut text = format!(
                "profile: {name}\nmode: {}\nbase url: {}\nkey: {state}",
                mode(p),
                p.base_url
            );
            if let Some(meta) = &p.oauth {
                let bound = bound_origin(&name, p)?;
                let blob = load_blob(c, &bound, &name);
                let secret = c
                    .store
                    .fetch(Kind::ClientSecret, &bound, &name)
                    .map(|s| s.is_some())
                    .unwrap_or(false);
                v["client_id"] = json!(meta.client_id);
                v["redirect_uri"] = json!(oauth::redirect_uri(meta.redirect_port));
                v["client_secret_stored"] = json!(secret);
                v["scopes"] = json!({"declared": meta.scopes,
                    "note": "Hevy does not report granted scopes; they are fixed per app"});
                text.push_str(&format!(
                    "\nclient id: {}\nredirect uri: {}\nclient secret: {}\nscopes (declared, not reported by Hevy): {}",
                    meta.client_id,
                    oauth::redirect_uri(meta.redirect_port),
                    if secret { "stored" } else { "missing" },
                    if meta.scopes.is_empty() { "none".into() } else { meta.scopes.join(",") }
                ));
                if let Some(b) = blob {
                    let left = b.expires_at as i64 - oauth::now() as i64;
                    v["username"] = json!(b.username);
                    v["user_id"] = json!(b.user_id);
                    v["access_token_expires_at"] = json!(b.expires_at);
                    v["access_token_expires_in"] = json!(left);
                    text.push_str(&format!(
                        "\nusername: {}\nuser id: {}\naccess token expires in: {left}s (renewed automatically)",
                        b.username.as_deref().unwrap_or("?"),
                        b.user_id.as_deref().unwrap_or("?")
                    ));
                }
            }
            if fmt == Format::Json {
                return print_json(c, &v);
            }
            say(c, text)
        }
        AuthAction::Logout { name } => {
            let (_, cfg) = load_config(c)?;
            let p = existing(&cfg, &name)?;
            let origin = bound_origin(&name, p)?;
            if let Some(meta) = &p.oauth {
                // Hold the refresh lock so a concurrent renewal cannot re-store tokens.
                let r = refresher(c, &name, &origin, meta)?;
                let _lock = r.access_token_lock_for_logout();
                let t = c
                    .store
                    .remove(Kind::Tokens, &origin, &name)
                    .map_err(creds)?;
                let s = c
                    .store
                    .remove(Kind::ClientSecret, &origin, &name)
                    .map_err(creds)?;
                return say(
                    c,
                    if t || s {
                        format!("OAuth tokens and client secret for `{name}` deleted from OS credential store. Hevy documents no revocation endpoint, so nothing was revoked remotely")
                    } else {
                        format!("`{name}` had no stored credentials")
                    },
                );
            }
            let had = c.store.delete(&origin, &name).map_err(creds)?;
            say(
                c,
                if had {
                    format!("key for `{name}` deleted from OS credential store")
                } else {
                    format!("`{name}` had no stored key")
                },
            )
        }
        AuthAction::Use { name } => {
            let (path, mut cfg) = load_config(c)?;
            existing(&cfg, &name)?;
            cfg.default_profile = Some(name.clone());
            cfg.save(&path).map_err(creds)?;
            say(c, format!("default profile is now `{name}`"))
        }
    }
}

pub fn run(args: Vec<std::ffi::OsString>, c: &mut Ctx) -> u8 {
    let robot = args.iter().any(|a| a == "--robot-mode");
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(e) if robot => return robot_parse_result(&e, c),
        Err(e) => {
            let code = if e.use_stderr() { exit::USAGE } else { 0 };
            let _ = if e.use_stderr() {
                write!(c.err, "{e}")
            } else {
                write!(c.out, "{e}")
            };
            return code;
        }
    };
    let mut fmt = cli.output.unwrap_or_default();
    let mut profile = cli.profile.clone();
    if let Some(Err(e)) = profile.as_deref().map(profile::validate_name) {
        if robot {
            return robot_emit(
                c,
                &Scrubber::default(),
                Err(RobotErr::usage(e, "use --profile")),
            );
        }
        report(c, fmt, &usage(e));
        return exit::USAGE;
    }
    let mut call = None;
    if let Command::Api {
        action: ApiAction::Call(argv),
    } = &cli.command
    {
        match CallCli::try_parse_from(std::iter::once("hevy api".to_string()).chain(argv.clone())) {
            Ok(v) => {
                fmt = v.output.unwrap_or(fmt);
                profile = profile.or_else(|| v.profile.clone());
                call = Some(v);
            }
            Err(e) if robot => return robot_parse_result(&e, c),
            Err(e) if !e.use_stderr() => {
                let _ = write!(c.out, "{e}");
                return 0;
            }
            Err(e) => {
                report(c, fmt, &usage(e.to_string().trim_end()));
                return exit::USAGE;
            }
        }
    }
    let robot = robot || cli.robot_mode || call.as_ref().is_some_and(|v| v.robot_mode);
    let command = match cli.command {
        Command::Mcp { action } => return run_mcp(c, fmt, robot, &profile, action),
        other => other,
    };
    if robot {
        let sc = Scrubber::default();
        let res = robot_exec(c, &sc, &profile, command, call);
        return robot_emit(c, &sc, res);
    }
    match dispatch(c, fmt, &profile, command, call) {
        Ok(()) => 0,
        Err(f) => {
            report(c, fmt, &f);
            f.code
        }
    }
}

fn dispatch(
    c: &mut Ctx,
    fmt: Format,
    profile: &Option<String>,
    command: Command,
    call: Option<CallCli>,
) -> Res {
    match command {
        Command::Auth { action } => run_auth(c, fmt, profile, action),
        Command::Mcp { .. } => unreachable!("handled in run()"),
        Command::Request { method, path, io } => {
            let params = build_params(&io, vec![]).map_err(usage)?;
            let body = build_body(c, &io).map_err(usage)?;
            let prepared = request::prepare_raw(&method, &path, &params, &body).map_err(usage)?;
            let sess = open_session(c, profile)?;
            send(c, &sess, &io, prepared)
        }
        Command::Api { action } => run_api(c, fmt, profile, action, call),
    }
}

fn run_api(
    c: &mut Ctx,
    fmt: Format,
    profile: &Option<String>,
    action: ApiAction,
    call: Option<CallCli>,
) -> Res {
    let reg = registry::load();
    match action {
        ApiAction::List { tag } => {
            let ops: Vec<&Operation> = reg
                .operations
                .iter()
                .filter(|o| tag.as_deref().is_none_or(|t| o.tag.eq_ignore_ascii_case(t)))
                .collect();
            if fmt == Format::Json {
                return print_json(c, &serde_json::to_value(&ops).unwrap());
            }
            for o in ops {
                say(c, format!("{:<32} {:<6} {}", o.id, o.method, o.path))?;
            }
            Ok(())
        }
        ApiAction::Describe { id } => {
            let op = registry::find(&reg, &id)
                .ok_or_else(|| usage(format!("unknown operation `{id}`; see `hevy api list`")))?;
            if fmt == Format::Json {
                return print_json(c, &serde_json::to_value(op).unwrap());
            }
            let list = |v: &[String]| {
                if v.is_empty() {
                    "-".into()
                } else {
                    v.join(", ")
                }
            };
            say(
                c,
                format!(
                    "{}\n{} {}\ntag: {}\nsummary: {}\npath params: {}\nquery params: {} (required: {})\nbody: {}{}",
                    op.id,
                    op.method,
                    op.path,
                    op.tag,
                    op.summary,
                    list(&op.path_params),
                    list(&op.query_params),
                    list(&op.required_query_params),
                    list(&op.request_content_types),
                    if op.request_body_required { " (required)" } else { "" },
                ),
            )
        }
        ApiAction::Call(_) => {
            let call = call.expect("parsed in run()");
            let op = registry::find(&reg, &call.id).ok_or_else(|| {
                usage(format!(
                    "unknown operation `{}`; see `hevy api list`",
                    call.id
                ))
            })?;
            call_operation(c, profile, op, &call)
        }
    }
}

fn call_operation(c: &mut Ctx, profile: &Option<String>, op: &Operation, call: &CallCli) -> Res {
    let (prepared, io) = prepare_call(c, op, call)?;
    let sess = open_session(c, profile)?;
    send(c, &sess, &io, prepared)
}

fn prepare_call(c: &mut Ctx, op: &Operation, call: &CallCli) -> Res<(Prepared, IoArgs)> {
    if call.values.len() > op.path_params.len() {
        return Err(usage(format!(
            "`{}` takes {} path parameter(s) ({}), got {} positional value(s)",
            op.id,
            op.path_params.len(),
            op.path_params.join(", "),
            call.values.len()
        )));
    }
    let mut path: Vec<(String, String)> = op
        .path_params
        .iter()
        .cloned()
        .zip(call.values.iter().cloned())
        .collect();
    for s in &call.path {
        path.push(request::parse_kv(s).map_err(usage)?);
    }
    let mut io = IoArgs {
        query: call.io.query.clone(),
        header: call.io.header.clone(),
        json: call.io.json.clone(),
        file: call.io.file.clone(),
        content_type: call.io.content_type.clone(),
        out_file: call.io.out_file.clone(),
    };
    for (flag, name, v) in [
        ("--page", "page", call.page),
        ("--page-size", "pageSize", call.page_size),
    ] {
        if let Some(v) = v {
            if !op.query_params.iter().any(|q| q == name) {
                return Err(usage(format!(
                    "`{}` has no `{name}` parameter; {flag} not applicable",
                    op.id
                )));
            }
            io.query.push(format!("{name}={v}"));
        }
    }
    let params = build_params(&io, path).map_err(usage)?;
    let body = build_body(c, &io).map_err(usage)?;
    let prepared = request::prepare_operation(op, &params, &body).map_err(usage)?;
    Ok((prepared, io))
}

// ---------------- robot mode ----------------

type RobotOk = (serde_json::Value, serde_json::Value);
type RobotRes = Result<RobotOk, RobotErr>;

fn robot_fail(f: Failure) -> RobotErr {
    let kind = match f.code {
        exit::USAGE | exit::HTTP => "usage",
        exit::AUTH => "auth",
        exit::PERMISSION => "scope",
        exit::NOT_FOUND => "not_found",
        exit::RATE_LIMIT => "rate_limit",
        exit::SERVER => "server",
        exit::TRANSPORT => "transport",
        _ => "config",
    };
    let hint = match kind {
        "usage" => "see `hevy --help` and `hevy api describe <operation-id>`",
        "transport" => "retry; credentials and redirects are restricted to the configured origin",
        _ => "see the message",
    };
    let mut e = RobotErr::new(kind, f.code, f.message, hint);
    e.http_status = f.status;
    e
}

fn envelope_err(e: &RobotErr) -> serde_json::Value {
    json!({"ok": false, "error": {"kind": e.kind, "message": e.message,
        "http_status": e.http_status, "exit_code": e.code,
        "retryable": e.retryable(), "hint": e.hint}})
}

/// Print exactly one envelope (scrubbed of every secret seen) and return the exit status.
fn robot_emit(c: &mut Ctx, sc: &Scrubber, res: RobotRes) -> u8 {
    let (v, code) = match res {
        Ok((data, meta)) => (json!({"ok": true, "data": data, "meta": meta}), 0),
        Err(e) => (envelope_err(&e), e.code),
    };
    let _ = writeln!(c.out, "{}", sc.apply(&v.to_string()));
    code
}

fn robot_parse_result(e: &clap::Error, c: &mut Ctx) -> u8 {
    let text = e.to_string();
    let (v, code) = if e.use_stderr() {
        let err = RobotErr::usage(text.trim(), "see `hevy --help`");
        (envelope_err(&err), exit::USAGE)
    } else {
        (json!({"ok": true, "data": {"text": text}, "meta": {}}), 0)
    };
    let _ = writeln!(c.out, "{v}");
    code
}

/// Selected profile name (positional > `--profile` > `HEVY_PROFILE` > explicit default), with the
/// collision check across every name we know of. A profile file is optional in robot mode.
fn robot_profile(
    c: &Ctx,
    flag: &Option<String>,
    positional: Option<&str>,
) -> Result<String, RobotErr> {
    let cfg = match config_file(c) {
        Ok(p) => Config::load(&p).map_err(|m| {
            RobotErr::config(
                m,
                "fix or remove the profile file; robot mode does not need one",
            )
        })?,
        Err(_) => Config::default(),
    };
    let env_profile = c.env.get("HEVY_PROFILE").map(String::as_str);
    let name = positional
        .or(flag.as_deref())
        .filter(|s| !s.is_empty())
        .or(env_profile.filter(|s| !s.is_empty()))
        .or(cfg.default_profile.as_deref())
        .ok_or_else(|| {
            RobotErr::config(
                "no profile selected",
                "pass --profile <name> or set HEVY_PROFILE",
            )
        })?;
    profile::validate_name(name).map_err(|m| RobotErr::usage(m, "use --profile"))?;
    let known = cfg
        .profiles
        .keys()
        .map(String::as_str)
        .chain(positional)
        .chain(flag.as_deref())
        .chain(env_profile)
        .chain(cfg.default_profile.as_deref());
    robot::check_collision(name, known)?;
    Ok(name.to_string())
}

fn robot_exec(
    c: &mut Ctx,
    sc: &Scrubber,
    flag: &Option<String>,
    command: Command,
    call: Option<CallCli>,
) -> RobotRes {
    match command {
        Command::Auth { action } => match action {
            AuthAction::Status => robot_status(c, sc, flag),
            AuthAction::Login {
                name,
                replace_secret,
                timeout,
                no_listen,
            } => {
                if replace_secret {
                    return Err(RobotErr::usage(
                        "--replace-secret does not apply in robot mode",
                        "the client secret comes from HEVY_CLIENT_SECRET_<PROFILE>",
                    ));
                }
                robot_login(c, sc, flag, &name, timeout, no_listen)
            }
            AuthAction::Complete {
                name,
                redirect_url_file,
                redirect_url_stdin,
            } => robot_complete(c, sc, flag, &name, redirect_url_file.as_deref(), redirect_url_stdin),
            _ => Err(RobotErr::config(
                "this auth command manages the keyring/profile file and is not available in robot mode",
                "run it without --robot-mode; robot mode supports `auth status`, `auth login` and `auth complete`",
            )),
        },
        Command::Mcp { .. } => unreachable!("handled in run()"),
        Command::Request { method, path, io } => {
            let params = build_params(&io, vec![]).map_err(|m| RobotErr::usage(m, "see `hevy request --help`"))?;
            let body = build_body(c, &io).map_err(|m| RobotErr::usage(m, "see `hevy request --help`"))?;
            let prepared = request::prepare_raw(&method, &path, &params, &body)
                .map_err(|m| RobotErr::usage(m, "paths start with /v1"))?;
            robot_call(c, sc, flag, prepared, &io, "request")
        }
        Command::Api { action } => {
            let reg = registry::load();
            match action {
                ApiAction::List { tag } => Ok((
                    serde_json::to_value(list_ops(&reg, tag.as_deref())).unwrap_or_default(),
                    json!({"operation": "api list"}),
                )),
                ApiAction::Describe { id } => {
                    let op = find_op(&reg, &id).map_err(robot_fail)?;
                    Ok((
                        serde_json::to_value(op).unwrap_or_default(),
                        json!({"operation": "api describe"}),
                    ))
                }
                ApiAction::Call(_) => {
                    let call = call.expect("parsed in run()");
                    let op = find_op(&reg, &call.id).map_err(robot_fail)?;
                    let (prepared, io) = prepare_call(c, op, &call).map_err(robot_fail)?;
                    robot_call(c, sc, flag, prepared, &io, &op.id)
                }
            }
        }
    }
}

fn list_ops<'a>(reg: &'a registry::Registry, tag: Option<&str>) -> Vec<&'a Operation> {
    reg.operations
        .iter()
        .filter(|o| tag.is_none_or(|t| o.tag.eq_ignore_ascii_case(t)))
        .collect()
}

fn find_op<'a>(reg: &'a registry::Registry, id: &str) -> Res<&'a Operation> {
    registry::find(reg, id)
        .ok_or_else(|| usage(format!("unknown operation `{id}`; see `hevy api list`")))
}

fn robot_status(c: &mut Ctx, sc: &Scrubber, flag: &Option<String>) -> RobotRes {
    let name = robot_profile(c, flag, None)?;
    let suffix = robot::normalize_profile(&name);
    let var = |f: &str| robot::var_name(f, &suffix);
    for f in ["API_KEY", "CLIENT_SECRET"] {
        if let Some(v) = robot::get(&c.env, f, &suffix) {
            sc.add(&v);
        }
    }
    let mode = robot::detect(&c.env, &suffix)?;
    let (norm, _) = robot::origin(&c.env, &suffix)?;
    let mut data = json!({"profile": name, "credential_source": "env", "origin": norm});
    match mode {
        robot::Mode::None => {
            data["mode"] = json!(null);
            data["state"] = json!("not-configured");
            data["missing_env"] = json!([
                var("API_KEY"),
                format!("{} + {}", var("CLIENT_ID"), var("CLIENT_SECRET"))
            ]);
        }
        robot::Mode::ApiKey => {
            data["mode"] = json!("api-key");
            data["state"] = json!("configured");
            data["missing_env"] = json!([]);
        }
        robot::Mode::Oauth => {
            let missing: Vec<String> = ["CLIENT_ID", "CLIENT_SECRET"]
                .into_iter()
                .filter(|f| robot::get(&c.env, f, &suffix).is_none())
                .map(var)
                .collect();
            let path = robot::state_path(&c.env, &suffix)?;
            let st = robot::read_state(&path)?.unwrap_or_default();
            let state = match (&st.tokens, &st.pending) {
                (Some(b), _) if oauth::now() >= b.expires_at => "access-token-expired",
                (Some(_), _) => "logged-in",
                (None, Some(_)) => "pending-authorization",
                (None, None) => "not-authorized",
            };
            data["mode"] = json!("oauth");
            data["state"] = json!(state);
            data["client_id"] = json!(robot::get(&c.env, "CLIENT_ID", &suffix));
            data["redirect_uri"] =
                json!(oauth::redirect_uri(robot::redirect_port(&c.env, &suffix)?));
            data["state_file"] = json!(path.display().to_string());
            data["state_file_exists"] = json!(path.exists());
            data["missing_env"] = json!(missing);
            data["scopes"] =
                json!({"note": "Hevy does not report granted scopes; they are fixed per app"});
            if let Some(p) = &st.pending {
                data["pending_authorization_expires_in"] =
                    json!(p.expires_at as i64 - oauth::now() as i64);
            }
            if let Some(b) = &st.tokens {
                data["username"] = json!(b.username);
                data["user_id"] = json!(b.user_id);
                data["access_token_expires_at"] = json!(b.expires_at);
                data["access_token_expires_in"] = json!(b.expires_at as i64 - oauth::now() as i64);
            }
        }
    }
    Ok((data, json!({"operation": "auth status"})))
}

fn rate_limit_meta(headers: &[(String, String)]) -> serde_json::Value {
    let m: serde_json::Map<String, serde_json::Value> = headers
        .iter()
        .filter(|(k, _)| {
            k == "retry-after" || k.starts_with("x-ratelimit") || k.starts_with("ratelimit")
        })
        .map(|(k, v)| (k.clone(), json!(v)))
        .collect();
    serde_json::Value::Object(m)
}

fn robot_call(
    c: &mut Ctx,
    sc: &Scrubber,
    flag: &Option<String>,
    prepared: Prepared,
    io: &IoArgs,
    op_id: &str,
) -> RobotRes {
    let name = robot_profile(c, flag, None)?;
    let creds = robot::Creds::load(&c.env, &name, sc)?;
    let (resp, oauth_mode) = match &creds.method {
        robot::Method::ApiKey(k) => (
            exec(
                &creds.origin,
                &prepared,
                Auth::ApiKey(k.expose()),
                k.expose(),
            )
            .map_err(robot_fail)?,
            false,
        ),
        robot::Method::Oauth(_) => {
            let r = robot::RobotRefresher::new(&creds, &c.env, sc)?;
            let mut token = r.access_token()?;
            let mut resp =
                exec(&creds.origin, &prepared, Auth::Bearer(&token), &token).map_err(robot_fail)?;
            if resp.status == 401 {
                token = r.force_refresh(&token)?;
                resp = exec(&creds.origin, &prepared, Auth::Bearer(&token), &token)
                    .map_err(robot_fail)?;
            }
            (resp, true)
        }
    };
    let rl = rate_limit_meta(&resp.headers);
    let mut meta = json!({"operation": op_id, "profile": name, "http_status": resp.status,
        "rate_limit": rl});
    let parsed = serde_json::from_slice::<serde_json::Value>(&resp.body).ok();
    if (200..300).contains(&resp.status) {
        if let Some(p) = parsed.as_ref().filter(|v| v.get("page").is_some()) {
            meta["pagination"] = json!({"page": p.get("page"), "page_count": p.get("page_count")});
        }
        return Ok((robot_data(io, &resp, parsed)?, meta));
    }
    let detail: String = String::from_utf8_lossy(&resp.body)
        .chars()
        .take(500)
        .collect();
    let where_ = format!("{} {}", prepared.method, resp.final_url.path());
    let (kind, code, hint) = match resp.status {
        401 if oauth_mode => (
            "auth",
            exit::AUTH,
            format!("run `hevy auth login {name} --robot-mode` to authorize again"),
        ),
        401 => (
            "auth",
            exit::AUTH,
            format!("check {}", robot::var_name("API_KEY", &creds.suffix)),
        ),
        403 if oauth_mode => {
            let need = scopes_needed(&prepared).filter(|n| !n.is_empty());
            ("scope", exit::PERMISSION, need.map_or(
                "the grant lacks a required scope; scopes are fixed per app at developers.hevy.com/apps".to_string(),
                |n| format!("needs scope {}; scopes are fixed per app at developers.hevy.com/apps", n.join(" or "))))
        }
        403 => (
            "scope",
            exit::PERMISSION,
            "the API key is valid but not allowed (the Hevy API needs Hevy Pro)".to_string(),
        ),
        404 => ("not_found", exit::NOT_FOUND, "check the ids".to_string()),
        429 => (
            "rate_limit",
            exit::RATE_LIMIT,
            "back off and retry later (see retry-after in the message when present)".to_string(),
        ),
        500..=599 => ("server", exit::SERVER, "retry with backoff".to_string()),
        _ => (
            "usage",
            exit::HTTP,
            "fix the request parameters".to_string(),
        ),
    };
    let retry = rl
        .get("retry-after")
        .and_then(|v| v.as_str())
        .map(|v| format!(" (retry-after {v})"))
        .unwrap_or_default();
    let mut e = RobotErr::new(
        kind,
        code,
        format!("HTTP {} for {where_}{retry}: {detail}", resp.status),
        hint,
    );
    e.http_status = Some(resp.status);
    Err(e)
}

fn robot_data(
    io: &IoArgs,
    r: &transport::Response,
    parsed: Option<serde_json::Value>,
) -> Result<serde_json::Value, RobotErr> {
    use sha2::{Digest, Sha256};
    if let Some(f) = &io.out_file {
        std::fs::write(f, &r.body).map_err(|e| {
            RobotErr::config(
                format!("cannot write {}: {e}", f.display()),
                "check the path",
            )
        })?;
        let sha: String = Sha256::digest(&r.body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        return Ok(
            json!({"path": f.display().to_string(), "size": r.body.len(),
            "sha256": sha, "content_type": r.content_type}),
        );
    }
    if r.body.is_empty() {
        return Ok(serde_json::Value::Null);
    }
    if let Some(v) = parsed {
        return Ok(v);
    }
    match std::str::from_utf8(&r.body) {
        Ok(s) if is_textual(r.content_type.as_deref()) => Ok(json!(s)),
        _ => Err(RobotErr::usage(
            "response is binary",
            "pass --output-file <path> to save it",
        )),
    }
}

fn read_url(c: &mut Ctx, file: Option<&std::path::Path>, stdin: bool) -> Result<String, RobotErr> {
    let bad =
        |m: String| RobotErr::usage(m, "use --redirect-url-file <path> or --redirect-url-stdin");
    match (file, stdin) {
        (Some(f), false) => {
            std::fs::read_to_string(f).map_err(|e| bad(format!("cannot read {}: {e}", f.display())))
        }
        (None, true) => {
            let mut b = String::new();
            c.stdin
                .read_to_string(&mut b)
                .map_err(|e| bad(format!("reading stdin: {e}")))?;
            Ok(b)
        }
        _ => Err(bad(
            "give exactly one of --redirect-url-file or --redirect-url-stdin".into(),
        )),
    }
}

fn token_summary(b: &TokenBlob, name: &str) -> serde_json::Value {
    json!({"authenticated": true, "profile": name, "username": b.username,
        "user_id": b.user_id, "access_token_expires_at": b.expires_at})
}

/// `auth login`: persist a pending attempt, print the authorize URL. With `--no-listen` that is
/// the one envelope. Otherwise the URL goes to stderr (a diagnostic, no secrets), the loopback
/// callback is bound, and ONE final envelope follows on stdout once the exchange is done.
fn robot_login(
    c: &mut Ctx,
    sc: &Scrubber,
    flag: &Option<String>,
    profile: &str,
    timeout: u64,
    no_listen: bool,
) -> RobotRes {
    let name = robot_profile(c, flag, Some(profile))?;
    let creds = robot::Creds::load(&c.env, &name, sc)?;
    let oauth_creds = creds.oauth()?;
    let path = robot::state_path(&c.env, &creds.suffix)?;
    let port = robot::redirect_port(&c.env, &creds.suffix)?;
    let redirect = oauth::redirect_uri(port);
    let pending = robot::begin(&path, &creds, &redirect, timeout)?;
    let url = oauth::authorization_url(
        &oauth_creds.oauth_origin,
        &oauth_creds.client_id,
        &redirect,
        &pending.state,
    );
    let mode = if no_listen { "manual" } else { "listen" };
    let mut data = json!({"authorize_url": url.as_str(), "redirect_uri": redirect,
        "expires_in": timeout, "mode": mode});
    let meta = json!({"operation": "auth login", "profile": name});
    if no_listen {
        data["next"] = json!(format!("open authorize_url, approve, then pass the final redirect URL to `hevy auth complete {name} --robot-mode --redirect-url-file <path>` (or --redirect-url-stdin)"));
        return Ok((data, meta));
    }
    let abort = |e: RobotErr| {
        if let Ok(_l) = robot::lock(&path) {
            let _ = robot::take_pending(&path, &creds);
        }
        e
    };
    let listener = oauth::bind_callback(port).map_err(|m| {
        abort(RobotErr::config(
            m,
            "free the redirect port, set HEVY_REDIRECT_PORT_<PROFILE> (it must match the registered redirect URI), or use --no-listen",
        ))
    })?;
    let _ = writeln!(c.err, "authorize_url: {url}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout);
    let cb = listener.wait(&pending.state, deadline).map_err(|m| {
        abort(RobotErr::new(
            "auth",
            exit::AUTH,
            m,
            "run `auth login` again",
        ))
    })?;
    sc.add(cb.code.expose());
    let res = robot::lock(&path).and_then(|_l| {
        robot::take_pending(&path, &creds).and_then(|_| robot::finish(&path, &creds, &cb.code))
    });
    cb.finish(res.is_ok());
    let b = res?;
    sc.add(&b.access_token);
    sc.add(&b.refresh_token);
    let mut d = token_summary(&b, &name);
    d["authorize_url"] = data["authorize_url"].clone();
    d["redirect_uri"] = data["redirect_uri"].clone();
    d["mode"] = data["mode"].clone();
    Ok((d, meta))
}

fn robot_complete(
    c: &mut Ctx,
    sc: &Scrubber,
    flag: &Option<String>,
    profile: &str,
    file: Option<&std::path::Path>,
    stdin: bool,
) -> RobotRes {
    let name = robot_profile(c, flag, Some(profile))?;
    let raw = read_url(c, file, stdin)?;
    let creds = robot::Creds::load(&c.env, &name, sc)?;
    creds.oauth()?;
    let path = robot::state_path(&c.env, &creds.suffix)?;
    let _l = robot::lock(&path)?;
    let pending = robot::read_state(&path)?.and_then(|s| s.pending);
    let Some(pending) = pending else {
        // reports "no pending authorization" (never started, or replayed)
        return Err(robot::take_pending(&path, &creds)
            .err()
            .expect("no pending attempt"));
    };
    // Validate the URL before consuming the attempt, so a typo does not burn it.
    let code = match robot::parse_redirect(&raw, &pending, sc) {
        Ok(v) => v,
        Err(e) if e.kind == "usage" => return Err(e),
        Err(e) => {
            let _ = robot::take_pending(&path, &creds);
            return Err(e);
        }
    };
    robot::take_pending(&path, &creds)?;
    let b = robot::finish(&path, &creds, &code)?;
    sc.add(&b.access_token);
    sc.add(&b.refresh_token);
    Ok((
        token_summary(&b, &name),
        json!({"operation": "auth complete", "profile": name}),
    ))
}

// ---------------- MCP server ----------------

fn mcp_upstream<'a>(
    c: &Ctx<'a>,
    flag: &Option<String>,
    robot: bool,
) -> Result<Box<dyn mcp::upstream::Upstream + 'a>, String> {
    use mcp::upstream::{KeyringCred, KeyringUpstream, RobotUpstream};
    if robot {
        let sc = Scrubber::default();
        let name = robot_profile(c, flag, None).map_err(|e| e.message)?;
        let creds = robot::Creds::load(&c.env, &name, &sc).map_err(|e| e.message)?;
        let declared_scopes = robot::get(&c.env, "SCOPES", &creds.suffix)
            .map(|s| {
                s.split([',', ' '])
                    .filter(|x| !x.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        return Ok(Box::new(RobotUpstream {
            creds,
            env: c.env.clone(),
            scrubber: sc,
            declared_scopes,
        }));
    }
    let s = open_session(c, flag).map_err(|f| f.message)?;
    let cred = match s.cred {
        Cred::Key(k) => KeyringCred::Key(k),
        Cred::Oauth(r) => {
            r.load()?; // fail at startup, not on the first tool call
            KeyringCred::Oauth(r)
        }
    };
    Ok(Box::new(KeyringUpstream {
        name: s.name,
        origin: s.origin,
        declared_scopes: s.declared_scopes,
        cred,
    }))
}

fn mcp_token_path(
    c: &Ctx,
    file: &Option<std::path::PathBuf>,
) -> Result<std::path::PathBuf, String> {
    match file {
        Some(p) => Ok(p.clone()),
        None => {
            profile::config_dir(|k| c.env.get(k).cloned()).map(|d| mcp::tokens::default_path(&d))
        }
    }
}

fn run_mcp(
    c: &mut Ctx,
    fmt: Format,
    robot: bool,
    profile: &Option<String>,
    action: McpAction,
) -> u8 {
    let res = match action {
        McpAction::Token { action } => mcp_token(c, action),
        McpAction::Serve(args) => mcp_serve(c, profile, robot, &args).map(|()| json!(null)),
    };
    let sc = Scrubber::default();
    match (res, robot) {
        (Ok(v), true) if v.is_null() => 0,
        (Ok(v), true) => robot_emit(c, &sc, Ok((v, json!({"operation": "mcp"})))),
        (Ok(v), false) => {
            if !v.is_null() {
                let _ = writeln!(
                    c.out,
                    "{}",
                    v.get("text").and_then(|t| t.as_str()).unwrap_or_default()
                );
            }
            0
        }
        (Err(m), true) => robot_emit(c, &sc, Err(RobotErr::config(m, "see `hevy mcp --help`"))),
        (Err(m), false) => {
            report(c, fmt, &usage(m));
            exit::USAGE
        }
    }
}

fn mcp_token(c: &mut Ctx, action: mcp::TokenAction) -> Result<serde_json::Value, String> {
    use mcp::tokens::{Grant, TokenStore};
    let reg = registry::load();
    match action {
        mcp::TokenAction::Create {
            name,
            tools,
            expires,
            token_file,
        } => {
            let grant = Grant::parse(&tools, &reg)?;
            let ttl = expires
                .as_deref()
                .map(mcp::tokens::parse_duration)
                .transpose()?;
            let store = TokenStore::new(mcp_token_path(c, &token_file)?);
            let token = store.create(&name, grant.clone(), ttl)?;
            let _ = writeln!(
                c.err,
                "token `{name}` created (tools: {}); shown once, store it now",
                grant.describe()
            );
            Ok(json!({"name": name, "token": token, "tools": grant.describe(), "text": token}))
        }
        mcp::TokenAction::List { token_file } => {
            let store = TokenStore::new(mcp_token_path(c, &token_file)?);
            let rows: Vec<_> = store
                .list()?
                .into_iter()
                .map(|e| {
                    json!({"name": e.name, "tools": e.tools.describe(), "created_at": e.created_at,
                    "expires_at": e.expires_at, "last_used": e.last_used})
                })
                .collect();
            let text = rows
                .iter()
                .map(|r| r.to_string())
                .collect::<Vec<_>>()
                .join("\n");
            Ok(json!({"tokens": rows, "text": text}))
        }
        mcp::TokenAction::Revoke { name, token_file } => {
            let store = TokenStore::new(mcp_token_path(c, &token_file)?);
            if !store.revoke(&name)? {
                return Err(format!("no token named `{name}`"));
            }
            Ok(json!({"revoked": name, "text": format!("revoked `{name}`")}))
        }
    }
}

fn mcp_serve(
    c: &mut Ctx,
    profile: &Option<String>,
    robot: bool,
    a: &mcp::ServeArgs,
) -> Result<(), String> {
    use mcp::{http, server::Core, tokens::TokenStore};
    let up = mcp_upstream(c, profile, robot)?;
    let tokens = TokenStore::new(mcp_token_path(c, &a.token_file)?);
    let core = Core::new(
        &*up,
        a.allow_write,
        a.limits(),
        Box::new(|| tokens.active_clients(oauth::now()).len()),
    );
    core.audit.add(Box::new(std::io::stderr()));
    if let Some(p) = &a.audit_file {
        core.audit.add_file(p)?;
    }
    let Some(addr) = a.listen else {
        let _ = writeln!(
            c.err,
            "hevy mcp: serving profile `{}` on stdio ({})",
            up.profile(),
            if a.allow_write {
                "read-write"
            } else {
                "read-only"
            }
        );
        let mut input = std::io::BufReader::new(&mut *c.stdin);
        return mcp::stdio::serve(&core, &mut input, c.out).map_err(|e| format!("stdio: {e}"));
    };
    let tls = match (&a.tls_cert, &a.tls_key) {
        (Some(cert), Some(key)) => Some(http::load_tls(cert, key)?),
        _ => None,
    };
    if let Some(w) = http::check_bind(&addr, tls.is_some(), a.insecure_allow_plaintext)? {
        let _ = writeln!(c.err, "{w}");
    }
    let listener =
        std::net::TcpListener::bind(addr).map_err(|e| format!("cannot bind {addr}: {e}"))?;
    if tokens.list()?.is_empty() {
        let _ = writeln!(
            c.err,
            "hevy mcp: no client tokens yet; create one with `hevy mcp token create <name>`"
        );
    }
    let cfg = http::HttpConfig {
        allow_origins: a.allow_origin.clone(),
        allow_hosts: a.allow_host.clone(),
        max_clients: a.max_clients,
        max_body: a.max_body,
        idle_secs: a.session_idle,
        tls,
        ..Default::default()
    };
    mcp::install_signal_handlers();
    let _ = writeln!(
        c.err,
        "hevy mcp: listening on {addr} for profile `{}` ({})",
        up.profile(),
        if a.allow_write {
            "read-write"
        } else {
            "read-only"
        }
    );
    http::serve(&listener, &core, &tokens, &cfg, &mcp::STOP).map_err(|e| format!("serve: {e}"))?;
    tokens.flush_last_used();
    let _ = writeln!(c.err, "hevy mcp: shut down");
    Ok(())
}
