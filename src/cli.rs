//! Command-line front end. All I/O and credential access is injected via [`Ctx`] so the
//! whole CLI can be driven against a mock credential store and loopback servers.

use crate::credstore::{CredentialStore, Secret};
use crate::profile::{self, Config, Profile};
use crate::registry::{self, Operation};
use crate::request::{self, Body, Params, Prepared};
use crate::transport::{self, Error};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::collections::HashMap;
use std::io::{Read, Write};

/// Everything the CLI touches outside its own process state.
pub struct Ctx<'a> {
    pub env: HashMap<String, String>,
    pub store: &'a dyn CredentialStore,
    pub stdin: &'a mut dyn Read,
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
    about = "Hevy CLI (registry-driven REST access to the Hevy public API, API-key profiles)"
)]
struct Cli {
    /// Profile to use; also HEVY_PROFILE, else the default set by `auth use`
    #[arg(long, global = true)]
    profile: Option<String>,
    /// Output format for list/describe/status and error reports
    #[arg(long, value_enum, global = true)]
    output: Option<Format>,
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
    #[arg(long)]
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
    },
    /// Store (or replace) the profile's API key; hidden prompt, or first stdin line when piped
    Login { name: String },
    /// List profiles (never shows keys)
    List,
    /// Show the selected profile and whether its key is stored (no network)
    Status,
    /// Delete the profile's stored key (the profile itself is kept)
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

/// A resolved profile plus its key, ready to make requests.
struct Session {
    origin: url::Url,
    key: Secret,
}

fn open_session(c: &Ctx, flag: &Option<String>) -> Res<Session> {
    let (_, cfg) = load_config(c)?;
    let name = select_profile(c, flag, &cfg)?;
    let p = &cfg.profiles[&name];
    let bound = bound_origin(&name, p)?;
    // The HEVY_API_KEY-style env var is deliberately never consulted.
    let key = c.store.get(&bound, &name).map_err(creds)?.ok_or_else(|| {
        creds(format!(
            "profile `{name}` has no stored key for {bound}; run `hevy auth login {name}`"
        ))
    })?;
    let origin = transport::parse_origin(&bound).map_err(|e| creds(e.to_string()))?;
    Ok(Session { origin, key })
}

fn send(c: &mut Ctx, sess: &Session, io: &IoArgs, prepared: Prepared) -> Res {
    let redact = |s: &str| sess.key.redact(s);
    // The key is only ever attached to requests on the profile's own origin.
    let resp = transport::execute(&sess.origin, &prepared, Some(sess.key.expose())).map_err(
        |e| match e {
            Error::Usage(m) => usage(redact(&m)),
            e => fail(exit::TRANSPORT, "transport", redact(&e.to_string())),
        },
    )?;
    if !(200..300).contains(&resp.status) {
        return Err(http_failure(
            resp.status,
            &prepared.method,
            resp.final_url.path(),
            redact(&String::from_utf8_lossy(&resp.body)),
        ));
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

/// Read a key without echo (tty) or as the first stdin line (piped). Never from argv or env.
fn read_key(c: &mut Ctx, label: &str) -> Res<Secret> {
    let raw = if c.interactive {
        rpassword::prompt_password(format!("Hevy API key for `{label}` (input hidden): "))
            .map_err(|e| usage(format!("reading API key: {e}")))?
    } else {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        // Byte-wise so we never consume past the first line.
        while c
            .stdin
            .read(&mut byte)
            .map_err(|e| usage(format!("reading API key from stdin: {e}")))?
            == 1
        {
            if byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        String::from_utf8(line).map_err(|_| usage("API key is not valid UTF-8"))?
    };
    let key = raw.trim();
    if key.is_empty() || key.chars().any(char::is_control) {
        return Err(usage("API key is empty or contains control characters"));
    }
    Ok(Secret::new(key))
}

fn key_state(c: &Ctx, name: &str, p: &Profile) -> &'static str {
    let Ok(origin) = bound_origin(name, p) else {
        return "unavailable";
    };
    match c.store.get(&origin, name) {
        Ok(Some(_)) => "stored",
        Ok(None) => "missing",
        Err(_) => "unavailable",
    }
}

fn existing<'a>(cfg: &'a Config, name: &str) -> Res<&'a Profile> {
    profile::validate_name(name).map_err(usage)?;
    cfg.profiles
        .get(name)
        .ok_or_else(|| usage(format!("unknown profile `{name}`; see `hevy auth list`")))
}

fn run_auth(c: &mut Ctx, fmt: Format, flag: &Option<String>, action: AuthAction) -> Res {
    match action {
        AuthAction::Create { name, base_url } => {
            profile::validate_name(&name).map_err(usage)?;
            let base_url = profile::normalize_origin(&base_url).map_err(usage)?;
            let (path, mut cfg) = load_config(c)?;
            if cfg.profiles.contains_key(&name) {
                return Err(usage(format!(
                    "profile `{name}` exists; use `hevy auth login {name}` to replace its key"
                )));
            }
            cfg.profiles.insert(name.clone(), Profile { base_url });
            cfg.save(&path).map_err(creds)?;
            say(
                c,
                format!("created profile `{name}`; run `hevy auth login {name}`"),
            )
        }
        AuthAction::Login { name } => {
            let (_, cfg) = load_config(c)?;
            let p = existing(&cfg, &name)?;
            let origin = bound_origin(&name, p)?;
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
                    )
                })
                .collect();
            if fmt == Format::Json {
                let v: Vec<_> = rows
                    .iter()
                    .map(|(n, u, k, d)| json!({"name": n, "base_url": u, "key": k, "default": d}))
                    .collect();
                return print_json(c, &json!(v));
            }
            for (n, u, k, d) in rows {
                say(
                    c,
                    format!("{n}{}\t{u}\tkey: {k}", if d { " (default)" } else { "" }),
                )?;
            }
            Ok(())
        }
        AuthAction::Status => {
            let (_, cfg) = load_config(c)?;
            let name = select_profile(c, flag, &cfg)?;
            let p = &cfg.profiles[&name];
            let state = key_state(c, &name, p);
            if fmt == Format::Json {
                let v = json!({"name": name, "base_url": p.base_url, "key": state,
                    "default": cfg.default_profile.as_deref() == Some(name.as_str())});
                return print_json(c, &v);
            }
            say(
                c,
                format!("profile: {name}\nbase url: {}\nkey: {state}", p.base_url),
            )
        }
        AuthAction::Logout { name } => {
            let (_, cfg) = load_config(c)?;
            let origin = bound_origin(&name, existing(&cfg, &name)?)?;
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
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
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
    match dispatch(c, fmt, &profile, cli.command, call) {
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
    let sess = open_session(c, profile)?;
    send(c, &sess, &io, prepared)
}
