//! Loopback-only mock HTTP/1.1 server. Never touches a real Hevy server.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(body: &str) -> Self {
        Reply {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: body.as_bytes().to_vec(),
        }
    }
    pub fn status(status: u16, body: &str) -> Self {
        Reply {
            status,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: body.as_bytes().to_vec(),
        }
    }
    pub fn redirect(status: u16, location: &str) -> Self {
        Reply {
            status,
            headers: vec![("Location".into(), location.into())],
            body: Vec::new(),
        }
    }
    pub fn binary(content_type: &str, body: &[u8]) -> Self {
        Reply {
            status: 200,
            headers: vec![("Content-Type".into(), content_type.into())],
            body: body.to_vec(),
        }
    }
}

pub struct Mock {
    pub origin: String,
    pub log: Arc<Mutex<Vec<Recorded>>>,
}

impl Mock {
    pub fn start(handler: impl Fn(&Recorded) -> Reply + Send + 'static) -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                if let Some(rec) = read_request(&stream) {
                    let reply = handler(&rec);
                    log2.lock().unwrap().push(rec);
                    write_reply(stream, reply);
                }
            }
        });
        Mock { origin, log }
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.log.lock().unwrap().clone()
    }
}

fn read_request(mut s: &TcpStream) -> Option<Recorded> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some(Recorded {
        method,
        target,
        headers,
        body,
    })
}

fn write_reply(mut s: TcpStream, r: Reply) {
    let mut out = format!("HTTP/1.1 {} X\r\nConnection: close\r\n", r.status);
    for (k, v) in &r.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", r.body.len()));
    let _ = s.write_all(out.as_bytes());
    let _ = s.write_all(&r.body);
}

// ---- in-process CLI harness (mock credential store, temp config dir) ----

use hevy_cli::cli::{self, Ctx};
use hevy_cli::credstore::{CredentialStore, MemStore};
use std::collections::HashMap;

pub struct Output {
    pub code: u8,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub fn out(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn err(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

/// One simulated user machine: a config dir plus an in-memory credential store.
pub struct Machine {
    pub store: std::sync::Arc<MemStore>,
    pub config_dir: std::path::PathBuf,
}

impl Machine {
    pub fn new(tag: &str) -> Machine {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let config_dir =
            std::env::temp_dir().join(format!("hevy-cli-cfg-{}-{tag}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&config_dir);
        Machine {
            store: std::sync::Arc::new(MemStore::default()),
            config_dir,
        }
    }

    /// Another config dir sharing this machine's credential store.
    pub fn sibling(&self, tag: &str) -> Machine {
        Machine {
            store: self.store.clone(),
            ..Machine::new(tag)
        }
    }

    pub fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Output {
        self.run_env(args, stdin, &[])
    }

    pub fn run_env(&self, args: &[&str], stdin: Option<&[u8]>, extra: &[(&str, &str)]) -> Output {
        let store: &dyn CredentialStore = &*self.store;
        self.run_with_store(store, args, stdin, extra)
    }

    pub fn run_with_store(
        &self,
        store: &dyn CredentialStore,
        args: &[&str],
        stdin: Option<&[u8]>,
        extra: &[(&str, &str)],
    ) -> Output {
        self.run_full(store, args, stdin, extra, None)
    }

    /// Like `run` but with a stand-in for the system browser.
    pub fn run_browser(
        &self,
        args: &[&str],
        stdin: Option<&[u8]>,
        browser: &hevy_cli::cli::BrowserFn,
    ) -> Output {
        let store: &dyn CredentialStore = &*self.store;
        self.run_full(store, args, stdin, &[], Some(browser))
    }

    pub fn run_full(
        &self,
        store: &dyn CredentialStore,
        args: &[&str],
        stdin: Option<&[u8]>,
        extra: &[(&str, &str)],
        browser: Option<&hevy_cli::cli::BrowserFn>,
    ) -> Output {
        let mut env: HashMap<String, String> = HashMap::new();
        env.insert(
            "HEVY_CONFIG_DIR".into(),
            self.config_dir.to_string_lossy().into_owned(),
        );
        for (k, v) in extra {
            env.insert((*k).into(), (*v).into());
        }
        let mut input = stdin.unwrap_or_default();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut ctx = Ctx {
            env,
            store,
            stdin: &mut input,
            browser,
            interactive: false,
            stdout_is_tty: false,
            out: &mut out,
            err: &mut err,
        };
        let argv = std::iter::once("hevy")
            .chain(args.iter().copied())
            .map(Into::into)
            .collect();
        let code = cli::run(argv, &mut ctx);
        Output {
            code,
            stdout: out,
            stderr: err,
        }
    }

    /// `auth create NAME --base-url ORIGIN` then `auth login NAME` with `key` on stdin.
    pub fn create(&self, name: &str, origin: &str, key: &str) {
        let o = self.run(&["auth", "create", name, "--base-url", origin], None);
        assert_eq!(o.code, 0, "{}", o.err());
        let o = self.run(
            &["auth", "login", name],
            Some(format!("{key}\n").as_bytes()),
        );
        assert_eq!(o.code, 0, "{}", o.err());
    }
}
