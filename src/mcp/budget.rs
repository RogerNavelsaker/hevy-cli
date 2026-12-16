//! Shared upstream request budget with a fair per-client share, plus a short-lived GET cache with
//! single-flight. Hevy documents no rate-limit headers, so limits are configured here and an
//! upstream HTTP 429 (with `Retry-After`) blocks every client until it elapses.

use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};

pub const DAY: u64 = 86_400;

#[derive(Clone, Debug)]
pub struct Limits {
    /// Requests per `window_secs` (shared by all clients).
    pub per_window: u64,
    pub window_secs: u64,
    pub per_day: u64,
    pub cache_ttl_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            per_window: 100,
            window_secs: 900,
            per_day: 1000,
            cache_ttl_secs: 5,
        }
    }
}

#[derive(Default)]
struct State {
    /// (unix time, client) of every upstream call in the last 24h.
    calls: VecDeque<(u64, String)>,
    blocked_until: u64,
}

pub struct Budget {
    limits: Limits,
    state: Mutex<State>,
}

impl Budget {
    pub fn new(limits: Limits) -> Self {
        Budget {
            limits,
            state: Mutex::new(State::default()),
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reserve one upstream call for `client`. Each of `clients` known clients may use at most an
    /// equal share of the window and daily limits. `Err(secs)` = retry after that many seconds.
    pub fn acquire(&self, client: &str, now: u64, clients: usize) -> Result<(), u64> {
        let mut s = self.lock();
        while s.calls.front().is_some_and(|(t, _)| *t + DAY <= now) {
            s.calls.pop_front();
        }
        if s.blocked_until > now {
            return Err(s.blocked_until - now);
        }
        let n = clients.max(1) as u64;
        let share = |limit: u64| (limit / n).max(1);
        let l = &self.limits;
        let count = |since: u64, who: Option<&str>| {
            s.calls
                .iter()
                .filter(|(t, c)| *t > since && who.is_none_or(|w| w == c))
                .count() as u64
        };
        let win_start = now.saturating_sub(l.window_secs);
        let oldest_in = |since: u64, who: Option<&str>, span: u64| {
            s.calls
                .iter()
                .find(|(t, c)| *t > since && who.is_none_or(|w| w == c))
                .map_or(1, |(t, _)| (t + span).saturating_sub(now).max(1))
        };
        let day_start = now.saturating_sub(DAY);
        if count(win_start, None) >= l.per_window {
            return Err(oldest_in(win_start, None, l.window_secs));
        }
        if count(win_start, Some(client)) >= share(l.per_window) {
            return Err(oldest_in(win_start, Some(client), l.window_secs));
        }
        if count(day_start, None) >= l.per_day {
            return Err(oldest_in(day_start, None, DAY));
        }
        if count(day_start, Some(client)) >= share(l.per_day) {
            return Err(oldest_in(day_start, Some(client), DAY));
        }
        s.calls.push_back((now, client.to_string()));
        Ok(())
    }

    /// Upstream said 429: refuse all upstream calls for `secs`.
    pub fn block(&self, now: u64, secs: u64) {
        let mut s = self.lock();
        s.blocked_until = s.blocked_until.max(now + secs);
    }

    pub fn status(&self, now: u64, clients: usize) -> Value {
        let s = self.lock();
        let l = &self.limits;
        let used = |span: u64| s.calls.iter().filter(|(t, _)| *t + span > now).count();
        json!({
            "window": {"seconds": l.window_secs, "limit": l.per_window, "used": used(l.window_secs)},
            "day": {"limit": l.per_day, "used": used(DAY)},
            "per_client_share": {
                "window": (l.per_window / clients.max(1) as u64).max(1),
                "day": (l.per_day / clients.max(1) as u64).max(1),
            },
            "blocked_for_seconds": s.blocked_until.saturating_sub(now),
        })
    }
}

/// A successful upstream response, as cached and shared between callers.
#[derive(Clone, Debug)]
pub struct Reply {
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

pub type Outcome<E> = Result<Reply, E>;

struct Flight<E> {
    done: Mutex<Option<Outcome<E>>>,
    cv: Condvar,
}

struct Inner<E> {
    cache: HashMap<String, (u64, Reply)>,
    flights: HashMap<String, Arc<Flight<E>>>,
}

pub struct Cache<E> {
    ttl: u64,
    inner: Mutex<Inner<E>>,
}

impl<E: Clone> Cache<E> {
    pub fn new(ttl_secs: u64) -> Self {
        Cache {
            ttl: ttl_secs,
            inner: Mutex::new(Inner {
                cache: HashMap::new(),
                flights: HashMap::new(),
            }),
        }
    }

    pub fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cache
            .clear();
    }

    /// Serve `key` from the cache, join an identical in-flight call, or run `fetch` (once for
    /// all concurrent callers). Only successes are cached, and only for `ttl` seconds.
    pub fn get_or_fetch(
        &self,
        key: &str,
        now: impl Fn() -> u64,
        fetch: impl FnOnce() -> Outcome<E>,
    ) -> Outcome<E> {
        let flight = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((at, r)) = g.cache.get(key) {
                if *at + self.ttl > now() {
                    return Ok(r.clone());
                }
            }
            if let Some(f) = g.flights.get(key) {
                let f = f.clone();
                drop(g);
                let mut d = f.done.lock().unwrap_or_else(|e| e.into_inner());
                while d.is_none() {
                    d = f.cv.wait(d).unwrap_or_else(|e| e.into_inner());
                }
                return d.clone().expect("flight finished");
            }
            let f = Arc::new(Flight {
                done: Mutex::new(None),
                cv: Condvar::new(),
            });
            g.flights.insert(key.to_string(), f.clone());
            f
        };
        let out = fetch();
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.flights.remove(key);
            if let (Ok(r), true) = (&out, self.ttl > 0) {
                let t = now();
                g.cache.retain(|_, (at, _)| *at + self.ttl > t);
                g.cache.insert(key.to_string(), (t, r.clone()));
            }
        }
        *flight.done.lock().unwrap_or_else(|e| e.into_inner()) = Some(out.clone());
        flight.cv.notify_all();
        out
    }
}
