mod firewall;
mod probe;
mod store;
mod web;

use probe::Probe;
use serde::{Deserialize, Serialize};
use std::{
    env, io,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    time::{Duration, Instant},
};
use store::{Event, EventLevel, State, Store, now};
use tokio::sync::oneshot;

const PORT: u16 = 9087;
const DEFAULT_OVERRIDE_MINUTES: u32 = 5;
const HEARTBEAT: Duration = Duration::from_secs(5);
const FIREWALL_RECHECK: Duration = Duration::from_secs(60);
const PRUNE_INTERVAL: Duration = Duration::from_secs(300);

#[derive(Deserialize)]
struct Settings {
    expected_ip: Option<IpAddr>,
    interval_seconds: u32,
}

enum Action {
    Status,
    Events {
        before: Option<i64>,
        level: Option<EventLevel>,
    },
    EventPage {
        page: u64,
        anchor: Option<i64>,
        level: Option<EventLevel>,
    },
    Settings(Settings),
    Override(u32),
    Check,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Reply {
    Status(Status),
    Events {
        events: Vec<Event>,
        next: Option<i64>,
    },
    EventPage(store::EventPage),
}

#[derive(Serialize)]
struct Status {
    state: State,
    mode: &'static str,
    firewall_error: Option<String>,
    server_time: i64,
    default_override_minutes: u32,
}

struct Request {
    action: Action,
    reply: oneshot::Sender<Result<Reply, String>>,
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [first, second, third, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_documentation()
                && !ip.is_multicast()
                && first != 0
                && first < 240
                && !(first == 100 && (64..=127).contains(&second))
                && !(first == 198 && matches!(second, 18 | 19))
                && !(first == 192 && second == 0 && third == 0)
        }
        IpAddr::V6(ip) => {
            ip.segments()[0] & 0xe000 == 0x2000 && ip.segments()[..2] != [0x2001, 0x0db8]
        }
    }
}

struct Monitor {
    store: Store,
    state: State,
    probe: Probe,
    configured: Option<bool>,
    observed_block: Option<bool>,
    firewall_error: Option<String>,
    next_check: Instant,
    next_heartbeat: Instant,
    next_rule_check: Instant,
    next_prune: Instant,
}

impl Monitor {
    fn new(store: Store, state: State, probe: Probe) -> Self {
        let start = Instant::now();
        Self {
            store,
            state,
            probe,
            configured: None,
            observed_block: None,
            firewall_error: None,
            next_check: start,
            next_heartbeat: start,
            next_rule_check: start,
            next_prune: start,
        }
    }

    fn event(&mut self, level: &str, message: &str) {
        if let Err(error) = self.store.event(now(), level, message) {
            eprintln!("SQLite event: {error}");
        }
    }

    fn persist(&mut self, state: State, level: &str, message: &str) -> Result<(), String> {
        self.store
            .save(&state, now(), level, message)
            .map_err(|error| format!("SQLite: {error}"))?;
        self.state = state;
        Ok(())
    }

    fn apply_firewall(&mut self, force: bool) -> Result<(), String> {
        let current = now();
        let armed = self.state.expected_ip.is_some();
        let block = self.state.should_block(current);
        let verify_rules =
            force || self.configured != Some(armed) || Instant::now() >= self.next_rule_check;

        if armed {
            // Renew before attaching the hooks so a confirmed-IP session stays open.
            firewall::set_lease(firewall::lease_seconds(
                block,
                self.state.override_until,
                current,
            ))?;
        } else if verify_rules {
            // Keep traffic available while removing any hooks from a prior configuration.
            firewall::set_lease(firewall::lease_seconds(false, None, current))?;
        }
        if verify_rules {
            firewall::configure(armed)?;
            self.configured = Some(armed);
            self.next_rule_check = Instant::now() + FIREWALL_RECHECK;
        }
        if self.observed_block != Some(block) && (armed || self.observed_block == Some(true)) {
            self.event(
                if block { "alert" } else { "info" },
                if block {
                    "firewalld 已限制公网流量"
                } else {
                    "firewalld 已放行公网流量"
                },
            );
        }
        self.observed_block = Some(block);
        Ok(())
    }

    fn reconcile(&mut self, force: bool) {
        let error = self.apply_firewall(force).err();
        if self.firewall_error != error {
            if let Some(ref error) = error {
                self.event("alert", &format!("firewalld 状态更新失败。{error}"));
                eprintln!("firewalld: {error}");
            } else {
                self.event("info", "firewalld 状态已恢复");
            }
            self.firewall_error = error;
        }
        self.next_heartbeat = Instant::now() + HEARTBEAT;
    }

    fn check(&mut self) -> Result<(), String> {
        let result = self.probe.address(self.state.expected_ip);
        let mut state = self.state.clone();
        let (level, message) = state.observe(result, now());
        let interval = if state.override_until.is_some() {
            state.interval_seconds.min(15)
        } else {
            state.interval_seconds
        };
        self.next_check = Instant::now() + Duration::from_secs(interval.into());
        if let Err(error) = self.store.save(&state, now(), level, &message) {
            if state.needs_block {
                self.state.needs_block = true;
                self.state.last_ip = state.last_ip;
                self.state.checked_at = state.checked_at;
                self.state.probe_error = state.probe_error;
            }
            self.next_check = Instant::now() + HEARTBEAT;
            self.reconcile(false);
            return Err(format!("检测结果暂时无法写入 SQLite，将重试。{error}"));
        }
        self.state = state;
        self.reconcile(false);
        Ok(())
    }

    fn status(&self) -> Reply {
        let current = now();
        let mode = if self.firewall_error.is_some() {
            "firewall_error"
        } else if self.state.expected_ip.is_none() {
            "monitoring"
        } else if self
            .state
            .override_until
            .is_some_and(|until| until > current)
        {
            "override"
        } else if self.state.should_block(current) {
            "blocked"
        } else {
            "open"
        };
        Reply::Status(Status {
            state: self.state.clone(),
            mode,
            firewall_error: self.firewall_error.clone(),
            server_time: current,
            default_override_minutes: DEFAULT_OVERRIDE_MINUTES,
        })
    }

    fn handle(&mut self, action: Action) -> Result<Reply, String> {
        match action {
            Action::Status => Ok(self.status()),
            Action::Events { before, level } => {
                let (events, next) = self
                    .store
                    .events(now(), before, level)
                    .map_err(|error| error.to_string())?;
                Ok(Reply::Events { events, next })
            }
            Action::EventPage {
                page,
                anchor,
                level,
            } => self
                .store
                .event_page(now(), page, anchor, level)
                .map(Reply::EventPage)
                .map_err(|error| error.to_string()),
            Action::Settings(settings) => {
                let mut state = self.state.clone();
                if settings.expected_ip != state.expected_ip {
                    state.override_until = None;
                    state.needs_block = settings.expected_ip.is_some();
                }
                state.expected_ip = settings.expected_ip;
                state.interval_seconds = settings.interval_seconds;
                let expected = state
                    .expected_ip
                    .map_or_else(|| "未设置".into(), |ip| ip.to_string());
                self.persist(
                    state,
                    "info",
                    &format!(
                        "保存设置。预期公网 IP {expected}，检测间隔 {} 秒",
                        settings.interval_seconds
                    ),
                )?;
                self.check()?;
                Ok(self.status())
            }
            Action::Override(minutes) => {
                if self.state.expected_ip.is_none() {
                    return Err("请先设置预期公网 IP".into());
                }
                let mut state = self.state.clone();
                state.override_until = Some(now() + i64::from(minutes) * 60);
                self.persist(state, "info", &format!("请求临时放行公网 {minutes} 分钟"))?;
                self.reconcile(false);
                self.next_check = Instant::now();
                Ok(self.status())
            }
            Action::Check => {
                self.check()?;
                Ok(self.status())
            }
        }
    }

    fn run(mut self, requests: Receiver<Request>) {
        loop {
            let current = now();
            let expired = self
                .state
                .override_until
                .is_some_and(|until| until <= current);
            if expired {
                let mut state = self.state.clone();
                state.override_until = None;
                if let Err(error) = self.persist(state, "info", "临时放行已到期") {
                    eprintln!("{error}");
                }
            }
            if expired || Instant::now() >= self.next_heartbeat {
                self.reconcile(false);
            }
            if Instant::now() >= self.next_prune {
                if let Err(error) = self.store.prune(current) {
                    eprintln!("SQLite retention: {error}");
                }
                self.next_prune = Instant::now() + PRUNE_INTERVAL;
            }
            if Instant::now() >= self.next_check
                && let Err(error) = self.check()
            {
                eprintln!("{error}");
            }
            let mut wait = self
                .next_check
                .min(self.next_heartbeat)
                .min(self.next_prune)
                .saturating_duration_since(Instant::now());
            if let Some(until) = self.state.override_until {
                wait = wait.min(Duration::from_secs((until - now()).max(1) as u64));
            }
            match requests.recv_timeout(wait) {
                Ok(request) => {
                    let _ = request.reply.send(self.handle(request.action));
                }
                Err(RecvTimeoutError::Timeout) => (),
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match env::args().nth(1).as_deref() {
        Some("init-sets") => {
            return firewall::init_sets()
                .map_err(io::Error::other)
                .map_err(Into::into);
        }
        Some("cleanup") => {
            return firewall::cleanup()
                .map_err(io::Error::other)
                .map_err(Into::into);
        }
        Some(_) => return Err(io::Error::other("unknown command").into()),
        None => (),
    }
    let root = PathBuf::from(
        env::var_os("STATE_DIRECTORY").unwrap_or_else(|| "/var/lib/network-limit".into()),
    );
    let store = Store::open(&root.join("state.sqlite3"))?;
    let state = store.state()?;
    let probe = Probe::get().map_err(io::Error::other)?;
    let address = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORT);
    let listener = tokio::net::TcpListener::bind(address).await?;
    let (sender, receiver): (SyncSender<Request>, _) = mpsc::sync_channel(16);
    let worker = Monitor::new(store, state, probe);
    let task = tokio::task::spawn_blocking(move || worker.run(receiver));
    tokio::select! {
        result = axum::serve(listener, web::router(sender)) => result?,
        result = task => {
            result?;
            return Err(io::Error::other("monitor stopped").into());
        }
    }
    Ok(())
}
