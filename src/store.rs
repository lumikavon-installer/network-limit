use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

pub const RETENTION_SECONDS: i64 = 7 * 24 * 60 * 60;
const INFO_EVENT_LIMIT: i64 = 1000;
const EVENT_PAGE_SIZE: usize = 100;
const HISTORY_PAGE_SIZE: u64 = 25;

#[derive(Clone, Debug, Serialize)]
pub struct State {
    pub expected_ip: Option<IpAddr>,
    pub interval_seconds: u32,
    pub needs_block: bool,
    pub override_until: Option<i64>,
    pub last_ip: Option<IpAddr>,
    pub checked_at: Option<i64>,
    pub probe_error: Option<String>,
}

impl State {
    pub fn should_block(&self, now: i64) -> bool {
        self.expected_ip.is_some()
            && self.needs_block
            && self.override_until.is_none_or(|until| now >= until)
    }

    pub fn observe(&mut self, result: Result<IpAddr, String>, now: i64) -> (&'static str, String) {
        self.checked_at = Some(now);
        match result {
            Ok(ip) => {
                let previous_ip = self.last_ip.replace(ip);
                self.probe_error = None;
                if let Some(expected) = self.expected_ip {
                    if ip == expected {
                        let recovering = self.needs_block || self.override_until.is_some();
                        self.needs_block = false;
                        self.override_until = None;
                        if recovering {
                            return ("info", format!("公网 IP 已恢复为 {ip}"));
                        }
                    } else {
                        let changed = !self.needs_block || previous_ip != Some(ip);
                        self.needs_block = true;
                        let level = if changed { "alert" } else { "info" };
                        return (level, format!("公网 IP 为 {ip}，预期为 {expected}"));
                    }
                }
                ("info", format!("检测到公网 IP {ip}"))
            }
            Err(error) => {
                let level = if self.probe_error.as_ref() == Some(&error) {
                    "info"
                } else {
                    "alert"
                };
                self.probe_error = Some(error.clone());
                (level, format!("公网 IP 查询失败。{error}"))
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventLevel {
    Info,
    Alert,
}

impl EventLevel {
    fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Alert => "alert",
        }
    }
}

#[derive(Serialize)]
pub struct Event {
    pub id: i64,
    pub time: i64,
    pub level: String,
    pub message: String,
}

impl Event {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            time: row.get(1)?,
            level: row.get(2)?,
            message: row.get(3)?,
        })
    }
}

#[derive(Serialize)]
pub struct EventPage {
    events: Vec<Event>,
    page: u64,
    total_pages: u64,
    total: u64,
    anchor: i64,
}

pub struct Store(Connection);

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 3000;
             PRAGMA secure_delete = ON;
             CREATE TABLE IF NOT EXISTS state (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 expected_ip TEXT,
                 interval_seconds INTEGER NOT NULL DEFAULT 10,
                 needs_block INTEGER NOT NULL DEFAULT 0,
                 override_until INTEGER,
                 last_ip TEXT,
                 checked_at INTEGER,
                 probe_error TEXT
             );
             INSERT OR IGNORE INTO state (id, interval_seconds) VALUES (1, 10);
             CREATE TABLE IF NOT EXISTS events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 time INTEGER NOT NULL,
                 level TEXT NOT NULL,
                 message TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS events_time ON events(time);
             CREATE INDEX IF NOT EXISTS events_info_id ON events(id) WHERE level = 'info';",
        )?;
        Self::trim_info(&connection)?;
        Ok(Self(connection))
    }

    pub fn state(&self) -> rusqlite::Result<State> {
        self.0.query_row(
            "SELECT expected_ip, interval_seconds, needs_block, override_until,
                    last_ip, checked_at, probe_error FROM state WHERE id = 1",
            [],
            |row| {
                let ip = |column| -> rusqlite::Result<Option<IpAddr>> {
                    row.get::<_, Option<String>>(column)?
                        .map(|address| {
                            address.parse().map_err(|error| {
                                rusqlite::Error::FromSqlConversionFailure(
                                    column,
                                    rusqlite::types::Type::Text,
                                    Box::new(error),
                                )
                            })
                        })
                        .transpose()
                };
                Ok(State {
                    expected_ip: ip(0)?,
                    interval_seconds: row.get(1)?,
                    needs_block: row.get(2)?,
                    override_until: row.get(3)?,
                    last_ip: ip(4)?,
                    checked_at: row.get(5)?,
                    probe_error: row.get(6)?,
                })
            },
        )
    }

    pub fn save(
        &mut self,
        state: &State,
        now: i64,
        level: &str,
        message: &str,
    ) -> rusqlite::Result<()> {
        let transaction = self.0.transaction()?;
        transaction.execute(
            "UPDATE state SET expected_ip = ?1, interval_seconds = ?2, needs_block = ?3,
                 override_until = ?4, last_ip = ?5, checked_at = ?6, probe_error = ?7 WHERE id = 1",
            params![
                state.expected_ip.map(|ip| ip.to_string()),
                state.interval_seconds,
                state.needs_block,
                state.override_until,
                state.last_ip.map(|ip| ip.to_string()),
                state.checked_at,
                state.probe_error
            ],
        )?;
        Self::insert(&transaction, now, level, message)?;
        transaction.commit()
    }

    pub fn event(&mut self, now: i64, level: &str, message: &str) -> rusqlite::Result<()> {
        let transaction = self.0.transaction()?;
        Self::insert(&transaction, now, level, message)?;
        transaction.commit()
    }

    fn insert(
        transaction: &Transaction<'_>,
        now: i64,
        level: &str,
        message: &str,
    ) -> rusqlite::Result<()> {
        transaction.execute(
            "INSERT INTO events (time, level, message) VALUES (?1, ?2, ?3)",
            params![now, level, message],
        )?;
        if level == "info" {
            Self::trim_info(transaction)?;
        }
        Ok(())
    }

    fn trim_info(connection: &Connection) -> rusqlite::Result<()> {
        connection.execute(
            "DELETE FROM events WHERE level = 'info' AND id <= (
                 SELECT id FROM events WHERE level = 'info' ORDER BY id DESC LIMIT 1 OFFSET ?1
             )",
            [INFO_EVENT_LIMIT],
        )?;
        Ok(())
    }

    pub fn prune(&self, now: i64) -> rusqlite::Result<()> {
        self.0.execute(
            "DELETE FROM events WHERE time <= ?1",
            [now - RETENTION_SECONDS],
        )?;
        self.0.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
    }

    pub fn events(
        &self,
        now: i64,
        before: Option<i64>,
        level: Option<EventLevel>,
    ) -> rusqlite::Result<(Vec<Event>, Option<i64>)> {
        let level = level.map(EventLevel::as_str);
        let mut statement = self.0.prepare_cached(
            "SELECT id, time, level, message FROM events WHERE time > ?1 AND id < ?2
             AND (?3 IS NULL OR level = ?3) ORDER BY id DESC LIMIT ?4",
        )?;
        let mut events: Vec<Event> = statement
            .query_map(
                params![
                    now - RETENTION_SECONDS,
                    before.unwrap_or(i64::MAX),
                    level,
                    EVENT_PAGE_SIZE + 1,
                ],
                Event::from_row,
            )?
            .collect::<rusqlite::Result<_>>()?;
        let next = events
            .get(EVENT_PAGE_SIZE)
            .map(|_| events[EVENT_PAGE_SIZE - 1].id);
        events.truncate(EVENT_PAGE_SIZE);
        Ok((events, next))
    }

    pub fn event_page(
        &mut self,
        now: i64,
        page: u64,
        anchor: Option<i64>,
        level: Option<EventLevel>,
    ) -> rusqlite::Result<EventPage> {
        let cutoff = now - RETENTION_SECONDS;
        let level = level.map(EventLevel::as_str);
        let transaction = self.0.transaction()?;
        let (total, newest): (u64, Option<i64>) = transaction.query_row(
            "SELECT COUNT(*), MAX(id) FROM events WHERE time > ?1 AND id <= ?2
             AND (?3 IS NULL OR level = ?3)",
            params![cutoff, anchor.unwrap_or(i64::MAX), level],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let anchor = newest.map_or(0, |id| anchor.unwrap_or(id));
        let total_pages = total.div_ceil(HISTORY_PAGE_SIZE).max(1);
        let page = page.clamp(1, total_pages);
        let offset = (page - 1) * HISTORY_PAGE_SIZE;
        let events = transaction
            .prepare_cached(
                "SELECT id, time, level, message FROM events WHERE time > ?1 AND id <= ?2
                 AND (?3 IS NULL OR level = ?3) ORDER BY id DESC LIMIT ?4 OFFSET ?5",
            )?
            .query_map(
                params![cutoff, anchor, level, HISTORY_PAGE_SIZE, offset],
                Event::from_row,
            )?
            .collect::<rusqlite::Result<_>>()?;
        transaction.commit()?;
        Ok(EventPage {
            events,
            page,
            total_pages,
            total,
            anchor,
        })
    }
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
