//! Freebuff usage, read only from the Freebuff Desktop app's own local databases.
//!
//! This provider never contacts Freebuff's servers, never reads the Freebuff sign-in
//! (`~/.config/manicode/credentials.json`) and never starts the CLI. Freebuff's terms forbid custom
//! clients calling its endpoints directly, so the live Freebucks balance (which only the server
//! knows) is not shown. What the app itself writes to disk is shown instead.
//!
//! Source: `~/.config/freebuff-desktop/projects/<project>/desktop-v2.db` (and the same folder under
//! `%APPDATA%`), table `messages`. Every assistant turn carries a `metrics_json` such as
//! `{"usage":{"totalTokens":..},"context":{"usedTokens":..,"windowTokens":..},"costUsd":..}`.
//!
//! Since about November 2026 the Desktop app no longer writes new messages to these databases (only
//! thread metadata), so these figures cover older local threads only, not the account totals the app
//! shows. They are labelled that way rather than passed off as account usage.
//!
//! Windows:
//!   - `context` — the newest turn's context use against its model's window: a real share of a real
//!     limit, so it is the ring. Only drawn while that turn is under a day old.
//!   - `today` / `week` — tokens used, summed over every project. Freebuff publishes no token
//!     ceiling, so these are amounts (no invented percentage).
//!   - `spend` — what paid turns cost over the last 30 days, only when it is above zero (free turns
//!     record 0).
//!
//! Databases are opened read-only, falling back to `immutable=1` while the app holds them, the same
//! way the WorkBuddy and Cursor adapters read theirs.

use crate::usage::{LimitWindow, UsageSnapshot};
use crate::AppState;
use chrono::{Local, TimeZone};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager};

const POLL_SECS: u64 = 60;
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// How far back the spend row looks, and the cut-off for skipping untouched databases
const LOOKBACK_MS: u64 = 30 * DAY_MS;
/// A context reading older than this belongs to a finished thread, not to what is running now
const CONTEXT_FRESH_MS: u64 = DAY_MS;
static REFRESH: AtomicBool = AtomicBool::new(false);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The folders Freebuff Desktop keeps per-project databases in
pub fn project_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(home) = dirs::home_dir() {
        roots.push(home.join(".config").join("freebuff-desktop").join("projects"));
    }
    if let Some(appdata) = dirs::config_dir() {
        roots.push(appdata.join("freebuff-desktop").join("projects"));
    }
    roots.dedup();
    roots
}

fn databases() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for root in project_roots() {
        let Ok(entries) = std::fs::read_dir(&root) else { continue };
        for entry in entries.flatten() {
            let db = entry.path().join("desktop-v2.db");
            if db.is_file() {
                out.push(db);
            }
        }
    }
    out
}

/// Newest write to the database or its WAL, in ms
fn modified_ms(db: &Path) -> u64 {
    let mut wal = db.as_os_str().to_owned();
    wal.push("-wal");
    [db.to_path_buf(), PathBuf::from(wal)]
        .iter()
        .filter_map(|p| std::fs::metadata(p).ok()?.modified().ok())
        .filter_map(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .max()
        .unwrap_or(0)
}

fn store_path() -> PathBuf {
    crate::config::config_path().with_file_name("freebuff-usage.json")
}

pub fn present() -> bool {
    !databases().is_empty()
}

pub fn load_persisted() -> UsageSnapshot {
    std::fs::read_to_string(store_path())
        .ok()
        .and_then(|text| serde_json::from_str::<UsageSnapshot>(&text).ok())
        .map(|mut snap| {
            if !snap.windows.is_empty() {
                snap.status = "stale".into();
            }
            snap
        })
        .unwrap_or_default()
}

pub fn request_refresh() {
    REFRESH.store(true, Ordering::Relaxed);
}

/// For doctor: says whether the databases are there, and never prints a value from them
pub fn probe() -> String {
    let n = databases().len();
    if n > 0 {
        format!("Freebuff: {n} Freebuff Desktop project database(s) found (messages read-only, no network)")
    } else {
        "Freebuff: no Freebuff Desktop project databases found (Freebuff Desktop has never run on this account)".into()
    }
}

// ---------------- SQLite, read only ----------------

/// mode=ro first, immutable=1 as the fallback
fn open_ro(path: &Path) -> Option<rusqlite::Connection> {
    use rusqlite::OpenFlags;
    if !path.is_file() {
        return None;
    }
    if let Ok(c) = rusqlite::Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        if c.prepare("SELECT 1 FROM messages LIMIT 1").and_then(|mut s| s.query([]).map(|_| ())).is_ok() {
            return Some(c);
        }
    }
    let mut uri = String::from("file:///");
    uri.push_str(
        &path
            .to_string_lossy()
            .replace('\\', "/")
            .trim_start_matches('/')
            .replace('%', "%25")
            .replace('#', "%23")
            .replace('?', "%3F"),
    );
    uri.push_str("?immutable=1");
    rusqlite::Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()
}

/// One assistant turn's numbers, as the app recorded them
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Turn {
    ts: u64,
    tokens: u64,
    cost_usd: f64,
}

/// The newest turn that recorded its context: (ts, used, window)
#[derive(Debug, Clone, Copy, PartialEq)]
struct Context {
    ts: u64,
    used: u64,
    window: u64,
}

fn turns_since(conn: &rusqlite::Connection, since: u64) -> Vec<Turn> {
    let Ok(mut stmt) = conn.prepare(
        "SELECT ts, json_extract(metrics_json, '$.usage.totalTokens'), json_extract(metrics_json, '$.costUsd')
         FROM messages WHERE role = 'assistant' AND ts >= ?1",
    ) else {
        return Vec::new();
    };
    stmt.query_map([since as i64], |row| {
        let ts: i64 = row.get(0)?;
        let tokens: Option<i64> = row.get(1).ok().flatten();
        let cost: Option<f64> = row.get(2).ok().flatten();
        Ok(Turn {
            ts: ts.max(0) as u64,
            tokens: tokens.unwrap_or(0).max(0) as u64,
            cost_usd: cost.filter(|c| c.is_finite() && *c > 0.0).unwrap_or(0.0),
        })
    })
    .map(|rows| rows.flatten().collect())
    .unwrap_or_default()
}

fn newest_context(conn: &rusqlite::Connection) -> Option<Context> {
    conn.query_row(
        "SELECT ts, json_extract(metrics_json, '$.context.usedTokens'), json_extract(metrics_json, '$.context.windowTokens')
         FROM messages
         WHERE role = 'assistant' AND json_extract(metrics_json, '$.context.usedTokens') IS NOT NULL
         ORDER BY ts DESC LIMIT 1",
        [],
        |row| {
            let ts: i64 = row.get(0)?;
            let used: i64 = row.get(1)?;
            let window: Option<i64> = row.get(2).ok().flatten();
            Ok(Context { ts: ts.max(0) as u64, used: used.max(0) as u64, window: window.unwrap_or(0).max(0) as u64 })
        },
    )
    .ok()
}

/// Local midnight today, in ms
fn start_of_today(now: u64) -> u64 {
    let local = Local.timestamp_millis_opt(now as i64).single().unwrap_or_else(Local::now);
    local
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .and_then(|naive| Local.from_local_datetime(&naive).earliest())
        .map(|t| t.timestamp_millis().max(0) as u64)
        .unwrap_or(now.saturating_sub(DAY_MS))
}

fn format_tokens(n: u64) -> String {
    match n {
        n if n >= 1_000_000_000 => format!("{:.2}B tok", n as f64 / 1e9),
        n if n >= 1_000_000 => format!("{:.2}M tok", n as f64 / 1e6),
        n if n >= 1_000 => format!("{:.1}K tok", n as f64 / 1e3),
        n => format!("{n} tok"),
    }
}

/// The windows from the gathered numbers. Split out from the read so it is testable without a database.
fn windows_from(turns: &[Turn], context: Option<Context>, now: u64, today_start: u64) -> Vec<LimitWindow> {
    let mut windows = Vec::new();
    if let Some(c) = context.filter(|c| c.window > 0 && now.saturating_sub(c.ts) < CONTEXT_FRESH_MS) {
        windows.push(LimitWindow {
            id: "context".into(),
            label: "Context (latest local thread)".into(),
            used: (c.used as f64 / c.window as f64).clamp(0.0, 1.0),
            ..Default::default()
        });
    }
    let week_start = now.saturating_sub(7 * DAY_MS);
    let today: u64 = turns.iter().filter(|t| t.ts >= today_start).map(|t| t.tokens).sum();
    let week: u64 = turns.iter().filter(|t| t.ts >= week_start).map(|t| t.tokens).sum();
    let spend: f64 = turns.iter().filter(|t| t.ts >= now.saturating_sub(LOOKBACK_MS)).map(|t| t.cost_usd).sum();
    windows.push(LimitWindow {
        id: "today".into(),
        label: "Local tokens today".into(),
        amount: Some(format_tokens(today)),
        ..Default::default()
    });
    windows.push(LimitWindow {
        id: "week".into(),
        label: "Local tokens, 7 days".into(),
        amount: Some(format_tokens(week)),
        ..Default::default()
    });
    if spend > 0.0 {
        windows.push(LimitWindow {
            id: "spend".into(),
            label: "Local paid spend, 30 days".into(),
            amount: Some(format!("${spend:.2}")),
            ..Default::default()
        });
    }
    windows
}

fn read_once() -> UsageSnapshot {
    let mut snap = UsageSnapshot::default();
    let dbs = databases();
    if dbs.is_empty() {
        snap.status = "absent".into();
        return snap;
    }
    let now = now_ms();
    let since = now.saturating_sub(LOOKBACK_MS);
    let mut turns = Vec::new();
    let mut context: Option<Context> = None;
    let mut opened = 0usize;
    for db in dbs.iter().filter(|db| modified_ms(db) >= since) {
        let Some(conn) = open_ro(db) else { continue };
        opened += 1;
        turns.extend(turns_since(&conn, since));
        if let Some(c) = newest_context(&conn) {
            if context.is_none_or(|best| c.ts > best.ts) {
                context = Some(c);
            }
        }
    }
    if opened == 0 && turns.is_empty() {
        snap.status = "none".into();
        snap.note = "No Freebuff Desktop activity in the last 30 days".into();
        return snap;
    }
    snap.status = "ok".into();
    snap.note = "Older local Desktop threads only, not your account usage".into();
    snap.windows = windows_from(&turns, context, now, start_of_today(now));
    snap.fetched_at = now;
    snap
}

fn broadcast(app: &AppHandle, snap: UsageSnapshot) {
    let state = app.state::<AppState>();
    let mut previous = state.freebuff.lock().unwrap();
    *previous = snap.clone();
    drop(previous);
    if let Ok(text) = serde_json::to_string_pretty(&snap) {
        let _ = std::fs::write(store_path(), text);
    }
    let _ = app.emit("freebuff", &snap);
    crate::tray::refresh_menu(app);
}

pub fn start(app: AppHandle) {
    std::thread::spawn(move || loop {
        broadcast(&app, read_once());
        for _ in 0..POLL_SECS {
            if REFRESH.swap(false, Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;
    const MIDNIGHT: u64 = NOW - 3 * 60 * 60 * 1000;

    fn turn(ago_ms: u64, tokens: u64, cost: f64) -> Turn {
        Turn { ts: NOW - ago_ms, tokens, cost_usd: cost }
    }

    #[test]
    fn fresh_context_is_the_ring_and_tokens_are_amounts() {
        let ctx = Context { ts: NOW - 60_000, used: 262_144, window: 1_048_576 };
        let w = windows_from(&[turn(1000, 1_500_000, 0.0)], Some(ctx), NOW, MIDNIGHT);
        assert_eq!(w.iter().map(|w| w.id.as_str()).collect::<Vec<_>>(), ["context", "today", "week"]);
        assert!((w[0].used - 0.25).abs() < 1e-9);
        assert!(w[0].metered());
        assert!(!w[1].metered() && !w[2].metered(), "token totals have no published ceiling");
        assert_eq!(w[1].amount.as_deref(), Some("1.50M tok"));
    }

    #[test]
    fn an_old_or_windowless_context_draws_no_ring() {
        let old = Context { ts: NOW - 2 * DAY_MS, used: 10, window: 100 };
        assert!(windows_from(&[], Some(old), NOW, MIDNIGHT).iter().all(|w| w.id != "context"));
        let no_window = Context { ts: NOW, used: 10, window: 0 };
        assert!(windows_from(&[], Some(no_window), NOW, MIDNIGHT).iter().all(|w| w.id != "context"));
    }

    #[test]
    fn today_and_week_split_on_their_boundaries() {
        let turns = [turn(60_000, 100, 0.0), turn(5 * 60 * 60 * 1000, 20, 0.0), turn(8 * DAY_MS, 7, 0.0)];
        let w = windows_from(&turns, None, NOW, MIDNIGHT);
        assert_eq!(w[0].amount.as_deref(), Some("100 tok"), "only the turn after midnight is today");
        assert_eq!(w[1].amount.as_deref(), Some("120 tok"), "the 8-day-old turn is outside the week");
    }

    #[test]
    fn spend_appears_only_when_something_was_paid() {
        assert!(windows_from(&[turn(1, 5, 0.0)], None, NOW, MIDNIGHT).iter().all(|w| w.id != "spend"));
        let w = windows_from(&[turn(1, 5, 0.25), turn(2, 5, 1.0)], None, NOW, MIDNIGHT);
        assert_eq!(w.last().unwrap().amount.as_deref(), Some("$1.25"));
    }

    #[test]
    fn full_context_is_clamped() {
        let ctx = Context { ts: NOW, used: 2_000, window: 1_000 };
        assert_eq!(windows_from(&[], Some(ctx), NOW, MIDNIGHT)[0].used, 1.0);
    }
}
