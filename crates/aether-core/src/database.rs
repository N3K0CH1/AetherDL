// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! SQLite persistence layer 100% schema-compatible with AetherDL v1.8.14 `aether.db`.
//! Supports WAL mode, `0o600` private permissions, forward migrations, tombstone guards,
//! crash recovery, host quota events, per-route cooldowns, proxies, and settings.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::fs_io::{enforce_private_permissions, win_long_fs_path};
use crate::models::{
    AppSettings, ChunkState, DownloadItem, DownloadStatus, ProxyEntry, clean_chunks,
    is_sensitive_header_name, sanitize_route_label, unix_now_f64,
};
use crate::platform::{app_data_dir, default_download_dir};
use crate::security::{redact_proxy_secrets, sanitize_filename};

const TOMBSTONE_CAP: usize = 4096;
const LIFETIME_STATS_META_KEY: &str = "_meta_lifetime_stats";

#[inline]
fn clamp_u64_i64(v: u64) -> i64 {
    v.min(i64::MAX as u64) as i64
}

#[inline]
fn finite_non_neg(v: f64) -> f64 {
    if v.is_finite() && v > 0.0 { v } else { 0.0 }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LifetimeStatsRow {
    #[serde(default)]
    peak_speed_bps: f64,
    #[serde(default)]
    biggest_transfer_bytes: u64,
    #[serde(default)]
    lifetime_bytes: u64,
    #[serde(default)]
    lifetime_completed_count: u64,
}

const UPSERT_DOWNLOAD_SQL: &str = "INSERT INTO downloads (
    id, url, resolved_url, filename, package_name, save_dir, engine, format_id,
    quality_label, category, thumbnail, total_bytes, downloaded_bytes, speed_bps,
    eta_seconds, status, error, chunks_json, supports_range, created_at, completed_at,
    auto_extract, priority, sha256, bitrate_kbps, is_live, live_from_start, container,
    codec, ydl_format_spec, extra_headers_json, host_key, quota_reset_at, seeders,
    peers, upload_bps, share_ratio, torrent_gid, etag, last_modified,
    password_protected, uploaded_bytes, seeding_elapsed_secs, route_id, route_label,
    extracted_dir
) VALUES (
    ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,
    ?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33,?34,?35,?36,?37,?38,?39,?40,
    ?41,?42,?43,?44,?45,?46
)
ON CONFLICT(id) DO UPDATE SET
    url=excluded.url, resolved_url=excluded.resolved_url, filename=excluded.filename,
    package_name=excluded.package_name, save_dir=excluded.save_dir, engine=excluded.engine,
    format_id=excluded.format_id, quality_label=excluded.quality_label,
    category=excluded.category, thumbnail=excluded.thumbnail, total_bytes=excluded.total_bytes,
    downloaded_bytes=excluded.downloaded_bytes, speed_bps=excluded.speed_bps,
    eta_seconds=excluded.eta_seconds, status=excluded.status, error=excluded.error,
    chunks_json=excluded.chunks_json, supports_range=excluded.supports_range,
    created_at=excluded.created_at, completed_at=excluded.completed_at,
    auto_extract=excluded.auto_extract, priority=excluded.priority, sha256=excluded.sha256,
    bitrate_kbps=excluded.bitrate_kbps, is_live=excluded.is_live,
    live_from_start=excluded.live_from_start, container=excluded.container,
    codec=excluded.codec, ydl_format_spec=excluded.ydl_format_spec,
    extra_headers_json=excluded.extra_headers_json, host_key=excluded.host_key,
    quota_reset_at=excluded.quota_reset_at, seeders=excluded.seeders, peers=excluded.peers,
    upload_bps=excluded.upload_bps, share_ratio=excluded.share_ratio,
    torrent_gid=excluded.torrent_gid, etag=excluded.etag,
    last_modified=excluded.last_modified, password_protected=excluded.password_protected,
    uploaded_bytes=excluded.uploaded_bytes, seeding_elapsed_secs=excluded.seeding_elapsed_secs,
    route_id=excluded.route_id, route_label=excluded.route_label,
    extracted_dir=excluded.extracted_dir";

fn exec_upsert_download_stmt(
    stmt: &mut rusqlite::Statement<'_>,
    item: &DownloadItem,
) -> std::result::Result<(), rusqlite::Error> {
    let chunks_json = serde_json::to_string(&item.chunks).unwrap_or_else(|_| "[]".into());
    let hdr_json = serde_json::to_string(&item.extra_headers).unwrap_or_else(|_| "{}".into());
    let route_label = if item.route_id == "direct" {
        String::new()
    } else {
        sanitize_route_label(&item.route_label)
    };
    let clean_err = redact_proxy_secrets(&item.error, &[]);
    let created_at = if item.created_at.is_finite() && item.created_at >= 0.0 {
        item.created_at
    } else {
        unix_now_f64()
    };
    let completed_at = item.completed_at.filter(|v| v.is_finite() && *v >= 0.0);

    stmt.execute(params![
        item.id,
        item.url,
        item.resolved_url,
        item.filename,
        item.package_name,
        item.save_dir,
        item.engine,
        item.format_id,
        item.quality_label,
        item.category,
        item.thumbnail,
        clamp_u64_i64(item.total_bytes),
        clamp_u64_i64(item.downloaded_bytes),
        finite_non_neg(item.speed_bps),
        clamp_u64_i64(item.eta_seconds),
        item.status.as_str(),
        clean_err,
        chunks_json,
        item.supports_range as i32,
        created_at,
        completed_at,
        item.auto_extract as i32,
        item.priority,
        item.sha256,
        item.bitrate_kbps as i64,
        item.is_live as i32,
        item.live_from_start as i32,
        item.container,
        item.codec,
        item.ydl_format_spec,
        hdr_json,
        item.host_key,
        finite_non_neg(item.quota_reset_at),
        item.seeders as i64,
        item.peers as i64,
        finite_non_neg(item.upload_bps),
        finite_non_neg(item.share_ratio),
        item.torrent_gid,
        item.etag,
        item.last_modified,
        item.password_protected as i32,
        clamp_u64_i64(item.uploaded_bytes),
        finite_non_neg(item.seeding_elapsed_secs),
        item.route_id,
        route_label,
        item.extracted_dir,
    ])?;
    Ok(())
}

/// `(host_key, route_id, reset_at, reason, exact)` row returned by [`Database::load_active_cooldowns`].
pub type ActiveCooldownRow = (String, String, f64, String, bool);

pub struct Database {
    path: PathBuf,
    conn: Mutex<Connection>,
    tombstones: Mutex<(HashSet<String>, VecDeque<String>)>,
    last_quota_prune: Mutex<f64>,
    wal_perms_enforced: AtomicBool,
}

impl Database {
    /// Open or create the default `<data_home>/aether-dl/aether.db`.
    pub fn open_default() -> Result<Self> {
        let dir = app_data_dir();
        fs::create_dir_all(win_long_fs_path(&dir))?;
        enforce_private_permissions(&dir, true);
        Self::open(&dir.join("aether.db"))
    }

    /// Open or create a SQLite database at `path` (migrates v1.x schemas seamlessly).
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(win_long_fs_path(parent))?;
            enforce_private_permissions(parent, true);
        }
        // Pre-create with 0o600 atomically on POSIX before SQLite touches it (zero readable window)
        let long_path = win_long_fs_path(path);
        if !long_path.exists() {
            let mut opts = fs::OpenOptions::new();
            opts.create(true).write(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let _ = opts.open(&long_path);
            enforce_private_permissions(path, false);
        }

        let conn = Connection::open(&long_path)
            .with_context(|| format!("failed to open SQLite DB at {}", path.display()))?;
        let _ = conn.busy_timeout(Duration::from_millis(5000));
        let _ = conn.execute_batch("PRAGMA journal_mode=WAL;");
        let _ = conn.execute_batch(
            "PRAGMA synchronous=NORMAL;
             PRAGMA temp_store=MEMORY;
             PRAGMA cache_size=-8000;
             PRAGMA mmap_size=67108864;",
        );

        let db = Self {
            path: path.to_path_buf(),
            conn: Mutex::new(conn),
            tombstones: Mutex::new((HashSet::new(), VecDeque::new())),
            last_quota_prune: Mutex::new(0.0),
            wal_perms_enforced: AtomicBool::new(false),
        };
        db.init_schema()?;
        db.enforce_db_permissions();
        db.recover_interrupted()?;
        db.enforce_db_permissions();
        Ok(db)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn sidecar_path(&self, suffix: &str) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(suffix);
        PathBuf::from(os)
    }

    fn enforce_db_permissions(&self) {
        enforce_private_permissions(&self.path, false);
        let mut all_present = true;
        for suffix in ["-wal", "-shm"] {
            let p = self.sidecar_path(suffix);
            if win_long_fs_path(&p).exists() {
                enforce_private_permissions(&p, false);
            } else {
                all_present = false;
            }
        }
        if all_present {
            self.wal_perms_enforced.store(true, Ordering::Release);
        }
    }

    fn enforce_sidecar_permissions_once(&self) {
        if !self.wal_perms_enforced.load(Ordering::Acquire) {
            self.enforce_db_permissions();
        }
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS downloads (
                id TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                resolved_url TEXT NOT NULL DEFAULT '',
                filename TEXT NOT NULL,
                package_name TEXT NOT NULL DEFAULT 'Direct Downloads',
                save_dir TEXT NOT NULL,
                engine TEXT NOT NULL DEFAULT 'http',
                format_id TEXT NOT NULL DEFAULT 'best',
                quality_label TEXT NOT NULL DEFAULT 'Original',
                category TEXT NOT NULL DEFAULT 'other',
                thumbnail TEXT NOT NULL DEFAULT '',
                total_bytes INTEGER NOT NULL DEFAULT 0,
                downloaded_bytes INTEGER NOT NULL DEFAULT 0,
                speed_bps REAL NOT NULL DEFAULT 0.0,
                eta_seconds INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'queued',
                error TEXT NOT NULL DEFAULT '',
                chunks_json TEXT NOT NULL DEFAULT '[]',
                supports_range INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL,
                completed_at REAL,
                auto_extract INTEGER NOT NULL DEFAULT 1
            );
            CREATE INDEX IF NOT EXISTS idx_downloads_status ON downloads (status);

            CREATE TABLE IF NOT EXISTS quota_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                host TEXT NOT NULL,
                bytes INTEGER NOT NULL,
                ts REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_quota_host_ts ON quota_events (host, ts);
            CREATE INDEX IF NOT EXISTS idx_quota_ts ON quota_events (ts);

            CREATE TABLE IF NOT EXISTS host_cooldowns (
                host_key TEXT NOT NULL,
                route_id TEXT NOT NULL DEFAULT 'direct',
                reset_at REAL NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                exact INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (host_key, route_id)
            );
            CREATE INDEX IF NOT EXISTS idx_host_cooldowns_reset ON host_cooldowns (reset_at);

            CREATE TABLE IF NOT EXISTS proxies (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL DEFAULT '',
                scheme TEXT NOT NULL DEFAULT 'http',
                host TEXT NOT NULL DEFAULT '',
                port INTEGER NOT NULL DEFAULT 0,
                username TEXT NOT NULL DEFAULT '',
                password TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                tor_isolate INTEGER NOT NULL DEFAULT 0,
                priority INTEGER NOT NULL DEFAULT 0,
                last_ip TEXT NOT NULL DEFAULT '',
                last_latency_ms INTEGER,
                last_ok_at REAL NOT NULL DEFAULT 0.0,
                last_error TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL DEFAULT 0.0
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );",
        )?;

        // Forward-migrate any missing columns on `downloads` (upgrading from older v1.x DBs)
        let mut stmt = conn.prepare("PRAGMA table_info(downloads)")?;
        let existing_cols: HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(|r| r.ok())
            .collect();
        drop(stmt);

        let extra_cols: &[(&str, &str)] = &[
            ("priority", "INTEGER NOT NULL DEFAULT 0"),
            ("sha256", "TEXT NOT NULL DEFAULT ''"),
            ("bitrate_kbps", "INTEGER NOT NULL DEFAULT 0"),
            ("is_live", "INTEGER NOT NULL DEFAULT 0"),
            ("live_from_start", "INTEGER NOT NULL DEFAULT 0"),
            ("container", "TEXT NOT NULL DEFAULT 'auto'"),
            ("codec", "TEXT NOT NULL DEFAULT 'auto'"),
            ("ydl_format_spec", "TEXT NOT NULL DEFAULT ''"),
            ("extra_headers_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("host_key", "TEXT NOT NULL DEFAULT ''"),
            ("quota_reset_at", "REAL NOT NULL DEFAULT 0.0"),
            ("seeders", "INTEGER NOT NULL DEFAULT 0"),
            ("peers", "INTEGER NOT NULL DEFAULT 0"),
            ("upload_bps", "REAL NOT NULL DEFAULT 0.0"),
            ("share_ratio", "REAL NOT NULL DEFAULT 0.0"),
            ("torrent_gid", "TEXT NOT NULL DEFAULT ''"),
            ("etag", "TEXT NOT NULL DEFAULT ''"),
            ("last_modified", "TEXT NOT NULL DEFAULT ''"),
            ("password_protected", "INTEGER NOT NULL DEFAULT 0"),
            ("uploaded_bytes", "INTEGER NOT NULL DEFAULT 0"),
            ("seeding_elapsed_secs", "REAL NOT NULL DEFAULT 0.0"),
            ("route_id", "TEXT NOT NULL DEFAULT 'direct'"),
            ("route_label", "TEXT NOT NULL DEFAULT ''"),
            ("extracted_dir", "TEXT NOT NULL DEFAULT ''"),
        ];
        for (col, ddl) in extra_cols {
            if !existing_cols.contains(*col) {
                conn.execute(&format!("ALTER TABLE downloads ADD COLUMN {col} {ddl}"), [])?;
            }
        }

        // Migrate legacy single-PK `host_cooldowns` table to composite `(host_key, route_id)`
        let mut hc_stmt = conn.prepare("PRAGMA table_info(host_cooldowns)")?;
        let hc_cols: Vec<(String, i32)> = hc_stmt
            .query_map([], |r| Ok((r.get::<_, String>(1)?, r.get::<_, i32>(5)?)))?
            .filter_map(|r| r.ok())
            .collect();
        drop(hc_stmt);
        let pk_set: HashSet<&str> = hc_cols
            .iter()
            .filter(|(_, pk)| *pk > 0)
            .map(|(n, _)| n.as_str())
            .collect();
        if !pk_set.contains("host_key") || !pk_set.contains("route_id") {
            let has_host_key = hc_cols.iter().any(|(n, _)| n == "host_key");
            let src_col = if has_host_key { "host_key" } else { "host" };
            let has_route = hc_cols.iter().any(|(n, _)| n == "route_id");
            let route_expr = if has_route {
                "COALESCE(route_id, 'direct')"
            } else {
                "'direct'"
            };
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE;
                 DROP TABLE IF EXISTS host_cooldowns_v2_mig;
                 CREATE TABLE host_cooldowns_v2_mig (
                     host_key TEXT NOT NULL,
                     route_id TEXT NOT NULL DEFAULT 'direct',
                     reset_at REAL NOT NULL,
                     reason TEXT NOT NULL DEFAULT '',
                     exact INTEGER NOT NULL DEFAULT 1,
                     PRIMARY KEY (host_key, route_id)
                 );
                 INSERT OR REPLACE INTO host_cooldowns_v2_mig (host_key, route_id, reset_at, reason, exact)
                 SELECT {src_col}, {route_expr}, reset_at, COALESCE(reason, ''), COALESCE(exact, 1) FROM host_cooldowns;
                 DROP TABLE host_cooldowns;
                 ALTER TABLE host_cooldowns_v2_mig RENAME TO host_cooldowns;
                 CREATE INDEX IF NOT EXISTS idx_host_cooldowns_reset ON host_cooldowns (reset_at);
                 COMMIT;"
            ))?;
        }
        Ok(())
    }

    /// Crash recovery on startup matching v1.8.14 semantics:
    /// - `extracting` items whose destination file exists on disk promote cleanly to `completed`
    ///   with sensitive headers scrubbed; otherwise revert to `paused`.
    /// - `downloading` and `seeding` items reset to `paused` with zero live speed/ETA.
    pub fn recover_interrupted(&self) -> Result<()> {
        let now = unix_now_f64();
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Inspect extracting rows first
        struct ExtractingRow {
            id: String,
            save_dir: String,
            filename: String,
            total_bytes: i64,
            downloaded_bytes: i64,
            completed_at: Option<f64>,
            error: String,
            extra_headers_json: String,
        }
        let rows: Vec<ExtractingRow> = {
            let mut stmt = tx.prepare(
                "SELECT id, save_dir, filename, total_bytes, downloaded_bytes, completed_at, error, extra_headers_json
                 FROM downloads WHERE status = 'extracting'",
            )?;
            let mapped = stmt
                .query_map([], |r| {
                    Ok(ExtractingRow {
                        id: r.get(0)?,
                        save_dir: r.get(1)?,
                        filename: r.get(2)?,
                        total_bytes: r.get(3)?,
                        downloaded_bytes: r.get(4)?,
                        completed_at: r.get(5)?,
                        error: r.get(6)?,
                        extra_headers_json: r.get(7)?,
                    })
                })?
                .filter_map(|r| r.ok())
                .collect();
            drop(stmt);
            mapped
        };

        for row in rows {
            let ExtractingRow {
                id,
                save_dir,
                filename,
                total_bytes: tot,
                downloaded_bytes: done,
                completed_at: comp_at,
                error: err,
                extra_headers_json: hdr_json,
            } = row;
            let safe_leaf = sanitize_filename(&filename);
            let target = PathBuf::from(&save_dir).join(&safe_leaf);
            let long_t = win_long_fs_path(&target);
            if let Ok(meta) = fs::metadata(&long_t)
                && meta.is_file()
            {
                let sz = meta.len();
                let final_tot = (tot.max(0) as u64).max(sz);
                let final_done = (done.max(0) as u64).max(sz);
                let mut hdrs: HashMap<String, String> =
                    serde_json::from_str(&hdr_json).unwrap_or_default();
                hdrs.retain(|k, _| !is_sensitive_header_name(k));
                let clean_hdrs = serde_json::to_string(&hdrs).unwrap_or_else(|_| "{}".into());
                let warn_err = if err.trim().is_empty() {
                    "Archive extraction was interrupted — file is complete".to_string()
                } else {
                    err
                };
                let _ = tx.execute(
                    "UPDATE downloads
                     SET status='completed', speed_bps=0.0, upload_bps=0.0, eta_seconds=0,
                         total_bytes=?1, downloaded_bytes=?2, completed_at=?3, error=?4, extra_headers_json=?5
                     WHERE id=?6",
                    params![
                        clamp_u64_i64(final_tot),
                        clamp_u64_i64(final_done),
                        comp_at.filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(now),
                        warn_err,
                        clean_hdrs,
                        id
                    ],
                );
            } else {
                let _ = tx.execute(
                    "UPDATE downloads SET status='paused', speed_bps=0.0, upload_bps=0.0, eta_seconds=0 WHERE id=?1",
                    params![id],
                );
            }
        }

        tx.execute(
            "UPDATE downloads
             SET status='paused', speed_bps=0.0, upload_bps=0.0, eta_seconds=0
             WHERE status IN ('downloading', 'seeding')",
            [],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn record_tombstone(&self, id: &str) {
        let mut guard = self.tombstones.lock();
        if guard.0.insert(id.to_string()) {
            guard.1.push_back(id.to_string());
            while guard.1.len() > TOMBSTONE_CAP {
                if let Some(old) = guard.1.pop_front() {
                    guard.0.remove(&old);
                }
            }
        }
    }

    fn is_tombstoned(&self, id: &str) -> bool {
        self.tombstones.lock().0.contains(id)
    }

    pub fn clear_tombstone(&self, id: &str) {
        let mut guard = self.tombstones.lock();
        if guard.0.remove(id) {
            guard.1.retain(|existing| existing != id);
        }
    }

    /// Upsert a download item (blocked if tombstoned unless `allow_resurrect = true`).
    pub fn upsert_download(&self, item: &DownloadItem, allow_resurrect: bool) -> Result<()> {
        // Strict lock order: `conn` -> `tombstones` prevents TOCTOU resurrection racing `delete_download`.
        let conn = self.conn.lock();
        if !allow_resurrect && self.is_tombstoned(&item.id) {
            return Ok(());
        }
        if allow_resurrect {
            self.clear_tombstone(&item.id);
        }
        let mut stmt = conn.prepare_cached(UPSERT_DOWNLOAD_SQL)?;
        exec_upsert_download_stmt(&mut stmt, item)?;
        drop(stmt);
        drop(conn);
        self.enforce_sidecar_permissions_once();
        Ok(())
    }

    /// Batch-upsert many download items inside a single SQLite `IMMEDIATE` transaction.
    /// Tombstoned items are skipped unless `allow_resurrect = true`, in which case their
    /// tombstones are cleared before upserting.
    pub fn upsert_downloads_batch(
        &self,
        items: &[DownloadItem],
        allow_resurrect: bool,
    ) -> std::result::Result<(), rusqlite::Error> {
        if items.is_empty() {
            return Ok(());
        }
        // Strict lock order: `conn` -> `tombstones`.
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare_cached(UPSERT_DOWNLOAD_SQL)?;
            for item in items {
                if !allow_resurrect && self.is_tombstoned(&item.id) {
                    continue;
                }
                exec_upsert_download_stmt(&mut stmt, item)?;
            }
        }
        tx.commit()?;
        // Only clear in-memory tombstones after the SQLite transaction has committed
        // (preserving strict `conn` -> `tombstones` lock order).
        if allow_resurrect {
            for item in items {
                self.clear_tombstone(&item.id);
            }
        }
        drop(conn);
        self.enforce_sidecar_permissions_once();
        Ok(())
    }

    /// Lightweight live progress update restricted to non-terminal active/paused/queued rows
    /// (allowing draining workers to checkpoint final chunk offsets after pause/requeue while
    /// never overwriting `completed` or `extracting` rows).
    pub fn update_download_progress(&self, item: &DownloadItem) -> Result<()> {
        let chunks_json = serde_json::to_string(&item.chunks).unwrap_or_else(|_| "[]".into());
        // Strict lock order: `conn` -> `tombstones`.
        let conn = self.conn.lock();
        if self.is_tombstoned(&item.id) {
            return Ok(());
        }
        conn.execute(
            "UPDATE downloads SET
                total_bytes=?1, downloaded_bytes=?2, speed_bps=?3, eta_seconds=?4,
                chunks_json=?5, seeders=?6, peers=?7, upload_bps=?8, share_ratio=?9,
                uploaded_bytes=?10, seeding_elapsed_secs=?11, etag=?12, last_modified=?13,
                password_protected=?14
             WHERE id=?15 AND status IN ('downloading', 'seeding', 'paused', 'queued')",
            params![
                clamp_u64_i64(item.total_bytes),
                clamp_u64_i64(item.downloaded_bytes),
                finite_non_neg(item.speed_bps),
                clamp_u64_i64(item.eta_seconds),
                chunks_json,
                item.seeders as i64,
                item.peers as i64,
                finite_non_neg(item.upload_bps),
                finite_non_neg(item.share_ratio),
                clamp_u64_i64(item.uploaded_bytes),
                finite_non_neg(item.seeding_elapsed_secs),
                item.etag,
                item.last_modified,
                item.password_protected as i32,
                item.id,
            ],
        )?;
        drop(conn);
        self.enforce_sidecar_permissions_once();
        Ok(())
    }

    /// Load all downloads ordered by `(priority DESC, created_at DESC)`, surviving corrupt rows gracefully.
    pub fn load_downloads(&self) -> Result<Vec<DownloadItem>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT
                id, url, resolved_url, filename, package_name, save_dir, engine, format_id,
                quality_label, category, thumbnail, total_bytes, downloaded_bytes, speed_bps,
                eta_seconds, status, error, chunks_json, supports_range, created_at, completed_at,
                auto_extract, priority, sha256, bitrate_kbps, is_live, live_from_start, container,
                codec, ydl_format_spec, extra_headers_json, host_key, quota_reset_at, seeders,
                peers, upload_bps, share_ratio, torrent_gid, etag, last_modified,
                password_protected, uploaded_bytes, seeding_elapsed_secs, route_id, route_label,
                extracted_dir
             FROM downloads
             ORDER BY priority DESC, created_at DESC",
        )?;
        let fallback_dir = default_download_dir().to_string_lossy().into_owned();
        let iter = stmt.query_map([], |r| {
            let chunks_raw: String = r
                .get::<_, Option<String>>(17)?
                .unwrap_or_else(|| "[]".into());
            let mut downloaded = r.get::<_, i64>(12).unwrap_or(0).max(0) as u64;
            let parsed_chunks: Vec<ChunkState> =
                match serde_json::from_str::<Vec<ChunkState>>(&chunks_raw) {
                    Ok(v) => match clean_chunks(&v) {
                        Some(clean) => clean,
                        None => {
                            downloaded = 0;
                            Vec::new()
                        }
                    },
                    Err(_) => {
                        if !chunks_raw.trim().is_empty() && chunks_raw.trim() != "[]" {
                            downloaded = 0;
                        }
                        Vec::new()
                    }
                };
            let hdr_raw: String = r
                .get::<_, Option<String>>(30)?
                .unwrap_or_else(|| "{}".into());
            let extra_headers: HashMap<String, String> =
                serde_json::from_str(&hdr_raw).unwrap_or_default();
            let raw_name: String = r
                .get::<_, Option<String>>(3)?
                .unwrap_or_else(|| "download".into());
            let raw_dir: String = r
                .get::<_, Option<String>>(5)?
                .unwrap_or_else(|| fallback_dir.clone());
            let route_id: String = r
                .get::<_, Option<String>>(43)?
                .unwrap_or_else(|| "direct".into());
            let raw_rlabel: String = r.get::<_, Option<String>>(44)?.unwrap_or_default();

            let raw_created = r.get::<_, f64>(19).unwrap_or_else(|_| unix_now_f64());
            let created_at = if raw_created.is_finite() && raw_created >= 0.0 {
                raw_created
            } else {
                unix_now_f64()
            };
            let completed_at = r
                .get::<_, Option<f64>>(20)
                .ok()
                .flatten()
                .filter(|v| v.is_finite() && *v >= 0.0);

            Ok(DownloadItem {
                id: r.get(0)?,
                url: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                resolved_url: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                filename: sanitize_filename(&raw_name),
                package_name: r
                    .get::<_, Option<String>>(4)?
                    .unwrap_or_else(|| "Direct Downloads".into()),
                save_dir: if raw_dir.trim().is_empty() {
                    fallback_dir.clone()
                } else {
                    raw_dir
                },
                engine: r
                    .get::<_, Option<String>>(6)?
                    .unwrap_or_else(|| "http".into()),
                format_id: r
                    .get::<_, Option<String>>(7)?
                    .unwrap_or_else(|| "best".into()),
                quality_label: r
                    .get::<_, Option<String>>(8)?
                    .unwrap_or_else(|| "Original".into()),
                category: r
                    .get::<_, Option<String>>(9)?
                    .unwrap_or_else(|| "other".into()),
                thumbnail: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
                total_bytes: r.get::<_, i64>(11).unwrap_or(0).max(0) as u64,
                downloaded_bytes: downloaded,
                speed_bps: finite_non_neg(r.get::<_, f64>(13).unwrap_or(0.0)),
                eta_seconds: r.get::<_, i64>(14).unwrap_or(0).max(0) as u64,
                status: DownloadStatus::from_str_lossy(
                    &r.get::<_, Option<String>>(15)?.unwrap_or_default(),
                ),
                error: redact_proxy_secrets(
                    &r.get::<_, Option<String>>(16)?.unwrap_or_default(),
                    &[],
                ),
                chunks: parsed_chunks,
                supports_range: r.get::<_, i32>(18).unwrap_or(0) != 0,
                created_at,
                completed_at,
                auto_extract: r.get::<_, i32>(21).unwrap_or(1) != 0,
                priority: r.get::<_, i32>(22).unwrap_or(0),
                sha256: r.get::<_, Option<String>>(23)?.unwrap_or_default(),
                bitrate_kbps: r.get::<_, i64>(24).unwrap_or(0).clamp(0, u32::MAX as i64) as u32,
                is_live: r.get::<_, i32>(25).unwrap_or(0) != 0,
                live_from_start: r.get::<_, i32>(26).unwrap_or(0) != 0,
                container: r
                    .get::<_, Option<String>>(27)?
                    .unwrap_or_else(|| "auto".into()),
                codec: r
                    .get::<_, Option<String>>(28)?
                    .unwrap_or_else(|| "auto".into()),
                ydl_format_spec: r.get::<_, Option<String>>(29)?.unwrap_or_default(),
                extra_headers,
                host_key: r.get::<_, Option<String>>(31)?.unwrap_or_default(),
                quota_reset_at: finite_non_neg(r.get::<_, f64>(32).unwrap_or(0.0)),
                seeders: r.get::<_, i64>(33).unwrap_or(0).clamp(0, u32::MAX as i64) as u32,
                peers: r.get::<_, i64>(34).unwrap_or(0).clamp(0, u32::MAX as i64) as u32,
                upload_bps: finite_non_neg(r.get::<_, f64>(35).unwrap_or(0.0)),
                share_ratio: finite_non_neg(r.get::<_, f64>(36).unwrap_or(0.0)),
                torrent_gid: r.get::<_, Option<String>>(37)?.unwrap_or_default(),
                etag: r.get::<_, Option<String>>(38)?.unwrap_or_default(),
                last_modified: r.get::<_, Option<String>>(39)?.unwrap_or_default(),
                password_protected: r.get::<_, i32>(40).unwrap_or(0) != 0,
                uploaded_bytes: r.get::<_, i64>(41).unwrap_or(0).max(0) as u64,
                seeding_elapsed_secs: finite_non_neg(r.get::<_, f64>(42).unwrap_or(0.0)),
                route_label: if route_id == "direct" {
                    String::new()
                } else {
                    sanitize_route_label(&raw_rlabel)
                },
                route_id,
                extracted_dir: r.get::<_, Option<String>>(45)?.unwrap_or_default(),
            })
        })?;
        let mut out = Vec::new();
        for row in iter {
            match row {
                Ok(item) => out.push(item),
                Err(err) => {
                    eprintln!(
                        "[aether-core] warning: skipping malformed download row in SQLite: {err}"
                    );
                }
            }
        }
        Ok(out)
    }

    pub fn delete_download(&self, id: &str) -> Result<()> {
        // Strict lock order: `conn` -> `tombstones` so deletes and upserts serialize atomically.
        let conn = self.conn.lock();
        self.record_tombstone(id);
        conn.execute("DELETE FROM downloads WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn clear_completed(&self) -> Result<Vec<String>> {
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT id FROM downloads WHERE status = 'completed'")?;
            let mapped = stmt
                .query_map([], |r| r.get(0))?
                .filter_map(|r| r.ok())
                .collect();
            drop(stmt);
            mapped
        };
        tx.execute("DELETE FROM downloads WHERE status = 'completed'", [])?;
        tx.commit()?;
        for id in &ids {
            self.record_tombstone(id);
        }
        Ok(ids)
    }

    // ── Settings & Meta Flags ──────────────────────────────────────────────

    pub fn load_settings(&self) -> Result<AppSettings> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT key, value FROM settings WHERE key NOT LIKE '\\_meta\\_%' ESCAPE '\\'",
        )?;
        let mut map = HashMap::new();
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows.flatten() {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&row.1) {
                map.insert(row.0, val);
            }
        }
        Ok(AppSettings::from_kv_map(&map))
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<()> {
        let map = settings.to_kv_map();
        let mut conn = self.conn.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            )?;
            for (k, v) in map {
                if k.starts_with("_meta_") {
                    continue;
                }
                let encoded = serde_json::to_string(&v)?;
                stmt.execute(params![k, encoded])?;
            }
        }
        tx.commit()?;
        drop(conn);
        self.enforce_sidecar_permissions_once();
        Ok(())
    }

    pub fn get_meta_flag(&self, name: &str) -> bool {
        let key = format!("_meta_{name}");
        let conn = self.conn.lock();
        conn.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![key],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .and_then(|v| serde_json::from_str::<bool>(&v).ok())
        .unwrap_or(false)
    }

    pub fn set_meta_flag(&self, name: &str, value: bool) -> Result<()> {
        let key = format!("_meta_{name}");
        let encoded = serde_json::to_string(&value)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, encoded],
        )?;
        drop(conn);
        self.enforce_sidecar_permissions_once();
        Ok(())
    }

    /// Load persisted lifetime telemetry / Universe Personal Records:
    /// `(peak_speed_bps, biggest_transfer_bytes, lifetime_bytes, lifetime_completed_count)`.
    /// Stored under the `_meta_` settings namespace so records survive restarts and "Clear History".
    pub fn load_lifetime_stats(&self) -> (f64, u64, u64, u64) {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![LIFETIME_STATS_META_KEY],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten();
        let row = raw
            .and_then(|s| serde_json::from_str::<LifetimeStatsRow>(&s).ok())
            .unwrap_or_default();
        (
            finite_non_neg(row.peak_speed_bps),
            row.biggest_transfer_bytes,
            row.lifetime_bytes,
            row.lifetime_completed_count,
        )
    }

    /// Persist lifetime telemetry / Universe Personal Records atomically in SQLite `settings`.
    pub fn save_lifetime_stats(
        &self,
        peak_speed_bps: f64,
        biggest_transfer_bytes: u64,
        lifetime_bytes: u64,
        lifetime_completed_count: u64,
    ) -> Result<()> {
        let row = LifetimeStatsRow {
            peak_speed_bps: finite_non_neg(peak_speed_bps),
            biggest_transfer_bytes,
            lifetime_bytes,
            lifetime_completed_count,
        };
        let encoded = serde_json::to_string(&row)?;
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![LIFETIME_STATS_META_KEY, encoded],
        )?;
        drop(conn);
        self.enforce_sidecar_permissions_once();
        Ok(())
    }

    // ── Quota Events & Per-Route Cooldowns ─────────────────────────────────

    pub fn record_quota_bytes(&self, host: &str, bytes: u64) -> Result<()> {
        if bytes == 0 || host.is_empty() {
            return Ok(());
        }
        let now = unix_now_f64();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO quota_events (host, bytes, ts) VALUES (?1, ?2, ?3)",
            params![host, clamp_u64_i64(bytes), now],
        )?;
        let mut last = self.last_quota_prune.lock();
        if now - *last >= 300.0 {
            let cutoff = now - 48.0 * 3600.0;
            let _ = conn.execute("DELETE FROM quota_events WHERE ts < ?1", params![cutoff]);
            *last = now;
        }
        drop(last);
        drop(conn);
        self.enforce_sidecar_permissions_once();
        Ok(())
    }

    pub fn sum_quota_bytes(&self, host: &str, since_ts: f64) -> Result<u64> {
        let conn = self.conn.lock();
        let total: i64 = conn.query_row(
            "SELECT COALESCE(SUM(bytes), 0) FROM quota_events WHERE host = ?1 AND ts >= ?2",
            params![host, since_ts],
            |r| r.get(0),
        )?;
        Ok(total.max(0) as u64)
    }

    /// Batch rolling-window sums for multiple `(host, since_ts)` pairs under a single SQLite lock.
    pub fn sum_quota_bytes_batch(&self, queries: &[(&str, f64)]) -> Result<HashMap<String, u64>> {
        let mut out = HashMap::with_capacity(queries.len());
        if queries.is_empty() {
            return Ok(out);
        }
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT COALESCE(SUM(bytes), 0) FROM quota_events WHERE host = ?1 AND ts >= ?2",
        )?;
        for &(host, since_ts) in queries {
            let total: i64 = stmt.query_row(params![host, since_ts], |r| r.get(0))?;
            out.insert(host.to_string(), total.max(0) as u64);
        }
        Ok(out)
    }

    pub fn prune_expired_cooldowns(&self, now: f64) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM host_cooldowns WHERE reset_at <= ?1",
            params![now],
        )?;
        Ok(())
    }

    pub fn clear_quota_events(&self, host: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM quota_events WHERE host = ?1", params![host])?;
        Ok(())
    }

    pub fn set_host_cooldown(
        &self,
        host_key: &str,
        route_id: &str,
        reset_at: f64,
        reason: &str,
        exact: bool,
    ) -> Result<()> {
        let clean_reason = redact_proxy_secrets(reason, &[]);
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO host_cooldowns (host_key, route_id, reset_at, reason, exact)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(host_key, route_id) DO UPDATE SET
                reset_at = excluded.reset_at,
                reason = excluded.reason,
                exact = excluded.exact",
            params![
                host_key,
                if route_id.is_empty() {
                    "direct"
                } else {
                    route_id
                },
                finite_non_neg(reset_at),
                clean_reason,
                exact as i32
            ],
        )?;
        drop(conn);
        self.enforce_sidecar_permissions_once();
        Ok(())
    }

    pub fn load_active_cooldowns(&self, now: f64) -> Result<Vec<ActiveCooldownRow>> {
        let conn = self.conn.lock();
        let _ = conn.execute(
            "DELETE FROM host_cooldowns WHERE reset_at <= ?1",
            params![now],
        );
        let mut stmt = conn.prepare(
            "SELECT host_key, route_id, reset_at, reason, exact FROM host_cooldowns WHERE reset_at > ?1",
        )?;
        let rows = stmt
            .query_map(params![now], |r| {
                let raw_reason = r.get::<_, String>(3)?;
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, f64>(2)?,
                    redact_proxy_secrets(&raw_reason, &[]),
                    r.get::<_, i32>(4)? != 0,
                ))
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    pub fn clear_host_cooldown(&self, host_key: &str, route_id: Option<&str>) -> Result<()> {
        let conn = self.conn.lock();
        if let Some(rid) = route_id {
            let escaped = escape_sql_like(rid);
            let like_pat = format!("{escaped}#%");
            conn.execute(
                "DELETE FROM host_cooldowns WHERE host_key = ?1 AND (route_id = ?2 OR route_id LIKE ?3 ESCAPE '\\')",
                params![host_key, rid, like_pat],
            )?;
        } else {
            conn.execute(
                "DELETE FROM host_cooldowns WHERE host_key = ?1",
                params![host_key],
            )?;
        }
        Ok(())
    }

    pub fn clear_route_cooldowns(&self, route_id: &str) -> Result<()> {
        let conn = self.conn.lock();
        let escaped = escape_sql_like(route_id);
        let like_pat = format!("{escaped}#%");
        conn.execute(
            "DELETE FROM host_cooldowns WHERE route_id = ?1 OR route_id LIKE ?2 ESCAPE '\\'",
            params![route_id, like_pat],
        )?;
        Ok(())
    }

    /// Clear all direct (`direct`, `direct_ipv4`, `direct_ipv6`) cooldowns in SQLite for every
    /// host EXCEPT those listed in `excluded_global_hosts` (covers all 39 hosters + any dynamic host).
    pub fn clear_direct_cooldowns_except(&self, excluded_global_hosts: &[&str]) -> Result<()> {
        let conn = self.conn.lock();
        if excluded_global_hosts.is_empty() {
            conn.execute(
                "DELETE FROM host_cooldowns WHERE route_id IN ('direct', 'direct_ipv4', 'direct_ipv6')",
                [],
            )?;
            return Ok(());
        }
        let placeholders = (1..=excluded_global_hosts.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "DELETE FROM host_cooldowns \
             WHERE route_id IN ('direct', 'direct_ipv4', 'direct_ipv6') \
               AND host_key NOT IN ({placeholders})"
        );
        let values: Vec<&dyn rusqlite::ToSql> = excluded_global_hosts
            .iter()
            .map(|s| s as &dyn rusqlite::ToSql)
            .collect();
        conn.execute(&sql, values.as_slice())?;
        Ok(())
    }

    // ── Proxies ────────────────────────────────────────────────────────────

    pub fn load_proxies(&self) -> Result<Vec<ProxyEntry>> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, label, scheme, host, port, username, password, enabled, tor_isolate,
                    priority, last_ip, last_latency_ms, last_ok_at, last_error, created_at
             FROM proxies
             ORDER BY priority DESC, created_at ASC, rowid ASC, id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(ProxyEntry {
                    id: r.get(0)?,
                    label: r.get(1)?,
                    scheme: r.get(2)?,
                    host: r.get(3)?,
                    port: r.get::<_, i64>(4)?.clamp(0, 65535) as u16,
                    username: r.get(5)?,
                    password: r.get(6)?,
                    enabled: r.get::<_, i32>(7)? != 0,
                    tor_isolate: r.get::<_, i32>(8)? != 0,
                    priority: r.get(9)?,
                    last_ip: r.get(10)?,
                    last_latency_ms: r
                        .get::<_, Option<i64>>(11)?
                        .map(|v| v.clamp(0, u32::MAX as i64) as u32),
                    last_ok_at: finite_non_neg(r.get::<_, f64>(12).unwrap_or(0.0)),
                    last_error: r.get(13)?,
                    created_at: finite_non_neg(r.get::<_, f64>(14).unwrap_or(0.0)),
                })
            })?
            .filter_map(|r| r.ok())
            .collect();
        Ok(rows)
    }

    pub fn upsert_proxy(&self, p: &ProxyEntry) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO proxies (
                id, label, scheme, host, port, username, password, enabled, tor_isolate,
                priority, last_ip, last_latency_ms, last_ok_at, last_error, created_at
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
            ON CONFLICT(id) DO UPDATE SET
                label=excluded.label, scheme=excluded.scheme, host=excluded.host,
                port=excluded.port, username=excluded.username, password=excluded.password,
                enabled=excluded.enabled, tor_isolate=excluded.tor_isolate,
                priority=excluded.priority, last_ip=excluded.last_ip,
                last_latency_ms=excluded.last_latency_ms, last_ok_at=excluded.last_ok_at,
                last_error=excluded.last_error",
            params![
                p.id,
                p.label,
                p.scheme,
                p.host,
                p.port as i64,
                p.username,
                p.password,
                p.enabled as i32,
                p.tor_isolate as i32,
                p.priority,
                p.last_ip,
                p.last_latency_ms.map(|v| v as i64),
                finite_non_neg(p.last_ok_at),
                p.last_error,
                finite_non_neg(p.created_at),
            ],
        )?;
        drop(conn);
        self.enforce_sidecar_permissions_once();
        Ok(())
    }

    pub fn delete_proxy(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM proxies WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn clear_proxies(&self) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute("DELETE FROM proxies", [])?;
        Ok(())
    }

    pub fn close_clean(&self) {
        let conn = self.conn.lock();
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA optimize;");
    }
}

fn escape_sql_like(input: &str) -> String {
    input
        .replace('\\', r"\\")
        .replace('%', r"\%")
        .replace('_', r"\_")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn sqlite_roundtrip_tombstone_and_crash_recovery() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("aether.db");
        let db = Database::open(&db_path).unwrap();

        let mut item = DownloadItem::new(
            "https://example.com/archive.zip".into(),
            "archive.zip".into(),
            dir.path().to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Downloading;
        item.chunks = vec![ChunkState {
            id: 0,
            start: 0,
            end: 1023,
            current: 512,
        }];
        db.upsert_download(&item, true).unwrap();

        // Tombstone blocks late worker resurrection
        db.delete_download(&item.id).unwrap();
        db.upsert_download(&item, false).unwrap();
        assert!(db.load_downloads().unwrap().is_empty());

        // Crash recovery promotes extracting item whose file exists on disk
        let done_path = dir.path().join("complete.rar");
        fs::write(&done_path, b"12345678").unwrap();
        let mut ext = DownloadItem::new(
            "https://example.com/complete.rar".into(),
            "complete.rar".into(),
            dir.path().to_string_lossy().into_owned(),
        );
        ext.status = DownloadStatus::Extracting;
        ext.extra_headers.insert("Cookie".into(), "secret=1".into());
        db.upsert_download(&ext, true).unwrap();
        drop(db);

        let db2 = Database::open(&db_path).unwrap();
        let loaded = db2.load_downloads().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].status, DownloadStatus::Completed);
        assert_eq!(loaded[0].downloaded_bytes, 8);
        assert!(!loaded[0].extra_headers.contains_key("Cookie"));

        // Settings save (IMMEDIATE transaction) & load with escaped `_meta_%` LIKE filter
        let s = AppSettings {
            max_concurrent: 5,
            ..Default::default()
        };
        db2.save_settings(&s).unwrap();
        db2.set_meta_flag("first_run_done", true).unwrap();
        assert!(db2.get_meta_flag("first_run_done"));
        let loaded_s = db2.load_settings().unwrap();
        assert_eq!(loaded_s.max_concurrent, 5);
    }

    #[test]
    fn clear_tombstone_removes_stale_fifo_entries_preventing_premature_eviction() {
        let dir = tempdir().unwrap();

        // 1. Delete "A" -> resurrect -> delete (TOMBSTONE_CAP - 1) others -> delete "A" again:
        //    without FIFO cleanup, the stale "A" at the front immediately pops and evicts the new "A".
        let db1 = Database::open(&dir.path().join("tomb1.db")).unwrap();
        db1.record_tombstone("A");
        db1.clear_tombstone("A");
        for i in 0..(TOMBSTONE_CAP - 1) {
            db1.record_tombstone(&format!("other-{i}"));
        }
        db1.record_tombstone("A");
        assert!(
            db1.is_tombstoned("A"),
            "freshly re-tombstoned 'A' must not be evicted by stale FIFO entry"
        );
        {
            let guard = db1.tombstones.lock();
            assert_eq!(guard.0.len(), TOMBSTONE_CAP);
            assert_eq!(guard.1.len(), TOMBSTONE_CAP);
        }

        // 2. Delete "A" -> resurrect -> delete TOMBSTONE_CAP (4096) others -> delete "A" again:
        let db2 = Database::open(&dir.path().join("tomb2.db")).unwrap();
        db2.record_tombstone("A");
        db2.clear_tombstone("A");
        for i in 0..TOMBSTONE_CAP {
            db2.record_tombstone(&format!("other-{i}"));
        }
        db2.record_tombstone("A");
        assert!(db2.is_tombstoned("A"));
        {
            let guard = db2.tombstones.lock();
            assert_eq!(guard.0.len(), TOMBSTONE_CAP);
            assert_eq!(guard.1.len(), TOMBSTONE_CAP);
        }

        // 3. Delete "A" -> resurrect -> delete "A" -> delete (TOMBSTONE_CAP - 1) others:
        //    "A" must remain tombstoned for its full FIFO lifetime.
        let db3 = Database::open(&dir.path().join("tomb3.db")).unwrap();
        db3.record_tombstone("A");
        db3.clear_tombstone("A");
        db3.record_tombstone("A");
        for i in 0..(TOMBSTONE_CAP - 1) {
            db3.record_tombstone(&format!("other-{i}"));
        }
        assert!(
            db3.is_tombstoned("A"),
            "'A' must survive TOMBSTONE_CAP - 1 subsequent deletes after clear_tombstone"
        );
    }

    #[test]
    fn concurrent_delete_and_upsert_progress_never_resurrects_deleted_row() {
        use std::sync::Barrier;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempdir().unwrap();
        let db = Database::open(&dir.path().join("race.db")).unwrap();

        for round in 0..40usize {
            let mut item = DownloadItem::new(
                format!("https://example.com/file_{round}.bin"),
                format!("file_{round}.bin"),
                dir.path().to_string_lossy().into_owned(),
            );
            item.status = DownloadStatus::Downloading;
            item.total_bytes = 10_000;
            item.downloaded_bytes = 1_000;
            db.upsert_download(&item, true).unwrap();

            let barrier = Barrier::new(3);
            let deleted = AtomicBool::new(false);

            std::thread::scope(|s| {
                // Thread 1: concurrent non-resurrecting upserts (worker state flushes)
                let db_ref = &db;
                let item_ref = &item;
                let bar_ref = &barrier;
                let del_ref = &deleted;
                s.spawn(move || {
                    let mut local = item_ref.clone();
                    bar_ref.wait();
                    let mut post_delete_iters = 0usize;
                    while post_delete_iters < 12 {
                        local.downloaded_bytes += 1;
                        db_ref.upsert_download(&local, false).unwrap();
                        if del_ref.load(Ordering::Acquire) {
                            post_delete_iters += 1;
                        }
                    }
                });

                // Thread 2: concurrent live progress updates
                let db_ref = &db;
                let item_ref = &item;
                let bar_ref = &barrier;
                let del_ref = &deleted;
                s.spawn(move || {
                    let mut local = item_ref.clone();
                    bar_ref.wait();
                    let mut post_delete_iters = 0usize;
                    while post_delete_iters < 12 {
                        local.downloaded_bytes += 2;
                        db_ref.update_download_progress(&local).unwrap();
                        if del_ref.load(Ordering::Acquire) {
                            post_delete_iters += 1;
                        }
                    }
                });

                // Thread 3: delete the item mid-flight
                barrier.wait();
                for _ in 0..(round % 5) {
                    std::thread::yield_now();
                }
                db.delete_download(&item.id).unwrap();
                deleted.store(true, Ordering::Release);
            });

            assert!(
                db.is_tombstoned(&item.id),
                "round {round}: deleted id must remain tombstoned"
            );
            let remaining = db.load_downloads().unwrap();
            assert!(
                remaining.iter().all(|row| row.id != item.id),
                "round {round}: deleted row {} was resurrected in SQLite!",
                item.id
            );
        }
    }

    #[test]
    fn interrupted_legacy_cooldowns_migration_recovers_cleanly() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("legacy_interrupted.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE host_cooldowns (
                     host TEXT PRIMARY KEY,
                     reset_at REAL NOT NULL,
                     reason TEXT NOT NULL DEFAULT '',
                     exact INTEGER NOT NULL DEFAULT 1
                 );
                 INSERT INTO host_cooldowns (host, reset_at, reason, exact)
                 VALUES ('mega', 9999999999.0, 'HTTP 509', 1);
                 CREATE TABLE host_cooldowns_v2_mig (
                     host_key TEXT NOT NULL,
                     route_id TEXT NOT NULL
                 );",
            )
            .unwrap();
        }
        let db = Database::open(&db_path).unwrap();
        let rows = db.load_active_cooldowns(1.0).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "mega");
        assert_eq!(rows[0].1, "direct");
        assert_eq!(rows[0].3, "HTTP 509");
    }

    #[test]
    fn settings_v21_roundtrip_and_v20_backward_compat() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("settings_v21.db");
        let db = Database::open(&db_path).unwrap();

        // Simulate legacy v2.0.0 settings row without v2.1 keys
        {
            let conn = db.conn.lock();
            conn.execute(
                "INSERT INTO settings (key, value) VALUES ('max_concurrent', '6')",
                [],
            )
            .unwrap();
        }
        let legacy = db.load_settings().unwrap();
        assert_eq!(legacy.max_concurrent, 6);
        assert!(legacy.close_to_tray);
        assert!(!legacy.minimize_to_tray);
        assert!(!legacy.delete_archive_after_extract);
        assert_eq!(legacy.window_width, 0);
        assert_eq!(legacy.window_height, 0);
        assert_eq!(legacy.window_x, i32::MIN);
        assert_eq!(legacy.window_y, i32::MIN);
        assert!(!legacy.window_maximized);

        // Save explicit v2.1 values and verify roundtrip
        let updated = AppSettings {
            close_to_tray: false,
            minimize_to_tray: true,
            delete_archive_after_extract: true,
            window_width: 1440,
            window_height: 900,
            window_x: -120,
            window_y: 80,
            window_maximized: true,
            ..legacy
        };
        db.save_settings(&updated).unwrap();
        let loaded = db.load_settings().unwrap();
        assert!(!loaded.close_to_tray);
        assert!(loaded.minimize_to_tray);
        assert!(loaded.delete_archive_after_extract);
        assert_eq!(loaded.window_width, 1440);
        assert_eq!(loaded.window_height, 900);
        assert_eq!(loaded.window_x, -120);
        assert_eq!(loaded.window_y, 80);
        assert!(loaded.window_maximized);
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_db_wal_and_shm_enforce_0o600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let db_path = dir.path().join("private.db");
        let db = Database::open(&db_path).unwrap();

        // Trigger a write so `-wal` and `-shm` sidecars are materialized
        let item = DownloadItem::new(
            "https://example.com/priv.bin".into(),
            "priv.bin".into(),
            dir.path().to_string_lossy().into_owned(),
        );
        db.upsert_download(&item, true).unwrap();

        let wal_path = db.sidecar_path("-wal");
        let shm_path = db.sidecar_path("-shm");
        assert!(wal_path.exists(), "expected -wal sidecar to exist");
        assert!(shm_path.exists(), "expected -shm sidecar to exist");

        for p in [&db_path, &wal_path, &shm_path] {
            let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o600,
                "expected 0o600 on {}, got {mode:#o}",
                p.display()
            );
        }

        // Reopen after deliberately widening permissions and verify recover/open tightens all back
        drop(db);
        for p in [&db_path, &wal_path, &shm_path] {
            if p.exists() {
                fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
        let db2 = Database::open(&db_path).unwrap();
        db2.save_lifetime_stats(1024.0, 2048, 4096, 1).unwrap();
        for p in [&db_path, &wal_path, &shm_path] {
            if p.exists() {
                let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode,
                    0o600,
                    "reopened {} must be tightened back to 0o600, got {mode:#o}",
                    p.display()
                );
            }
        }
    }

    #[test]
    fn upsert_downloads_batch_commits_200_items_atomically_and_respects_tombstones() {
        let dir = tempdir().unwrap();
        let db = Database::open(&dir.path().join("batch.db")).unwrap();

        let save_dir = dir.path().to_string_lossy().into_owned();
        let mut items: Vec<DownloadItem> = (0..200)
            .map(|i| {
                let mut it = DownloadItem::new(
                    format!("https://example.com/file_{i}.bin"),
                    format!("file_{i}.bin"),
                    save_dir.clone(),
                );
                it.total_bytes = 1024 * (i as u64 + 1);
                it
            })
            .collect();

        // Tombstone item #0 before batch upsert; it must be skipped while the other 199 commit.
        db.delete_download(&items[0].id).unwrap();
        db.upsert_downloads_batch(&items, false).unwrap();

        let loaded = db.load_downloads().unwrap();
        assert_eq!(loaded.len(), 199);
        assert!(loaded.iter().all(|x| x.id != items[0].id));

        // Update all 199 in one batch transaction
        for it in &mut items[1..] {
            it.status = DownloadStatus::Completed;
            it.downloaded_bytes = it.total_bytes;
        }
        db.upsert_downloads_batch(&items, false).unwrap();
        let updated = db.load_downloads().unwrap();
        assert_eq!(updated.len(), 199);
        assert!(
            updated
                .iter()
                .all(|x| x.status == DownloadStatus::Completed)
        );
    }

    #[test]
    fn upsert_downloads_batch_allow_resurrect_controls_tombstoned_ids() {
        let dir = tempdir().unwrap();
        let db = Database::open(&dir.path().join("batch_resurrect.db")).unwrap();
        let save_dir = dir.path().to_string_lossy().into_owned();

        let mut item_a = DownloadItem::new(
            "https://example.com/a.bin".into(),
            "a.bin".into(),
            save_dir.clone(),
        );
        item_a.total_bytes = 1024;
        let item_b =
            DownloadItem::new("https://example.com/b.bin".into(), "b.bin".into(), save_dir);

        // Insert and delete item_a so its ID is tombstoned
        db.upsert_download(&item_a, true).unwrap();
        db.delete_download(&item_a.id).unwrap();

        // allow_resurrect = false MUST skip tombstoned item_a while committing item_b
        db.upsert_downloads_batch(&[item_a.clone(), item_b.clone()], false)
            .unwrap();
        let after_skip = db.load_downloads().unwrap();
        assert_eq!(after_skip.len(), 1);
        assert_eq!(after_skip[0].id, item_b.id);

        // allow_resurrect = true MUST clear the tombstone and resurrect item_a
        db.upsert_downloads_batch(&[item_a.clone(), item_b.clone()], true)
            .unwrap();
        let after_resurrect = db.load_downloads().unwrap();
        assert_eq!(after_resurrect.len(), 2);
        assert!(after_resurrect.iter().any(|x| x.id == item_a.id));

        // Tombstone is cleared so subsequent allow_resurrect = false updates to item_a persist
        item_a.status = DownloadStatus::Completed;
        item_a.downloaded_bytes = 1024;
        db.upsert_downloads_batch(&[item_a.clone()], false).unwrap();
        let after_update = db.load_downloads().unwrap();
        let reloaded_a = after_update.iter().find(|x| x.id == item_a.id).unwrap();
        assert_eq!(reloaded_a.status, DownloadStatus::Completed);
        assert_eq!(reloaded_a.downloaded_bytes, 1024);
    }

    #[test]
    fn lifetime_stats_roundtrip_survives_restart_clear_history_and_settings_save() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("stats.db");
        let db = Database::open(&db_path).unwrap();

        assert_eq!(db.load_lifetime_stats(), (0.0, 0, 0, 0));

        let mut done = DownloadItem::new(
            "https://example.com/big.iso".into(),
            "big.iso".into(),
            dir.path().to_string_lossy().into_owned(),
        );
        done.status = DownloadStatus::Completed;
        done.total_bytes = 4_500_000_000;
        done.downloaded_bytes = 4_500_000_000;
        db.upsert_download(&done, true).unwrap();

        db.save_lifetime_stats(125_000_000.5, 4_500_000_000, 99_000_000_000, 42)
            .unwrap();
        db.save_settings(&AppSettings::default()).unwrap();
        let cleared = db.clear_completed().unwrap();
        assert_eq!(cleared.len(), 1);
        drop(db);

        let db2 = Database::open(&db_path).unwrap();
        assert_eq!(
            db2.load_lifetime_stats(),
            (125_000_000.5, 4_500_000_000, 99_000_000_000, 42)
        );
        // Non-finite peak speed is sanitized to 0.0
        db2.save_lifetime_stats(f64::NAN, 10, 20, 3).unwrap();
        assert_eq!(db2.load_lifetime_stats(), (0.0, 10, 20, 3));
    }

    #[test]
    fn recover_interrupted_strips_all_sensitive_headers_and_clamps_numeric_bounds() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("bounds.db");
        let db = Database::open(&db_path).unwrap();

        let done_path = dir.path().join("archive.7z");
        fs::write(&done_path, b"0123456789").unwrap();

        let mut ext = DownloadItem::new(
            "https://example.com/archive.7z".into(),
            "archive.7z".into(),
            dir.path().to_string_lossy().into_owned(),
        );
        ext.status = DownloadStatus::Extracting;
        ext.total_bytes = u64::MAX;
        ext.downloaded_bytes = u64::MAX;
        ext.eta_seconds = u64::MAX;
        ext.uploaded_bytes = u64::MAX;
        ext.speed_bps = f64::INFINITY;
        ext.extra_headers
            .insert("X-Api-Key".into(), "secret-key".into());
        ext.extra_headers
            .insert("X-Auth-Token".into(), "secret-tok".into());
        ext.extra_headers
            .insert("Set-Cookie".into(), "sid=abc".into());
        ext.extra_headers
            .insert(" Cookie ".into(), "sid=def".into());
        ext.extra_headers
            .insert("Referer".into(), "https://example.com/".into());
        db.upsert_download(&ext, true).unwrap();

        // Inject non-finite floats directly via raw SQL to verify load_downloads guards them
        {
            let conn = db.conn.lock();
            conn.execute(
                "UPDATE downloads SET speed_bps = 1e999, upload_bps = -1e999, share_ratio = 1e999, quota_reset_at = 1e999, seeding_elapsed_secs = -5.0 WHERE id = ?1",
                params![ext.id],
            )
            .unwrap();
        }
        drop(db);

        let db2 = Database::open(&db_path).unwrap();
        let rows = db2.load_downloads().unwrap();
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.status, DownloadStatus::Completed);
        assert_eq!(r.total_bytes, i64::MAX as u64);
        assert_eq!(r.downloaded_bytes, i64::MAX as u64);
        assert_eq!(r.uploaded_bytes, i64::MAX as u64);
        assert_eq!(r.speed_bps, 0.0);
        assert_eq!(r.upload_bps, 0.0);
        assert_eq!(r.share_ratio, 0.0);
        assert_eq!(r.quota_reset_at, 0.0);
        assert_eq!(r.seeding_elapsed_secs, 0.0);
        assert_eq!(r.extra_headers.len(), 1);
        assert_eq!(
            r.extra_headers.get("Referer").map(String::as_str),
            Some("https://example.com/")
        );

        // set_host_cooldown redacts secrets before persisting
        db2.set_host_cooldown(
            "mega",
            "direct",
            unix_now_f64() + 300.0,
            "509 via http://bob:topSecret99@1.2.3.4:8080",
            true,
        )
        .unwrap();
        let cds = db2.load_active_cooldowns(1.0).unwrap();
        assert_eq!(cds.len(), 1);
        assert!(!cds[0].3.contains("topSecret99"));
        assert!(cds[0].3.contains("http://***@1.2.3.4:8080"));
    }

    #[test]
    fn database_open_sets_busy_timeout_and_pragmas() {
        let dir = tempdir().unwrap();
        let db = Database::open(&dir.path().join("pragmas.db")).unwrap();
        let conn = db.conn.lock();
        let busy_timeout: i64 = conn
            .query_row("PRAGMA busy_timeout;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(busy_timeout, 5000);
        let synchronous: i64 = conn
            .query_row("PRAGMA synchronous;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(synchronous, 1, "expected synchronous=NORMAL (1)");
        let temp_store: i64 = conn
            .query_row("PRAGMA temp_store;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(temp_store, 2, "expected temp_store=MEMORY (2)");
        let cache_size: i64 = conn
            .query_row("PRAGMA cache_size;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cache_size, -8000);
    }

    #[test]
    fn load_downloads_clamps_u32_fields_without_wrapping_overflowing_sqlite_i64() {
        let dir = tempdir().unwrap();
        let db = Database::open(&dir.path().join("clamp.db")).unwrap();
        let item = DownloadItem::new(
            "https://example.com/file.bin".into(),
            "file.bin".into(),
            "/tmp".into(),
        );
        let id = item.id.clone();
        db.upsert_download(&item, true).unwrap();

        {
            let conn = db.conn.lock();
            conn.execute(
                "UPDATE downloads SET bitrate_kbps = ?1, seeders = ?2, peers = ?3 WHERE id = ?4",
                params![
                    (u32::MAX as i64) + 1,
                    (u32::MAX as i64) + 2,
                    -50i64,
                    id.as_str()
                ],
            )
            .unwrap();
        }

        let loaded = db.load_downloads().unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].bitrate_kbps, u32::MAX);
        assert_eq!(loaded[0].seeders, u32::MAX);
        assert_eq!(loaded[0].peers, 0);
    }

    #[test]
    fn recover_interrupted_does_not_promote_directory_and_proxy_latency_clamps_u32() {
        let dir = tempdir().unwrap();
        let db = Database::open(&dir.path().join("recover_dir.db")).unwrap();

        // Destination path is a directory, NOT a regular file
        let fake_dir = dir.path().join("archive.zip");
        fs::create_dir_all(&fake_dir).unwrap();

        let mut item = DownloadItem::new(
            "https://example.com/archive.zip".into(),
            "archive.zip".into(),
            dir.path().to_string_lossy().into_owned(),
        );
        item.status = DownloadStatus::Extracting;
        let id = item.id.clone();
        db.upsert_download(&item, true).unwrap();

        db.recover_interrupted().unwrap();
        let loaded = db.load_downloads().unwrap();
        let row = loaded.iter().find(|d| d.id == id).unwrap();
        assert_eq!(
            row.status,
            DownloadStatus::Paused,
            "directory at destination must NOT be promoted to Completed"
        );

        // Proxy latency > u32::MAX clamps to u32::MAX instead of wrapping to 0
        let p = ProxyEntry {
            id: "proxy-clamp-test".into(),
            label: "test".into(),
            scheme: "http".into(),
            host: "1.2.3.4".into(),
            port: 8080,
            username: String::new(),
            password: String::new(),
            enabled: true,
            tor_isolate: false,
            priority: 0,
            last_ip: String::new(),
            last_latency_ms: Some(10),
            last_ok_at: 0.0,
            last_error: String::new(),
            created_at: 0.0,
        };
        let pid = p.id.clone();
        db.upsert_proxy(&p).unwrap();
        {
            let conn = db.conn.lock();
            conn.execute(
                "UPDATE proxies SET last_latency_ms = ?1 WHERE id = ?2",
                params![(u32::MAX as i64) + 1, pid.as_str()],
            )
            .unwrap();
        }
        let proxies = db.load_proxies().unwrap();
        assert_eq!(proxies[0].last_latency_ms, Some(u32::MAX));
    }
}
