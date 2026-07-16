//! The control-plane store backend seam (P18, ADR-025).
//!
//! One trait, two backends today: SQLite (the zero-dependency default) and the
//! shared Postgres. Both run over sqlx 0.8 runtime queries (no compile-time macros,
//! so no offline prep) against a portable "keyed document" schema: one table per
//! entity type, `k TEXT PRIMARY KEY` + `doc TEXT` (the serialized struct). Audit is
//! a separate append-only table so an incremental push INSERTs a row (O(added))
//! instead of rewriting a growing blob - which is also the seam a columnar/OLAP
//! audit sink plugs into later.
//!
//! The `ControlStore` keeps its state in memory for fast reads and writes THROUGH
//! this backend per mutation, so the write path is O(changed), not O(total). This
//! backend is deliberately ignorant of the entity types: it moves opaque
//! `(table, key, doc)` rows and audit segments; the store does the serialization.

use anyhow::Context;
use async_trait::async_trait;
use sqlx::postgres::PgPoolOptions;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{PgPool, SqlitePool};

use crate::config::ResolvedControlStore;

// Entity tables (keyed documents) and the append-only audit table. Names are
// `niyam_`-prefixed so they coexist safely in a shared Postgres (ADR-025).
pub const T_NODES: &str = "niyam_nodes";
pub const T_KEYS: &str = "niyam_keys";
pub const T_TOKENS: &str = "niyam_tokens";
pub const T_AGENTS: &str = "niyam_agents";
pub const T_EVIDENCE: &str = "niyam_evidence";
pub const T_COMPLIANCE: &str = "niyam_compliance";
pub const T_RUNNERS: &str = "niyam_runners";
pub const T_FRAMEWORKS: &str = "niyam_frameworks";
pub const T_ADMIN: &str = "niyam_admin";
pub const T_POLICY: &str = "niyam_policy";
const T_AUDIT: &str = "niyam_audit_segments";
/// Bookkeeping table: `schema_version` (and room for future store metadata), ADR-028.
const T_META: &str = "niyam_meta";

/// The store schema version this binary understands. Bump it and append a `MIGRATIONS`
/// entry whenever the schema changes (ADR-028).
const CURRENT_SCHEMA_VERSION: i64 = 2;

/// Ordered forward migrations, applied to a store below `CURRENT_SCHEMA_VERSION`. Each
/// is `(target_version, sql)`, run in a transaction that also stamps the version, so a
/// crash never leaves a half-applied step; the version guard makes a re-run a no-op.
/// The SQL here is portable across SQLite and Postgres; a step that needs per-backend
/// SQL would branch in `apply_migration`.
const MIGRATIONS: &[(i64, &str)] = &[
    // v2: a timestamp on each audit segment, so age-based retention can prune the
    // append-only aggregated audit later (the one unbounded-on-disk item, P15).
    (2, "ALTER TABLE niyam_audit_segments ADD COLUMN created_at TEXT"),
];

const KV_TABLES: &[&str] = &[
    T_NODES,
    T_KEYS,
    T_TOKENS,
    T_AGENTS,
    T_EVIDENCE,
    T_COMPLIANCE,
    T_RUNNERS,
    T_FRAMEWORKS,
    T_ADMIN,
    T_POLICY,
];

/// The store backend seam. Implementations move opaque keyed documents and audit
/// segments; they never see the entity types. Add a backend by implementing this.
#[async_trait]
pub trait ControlBackend: Send + Sync {
    /// Every stored document in a keyed-document table (used at startup to rebuild
    /// the in-memory state).
    async fn load_docs(&self, table: &str) -> anyhow::Result<Vec<String>>;
    /// Insert or replace one keyed document.
    async fn upsert(&self, table: &str, key: &str, doc: &str) -> anyhow::Result<()>;

    /// Append one audit segment for a node (an incremental push). `seq` orders the
    /// segments within a node's chain.
    async fn append_audit_segment(&self, node_id: &str, seq: i64, jsonl: &str) -> anyhow::Result<()>;
    /// Replace a node's whole audit chain (a full resync): drop its segments and
    /// store `jsonl` as segment 0.
    async fn replace_audit(&self, node_id: &str, jsonl: &str) -> anyhow::Result<()>;
    /// The highest segment `seq` stored for a node, or -1 if it has none.
    async fn max_audit_seq(&self, node_id: &str) -> anyhow::Result<i64>;
    /// One node's audit chain (all its segments concatenated in segment order),
    /// loaded on demand to serve a read. Empty string if the node has no audit.
    /// The control plane no longer holds this blob in RAM (P19, ADR-026).
    async fn load_audit_node(&self, node_id: &str) -> anyhow::Result<String>;
}

/// The sqlx-backed implementation, over either pool. One impl serves both DBs; the
/// only per-backend difference is the placeholder style.
enum Pool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

pub struct SqlxBackend {
    pool: Pool,
}

impl SqlxBackend {
    /// Connect to the resolved store and create the schema if needed.
    pub async fn connect(store: &ResolvedControlStore) -> anyhow::Result<Self> {
        let pool = match store {
            ResolvedControlStore::Sqlite { path } => {
                // WAL + synchronous=NORMAL is the standard high-write SQLite setting:
                // consistent (never corrupts), fsyncing only at checkpoints rather than
                // on every commit, so writes are not disk-fsync-bound per row. NORMAL in
                // WAL risks only the last few transactions on an OS/power crash (not an
                // app crash); a node re-pushes any audit the centre missed, so this is a
                // safe, large speedup. busy_timeout waits out a concurrent checkpoint.
                let opts = SqliteConnectOptions::new()
                    .filename(path)
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal)
                    .synchronous(SqliteSynchronous::Normal)
                    .busy_timeout(std::time::Duration::from_secs(10));
                let pool = SqlitePoolOptions::new()
                    .connect_with(opts)
                    .await
                    .with_context(|| format!("opening control store sqlite at {path}"))?;
                Pool::Sqlite(pool)
            }
            ResolvedControlStore::Postgres { url, max_connections, min_connections } => {
                let pool = PgPoolOptions::new()
                    .max_connections(*max_connections)
                    .min_connections(*min_connections)
                    .connect(url)
                    .await
                    .context("opening control store postgres (from the shared [postgres])")?;
                Pool::Postgres(pool)
            }
        };
        let b = Self { pool };
        b.ensure_schema().await.context("creating the control store schema")?;
        b.migrate().await.context("migrating the control store schema")?;
        Ok(b)
    }

    /// Create the BASELINE (v1) schema if the store is empty. Never alters existing
    /// tables - schema evolution goes through `migrate` (ADR-028).
    async fn ensure_schema(&self) -> anyhow::Result<()> {
        for table in KV_TABLES {
            let sql = format!(
                "CREATE TABLE IF NOT EXISTS {table} (k TEXT PRIMARY KEY, doc TEXT NOT NULL)"
            );
            self.execute(&sql).await?;
        }
        let audit = format!(
            "CREATE TABLE IF NOT EXISTS {T_AUDIT} \
             (node_id TEXT NOT NULL, seq BIGINT NOT NULL, jsonl TEXT NOT NULL, \
              PRIMARY KEY (node_id, seq))"
        );
        self.execute(&audit).await?;
        let meta = format!("CREATE TABLE IF NOT EXISTS {T_META} (k TEXT PRIMARY KEY, v TEXT NOT NULL)");
        self.execute(&meta).await?;
        Ok(())
    }

    /// Bring the store up to `CURRENT_SCHEMA_VERSION`, fail-closed if it is NEWER than
    /// this binary understands (ADR-028). An absent version means a brand-new or a
    /// pre-P21 store; both are the v1 baseline, so the floor is v1.
    async fn migrate(&self) -> anyhow::Result<()> {
        let stored_opt = self.read_schema_version().await?;
        let stored = stored_opt.unwrap_or(1);
        if stored > CURRENT_SCHEMA_VERSION {
            anyhow::bail!(
                "control store schema_version {stored} is NEWER than this binary supports \
                 ({CURRENT_SCHEMA_VERSION}); refusing to start. Run the matching (newer) niyam \
                 version, or restore a pre-upgrade backup (see docs/UPGRADE.md). The store was \
                 NOT modified."
            );
        }
        // Stamp a fresh/pre-P21 store at its baseline so the version row exists.
        if stored_opt.is_none() {
            self.stamp_version(1).await?;
        }
        for (version, sql) in MIGRATIONS {
            if *version > stored {
                tracing::info!(from = stored, to = *version, "applying control store migration");
                self.apply_migration(*version, sql).await.with_context(|| {
                    format!("applying migration to schema_version {version}")
                })?;
            }
        }
        Ok(())
    }

    /// The stored schema version, or None if the store predates versioning.
    async fn read_schema_version(&self) -> anyhow::Result<Option<i64>> {
        let sql = format!("SELECT v FROM {T_META} WHERE k = 'schema_version'");
        let v: Option<String> = match &self.pool {
            Pool::Sqlite(p) => sqlx::query_scalar::<_, String>(&sql).fetch_optional(p).await?,
            Pool::Postgres(p) => sqlx::query_scalar::<_, String>(&sql).fetch_optional(p).await?,
        };
        Ok(v.and_then(|s| s.trim().parse::<i64>().ok()))
    }

    /// Record the schema version in `niyam_meta` (which is `(k, v)`, not the keyed-doc
    /// `(k, doc)` shape, so it does not use the generic `upsert`). Used to stamp a
    /// baseline; migrations stamp their own version inside their transaction.
    async fn stamp_version(&self, version: i64) -> anyhow::Result<()> {
        let v = version.to_string();
        match &self.pool {
            Pool::Sqlite(p) => {
                sqlx::query(&format!(
                    "INSERT INTO {T_META} (k, v) VALUES ('schema_version', ?) \
                     ON CONFLICT(k) DO UPDATE SET v = excluded.v"
                ))
                .bind(&v)
                .execute(p)
                .await?;
            }
            Pool::Postgres(p) => {
                sqlx::query(&format!(
                    "INSERT INTO {T_META} (k, v) VALUES ('schema_version', $1) \
                     ON CONFLICT(k) DO UPDATE SET v = excluded.v"
                ))
                .bind(&v)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    /// Apply one migration and stamp the new version in the SAME transaction, so a
    /// crash mid-migration never leaves a half-applied step (ADR-028).
    async fn apply_migration(&self, version: i64, sql: &str) -> anyhow::Result<()> {
        match &self.pool {
            Pool::Sqlite(p) => {
                let mut tx = p.begin().await?;
                sqlx::query(sql).execute(&mut *tx).await?;
                sqlx::query(&format!(
                    "INSERT INTO {T_META} (k, v) VALUES ('schema_version', ?) \
                     ON CONFLICT(k) DO UPDATE SET v = excluded.v"
                ))
                .bind(version.to_string())
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
            }
            Pool::Postgres(p) => {
                let mut tx = p.begin().await?;
                sqlx::query(sql).execute(&mut *tx).await?;
                sqlx::query(&format!(
                    "INSERT INTO {T_META} (k, v) VALUES ('schema_version', $1) \
                     ON CONFLICT(k) DO UPDATE SET v = excluded.v"
                ))
                .bind(version.to_string())
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }

    async fn execute(&self, sql: &str) -> anyhow::Result<()> {
        match &self.pool {
            Pool::Sqlite(p) => {
                sqlx::query(sql).execute(p).await?;
            }
            Pool::Postgres(p) => {
                sqlx::query(sql).execute(p).await?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl ControlBackend for SqlxBackend {
    async fn load_docs(&self, table: &str) -> anyhow::Result<Vec<String>> {
        let sql = format!("SELECT doc FROM {table}");
        Ok(match &self.pool {
            Pool::Sqlite(p) => sqlx::query_scalar::<_, String>(&sql).fetch_all(p).await?,
            Pool::Postgres(p) => sqlx::query_scalar::<_, String>(&sql).fetch_all(p).await?,
        })
    }

    async fn upsert(&self, table: &str, key: &str, doc: &str) -> anyhow::Result<()> {
        match &self.pool {
            Pool::Sqlite(p) => {
                let sql = format!(
                    "INSERT INTO {table} (k, doc) VALUES (?, ?) \
                     ON CONFLICT(k) DO UPDATE SET doc = excluded.doc"
                );
                sqlx::query(&sql).bind(key).bind(doc).execute(p).await?;
            }
            Pool::Postgres(p) => {
                let sql = format!(
                    "INSERT INTO {table} (k, doc) VALUES ($1, $2) \
                     ON CONFLICT(k) DO UPDATE SET doc = excluded.doc"
                );
                sqlx::query(&sql).bind(key).bind(doc).execute(p).await?;
            }
        }
        Ok(())
    }

    async fn append_audit_segment(&self, node_id: &str, seq: i64, jsonl: &str) -> anyhow::Result<()> {
        let now = chrono::Utc::now().to_rfc3339();
        match &self.pool {
            Pool::Sqlite(p) => {
                sqlx::query(&format!(
                    "INSERT INTO {T_AUDIT} (node_id, seq, jsonl, created_at) VALUES (?, ?, ?, ?)"
                ))
                .bind(node_id)
                .bind(seq)
                .bind(jsonl)
                .bind(&now)
                .execute(p)
                .await?;
            }
            Pool::Postgres(p) => {
                sqlx::query(&format!(
                    "INSERT INTO {T_AUDIT} (node_id, seq, jsonl, created_at) VALUES ($1, $2, $3, $4)"
                ))
                .bind(node_id)
                .bind(seq)
                .bind(jsonl)
                .bind(&now)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    async fn replace_audit(&self, node_id: &str, jsonl: &str) -> anyhow::Result<()> {
        let now = chrono::Utc::now().to_rfc3339();
        match &self.pool {
            Pool::Sqlite(p) => {
                sqlx::query(&format!("DELETE FROM {T_AUDIT} WHERE node_id = ?"))
                    .bind(node_id)
                    .execute(p)
                    .await?;
                sqlx::query(&format!(
                    "INSERT INTO {T_AUDIT} (node_id, seq, jsonl, created_at) VALUES (?, 0, ?, ?)"
                ))
                .bind(node_id)
                .bind(jsonl)
                .bind(&now)
                .execute(p)
                .await?;
            }
            Pool::Postgres(p) => {
                sqlx::query(&format!("DELETE FROM {T_AUDIT} WHERE node_id = $1"))
                    .bind(node_id)
                    .execute(p)
                    .await?;
                sqlx::query(&format!(
                    "INSERT INTO {T_AUDIT} (node_id, seq, jsonl, created_at) VALUES ($1, 0, $2, $3)"
                ))
                .bind(node_id)
                .bind(jsonl)
                .bind(&now)
                .execute(p)
                .await?;
            }
        }
        Ok(())
    }

    async fn max_audit_seq(&self, node_id: &str) -> anyhow::Result<i64> {
        let sql = format!("SELECT COALESCE(MAX(seq), -1) FROM {T_AUDIT} WHERE node_id = ");
        Ok(match &self.pool {
            Pool::Sqlite(p) => sqlx::query_scalar::<_, i64>(&format!("{sql}?"))
                .bind(node_id)
                .fetch_one(p)
                .await?,
            Pool::Postgres(p) => sqlx::query_scalar::<_, i64>(&format!("{sql}$1"))
                .bind(node_id)
                .fetch_one(p)
                .await?,
        })
    }

    async fn load_audit_node(&self, node_id: &str) -> anyhow::Result<String> {
        let sql = format!("SELECT jsonl FROM {T_AUDIT} WHERE node_id = ");
        let segs: Vec<String> = match &self.pool {
            Pool::Sqlite(p) => sqlx::query_scalar::<_, String>(&format!("{sql}? ORDER BY seq"))
                .bind(node_id)
                .fetch_all(p)
                .await?,
            Pool::Postgres(p) => sqlx::query_scalar::<_, String>(&format!("{sql}$1 ORDER BY seq"))
                .bind(node_id)
                .fetch_all(p)
                .await?,
        };
        // Concatenate the segments, preserving newline joins between them (exactly
        // how the in-memory blob used to be assembled).
        let mut acc = String::new();
        for seg in segs {
            if !acc.is_empty() && !acc.ends_with('\n') {
                acc.push('\n');
            }
            acc.push_str(&seg);
        }
        Ok(acc)
    }
}
