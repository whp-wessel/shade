use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension, params};
use shade_common::{
    AlertRecord, AuditEntry, EgressPolicy, EgressSnapshot, PolicyMode, Result, ShadeError,
    ShadowCase, SinkholeEvent,
};
use shade_core::traits::CaseStore;

/// Embedded SQLite WAL persistence for `shade-controller` (zero external DB dependencies).
/// Uses non-poisoning `parking_lot::Mutex` and `tokio::task::spawn_blocking` async wrappers
/// so SQLite disk I/O never stalls Tokio worker threads.
#[derive(Clone)]
pub struct ShadeDb {
    conn: Arc<Mutex<Connection>>,
}

impl ShadeDb {
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| ShadeError::Storage(format!("create db dir: {e}")))?;
        }
        let conn = Connection::open(path).map_err(|e| ShadeError::Storage(e.to_string()))?;
        Self::init_conn(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().map_err(|e| ShadeError::Storage(e.to_string()))?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| ShadeError::Storage(format!("set WAL mode: {e}")))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| ShadeError::Storage(format!("set synchronous: {e}")))?;
        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(|e| ShadeError::Storage(format!("set busy_timeout: {e}")))?;

        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS policy_state (
                scope TEXT PRIMARY KEY,
                mode TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                machine_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                risk_tier TEXT NOT NULL,
                predicted_class TEXT NOT NULL,
                confidence REAL NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp DESC);

            CREATE TABLE IF NOT EXISTS shadow_cases (
                case_id TEXT PRIMARY KEY,
                machine_id TEXT NOT NULL,
                triggered_at TEXT NOT NULL,
                phase TEXT NOT NULL,
                verdict TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_cases_ts ON shadow_cases(triggered_at DESC);

            CREATE TABLE IF NOT EXISTS sinkhole_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                shadow_machine_id TEXT,
                shadow_ip TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sinkhole_ip ON sinkhole_events(shadow_ip, timestamp DESC);

            CREATE TABLE IF NOT EXISTS egress_snapshots_v2 (
                machine_id TEXT NOT NULL,
                net_name TEXT NOT NULL,
                prior_policy_json TEXT NOT NULL,
                contained_policy_json TEXT NOT NULL,
                profile_name TEXT,
                egress_diff TEXT,
                forensic_point_id TEXT,
                case_id TEXT,
                contained_at TEXT NOT NULL,
                restored_at TEXT,
                PRIMARY KEY (machine_id, net_name)
            );
            CREATE INDEX IF NOT EXISTS idx_egress_v2_mid ON egress_snapshots_v2(machine_id, restored_at);

            CREATE TABLE IF NOT EXISTS audit_log (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                machine_id TEXT,
                case_id TEXT,
                details_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(timestamp DESC);
            "#,
        )
        .map_err(|e| ShadeError::Storage(format!("migrate schema: {e}")))?;

        // One-time transparent migration from legacy single-NIC `egress_snapshots` table if present
        let has_legacy: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='egress_snapshots'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(false);
        if has_legacy {
            let _ = conn.execute_batch(
                r#"
                INSERT OR IGNORE INTO egress_snapshots_v2
                    (machine_id, net_name, prior_policy_json, contained_policy_json, forensic_point_id, case_id, contained_at, restored_at)
                SELECT machine_id, net_name, prior_policy_json, contained_policy_json, forensic_point_id, case_id, contained_at, restored_at
                FROM egress_snapshots;
                "#,
            );
        }

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Execute a blocking SQLite operation on Tokio's blocking pool.
    async fn run_blocking<F, T>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&ShadeDb) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let db = self.clone();
        tokio::task::spawn_blocking(move || f(&db))
            .await
            .map_err(|e| ShadeError::Storage(format!("db blocking join error: {e}")))?
    }

    pub fn set_policy(&self, scope: &str, mode: PolicyMode) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO policy_state (scope, mode, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(scope) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at",
            params![scope, mode.as_str(), Utc::now().to_rfc3339()],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn set_policy_async(&self, scope: String, mode: PolicyMode) -> Result<()> {
        self.run_blocking(move |db| db.set_policy(&scope, mode))
            .await
    }

    /// Load persisted policies. Returns `None` for the global mode if no `"global"` row exists yet,
    /// so an operator's persisted `ShadowVerify` policy is never overwritten by CLI defaults on restart.
    pub fn load_policies(&self) -> Result<(Option<PolicyMode>, BTreeMap<String, PolicyMode>)> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT scope, mode FROM policy_state")
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let mut global: Option<PolicyMode> = None;
        let mut scoped = BTreeMap::new();
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        for row in rows {
            let (scope, mode_str) = row.map_err(|e| ShadeError::Storage(e.to_string()))?;
            if let Ok(mode) = mode_str.parse::<PolicyMode>() {
                if scope == "global" {
                    global = Some(mode);
                } else {
                    scoped.insert(scope, mode);
                }
            }
        }
        Ok((global, scoped))
    }

    pub fn insert_alert(&self, alert: &AlertRecord) -> Result<()> {
        let conn = self.conn.lock();
        let json = serde_json::to_string(alert).map_err(|e| ShadeError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT OR REPLACE INTO alerts (id, machine_id, timestamp, risk_tier, predicted_class, confidence, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                alert.id,
                alert.machine_id,
                alert.timestamp.to_rfc3339(),
                alert.risk_tier.as_str(),
                alert.predicted_class.as_str(),
                alert.confidence,
                json,
            ],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn insert_alert_async(&self, alert: AlertRecord) -> Result<()> {
        self.run_blocking(move |db| db.insert_alert(&alert)).await
    }

    pub fn list_alerts(&self, limit: usize) -> Result<Vec<AlertRecord>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM alerts ORDER BY timestamp DESC LIMIT ?1")
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| r.get::<_, String>(0))
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|e| ShadeError::Storage(e.to_string()))?;
            if let Ok(item) = serde_json::from_str::<AlertRecord>(&json) {
                out.push(item);
            }
        }
        Ok(out)
    }

    pub async fn list_alerts_async(&self, limit: usize) -> Result<Vec<AlertRecord>> {
        self.run_blocking(move |db| db.list_alerts(limit)).await
    }

    pub fn upsert_case(&self, case: &ShadowCase) -> Result<()> {
        let conn = self.conn.lock();
        let json = serde_json::to_string(case).map_err(|e| ShadeError::Storage(e.to_string()))?;
        let phase =
            serde_json::to_string(&case.phase).map_err(|e| ShadeError::Storage(e.to_string()))?;
        let verdict =
            serde_json::to_string(&case.verdict).map_err(|e| ShadeError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO shadow_cases (case_id, machine_id, triggered_at, phase, verdict, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(case_id) DO UPDATE SET phase = excluded.phase, verdict = excluded.verdict, payload_json = excluded.payload_json",
            params![
                case.case_id,
                case.machine_id,
                case.triggered_at.to_rfc3339(),
                phase,
                verdict,
                json,
            ],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn upsert_case_async(&self, case: ShadowCase) -> Result<()> {
        self.run_blocking(move |db| db.upsert_case(&case)).await
    }

    pub fn get_case(&self, case_id: &str) -> Result<Option<ShadowCase>> {
        let conn = self.conn.lock();
        let raw: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM shadow_cases WHERE case_id = ?1",
                params![case_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        match raw {
            Some(json) => serde_json::from_str(&json)
                .map(Some)
                .map_err(|e| ShadeError::Storage(e.to_string())),
            None => Ok(None),
        }
    }

    pub async fn get_case_async(&self, case_id: String) -> Result<Option<ShadowCase>> {
        self.run_blocking(move |db| db.get_case(&case_id)).await
    }

    pub fn list_cases(&self, limit: usize) -> Result<Vec<ShadowCase>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT payload_json FROM shadow_cases ORDER BY triggered_at DESC LIMIT ?1")
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| r.get::<_, String>(0))
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|e| ShadeError::Storage(e.to_string()))?;
            if let Ok(item) = serde_json::from_str::<ShadowCase>(&json) {
                out.push(item);
            }
        }
        Ok(out)
    }

    pub async fn list_cases_async(&self, limit: usize) -> Result<Vec<ShadowCase>> {
        self.run_blocking(move |db| db.list_cases(limit)).await
    }

    /// Insert a batch of `SinkholeEvent`s inside a single SQLite transaction (never autocommit per row).
    pub fn insert_sinkhole_events_batch(&self, events: &[SinkholeEvent]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn
            .transaction()
            .map_err(|e| ShadeError::Storage(format!("begin sinkhole batch tx: {e}")))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO sinkhole_events (shadow_machine_id, shadow_ip, timestamp, payload_json)
                     VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(|e| ShadeError::Storage(e.to_string()))?;
            for ev in events {
                let json =
                    serde_json::to_string(ev).map_err(|e| ShadeError::Storage(e.to_string()))?;
                stmt.execute(params![
                    ev.shadow_machine_id,
                    ev.shadow_ip,
                    ev.timestamp.to_rfc3339(),
                    json,
                ])
                .map_err(|e| ShadeError::Storage(e.to_string()))?;
            }
        }
        tx.commit()
            .map_err(|e| ShadeError::Storage(format!("commit sinkhole batch tx: {e}")))?;
        Ok(())
    }

    pub async fn insert_sinkhole_events_batch_async(
        &self,
        events: Vec<SinkholeEvent>,
    ) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        self.run_blocking(move |db| db.insert_sinkhole_events_batch(&events))
            .await
    }

    /// Delete a specific NIC snapshot row (used to roll back on partial multi-NIC Virtax error).
    pub fn delete_egress_snapshot(&self, machine_id: &str, net_name: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "DELETE FROM egress_snapshots_v2 WHERE machine_id = ?1 AND net_name = ?2",
            params![machine_id, net_name],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn delete_egress_snapshot_async(
        &self,
        machine_id: String,
        net_name: String,
    ) -> Result<()> {
        self.run_blocking(move |db| db.delete_egress_snapshot(&machine_id, &net_name))
            .await
    }

    pub fn save_egress_snapshot(&self, snap: &EgressSnapshot) -> Result<()> {
        let conn = self.conn.lock();
        let prior = serde_json::to_string(&snap.prior_policy)
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let contained = serde_json::to_string(&snap.contained_policy)
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO egress_snapshots_v2
                (machine_id, net_name, prior_policy_json, contained_policy_json, profile_name, egress_diff, forensic_point_id, case_id, contained_at, restored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(machine_id, net_name) DO UPDATE SET
                prior_policy_json = excluded.prior_policy_json,
                contained_policy_json = excluded.contained_policy_json,
                profile_name = excluded.profile_name,
                egress_diff = excluded.egress_diff,
                forensic_point_id = excluded.forensic_point_id,
                case_id = excluded.case_id,
                contained_at = excluded.contained_at,
                restored_at = excluded.restored_at",
            params![
                snap.machine_id,
                snap.net_name,
                prior,
                contained,
                snap.profile_name,
                snap.egress_diff,
                snap.forensic_point_id,
                snap.case_id,
                snap.contained_at.to_rfc3339(),
                snap.restored_at.map(|t| t.to_rfc3339()),
            ],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn save_egress_snapshot_async(&self, snap: EgressSnapshot) -> Result<()> {
        self.run_blocking(move |db| db.save_egress_snapshot(&snap))
            .await
    }

    /// Return ALL active (unrestored) egress snapshots for a machine (supports multi-NIC VMs).
    pub fn get_active_egress_snapshots(&self, machine_id: &str) -> Result<Vec<EgressSnapshot>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT machine_id, net_name, prior_policy_json, contained_policy_json, profile_name, egress_diff, forensic_point_id, case_id, contained_at, restored_at
                 FROM egress_snapshots_v2 WHERE machine_id = ?1 AND restored_at IS NULL ORDER BY net_name ASC",
            )
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![machine_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, Option<String>>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ))
            })
            .map_err(|e| ShadeError::Storage(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (mid, net_name, prior_s, cont_s, profile, diff, pt, cid, cont_at, rest_at) =
                row.map_err(|e| ShadeError::Storage(e.to_string()))?;
            let prior_policy: EgressPolicy =
                serde_json::from_str(&prior_s).map_err(|e| ShadeError::Storage(e.to_string()))?;
            let contained_policy: EgressPolicy =
                serde_json::from_str(&cont_s).map_err(|e| ShadeError::Storage(e.to_string()))?;
            let contained_at = DateTime::parse_from_rfc3339(&cont_at)
                .map_err(|e| ShadeError::Storage(e.to_string()))?
                .with_timezone(&Utc);
            let restored_at = rest_at
                .map(|s| DateTime::parse_from_rfc3339(&s).map(|dt| dt.with_timezone(&Utc)))
                .transpose()
                .map_err(|e| ShadeError::Storage(e.to_string()))?;

            out.push(EgressSnapshot {
                machine_id: mid,
                net_name,
                prior_policy,
                contained_policy,
                profile_name: profile,
                egress_diff: diff,
                forensic_point_id: pt,
                case_id: cid,
                contained_at,
                restored_at,
            });
        }
        Ok(out)
    }

    pub async fn get_active_egress_snapshots_async(
        &self,
        machine_id: String,
    ) -> Result<Vec<EgressSnapshot>> {
        self.run_blocking(move |db| db.get_active_egress_snapshots(&machine_id))
            .await
    }

    pub fn get_active_egress_snapshot(&self, machine_id: &str) -> Result<Option<EgressSnapshot>> {
        Ok(self
            .get_active_egress_snapshots(machine_id)?
            .into_iter()
            .next())
    }

    pub fn mark_egress_restored(&self, machine_id: &str) -> Result<()> {
        let conn = self.conn.lock();
        conn.execute(
            "UPDATE egress_snapshots_v2 SET restored_at = ?1 WHERE machine_id = ?2 AND restored_at IS NULL",
            params![Utc::now().to_rfc3339(), machine_id],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn mark_egress_restored_async(&self, machine_id: String) -> Result<()> {
        self.run_blocking(move |db| db.mark_egress_restored(&machine_id))
            .await
    }

    pub fn insert_audit(&self, entry: &AuditEntry) -> Result<()> {
        let conn = self.conn.lock();
        let details = serde_json::to_string(&entry.details)
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO audit_log (id, timestamp, actor, action, machine_id, case_id, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.id,
                entry.timestamp.to_rfc3339(),
                entry.actor,
                entry.action,
                entry.machine_id,
                entry.case_id,
                details,
            ],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub async fn insert_audit_async(&self, entry: AuditEntry) -> Result<()> {
        self.run_blocking(move |db| db.insert_audit(&entry)).await
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, actor, action, machine_id, case_id, details_json
                 FROM audit_log ORDER BY timestamp DESC LIMIT ?1",
            )
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![limit as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ts, actor, action, machine_id, case_id, details_s) =
                row.map_err(|e| ShadeError::Storage(e.to_string()))?;
            let timestamp = DateTime::parse_from_rfc3339(&ts)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let details = serde_json::from_str(&details_s).unwrap_or(serde_json::Value::Null);
            out.push(AuditEntry {
                id,
                timestamp,
                actor,
                action,
                machine_id,
                case_id,
                details,
            });
        }
        Ok(out)
    }

    pub async fn list_audit_async(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        self.run_blocking(move |db| db.list_audit(limit)).await
    }
}

#[async_trait]
impl CaseStore for ShadeDb {
    async fn upsert_case(&self, case: ShadowCase) -> Result<()> {
        self.upsert_case_async(case).await
    }

    async fn get_case(&self, case_id: &str) -> Result<Option<ShadowCase>> {
        self.get_case_async(case_id.to_string()).await
    }

    async fn insert_audit(&self, entry: AuditEntry) -> Result<()> {
        self.insert_audit_async(entry).await
    }

    async fn insert_sinkhole_events_batch(&self, events: Vec<SinkholeEvent>) -> Result<()> {
        self.insert_sinkhole_events_batch_async(events).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_wal_multi_nic_snapshot_and_policy_roundtrip() {
        let db = ShadeDb::open_in_memory().expect("open db");
        assert_eq!(db.load_policies().unwrap().0, None);
        db.set_policy("global", PolicyMode::AutoContain).unwrap();
        db.set_policy("tier=enterprise", PolicyMode::Observe)
            .unwrap();
        let (global, scoped) = db.load_policies().unwrap();
        assert_eq!(global, Some(PolicyMode::AutoContain));
        assert_eq!(scoped.get("tier=enterprise"), Some(&PolicyMode::Observe));

        for net in ["eth0", "eth1"] {
            let snap = EgressSnapshot {
                machine_id: "mch_1".into(),
                net_name: net.into(),
                prior_policy: EgressPolicy::Everything,
                contained_policy: EgressPolicy::Nothing,
                profile_name: Some("deny_all".into()),
                egress_diff: Some("allow 0.0.0.0/0 -> deny 0.0.0.0/0".into()),
                forensic_point_id: Some("pnt_1".into()),
                case_id: Some("case_1".into()),
                contained_at: Utc::now(),
                restored_at: None,
            };
            db.save_egress_snapshot(&snap).unwrap();
        }
        let loaded = db.get_active_egress_snapshots("mch_1").unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].net_name, "eth0");
        assert_eq!(loaded[1].net_name, "eth1");

        db.mark_egress_restored("mch_1").unwrap();
        assert!(db.get_active_egress_snapshots("mch_1").unwrap().is_empty());
    }
}
