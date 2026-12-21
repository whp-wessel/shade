use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use shade_common::{
    AlertRecord, AuditEntry, EgressPolicy, EgressSnapshot, PolicyMode, Result, ShadeError,
    ShadowCase, SinkholeEvent,
};

/// Embedded SQLite WAL persistence for shade-controller (zero external DB dependencies).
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

            CREATE TABLE IF NOT EXISTS egress_snapshots (
                machine_id TEXT PRIMARY KEY,
                net_name TEXT NOT NULL,
                prior_policy_json TEXT NOT NULL,
                contained_policy_json TEXT NOT NULL,
                forensic_point_id TEXT,
                case_id TEXT,
                contained_at TEXT NOT NULL,
                restored_at TEXT
            );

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

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn set_policy(&self, scope: &str, mode: PolicyMode) -> Result<()> {
        let conn = self.conn.lock().expect("db lock poisoned");
        conn.execute(
            "INSERT INTO policy_state (scope, mode, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(scope) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at",
            params![scope, mode.as_str(), Utc::now().to_rfc3339()],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_policies(&self) -> Result<(PolicyMode, BTreeMap<String, PolicyMode>)> {
        let conn = self.conn.lock().expect("db lock poisoned");
        let mut stmt = conn
            .prepare("SELECT scope, mode FROM policy_state")
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let mut global = PolicyMode::ShadowVerify;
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
                    global = mode;
                } else {
                    scoped.insert(scope, mode);
                }
            }
        }
        Ok((global, scoped))
    }

    pub fn insert_alert(&self, alert: &AlertRecord) -> Result<()> {
        let conn = self.conn.lock().expect("db lock poisoned");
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

    pub fn list_alerts(&self, limit: usize) -> Result<Vec<AlertRecord>> {
        let conn = self.conn.lock().expect("db lock poisoned");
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

    pub fn upsert_case(&self, case: &ShadowCase) -> Result<()> {
        let conn = self.conn.lock().expect("db lock poisoned");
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

    pub fn get_case(&self, case_id: &str) -> Result<Option<ShadowCase>> {
        let conn = self.conn.lock().expect("db lock poisoned");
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

    pub fn list_cases(&self, limit: usize) -> Result<Vec<ShadowCase>> {
        let conn = self.conn.lock().expect("db lock poisoned");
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

    pub fn insert_sinkhole_event(&self, ev: &SinkholeEvent) -> Result<()> {
        let conn = self.conn.lock().expect("db lock poisoned");
        let json = serde_json::to_string(ev).map_err(|e| ShadeError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO sinkhole_events (shadow_machine_id, shadow_ip, timestamp, payload_json)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                ev.shadow_machine_id,
                ev.shadow_ip,
                ev.timestamp.to_rfc3339(),
                json,
            ],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn save_egress_snapshot(&self, snap: &EgressSnapshot) -> Result<()> {
        let conn = self.conn.lock().expect("db lock poisoned");
        let prior = serde_json::to_string(&snap.prior_policy)
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        let contained = serde_json::to_string(&snap.contained_policy)
            .map_err(|e| ShadeError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO egress_snapshots (machine_id, net_name, prior_policy_json, contained_policy_json, forensic_point_id, case_id, contained_at, restored_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(machine_id) DO UPDATE SET
                net_name = excluded.net_name,
                prior_policy_json = excluded.prior_policy_json,
                contained_policy_json = excluded.contained_policy_json,
                forensic_point_id = excluded.forensic_point_id,
                case_id = excluded.case_id,
                contained_at = excluded.contained_at,
                restored_at = excluded.restored_at",
            params![
                snap.machine_id,
                snap.net_name,
                prior,
                contained,
                snap.forensic_point_id,
                snap.case_id,
                snap.contained_at.to_rfc3339(),
                snap.restored_at.map(|t| t.to_rfc3339()),
            ],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_active_egress_snapshot(&self, machine_id: &str) -> Result<Option<EgressSnapshot>> {
        let conn = self.conn.lock().expect("db lock poisoned");
        let row = conn
            .query_row(
                "SELECT machine_id, net_name, prior_policy_json, contained_policy_json, forensic_point_id, case_id, contained_at, restored_at
                 FROM egress_snapshots WHERE machine_id = ?1 AND restored_at IS NULL",
                params![machine_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                        r.get::<_, Option<String>>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| ShadeError::Storage(e.to_string()))?;

        let Some((mid, net_name, prior_s, cont_s, pt, cid, cont_at, rest_at)) = row else {
            return Ok(None);
        };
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

        Ok(Some(EgressSnapshot {
            machine_id: mid,
            net_name,
            prior_policy,
            contained_policy,
            forensic_point_id: pt,
            case_id: cid,
            contained_at,
            restored_at,
        }))
    }

    pub fn mark_egress_restored(&self, machine_id: &str) -> Result<()> {
        let conn = self.conn.lock().expect("db lock poisoned");
        conn.execute(
            "UPDATE egress_snapshots SET restored_at = ?1 WHERE machine_id = ?2",
            params![Utc::now().to_rfc3339(), machine_id],
        )
        .map_err(|e| ShadeError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn insert_audit(&self, entry: &AuditEntry) -> Result<()> {
        let conn = self.conn.lock().expect("db lock poisoned");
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

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let conn = self.conn.lock().expect("db lock poisoned");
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_wal_snapshot_and_policy_roundtrip() {
        let db = ShadeDb::open_in_memory().expect("open db");
        db.set_policy("global", PolicyMode::AutoContain).unwrap();
        db.set_policy("tier=enterprise", PolicyMode::Observe)
            .unwrap();
        let (global, scoped) = db.load_policies().unwrap();
        assert_eq!(global, PolicyMode::AutoContain);
        assert_eq!(scoped.get("tier=enterprise"), Some(&PolicyMode::Observe));

        let snap = EgressSnapshot {
            machine_id: "mch_1".into(),
            net_name: "eth0".into(),
            prior_policy: EgressPolicy::Everything,
            contained_policy: EgressPolicy::Nothing,
            forensic_point_id: Some("pnt_1".into()),
            case_id: Some("case_1".into()),
            contained_at: Utc::now(),
            restored_at: None,
        };
        db.save_egress_snapshot(&snap).unwrap();
        let loaded = db.get_active_egress_snapshot("mch_1").unwrap().unwrap();
        assert_eq!(loaded.prior_policy, EgressPolicy::Everything);
        assert_eq!(loaded.contained_policy, EgressPolicy::Nothing);

        db.mark_egress_restored("mch_1").unwrap();
        assert!(db.get_active_egress_snapshot("mch_1").unwrap().is_none());
    }
}
