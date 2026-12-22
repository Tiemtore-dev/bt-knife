//! cache_rs — Cache SQLite haute performance pour bt-knife.
//!
//! Utilise rusqlite (bundled) pour des operations CRUD rapides
//! avec gestion du TTL integree.

use pyo3::prelude::*;
use pyo3::types::PyDict;
use rusqlite::{params, Connection};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs_f64()
}

#[pyclass]
struct CacheManager {
    conn: Option<Mutex<Connection>>,
    db_path: String,
    enabled: bool,
}

#[pymethods]
impl CacheManager {
    #[new]
    #[pyo3(signature = (db_path, enabled=true))]
    fn new(db_path: &str, enabled: bool) -> PyResult<Self> {
        let mut mgr = CacheManager {
            conn: None,
            db_path: db_path.to_string(),
            enabled,
        };
        if enabled {
            mgr.init_db()?;
        }
        Ok(mgr)
    }

    fn init_db(&mut self) -> PyResult<()> {
        if let Some(parent) = PathBuf::from(&self.db_path).parent() {
            std::fs::create_dir_all(parent).ok();
        }

        let conn = Connection::open(&self.db_path).map_err(|e| {
            pyo3::exceptions::PyIOError::new_err(format!("Cannot open cache DB: {}", e))
        })?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS cache (
                source TEXT NOT NULL,
                check_type TEXT NOT NULL,
                target TEXT NOT NULL,
                result TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                PRIMARY KEY (source, check_type, target)
            );
            CREATE INDEX IF NOT EXISTS idx_expires ON cache(expires_at);",
        )
        .map_err(|e| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("DB init error: {}", e))
        })?;

        self.conn = Some(Mutex::new(conn));
        Ok(())
    }

    fn get(&self, source: &str, check_type: &str, target: &str) -> PyResult<Option<String>> {
        if !self.enabled {
            return Ok(None);
        }
        let lock = match &self.conn {
            Some(m) => m.lock().unwrap(),
            None => return Ok(None),
        };
        let now = now_secs();
        let result: Option<String> = lock
            .query_row(
                "SELECT result FROM cache WHERE source=?1 AND check_type=?2 AND target=?3 AND expires_at > ?4",
                params![source, check_type, target, now],
                |row| row.get(0),
            )
            .ok();
        Ok(result)
    }

    fn set(&self, source: &str, check_type: &str, target: &str, result: &str, ttl: f64) -> PyResult<()> {
        if !self.enabled {
            return Ok(());
        }
        let lock = match &self.conn {
            Some(m) => m.lock().unwrap(),
            None => return Ok(()),
        };
        let now = now_secs();
        lock.execute(
            "INSERT OR REPLACE INTO cache (source, check_type, target, result, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![source, check_type, target, result, now, now + ttl],
        )
        .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("Cache write error: {}", e)))?;
        Ok(())
    }

    fn clear(&self) -> PyResult<()> {
        if let Some(m) = &self.conn {
            let lock = m.lock().unwrap();
            lock.execute("DELETE FROM cache", [])
                .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("Cache clear error: {}", e)))?;
        }
        Ok(())
    }

    fn cleanup(&self) -> PyResult<usize> {
        if let Some(m) = &self.conn {
            let lock = m.lock().unwrap();
            let now = now_secs();
            let count = lock
                .execute("DELETE FROM cache WHERE expires_at <= ?1", params![now])
                .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(format!("Cache cleanup error: {}", e)))?;
            return Ok(count);
        }
        Ok(0)
    }

    fn stats(&self, py: Python) -> PyResult<Py<PyDict>> {
        let dict = PyDict::new(py);
        if !self.enabled || self.conn.is_none() {
            dict.set_item("enabled", false)?;
            return Ok(dict.into());
        }

        let lock = self.conn.as_ref().unwrap().lock().unwrap();
        let now = now_secs();

        let total: i64 = lock
            .query_row("SELECT COUNT(*) FROM cache", [], |row| row.get(0))
            .unwrap_or(0);
        let active: i64 = lock
            .query_row("SELECT COUNT(*) FROM cache WHERE expires_at > ?1", params![now], |row| row.get(0))
            .unwrap_or(0);

        let sources_dict = PyDict::new(py);
        if let Ok(mut stmt) = lock.prepare("SELECT source, COUNT(*) FROM cache WHERE expires_at > ?1 GROUP BY source") {
            if let Ok(rows) = stmt.query_map(params![now], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))) {
                for row in rows.flatten() {
                    sources_dict.set_item(row.0, row.1).ok();
                }
            }
        }

        let db_size = std::fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0);

        dict.set_item("enabled", true)?;
        dict.set_item("db_path", &self.db_path)?;
        dict.set_item("db_size_bytes", db_size)?;
        dict.set_item("total_entries", total)?;
        dict.set_item("active_entries", active)?;
        dict.set_item("expired_entries", total - active)?;
        dict.set_item("by_source", sources_dict)?;
        Ok(dict.into())
    }

    fn close(&mut self) {
        self.conn = None;
    }
}

#[pymodule]
fn cache_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<CacheManager>()?;
    Ok(())
}
