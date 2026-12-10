use chrono::{DateTime, NaiveDate, Utc};
use dune_domain::{ConnectionLog, DailyUsage, ServerConfig, Settings, UsageTotals};
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

const MIGRATIONS: &[&str] = &[r#"
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE servers (
        id TEXT PRIMARY KEY, visibility TEXT NOT NULL, name TEXT NOT NULL,
        protocol TEXT NOT NULL, engine TEXT NOT NULL, source TEXT NOT NULL,
        country_code TEXT NOT NULL, city_en TEXT NOT NULL, city_fa TEXT NOT NULL,
        payload TEXT NOT NULL, metadata TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE daily_usage (
        day TEXT PRIMARY KEY, downloaded INTEGER NOT NULL DEFAULT 0,
        uploaded INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE connection_logs (
        id TEXT PRIMARY KEY, server_id TEXT, server_name TEXT NOT NULL,
        started_at TEXT NOT NULL, ended_at TEXT, successful INTEGER NOT NULL,
        downloaded INTEGER NOT NULL DEFAULT 0, uploaded INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX connection_logs_started ON connection_logs(started_at DESC);
    "#];

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("SQLite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    #[error("stored timestamp is invalid")]
    InvalidTimestamp,
    #[error("database schema version {0} is newer than this client supports")]
    UnsupportedVersion(u32),
}

fn migrate(connection: &mut Connection, migrations: &[&str]) -> Result<(), StoreError> {
    let version: u32 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version as usize > migrations.len() {
        return Err(StoreError::UnsupportedVersion(version));
    }
    if version as usize == migrations.len() {
        return Ok(());
    }
    let transaction = connection.transaction()?;
    for (index, migration) in migrations.iter().enumerate().skip(version as usize) {
        transaction.execute_batch(migration)?;
        transaction.pragma_update(None, "user_version", index as u32 + 1)?;
    }
    transaction.commit()?;
    Ok(())
}

#[derive(Clone)]
pub struct Store {
    connection: Arc<Mutex<Connection>>,
}

impl Store {
    pub fn open_default() -> Result<Self, StoreError> {
        #[cfg(target_os = "android")]
        let path = PathBuf::from("/data/user/0/org.dune.client/files/dune.sqlite3");
        #[cfg(not(target_os = "android"))]
        let path = {
            let project =
                directories::ProjectDirs::from("org", "Dune", "Dune").ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "application data directory unavailable",
                    )
                })?;
            project.data_local_dir().join("dune.sqlite3")
        };
        Self::open(path)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
        let connection = Connection::open(path)?;
        Self::initialize(connection)
    }

    pub fn in_memory() -> Result<Self, StoreError> {
        Self::initialize(Connection::open_in_memory()?)
    }

    fn initialize(mut connection: Connection) -> Result<Self, StoreError> {
        connection.pragma_update(None, "journal_mode", "WAL")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        connection.pragma_update(None, "busy_timeout", 5000)?;
        migrate(&mut connection, MIGRATIONS)?;
        #[cfg(unix)]
        {
            if let Some(path) = connection.path() {
                use std::os::unix::fs::PermissionsExt;
                for path in [
                    PathBuf::from(path),
                    PathBuf::from(format!("{path}-wal")),
                    PathBuf::from(format!("{path}-shm")),
                ] {
                    match std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
                        Ok(()) => {}
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(StoreError::Io(error)),
                    }
                }
            }
        }
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }

    pub fn load_settings(&self) -> Result<Settings, StoreError> {
        let connection = self.connection.lock();
        let json: Option<String> = connection
            .query_row("SELECT value FROM meta WHERE key = 'settings'", [], |r| {
                r.get(0)
            })
            .optional()?;
        let mut settings: Settings = json
            .map(|v| serde_json::from_str::<Settings>(&v))
            .transpose()?
            .unwrap_or_default();
        settings.sanitize();
        Ok(settings)
    }

    pub fn save_settings(&self, settings: &Settings) -> Result<(), StoreError> {
        let json = serde_json::to_string(settings)?;
        self.connection.lock().execute(
            "INSERT INTO meta(key,value) VALUES('settings',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![json],
        )?;
        Ok(())
    }

    pub fn public_config_etag(&self) -> Result<Option<String>, StoreError> {
        self.connection
            .lock()
            .query_row(
                "SELECT value FROM meta WHERE key = 'public_config_etag'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn save_public_config_etag(&self, etag: Option<&str>) -> Result<(), StoreError> {
        let connection = self.connection.lock();
        if let Some(etag) = etag {
            connection.execute(
                "INSERT INTO meta(key,value) VALUES('public_config_etag',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![etag],
            )?;
        } else {
            connection.execute("DELETE FROM meta WHERE key = 'public_config_etag'", [])?;
        }
        Ok(())
    }

    pub fn replace_servers(&self, servers: &[ServerConfig]) -> Result<(), StoreError> {
        let mut connection = self.connection.lock();
        let transaction = connection.transaction()?;
        replace_servers_in(&transaction, servers)?;
        transaction.commit()?;
        Ok(())
    }

    /// The cached catalog and its validator are one generation. Persisting them
    /// separately can associate an old ETag with a new list after a crash.
    pub fn replace_public_catalog(
        &self,
        servers: &[ServerConfig],
        etag: Option<&str>,
    ) -> Result<(), StoreError> {
        let mut connection = self.connection.lock();
        let transaction = connection.transaction()?;
        replace_servers_in(&transaction, servers)?;
        if let Some(etag) = etag {
            transaction.execute(
                "INSERT INTO meta(key,value) VALUES('public_config_etag',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![etag],
            )?;
        } else {
            transaction.execute("DELETE FROM meta WHERE key = 'public_config_etag'", [])?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn servers(&self) -> Result<Vec<ServerConfig>, StoreError> {
        let connection = self.connection.lock();
        let mut statement = connection.prepare("SELECT id,visibility,name,protocol,engine,source,country_code,city_en,city_fa,payload,metadata FROM servers ORDER BY name")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, String>(10)?,
            ))
        })?;
        let mut result = Vec::new();
        for row in rows {
            let (
                id,
                visibility,
                name,
                protocol,
                engine,
                source,
                country_code,
                city_en,
                city_fa,
                payload,
                metadata,
            ) = row?;
            let (Ok(id), Ok(visibility), Ok(protocol), Ok(engine), Ok(source), Ok(metadata)) = (
                uuid::Uuid::parse_str(&id),
                serde_json::from_str(&visibility),
                serde_json::from_str(&protocol),
                serde_json::from_str(&engine),
                serde_json::from_str(&source),
                serde_json::from_str(&metadata),
            ) else {
                continue;
            };
            result.push(ServerConfig {
                id,
                visibility,
                name,
                protocol,
                engine,
                source,
                country_code,
                city_en,
                city_fa,
                payload,
                metadata,
            });
        }
        Ok(result)
    }

    pub fn add_usage(
        &self,
        day: NaiveDate,
        downloaded: u64,
        uploaded: u64,
    ) -> Result<(), StoreError> {
        let downloaded = i64::try_from(downloaded).unwrap_or(i64::MAX);
        let uploaded = i64::try_from(uploaded).unwrap_or(i64::MAX);
        self.connection.lock().execute(r#"INSERT INTO daily_usage(day,downloaded,uploaded) VALUES(?1,?2,?3)
            ON CONFLICT(day) DO UPDATE SET downloaded=downloaded+excluded.downloaded, uploaded=uploaded+excluded.uploaded"#,
            params![day.to_string(), downloaded, uploaded])?;
        Ok(())
    }

    pub fn usage_since(&self, start: NaiveDate) -> Result<Vec<DailyUsage>, StoreError> {
        let connection = self.connection.lock();
        let mut statement = connection.prepare(
            "SELECT day,downloaded,uploaded FROM daily_usage WHERE day>=?1 ORDER BY day",
        )?;
        let rows = statement.query_map(params![start.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut usage = Vec::new();
        for row in rows {
            let (day, downloaded, uploaded) = row?;
            if let Ok(day) = NaiveDate::parse_from_str(&day, "%Y-%m-%d") {
                usage.push(DailyUsage {
                    day,
                    totals: UsageTotals {
                        downloaded: downloaded.max(0) as u64,
                        uploaded: uploaded.max(0) as u64,
                    },
                });
            }
        }
        Ok(usage)
    }

    pub fn append_log(&self, log: &ConnectionLog) -> Result<(), StoreError> {
        self.connection.lock().execute(r#"INSERT INTO connection_logs
            (id,server_id,server_name,started_at,ended_at,successful,downloaded,uploaded) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
            ON CONFLICT(id) DO UPDATE SET ended_at=excluded.ended_at,successful=excluded.successful,
            downloaded=excluded.downloaded,uploaded=excluded.uploaded"#,
            params![log.id.to_string(), log.server_id.map(|v| v.to_string()), log.server_name,
                log.started_at.to_rfc3339(), log.ended_at.map(|v| v.to_rfc3339()), log.successful,
                log.totals.downloaded as i64, log.totals.uploaded as i64])?;
        Ok(())
    }

    pub fn recent_logs(&self, limit: usize) -> Result<Vec<ConnectionLog>, StoreError> {
        let connection = self.connection.lock();
        let mut statement = connection.prepare(
            r#"SELECT id,server_id,server_name,started_at,ended_at,successful,downloaded,uploaded
            FROM connection_logs ORDER BY started_at DESC LIMIT ?1"#,
        )?;
        let rows = statement.query_map(params![limit as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, bool>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?;
        let mut logs = Vec::new();
        for row in rows {
            let (id, server_id, server_name, started, ended, successful, downloaded, uploaded) =
                row?;
            let (Some(id), Ok(started_at)) = (
                uuid::Uuid::parse_str(&id).ok(),
                DateTime::parse_from_rfc3339(&started),
            ) else {
                continue;
            };
            logs.push(ConnectionLog {
                id,
                server_id: server_id.and_then(|v| uuid::Uuid::parse_str(&v).ok()),
                server_name,
                started_at: started_at.with_timezone(&Utc),
                ended_at: ended
                    .and_then(|v| DateTime::parse_from_rfc3339(&v).ok())
                    .map(|v| v.with_timezone(&Utc)),
                successful,
                totals: UsageTotals {
                    downloaded: downloaded.max(0) as u64,
                    uploaded: uploaded.max(0) as u64,
                },
            });
        }
        Ok(logs)
    }

    #[allow(dead_code)]
    fn database_path(connection: &Connection) -> Option<PathBuf> {
        connection.path().map(PathBuf::from)
    }
}

fn replace_servers_in(
    transaction: &rusqlite::Transaction<'_>,
    servers: &[ServerConfig],
) -> Result<(), StoreError> {
    transaction.execute("DELETE FROM servers", [])?;
    let mut statement = transaction.prepare(r#"INSERT INTO servers
        (id,visibility,name,protocol,engine,source,country_code,city_en,city_fa,payload,metadata,updated_at)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)"#)?;
    for server in servers {
        statement.execute(params![
            server.id.to_string(),
            serde_json::to_string(&server.visibility)?,
            server.name,
            serde_json::to_string(&server.protocol)?,
            serde_json::to_string(&server.engine)?,
            serde_json::to_string(&server.source)?,
            server.country_code,
            server.city_en,
            server.city_fa,
            server.payload,
            serde_json::to_string(&server.metadata)?,
            Utc::now().to_rfc3339(),
        ])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_migration_rolls_back_ddl_and_version() {
        let mut connection = Connection::open_in_memory().unwrap();
        let result = migrate(
            &mut connection,
            &["CREATE TABLE should_rollback(id INTEGER); SELECT invalid sql;"],
        );
        assert!(result.is_err());
        let tables = connection
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='should_rollback'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        assert_eq!(tables, 0);
        let version = connection
            .query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))
            .unwrap();
        assert_eq!(version, 0);
    }

    #[test]
    fn newer_database_versions_are_rejected_without_writing() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection.pragma_update(None, "user_version", 99).unwrap();
        assert!(matches!(
            migrate(&mut connection, MIGRATIONS),
            Err(StoreError::UnsupportedVersion(99))
        ));
    }
}
