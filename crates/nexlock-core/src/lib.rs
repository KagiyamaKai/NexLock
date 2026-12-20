//! NEXLOCK core: local security engine shared by the desktop app, the
//! background agent and the test-suite. Everything security-sensitive lives in
//! Rust. The local SQLite database is authoritative; cloud sync is optional and
//! never required for local protection.

pub mod database;
pub mod email;
pub mod errors;
pub mod ipc;
pub mod security;
pub mod services;
pub mod util;
pub mod windows;

use std::path::{Path, PathBuf};

use crate::database::connection::Db;
use crate::errors::AppResult;
use crate::security::encryption::KeyVault;

/// Shared handle passed to every service function.
pub struct Core {
    pub db: Db,
    pub vault: KeyVault,
    pub data_dir: PathBuf,
    /// Test-only email interceptor: when set, outgoing email is passed to this
    /// callback instead of being delivered over SMTP. Always `None` in
    /// production builds (there is no code path that sets it outside tests).
    #[doc(hidden)]
    pub email_sink: Option<std::sync::Arc<dyn Fn(&str, &str, &str, &str) -> Result<(), errors::AppError> + Send + Sync>>,
}

impl Core {
    /// Open the local database and key vault in `data_dir` (creating both on
    /// first run). `data_dir` defaults to `%LOCALAPPDATA%\NEXLOCK`.
    pub fn open(data_dir: &Path) -> AppResult<Core> {
        std::fs::create_dir_all(data_dir)?;
        let db_path = data_dir.join("nexlock.db");
        let vault = KeyVault::load_or_create(&data_dir.join("key.bin"))?;
        let db = Db::open(&db_path)?;
        Ok(Core {
            db,
            vault,
            data_dir: data_dir.to_path_buf(),
            email_sink: None,
        })
    }

    /// Ephemeral in-memory core for tests (random key material, temp dir).
    pub fn open_in_memory() -> AppResult<Core> {
        let dir = std::env::temp_dir().join(format!("nexlock-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir)?;
        Ok(Core {
            db: Db::open_in_memory()?,
            vault: KeyVault::random(),
            data_dir: dir,
            email_sink: None,
        })
    }
}
