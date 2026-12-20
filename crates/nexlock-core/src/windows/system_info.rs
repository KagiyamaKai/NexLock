use std::path::PathBuf;

use crate::database::models::SystemInfo;
use crate::windows::startup;

/// Gather version and environment information for the Settings > About page.
/// `app_version` comes from the calling binary; `agent_path` is the resolved
/// location of `nexlock-agent.exe`.
pub fn system_info(data_dir: &PathBuf, db_path: &PathBuf, app_version: &str, agent_path: PathBuf) -> SystemInfo {
    let (os_name, os_version) = startup::os_version_string();
    SystemInfo {
        app_version: app_version.to_string(),
        os_name,
        os_version,
        webview2_version: startup::webview2_version(),
        data_dir: data_dir.to_string_lossy().to_string(),
        db_path: db_path.to_string_lossy().to_string(),
        agent_path: agent_path.to_string_lossy().to_string(),
    }
}
