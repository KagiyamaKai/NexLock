//! Protocol shared by the NEXLOCK desktop app and `nexlock-agent.exe` over a
//! per-user local named pipe. Messages are single-line JSON objects.

use serde::{Deserialize, Serialize};

use crate::database::models::{AgentStatus, LockPromptInfo, UnlockResult};

/// Namespaced local socket name (`\\.\pipe\nexlock-agent-v1` on Windows).
pub const AGENT_PIPE_NAME: &str = "nexlock-agent-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum AgentRequest {
    /// Liveness check.
    Ping,
    /// Current agent status for the dashboard / settings.
    Status,
    /// Pending lock prompt, if any.
    GetPending,
    /// Verify credentials for a pending lock prompt. The agent performs the
    /// verification itself (Argon2id / PIN / TOTP) and never trusts the UI.
    SubmitUnlock {
        request_id: String,
        method: String,
        credential: String,
        #[serde(default)]
        totp: Option<String>,
    },
    /// User closed the lock prompt without unlocking.
    DismissPrompt { request_id: String },
    /// Terminate every running protected application and forget unlocks.
    LockAll,
    /// Ask the agent to reload protected apps and rules from SQLite now.
    Reload,
    /// Ask the running agent to exit cleanly (for switching to/from elevated mode).
    Shutdown,
    /// Register the desktop tray PID so the agent can respawn it if killed.
    RegisterTray { pid: u32 },
    /// Notify the agent that the desktop tray is exiting intentionally.
    IntentionalUiExit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum AgentResponse {
    Pong,
    Status { status: AgentStatus },
    Pending { prompt: Option<LockPromptInfo> },
    Unlock { result: UnlockResult },
    Ok,
    Error { message: String },
}

impl AgentResponse {
    /// Extract a human-readable error message, if this is an error response.
    pub fn error_message(&self) -> Option<&str> {
        match self {
            AgentResponse::Error { message } => Some(message.as_str()),
            _ => None,
        }
    }
}
