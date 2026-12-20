//! Local IPC between the desktop app and the background protection agent.

pub mod pipe;
pub mod protocol;

pub use protocol::{AgentRequest, AgentResponse, AGENT_PIPE_NAME};
