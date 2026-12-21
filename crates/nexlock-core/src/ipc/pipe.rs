//! Newline-delimited JSON transport over an `interprocess` local socket.
//! The agent serves; the desktop app connects for each request.

use std::io::{self, BufRead, BufReader, Write};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use interprocess::local_socket::{prelude::*, GenericNamespaced, ListenerOptions, Name, Stream};
#[cfg(windows)]
use interprocess::os::windows::{
    local_socket::ListenerOptionsExt,
    security_descriptor::{AsSecurityDescriptorExt, BorrowedSecurityDescriptor, SecurityDescriptor},
};

use super::protocol::{AgentRequest, AgentResponse, AGENT_PIPE_NAME};

fn ns_name() -> io::Result<Name<'static>> {
    AGENT_PIPE_NAME
        .to_ns_name::<GenericNamespaced>()
        .map(|n| n.into_owned())
}

/// Open a connection to the agent's pipe. Fails immediately when the agent is
/// not running.
pub fn connect() -> io::Result<Stream> {
    Stream::connect(ns_name()?)
}

/// Send one request over a fresh connection and read one response line.
pub fn request(req: &AgentRequest) -> io::Result<AgentResponse> {
    let stream = connect()?;
    request_on(stream, req)
}

/// Send one request over an existing stream (used by tests and long-lived clients).
pub fn request_on(stream: Stream, req: &AgentRequest) -> io::Result<AgentResponse> {
    let mut reader = BufReader::new(stream);
    let mut line = serde_json::to_string(req).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    line.push('\n');
    reader.get_mut().write_all(line.as_bytes())?;
    reader.get_mut().flush()?;
    let mut response = String::new();
    let read = reader.read_line(&mut response)?;
    if read == 0 || response.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "agent closed the connection without a response",
        ));
    }
    serde_json::from_str(response.trim()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Request with a bounded wait. Returns `Err(message)` when the agent is not
/// running or does not answer in time.
pub fn request_timeout(req: &AgentRequest, timeout: Duration) -> Result<AgentResponse, String> {
    let (tx, rx) = mpsc::channel();
    let req = req.clone();
    std::thread::spawn(move || {
        let _ = tx.send(request(&req).map_err(|e| e.to_string()));
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("The NEXLOCK agent did not respond in time.".into()),
    }
}

/// True when the agent is running and answers a ping.
pub fn agent_available() -> bool {
    matches!(
        request_timeout(&AgentRequest::Ping, Duration::from_millis(700)),
        Ok(AgentResponse::Pong)
    )
}

/// Run the agent-side pipe server. `handler` is invoked for every request
/// (possibly from several connection threads concurrently, so it must be
/// `Send + Sync`).
/// Build a Windows security descriptor for the agent named pipe that grants
/// Administrators and SYSTEM full access and allows Interactive Users (standard
/// medium-integrity UI processes) read/write pipe access even when the agent
/// is running elevated.
#[cfg(windows)]
fn pipe_security_descriptor() -> io::Result<SecurityDescriptor> {
    use windows::core::w;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::PSECURITY_DESCRIPTOR;

    let mut raw_sd = PSECURITY_DESCRIPTOR::default();
    let sddl = w!("D:(A;;GA;;;BA)(A;;GA;;;SY)(A;;GRGW;;;IU)S:(ML;;NW;;;ME)");
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &mut raw_sd, None)
            .map_err(|e| io::Error::other(format!("SDDL conversion failed: {e}")))?;
        let owned = BorrowedSecurityDescriptor::from_ptr(raw_sd.0).to_owned_sd();
        let _ = LocalFree(Some(HLOCAL(raw_sd.0)));
        owned
    }
}

pub fn serve<F>(handler: F) -> io::Result<JoinHandle<()>>
where
    F: Fn(AgentRequest) -> AgentResponse + Send + Sync + 'static,
{
    let mut opts = ListenerOptions::new().name(ns_name()?);
    #[cfg(windows)]
    if let Ok(sd) = pipe_security_descriptor() {
        opts = opts.security_descriptor(sd);
    }
    let listener = opts.create_sync()?;
    let handler = std::sync::Arc::new(handler);
    let handle = std::thread::Builder::new()
        .name("nexlock-agent-pipe".into())
        .spawn(move || {
            for conn in listener.incoming() {
                match conn {
                    Ok(stream) => {
                        let handler = handler.clone();
                        let _ = std::thread::Builder::new()
                            .name("nexlock-agent-conn".into())
                            .spawn(move || {
                                let _ = handle_connection(stream, handler.as_ref());
                            });
                    }
                    Err(_) => {
                        // Transient accept errors (e.g. a client disconnecting
                        // mid-handshake) must not stop the server.
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
            }
        })?;
    Ok(handle)
}

fn handle_connection(
    stream: Stream,
    handler: &(dyn Fn(AgentRequest) -> AgentResponse + Send + Sync),
) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<AgentRequest>(trimmed) {
            Ok(req) => handler(req),
            Err(e) => AgentResponse::Error {
                message: format!("Invalid agent request: {e}"),
            },
        };
        let mut out = serde_json::to_string(&response)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        out.push('\n');
        reader.get_mut().write_all(out.as_bytes())?;
        reader.get_mut().flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_roundtrips_as_tagged_json() {
        let req = AgentRequest::SubmitUnlock {
            request_id: "abc".into(),
            method: "password".into(),
            credential: "secret".into(),
            totp: Some("123456".into()),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("\"type\":\"submitUnlock\""));
        assert!(json.contains("\"requestId\":\"abc\""));
        assert!(json.contains("\"totp\":\"123456\""));
        let back: AgentRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, AgentRequest::SubmitUnlock { request_id, .. } if request_id == "abc"));

        let resp = AgentResponse::Error { message: "nope".into() };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"type\":\"error\""));
        let back: AgentResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(back.error_message(), Some("nope"));
    }

    #[cfg(windows)]
    #[test]
    fn builds_pipe_security_descriptor_for_elevated_and_standard_clients() {
        pipe_security_descriptor().expect("SDDL should convert into a valid SecurityDescriptor");
    }
}
