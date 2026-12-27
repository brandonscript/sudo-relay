use crate::{
    broker::{Broker, Config},
    execution,
    protocol::{Reply, Request, MAX_REQUEST_BYTES},
};
use anyhow::{ensure, Context, Result};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::{MetadataExt, PermissionsExt},
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

pub fn call(socket: &Path, request: &Request) -> Result<serde_json::Value> {
    exchange(
        UnixStream::connect(socket).context("broker unavailable")?,
        request,
    )
}
/// Authenticate the root-owned socket before sending a review reference or proof.
pub fn call_protected(socket: &Path, request: &Request) -> Result<serde_json::Value> {
    use std::os::unix::fs::FileTypeExt;
    crate::broker::protected_path(socket.parent().context("socket has no parent")?, 0)?;
    let metadata = fs::symlink_metadata(socket)?;
    ensure!(
        metadata.file_type().is_socket() && metadata.uid() == 0,
        "expected a root-owned socket"
    );
    let stream = UnixStream::connect(socket).context("broker unavailable")?;
    ensure!(peer_uid(&stream)? == 0, "broker peer must be root");
    exchange(stream, request)
}
fn exchange(mut stream: UnixStream, request: &Request) -> Result<serde_json::Value> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    serde_json::to_writer(&mut stream, request)?;
    stream.write_all(b"\n")?;
    let line = read_line(&mut stream, 16 * 1024 * 1024, Duration::from_secs(10))?;
    serde_json::from_slice::<Reply>(&line)?.value()
}
fn read_line(stream: &mut UnixStream, max: usize, timeout: Duration) -> Result<Vec<u8>> {
    let deadline = std::time::Instant::now() + timeout;
    let mut bytes = Vec::new();
    let mut reader = BufReader::new(stream);
    loop {
        let remaining = deadline
            .checked_duration_since(std::time::Instant::now())
            .context("message deadline exceeded")?;
        // macOS can reject timeout changes after peer close despite a buffered reply.
        let mut descriptor = libc::pollfd {
            fd: reader.get_ref().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let milliseconds = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
        let ready = unsafe { libc::poll(&mut descriptor, 1, milliseconds) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("cannot wait for broker message");
        }
        ensure!(ready > 0, "message deadline exceeded");
        let available = reader.fill_buf()?;
        ensure!(!available.is_empty(), "message missing newline");
        let count = available
            .iter()
            .position(|b| *b == b'\n')
            .map_or(available.len(), |n| n + 1);
        ensure!(bytes.len() + count <= max, "message too large");
        bytes.extend_from_slice(&available[..count]);
        reader.consume(count);
        if bytes.last() == Some(&b'\n') {
            return Ok(bytes);
        }
    }
}
#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> Result<u32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
    ensure!(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut _,
                &mut size,
            )
        } == 0,
        "cannot identify peer"
    );
    Ok(cred.uid)
}
#[cfg(target_os = "macos")]
fn peer_uid(stream: &UnixStream) -> Result<u32> {
    let (mut uid, mut gid) = (0, 0);
    ensure!(
        unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } == 0,
        "cannot identify peer"
    );
    Ok(uid)
}
pub fn serve(config: Config, development: bool) -> Result<()> {
    serve_mode(config, development, Dispatch::Execute)
}
#[cfg(feature = "native-receipt-lab")]
pub fn serve_receipts(config: Config, development: bool) -> Result<()> {
    serve_mode(
        config,
        development,
        Dispatch::ReceiptOnly { lose_ack: false },
    )
}
/// Receipt-lab fault injection only: commit approval, then close without replying.
#[cfg(feature = "native-receipt-lab")]
pub fn serve_receipts_losing_ack(config: Config, development: bool) -> Result<()> {
    serve_mode(
        config,
        development,
        Dispatch::ReceiptOnly { lose_ack: true },
    )
}
/// Lab adapter only; never selected by a client request or production configuration.
#[cfg(feature = "integrated-sudo-lab")]
pub trait SudoLabExecutor: Send + Sync {
    fn destination_deadline(&self) -> Option<u64> {
        None
    }
    fn authorize(&self, _uid: u32, _request: &Request) -> Result<()> {
        Ok(())
    }
    fn check(&self, spec: &crate::protocol::Spec) -> Result<()>;
    // Per-approval policy checks run without holding the broker lock.
    fn preflight(&self, _job: &crate::broker::Job) -> Result<()> {
        Ok(())
    }
    fn execute(&self, job: crate::broker::Job) -> execution::Outcome;
}
/// Explicit lab opt-in, never enabled by production configuration or an MCP request.
#[cfg(feature = "integrated-sudo-lab")]
pub fn ensure_sudo_lab_environment() -> Result<()> {
    ensure!(cfg!(target_os = "linux"), "Linux lab required");
    if Path::new("/.dockerenv").exists() {
        return Ok(());
    }
    #[cfg(feature = "vm-sudo-lab")]
    {
        let marker =
            crate::broker::read_protected_file(Path::new("/etc/sudo-relay-vm-lab-id"), 128)?;
        ensure!(
            marker == std::fs::read("/etc/machine-id")?,
            "VM lab identity mismatch"
        );
        ensure!(
            std::process::Command::new("/usr/bin/systemd-detect-virt")
                .arg("--vm")
                .stdout(std::process::Stdio::null())
                .status()?
                .success(),
            "VM required"
        );
        Ok(())
    }
    #[cfg(not(feature = "vm-sudo-lab"))]
    anyhow::bail!("disposable container only")
}
#[cfg(feature = "integrated-sudo-lab")]
pub fn serve_sudo_lab(config: Config, executor: Arc<dyn SudoLabExecutor>) -> Result<()> {
    ensure_sudo_lab_environment()?;
    serve_mode(config, false, Dispatch::SudoLab(executor))
}
/// Fixed-command preview entry point; never selected by a production client request.
#[cfg(feature = "developer-preview")]
pub fn serve_sudo_preview(config: Config, executor: Arc<dyn SudoLabExecutor>) -> Result<()> {
    ensure!(
        cfg!(target_os = "linux") && unsafe { libc::geteuid() } == 0,
        "root Linux preview only"
    );
    serve_mode(config, false, Dispatch::SudoLab(executor))
}
#[cfg(all(target_os = "macos", feature = "mac-console"))]
pub fn serve_mac_console(config: Config, executor: Arc<dyn SudoLabExecutor>) -> Result<()> {
    ensure!(
        unsafe { libc::getuid() == 0 && libc::geteuid() == 0 },
        "administrator service required"
    );
    serve_mode(config, false, Dispatch::SudoLab(executor))
}

#[derive(Clone)]
enum Dispatch {
    #[cfg(feature = "integrated-sudo-lab")]
    SudoLab(Arc<dyn SudoLabExecutor>),
    Execute,
    #[cfg(feature = "native-receipt-lab")]
    ReceiptOnly {
        lose_ack: bool,
    },
}
impl Dispatch {
    fn handle(
        &self,
        broker: &mut Broker,
        request: Request,
        uid: u32,
    ) -> Result<(Reply, Option<crate::broker::Job>)> {
        #[cfg(feature = "native-receipt-lab")]
        if matches!(self, Self::ReceiptOnly { .. })
            && matches!(request, Request::ApproveReceipt { .. })
        {
            return broker.handle_receipt_current(request, uid);
        }
        #[cfg(feature = "integrated-sudo-lab")]
        if let Self::SudoLab(executor) = self {
            executor.authorize(uid, &request)?;
            if let Request::RequestExecution { spec } | Request::OriginExecution { spec, .. } =
                &request
            {
                executor.check(spec)?;
            }
            return broker.handle_with_deadline(request, uid, executor.destination_deadline());
        }
        broker.handle_current(request, uid)
    }
}
fn serve_mode(config: Config, development: bool, dispatch: Dispatch) -> Result<()> {
    let broker = Broker::open(config.clone(), development)?;
    let parent = config.socket.parent().context("socket has no parent")?;
    if !development {
        crate::broker::protected_path(parent, 0)?;
    }
    let m = fs::metadata(parent)?;
    ensure!(
        m.mode() & 0o022 == 0,
        "socket parent must not be group/world writable"
    );
    if config.socket.exists() {
        ensure!(
            UnixStream::connect(&config.socket).is_err(),
            "broker already listening"
        );
        let m = fs::symlink_metadata(&config.socket)?;
        use std::os::unix::fs::FileTypeExt;
        ensure!(
            m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() },
            "refusing to unlink foreign socket"
        );
        fs::remove_file(&config.socket)?;
    }
    let listener = UnixListener::bind(&config.socket)?;
    if !development {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(config.socket.as_os_str().as_bytes())?;
        ensure!(
            unsafe { libc::chown(path.as_ptr(), 0, config.socket_gid) } == 0,
            "could not set socket group"
        );
    }
    fs::set_permissions(&config.socket, fs::Permissions::from_mode(0o660))?;
    // No execution occurs while opening the state store. Startup recovery is committed first.
    let shared = Arc::new(Mutex::new(broker));
    #[cfg(feature = "native-receipt-lab")]
    let mut receipt_attempts = 0u64;
    for stream in listener.incoming() {
        let mut stream = stream?;
        #[cfg(feature = "native-receipt-lab")]
        let mut fault_request = false;
        // Requests are bounded and handled serially, so connections cannot create unbounded threads.
        let result = (|| -> Result<_> {
            stream.set_write_timeout(Some(Duration::from_secs(2)))?;
            let uid = peer_uid(&stream)?;
            ensure!(
                uid == config.agent_uid || uid == config.approver_uid,
                "peer not authorized"
            );
            let bytes = read_line(&mut stream, MAX_REQUEST_BYTES, Duration::from_secs(2))?;
            let request: Request = serde_json::from_slice(&bytes)?;
            #[cfg(feature = "native-receipt-lab")]
            if matches!(dispatch, Dispatch::ReceiptOnly { lose_ack: true })
                && uid == config.approver_uid
                && matches!(request, Request::ApproveReceipt { .. })
            {
                fault_request = true;
                receipt_attempts += 1;
                fs::write(
                    config.state_dir.join("ack-loss.json"),
                    serde_json::to_vec(
                        &serde_json::json!({"attempts":receipt_attempts,"dropped":false}),
                    )?,
                )?;
            }
            let mut broker = shared
                .lock()
                .map_err(|_| anyhow::anyhow!("broker state poisoned"))?;
            dispatch.handle(&mut broker, request, uid)
        })();
        let (reply, job) = match result {
            Ok(v) => v,
            Err(e) => (Reply::error(format!("{e:#}")), None),
        };
        let (reply, job) = match &dispatch {
            Dispatch::Execute => (reply, job),
            #[cfg(feature = "integrated-sudo-lab")]
            Dispatch::SudoLab(_) => (reply, job),
            #[cfg(feature = "native-receipt-lab")]
            Dispatch::ReceiptOnly { .. } => {
                let mut reply = reply;
                if let Reply::Ok { value, .. } = &mut reply {
                    if let Some(value) = value.as_object_mut() {
                        value.insert("receipt_only".into(), true.into());
                    }
                }
                drop(job);
                (reply, None)
            }
        };
        #[cfg(feature = "native-receipt-lab")]
        if fault_request {
            if let Reply::Ok { value, .. } = &reply {
                if value["state"] == "consumed" && value["receipt_only"] == true {
                    // The transaction has committed. This marker is diagnostic, not approval authority.
                    fs::write(
                        config.state_dir.join("ack-loss.json"),
                        serde_json::to_vec(
                            &serde_json::json!({"attempts":receipt_attempts,"dropped":true,"id":value["id"]}),
                        )?,
                    )?;
                    continue;
                }
            }
        }
        if let Some(job) = job {
            let state = Arc::clone(&shared);
            #[cfg(feature = "integrated-sudo-lab")]
            let executor = dispatch.clone();
            thread::spawn(move || {
                let id = job.envelope.id.clone();
                #[cfg(feature = "integrated-sudo-lab")]
                if let Dispatch::SudoLab(adapter) = &executor {
                    if let Err(reason) = adapter.preflight(&job) {
                        if let Ok(mut broker) = state.lock() {
                            if let Err(e) = broker.finish(&id, execution::Outcome::error(reason)) {
                                eprintln!("could not record policy refusal: {e}");
                            }
                        }
                        return;
                    }
                }
                let details = state
                    .lock()
                    .map_err(|_| anyhow::anyhow!("broker state poisoned"))
                    .and_then(|mut broker| {
                        broker.running(&id)?;
                        Ok((broker.config.state_dir.clone(), broker.development()))
                    });
                match details {
                    Ok((dir, dev)) => {
                        #[cfg(feature = "integrated-sudo-lab")]
                        let outcome = match executor {
                            Dispatch::SudoLab(executor) => executor.execute(job),
                            _ => execution::execute(&job.envelope, &dir, dev, job.share_output),
                        };
                        #[cfg(not(feature = "integrated-sudo-lab"))]
                        let outcome =
                            execution::execute(&job.envelope, &dir, dev, job.share_output);
                        if let Ok(mut broker) = state.lock() {
                            if let Err(e) = broker.finish(&id, outcome) {
                                eprintln!("could not record completion: {e}");
                            }
                        }
                    }
                    Err(e) => eprintln!("consumed request could not start: {e}"),
                }
            });
        }
        // A disconnected caller never undoes a consumed approval.
        let _ = serde_json::to_writer(&mut stream, &reply);
        let _ = stream.write_all(b"\n");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protected_call_rejects_user_socket_before_connecting() {
        assert_ne!(unsafe { libc::geteuid() }, 0);
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("untrusted.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        assert!(call_protected(
            &socket,
            &Request::ExecutionStatus {
                id: "test-reference".into()
            }
        )
        .is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    #[test]
    fn buffered_reply_survives_peer_disconnect() {
        let (mut read, mut write) = UnixStream::pair().unwrap();
        write.write_all(b"reply\n").unwrap();
        drop(write);
        assert_eq!(
            read_line(&mut read, 64, Duration::from_millis(50)).unwrap(),
            b"reply\n"
        );
    }
    #[test]
    fn framing_rejects_oversize_incomplete_and_slow_input() {
        for bytes in [b"123456\n".as_slice(), b"{}".as_slice()] {
            let (mut read, mut write) = UnixStream::pair().unwrap();
            write.write_all(bytes).unwrap();
            write.shutdown(std::net::Shutdown::Write).unwrap();
            assert!(read_line(&mut read, 5, Duration::from_millis(50)).is_err());
        }
        let (mut read, _write) = UnixStream::pair().unwrap();
        assert!(read_line(&mut read, 10, Duration::from_millis(20)).is_err());
    }
}
