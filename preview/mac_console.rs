//! Review candidate only. Same broker, reviewer, and MCP server as the Linux targets.
//! The first privileged trial accepts only the system id utility with one exact argument.
#[cfg(target_os = "macos")]
mod command_filter;
#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("macOS required");
    std::process::exit(2)
}

#[cfg(target_os = "macos")]
fn main() -> anyhow::Result<()> {
    console::start()
}

#[cfg(target_os = "macos")]
mod console {
    use anyhow::{ensure, Context, Result};
    use serde::Deserialize;
    use std::{
        os::unix::{fs::MetadataExt, process::CommandExt},
        path::Path,
        process::{Command, Stdio},
        sync::Arc,
    };
    use sudo_relay::{
        broker::{self, Config, Job},
        console_public_key,
        execution::{self, Outcome},
        protocol::{Request, Spec},
        transport::{self, SudoLabExecutor},
    };

    const BASE: &str = "/Library/Application Support/sudo-relay/mac-console";
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Policy {
        config: Config,
        sponsor: String,
        authorized_until: u64,
        key_id: String,
        #[serde(default)]
        command_filter: crate::command_filter::Filter,
        #[serde(skip)]
        installed_policy: Option<Vec<u8>>,
    }
    impl Policy {
        fn validate(&self) -> Result<()> {
            let c = &self.config;
            c.validate(false)?;
            ensure!(
                matches!(self.key_id.as_str(), "human" | "human-owner"),
                "unsupported key policy"
            );
            let uid = c.approver_uid;
            ensure!(
                uid >= 501
                    && c.socket_gid > 0
                    && c.approval_ttl_secs <= 300
                    && c.max_execution_secs <= 30,
                "invalid console limits"
            );
            ensure!(
                c.state_dir == Path::new("/private/var/db/sudo-relay").join(uid.to_string())
                    && c.socket
                        == Path::new("/private/var/db/sudo-relay/ipc")
                            .join(uid.to_string())
                            .join("broker.sock"),
                "unexpected paths"
            );
            ensure!(
                !self.sponsor.is_empty()
                    && !self.sponsor.starts_with('-')
                    && self
                        .sponsor
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
                "invalid sponsor"
            );
            Ok(())
        }
        fn verify_ipc(&self) -> Result<()> {
            let ipc = self
                .config
                .socket
                .parent()
                .context("missing IPC directory")?;
            ensure!(
                broker::protected_path(ipc, 0)? == ipc,
                "redirected IPC directory"
            );
            let info = std::fs::symlink_metadata(ipc)?;
            ensure!(info.is_dir(), "expected an IPC directory");
            self.check_permissions(info.uid(), info.gid(), info.mode())
        }
        fn check_permissions(&self, uid: u32, gid: u32, mode: u32) -> Result<()> {
            ensure!(
                uid == 0 && gid == self.config.socket_gid && mode & 0o7777 == 0o750,
                "IPC directory requires root, the dedicated group, and mode 0750"
            );
            Ok(())
        }
        fn active(&self, now: u64) -> Result<()> {
            ensure!(
                now < self.authorized_until,
                "destination authorization expired"
            );
            ensure!(
                std::fs::metadata("/dev/console")?.uid() == self.config.approver_uid,
                "sponsor is not at the console"
            );
            Ok(())
        }
        fn role(&self, uid: u32, req: &Request) -> Result<()> {
            let agent = uid == self.config.agent_uid;
            let reviewer = uid == self.config.approver_uid;
            ensure!(
                match req {
                    Request::RequestExecution { .. } | Request::OriginExecution { .. } => agent,
                    Request::DestinationInfo {}
                    | Request::ExecutionStatus { .. }
                    | Request::CancelExecution { .. } => agent || reviewer,
                    Request::DenyExecution { .. } => reviewer,
                    Request::Approve { key_id, .. } =>
                        reviewer && (key_id == &self.key_id || key_id.starts_with("device-")),
                    Request::ApproveReceipt { .. } => false,
                },
                "request refused for this role"
            );
            Ok(())
        }
        fn command(&self, spec: &Spec) -> Result<()> {
            sudo_relay::validate_console_command(spec)?;
            ensure!(
                spec.timeout_secs <= self.config.max_execution_secs,
                "runtime exceeds Mac administrator limit"
            );
            if let Some(expected) = &self.installed_policy {
                ensure!(
                    broker::read_protected_file(&Path::new(BASE).join("policy.json"), 8192)?
                        == *expected,
                    "Mac policy changed, reload the broker"
                );
            }
            self.command_filter.check(spec)?;
            execution::validate_executable(spec, false)
        }
        fn before_launch(&self, job: &Job) -> Result<()> {
            self.command(&job.envelope.spec)?;
            ensure!(
                job.envelope.machine_id == self.config.machine_id,
                "wrong target"
            );
            let now = broker::now();
            self.active(now)?;
            ensure!(
                job.envelope.created_at <= now && now < job.envelope.expires_at,
                "approval expired before launch"
            );
            Ok(())
        }
        fn check_sponsor(&self) -> Result<()> {
            let user = &self.sponsor;
            let uid = self.config.approver_uid;
            ensure!(
                system("/usr/bin/id", &["-u", user])?.trim() == uid.to_string(),
                "sponsor changed"
            );
            ensure!(
                system("/usr/bin/id", &["-Gn", user])?
                    .split_whitespace()
                    .any(|g| g == "admin"),
                "admin membership required"
            );
            system(
                "/usr/bin/sudo",
                &[
                    "-n",
                    "-l",
                    "-U",
                    user,
                    "-u",
                    "root",
                    "--",
                    "/usr/bin/id",
                    "-u",
                ],
            )?;
            Ok(())
        }
    }
    fn system(path: &str, args: &[&str]) -> Result<String> {
        bounded_check(path, args, std::time::Duration::from_secs(5))
    }
    fn bounded_check(path: &str, args: &[&str], timeout: std::time::Duration) -> Result<String> {
        use std::{io::Read, time::Instant};
        let start = Instant::now();
        let mut child = Command::new(path)
            .args(args)
            .current_dir("/")
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut pipe = child.stdout.take().context("missing check output")?;
        let result = (|| -> Result<String> {
            use std::os::fd::AsRawFd;
            let fd = pipe.as_raw_fd();
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            ensure!(
                flags >= 0
                    && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0,
                "cannot bound policy check"
            );
            let mut data = Vec::new();
            let mut buf = [0; 4096];
            loop {
                ensure!(
                    start.elapsed() < timeout,
                    "identity or policy check timed out"
                );
                match pipe.read(&mut buf) {
                    Ok(0) => {
                        if let Some(status) = child.try_wait()? {
                            ensure!(status.success(), "identity or policy check failed");
                            return Ok(String::from_utf8(data)?);
                        }
                    }
                    Ok(n) => {
                        ensure!(data.len() + n <= 65536, "oversized policy check response");
                        data.extend_from_slice(&buf[..n]);
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        })();
        if result.is_err() {
            let _ = child.kill();
            let _ = child.wait();
        }
        result
    }
    impl SudoLabExecutor for Policy {
        fn destination_deadline(&self) -> Option<u64> {
            Some(self.authorized_until)
        }
        fn authorize(&self, uid: u32, request: &Request) -> Result<()> {
            self.role(uid, request)?;
            if matches!(
                request,
                Request::RequestExecution { .. }
                    | Request::OriginExecution { .. }
                    | Request::Approve { .. }
            ) {
                self.active(broker::now())?;
            }
            Ok(())
        }
        fn check(&self, spec: &Spec) -> Result<()> {
            self.command(spec)
        }
        fn preflight(&self, job: &Job) -> Result<()> {
            self.before_launch(job)?;
            self.check_sponsor()?;
            self.before_launch(job)
        }
        fn execute(&self, job: Job) -> Outcome {
            if let Err(e) = self.before_launch(&job) {
                return Outcome::error(e);
            }
            execution::execute(
                &job.envelope,
                &self.config.state_dir,
                false,
                job.share_output,
            )
        }
    }
    // launchd inetd mode connects both descriptors to the requesting Mac account.
    fn check_agent_peer(expected: u32) -> Result<()> {
        for fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO] {
            let (mut uid, mut gid) = (0, 0);
            ensure!(
                unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } == 0 && uid == expected,
                "wrong console peer"
            );
        }
        Ok(())
    }
    pub fn start() -> Result<()> {
        let base = Path::new(BASE);
        let args: Vec<_> = std::env::args().skip(1).collect();
        if args == ["check-plan"] {
            use std::io::Read;
            ensure!(
                unsafe { libc::geteuid() != 0 && libc::getuid() != 0 },
                "ordinary user check only"
            );
            let mut input = Vec::new();
            std::io::stdin().take(16385).read_to_end(&mut input)?;
            ensure!(input.len() <= 16384, "oversized plan");
            let plan: serde_json::Value = serde_json::from_slice(&input)?;
            let policy: Policy = serde_json::from_value(plan["policy.json"].clone())?;
            policy.validate()?;
            ensure!(broker::now() < policy.authorized_until, "expired plan");
            console_public_key(
                &serde_json::to_vec(&plan["enrollment.json"])?,
                &policy.config,
                &policy.sponsor,
                &policy.key_id,
            )?;
            println!("Policy and public enrollment agree. No services started.");
            return Ok(());
        }
        let bytes = broker::read_protected_file(&base.join("policy.json"), 8192)?;
        let mut policy: Policy = serde_json::from_slice(&bytes)?;
        policy.installed_policy = Some(bytes);
        policy.validate()?;
        let c = policy.config.clone();
        policy.verify_ipc()?;
        let enrolled_key = console_public_key(
            &broker::read_protected_file(&base.join("enrollment.json"), 4096)?,
            &c,
            &policy.sponsor,
            &policy.key_id,
        )?;
        if args == ["policy-history"] || args == ["policy-apply"] {
            return sudo_relay::command_policy::manage(&c, &args[0]);
        }
        if args == ["access-status"] || args == ["access-apply"] {
            return sudo_relay::access::manage(&c, &args[0]);
        }
        if args == ["remote-review"] {
            use std::io::Read;
            let uid = unsafe { libc::getuid() };
            ensure!(
                uid == c.approver_uid && uid == unsafe { libc::geteuid() },
                "console sponsor required"
            );
            policy.active(broker::now())?;
            let mut input = Vec::new();
            std::io::stdin().take(4097).read_to_end(&mut input)?;
            ensure!(input.len() <= 4096, "oversized request");
            let req: Request = serde_json::from_slice(&input)?;
            policy.role(uid, &req)?;
            let value = transport::call_protected(&c.socket, &req)?;
            println!(
                "{}",
                serde_json::to_string(&sudo_relay::protocol::Reply::success(value))?
            );
            return Ok(());
        }
        if args == ["agent"] {
            // launchd supplies a connected Unix stream on stdin to a separate unprivileged account.
            ensure!(
                unsafe { libc::getuid() == c.agent_uid && libc::geteuid() == c.agent_uid },
                "isolated agent account required"
            );
            check_agent_peer(c.approver_uid)?;
            policy.active(broker::now())?;
            let program = broker::protected_path(&base.join("mcp-server"), 0)?;
            let card = broker::protected_path(&base.join("approval.html"), 0)?;
            return Err(Command::new(program)
                .env_clear()
                .current_dir("/")
                .arg(c.socket)
                .arg(card)
                .arg("--mac-console")
                .exec()
                .into());
        }
        ensure!(
            args == ["broker"] && unsafe { libc::getuid() == 0 && libc::geteuid() == 0 },
            "root broker required"
        );
        unsafe {
            libc::umask(0o077);
        }
        let key = broker::read_protected_file(
            &c.state_dir
                .join("keys")
                .join(format!("{}.pub", policy.key_id)),
            1024,
        )?;
        ensure!(
            std::str::from_utf8(&key)?.trim() == enrolled_key,
            "reviewer and paired public key differ"
        );
        transport::serve_mac_console(c, Arc::new(policy))
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        use serde_json::json;
        use std::os::unix::fs::PermissionsExt;
        use sudo_relay::{
            broker::Broker,
            protocol::{Command as Operation, PendingView},
        };

        #[test]
        fn sponsor_checks_are_bounded() {
            use std::time::{Duration, Instant};
            assert_eq!(
                system("/usr/bin/id", &["-u"]).unwrap().trim(),
                unsafe { libc::getuid() }.to_string()
            );
            assert!(system("/usr/bin/false", &[]).is_err());
            let start = Instant::now();
            assert!(
                bounded_check("/bin/sleep", &["5"], Duration::from_millis(50))
                    .unwrap_err()
                    .to_string()
                    .contains("timed out")
            );
            assert!(start.elapsed() < Duration::from_secs(3));
            assert!(system("/usr/bin/yes", &[])
                .unwrap_err()
                .to_string()
                .contains("oversized"));
        }

        #[test]
        fn connected_stdio_peer() {
            use std::os::fd::OwnedFd;
            use std::os::unix::net::{UnixListener, UnixStream};
            let uid = unsafe { libc::getuid() };
            assert_ne!(uid, 0);
            if let Ok(mode) = std::env::var("SR_TEST_CONNECTED_STDIO") {
                assert_eq!(check_agent_peer(uid).is_ok(), mode == "socket");
                assert!(check_agent_peer(0).is_err());
                return;
            }
            let temp = tempfile::tempdir_in("/private/tmp").unwrap();
            let path = temp.path().join("agent.sock");
            let listener = UnixListener::bind(&path).unwrap();
            for mode in ["socket", "redirected"] {
                let _client = UnixStream::connect(&path).unwrap();
                let stream = listener.accept().unwrap().0;
                let output = if mode == "socket" {
                    Stdio::from(OwnedFd::from(stream.try_clone().unwrap()))
                } else {
                    Stdio::null()
                };
                let status = Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "console::tests::connected_stdio_peer", "--quiet"])
                    .env("SR_TEST_CONNECTED_STDIO", mode)
                    .stdin(Stdio::from(OwnedFd::from(stream)))
                    .stdout(output)
                    .status()
                    .unwrap();
                assert!(status.success(), "{mode}");
            }
        }

        fn policy() -> Policy {
            serde_json::from_value(json!({"config":{"machine_id":uuid::Uuid::new_v4().to_string(),"agent_uid":542,"approver_uid":501,
        "socket_gid":544,"state_dir":"/private/var/db/sudo-relay/501","socket":"/private/var/db/sudo-relay/ipc/501/broker.sock",
        "approval_ttl_secs":300,"max_execution_secs":30},"sponsor":"example","authorized_until":500,"key_id":"human"})).unwrap()
        }
        fn spec() -> Spec {
            serde_json::from_value(
                json!({"command":{"kind":"argv","argv":["/usr/bin/id","-u"]},"timeout_secs":15}),
            )
            .unwrap()
        }

        #[test]
        fn no_key_policy_fallback() {
            let mut p = policy();
            assert_eq!(p.destination_deadline(), Some(500));
            let approval = |key: &str| Request::Approve {
                id: "x".into(),
                key_id: key.into(),
                number: "42".into(),
                signature: "".into(),
                share_output: false,
            };
            assert!(p.role(501, &approval("human-owner")).is_err());
            p.key_id = "human-owner".into();
            p.validate().unwrap();
            assert!(p.role(501, &approval("human")).is_err());
            p.role(501, &approval("human-owner")).unwrap();
            p.key_id = "any".into();
            assert!(p.validate().is_err());
        }

        #[test]
        fn ipc_permissions_are_exact() {
            let p = policy();
            p.check_permissions(0, 544, 0o40750).unwrap();
            for (uid, gid, mode) in [
                (501, 544, 0o750),
                (0, 20, 0o750),
                (0, 544, 0o755),
                (0, 544, 0o770),
                (0, 544, 0o4750),
            ] {
                assert!(p.check_permissions(uid, gid, mode).is_err());
            }
        }
        #[test]
        fn filter_can_narrow_but_never_expand_mac_trial() {
            let mut p = policy();
            p.command_filter = serde_json::from_value(json!({
                "default":"deny", "allow":[], "deny":[]
            }))
            .unwrap();
            assert!(p.command(&spec()).is_err());
            p.command_filter = serde_json::from_value(json!({
                "default":"allow", "allow":[], "deny":[]
            }))
            .unwrap();
            p.command(&spec()).unwrap();
            let mut other = spec();
            other.command = Operation::Argv {
                argv: vec!["/usr/bin/id".into(), "-g".into()],
            };
            assert!(p.command(&other).is_err());
        }

        #[test]
        fn scope_and_roles() {
            let mut p = policy();
            p.validate().unwrap();
            p.command(&spec()).unwrap();
            let request = Request::RequestExecution { spec: spec() };
            p.role(542, &request).unwrap();
            assert!(p.role(501, &request).is_err());
            assert!(p.role(502, &request).is_err());
            assert!(p
                .role(542, &Request::DenyExecution { id: "x".into() })
                .is_err());
            assert!(p.active(500).is_err());
            for args in [
                vec!["/usr/bin/id"],
                vec!["/usr/bin/id", "-g"],
                vec!["/bin/sh", "-u"],
            ] {
                let mut s = spec();
                s.command = Operation::Argv {
                    argv: args.into_iter().map(String::from).collect(),
                };
                assert!(p.command(&s).is_err());
            }
            let mut s = spec();
            s.env.insert("LANG".into(), "en".into());
            assert!(p.command(&s).is_err());
            s = spec();
            s.timeout_secs = 31;
            assert!(p.command(&s).is_err());
            p.config.agent_uid = 501;
            assert!(p.validate().is_err());
            p.config.agent_uid = 542;
            p.config.socket = "/tmp/unprotected.sock".into();
            assert!(p.validate().is_err());
        }

        #[test]
        fn shared_signed_approval_nonprivileged() {
            assert_ne!(unsafe { libc::geteuid() }, 0);
            let key = SigningKey::from_slice(&[23; 32]).unwrap();
            let encoded = format!(
                "p256-sha256:{}",
                hex::encode(key.verifying_key().to_sec1_point(false).as_bytes())
            );
            for (share, expired) in [(true, false), (false, false), (true, true)] {
                let dir = tempfile::tempdir().unwrap();
                std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                std::fs::create_dir(dir.path().join("keys")).unwrap();
                let mut p = policy();
                p.config.state_dir = dir.path().into();
                p.config.socket = dir.path().join("run/broker.sock");
                Broker::pair_key(&p.config, true, "human", &encoded).unwrap();
                let mut broker = Broker::open(p.config.clone(), true).unwrap();
                let (reply, job) = broker
                    .handle(Request::RequestExecution { spec: spec() }, 542, 100)
                    .unwrap();
                assert!(job.is_none());
                let env = serde_json::from_value::<PendingView>(reply.value().unwrap())
                    .unwrap()
                    .envelope;
                let signature: Signature = key.sign(&env.approval_payload(share).unwrap());
                let approve = |sharing| Request::Approve {
                    id: env.id.clone(),
                    key_id: "human".into(),
                    number: env.number.clone(),
                    signature: hex::encode(signature.to_der().as_bytes()),
                    share_output: sharing,
                };
                assert!(p.role(542, &approve(share)).is_err());
                p.role(501, &approve(share)).unwrap();
                assert!(broker.handle(approve(share), 542, 101).is_err());
                assert!(broker.handle(approve(!share), 501, 101).is_err());
                let (_, job) = broker.handle(approve(share), 501, 101).unwrap();
                let job = job.unwrap();
                assert!(broker.handle(approve(share), 501, 102).is_err());
                assert_eq!(job.share_output, share);
                if expired {
                    p.authorized_until = 0;
                    let reason = p.preflight(&job).unwrap_err();
                    assert!(reason
                        .to_string()
                        .contains("destination authorization expired"));
                    broker.finish(&env.id, Outcome::error(reason)).unwrap();
                    assert!(broker.handle(approve(share), 501, 103).is_err());
                    let audit =
                        rusqlite::Connection::open(dir.path().join("state.sqlite3")).unwrap();
                    let running: u32 = audit
                        .query_row(
                            "SELECT count(*) FROM audit WHERE id=?1 AND event='running'",
                            [&env.id],
                            |row| row.get(0),
                        )
                        .unwrap();
                    assert_eq!(running, 0);
                    continue;
                }
                broker.running(&env.id).unwrap();
                let outcome = execution::execute(&job.envelope, dir.path(), true, job.share_output);
                assert_eq!(outcome.exit_code, Some(0));
                if share {
                    assert_eq!(
                        outcome.stdout.trim(),
                        unsafe { libc::geteuid() }.to_string()
                    );
                } else {
                    assert!(outcome.stdout.is_empty());
                }
                broker.finish(&env.id, outcome).unwrap();
                drop(broker);
                let mut broker = Broker::open(p.config.clone(), true).unwrap();
                assert!(broker.handle(approve(share), 501, 103).is_err());
                let (reply, _) = broker
                    .handle(Request::RequestExecution { spec: spec() }, 542, 105)
                    .unwrap();
                let stale = serde_json::from_value::<PendingView>(reply.value().unwrap())
                    .unwrap()
                    .envelope;
                let signature: Signature = key.sign(&stale.approval_payload(share).unwrap());
                assert!(broker
                    .handle(
                        Request::Approve {
                            id: stale.id,
                            key_id: "human".into(),
                            number: stale.number,
                            signature: hex::encode(signature.to_der().as_bytes()),
                            share_output: share
                        },
                        501,
                        stale.expires_at
                    )
                    .is_err());
            }
        }
    }
}
