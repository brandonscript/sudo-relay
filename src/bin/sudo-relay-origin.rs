//! A local, ordinary-user MCP stdio filter. The private origin key never enters MCP.
use anyhow::{ensure, Context, Result};
use ed25519_dalek::{Signer, SigningKey};
use rand::{rngs::OsRng, RngCore};
use std::{
    fs::OpenOptions,
    io::{BufRead, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    process::{Command, Stdio},
};
#[path = "../origin_wire.rs"]
mod origin_wire;
use origin_wire::{OriginProof, Spec};

fn stamp(
    v: &mut serde_json::Value,
    key: &SigningKey,
    host: &str,
    target: &str,
    mac: bool,
) -> Result<()> {
    if v["method"] != "tools/call" || v["params"]["name"] != "request_execution" {
        return Ok(());
    }
    let args = v["params"]["arguments"]
        .as_object_mut()
        .context("missing arguments")?;
    ensure!(
        args.len() == 1 && args.contains_key("spec"),
        "unexpected submission fields"
    );
    let mut spec: Spec = serde_json::from_value(args["spec"].clone())?;
    spec.validate()?;
    if !mac
        && args["spec"].get("timeout_secs").is_none()
        && matches!(&spec.command, origin_wire::Command::Argv{argv} if argv == &["/usr/bin/id", "-u"])
    {
        spec.timeout_secs = 5;
    }
    if mac {
        spec.timeout_secs = spec.timeout_secs.min(30);
    }
    let mut proof = OriginProof {
        name: host.into(),
        nonce: uuid::Uuid::new_v4().simple().to_string(),
        timestamp: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs(),
        signature: String::new(),
    };
    proof.signature = hex::encode(key.sign(&proof.message(target, &spec)?).to_bytes());
    args.insert("spec".into(), serde_json::to_value(spec)?);
    args.insert("origin_proof".into(), serde_json::to_value(proof)?);
    Ok(())
}
fn main() -> Result<()> {
    let uid = unsafe { libc::getuid() };
    ensure!(
        uid != 0 && uid == unsafe { libc::geteuid() },
        "ordinary account required"
    );
    let a: Vec<_> = std::env::args().skip(1).collect();
    ensure!(
        a.len() >= 2,
        "expected generate KEY or proxy KEY NAME UUID mac|linux COMMAND ..."
    );
    if a[0] == "generate" && a.len() == 2 {
        let mut seed = [0; 32];
        OsRng.fill_bytes(&mut seed);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&a[1])?;
        file.write_all(&seed)?;
        file.sync_all()?;
        println!(
            "{}",
            hex::encode(SigningKey::from_bytes(&seed).verifying_key().as_bytes())
        );
        return Ok(());
    }
    let inspect = a[0] == "public" && a.len() == 2;
    ensure!(
        inspect
            || a.len() >= 6
                && a[0] == "proxy"
                && matches!(a[4].as_str(), "mac" | "linux")
                && a[5].starts_with('/'),
        "invalid proxy arguments"
    );
    if !inspect {
        uuid::Uuid::parse_str(&a[3])?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&a[1])?;
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.uid() == uid && m.mode() & 0o077 == 0 && m.nlink() == 1 && m.len() == 32,
        "private origin key required"
    );
    let mut seed = [0; 32];
    file.read_exact(&mut seed)?;
    let key = SigningKey::from_bytes(&seed);
    if inspect {
        println!("{}", hex::encode(key.verifying_key().as_bytes()));
        return Ok(());
    }
    let mut child = Command::new(&a[5])
        .args(&a[6..])
        .stdin(Stdio::piped())
        .spawn()?;
    let result = (|| -> Result<()> {
        let mut stdin = std::io::stdin().lock();
        let mut out = child.stdin.take().context("missing pipe")?;
        loop {
            let mut line = Vec::new();
            if stdin
                .by_ref()
                .take(1024 * 1024)
                .read_until(b'\n', &mut line)?
                == 0
            {
                break;
            }
            ensure!(line.ends_with(b"\n"), "oversized MCP line");
            let mut v: serde_json::Value = serde_json::from_slice(&line)?;
            stamp(&mut v, &key, &a[2], &a[3], a[4] == "mac")?;
            serde_json::to_writer(&mut out, &v)?;
            out.write_all(b"\n")?;
            out.flush()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    ensure!(child.wait()?.success(), "adapter exited unsuccessfully");
    result
}
