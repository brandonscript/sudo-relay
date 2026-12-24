//! Optional destination policy. Once activated, the legacy key store cannot authorize requests.
use crate::{
    approval_key::ApprovalKey,
    broker::validate_key_id,
    protocol::{Command, Spec},
};
use anyhow::{ensure, Context, Result};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub use crate::origin_wire::OriginProof;
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    pub name: String,
    pub public_key: String,
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub key_id: String,
    pub public_key: String,
    pub scope: String,
    pub expires: u64,
    pub origins: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub machine_id: String,
    pub revision: u64,
    pub origins: Vec<Origin>,
    pub approvers: Vec<Grant>,
}
impl Access {
    pub fn validate(&self, machine: &str) -> Result<()> {
        ensure!(
            self.machine_id == machine
                && self.revision > 0
                && self.origins.len() <= 32
                && self.approvers.len() <= 32,
            "invalid access plan"
        );
        let mut names = HashSet::new();
        let mut keys = HashSet::new();
        for o in &self.origins {
            validate_key_id(&o.name)?;
            ensure!(
                names.insert(o.name.clone())
                    && o.public_key.len() == 64
                    && keys.insert(hex::decode(&o.public_key)?)
                    && matches!(ApprovalKey::parse(&o.public_key)?, ApprovalKey::Ed25519(_)),
                "invalid or duplicate request key"
            );
        }
        let mut ids = HashSet::new();
        for a in &self.approvers {
            validate_key_id(&a.key_id)?;
            ensure!(
                (a.key_id == "human" || a.key_id.starts_with("device-"))
                    && ids.insert(&a.key_id)
                    && matches!(a.scope.as_str(), "id-only" | "approved-argv-v1")
                    && (1..=253402300799).contains(&a.expires),
                "invalid or duplicate approver"
            );
            ensure!(
                a.public_key.len() == 142
                    && matches!(ApprovalKey::parse(&a.public_key)?, ApprovalKey::P256(_))
                    && keys.insert(hex::decode(&a.public_key[12..])?),
                "invalid or duplicate signing key"
            );
            ensure!(
                !a.origins.is_empty()
                    && a.origins.iter().all(|x| names.contains(x))
                    && a.origins.iter().collect::<HashSet<_>>().len() == a.origins.len(),
                "unknown or duplicate origin"
            );
        }
        Ok(())
    }
    pub fn current(db: &Connection) -> Result<Option<Self>> {
        let raw: Option<String> = db
            .query_row(
                "SELECT policy FROM access_history ORDER BY revision DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        raw.map(|s| Ok(serde_json::from_str(&s)?)).transpose()
    }
    pub fn grant(&self, id: &str, origin: &str, spec: &Spec, time: u64) -> Result<&Grant> {
        let g = self
            .approvers
            .iter()
            .find(|a| a.key_id == id)
            .context("unknown approver")?;
        ensure!(
            time < g.expires && g.origins.iter().any(|x| x == origin),
            "expired or disallowed approver"
        );
        ensure!(
            spec.env.is_empty()
                && matches!(&spec.command,Command::Argv{argv} if g.scope=="approved-argv-v1" || (argv.len()==2 && matches!(argv[0].as_str(),"/usr/bin/id"|"/usr/lib/cargo/bin/coreutils/id") && argv[1]=="-u" && spec.timeout_secs<=30)),
            "outside approver scope"
        );
        Ok(g)
    }
    pub fn verify(&self, p: &OriginProof, spec: &Spec, time: u64) -> Result<()> {
        let key = &self
            .origins
            .iter()
            .find(|o| o.name == p.name)
            .context("untrusted origin")?
            .public_key;
        ensure!(
            time.abs_diff(p.timestamp) <= 90
                && p.nonce.len() == 32
                && p.nonce.bytes().all(|c| c.is_ascii_hexdigit())
                && p.signature.len() == 128,
            "expired or malformed origin proof"
        );
        ApprovalKey::parse(key)?.verify(
            &p.message(&self.machine_id, spec)?,
            &hex::decode(&p.signature)?,
        )
    }
}

/// Shared administrator entry point. Config comes from the existing protected installation.
pub fn manage(c: &crate::broker::Config, action: &str) -> Result<()> {
    use std::io::Read;
    ensure!(
        unsafe { libc::getuid() == 0 && libc::geteuid() == 0 },
        "administrator required"
    );
    let plan = match action {
        "access-status" => None,
        "access-apply" => {
            let mut buf = Vec::new();
            std::io::stdin().take(65537).read_to_end(&mut buf)?;
            ensure!(buf.len() <= 65536, "oversized policy");
            Some(serde_json::from_slice(&buf)?)
        }
        _ => anyhow::bail!("unknown access operation"),
    };
    let result = crate::broker::Broker::access(c, false, plan)?;
    println!(
        "{}",
        serde_json::json!({"machine_id":c.machine_id,"policy":result})
    );
    Ok(())
}
