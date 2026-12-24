use anyhow::{bail, Context, Result};
use ciborium::value::Value as Cbor;
use rand::{rngs::OsRng, Rng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const MAX_REQUEST_BYTES: usize = 65_536;
pub const DOMAIN: &str = "sudo-relay/request/v2";

pub use crate::origin_wire::{Command, Spec, MAX_EXECUTION_TIMEOUT_SECS, MAX_SPEC_BYTES};
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub version: u8,
    pub machine_id: String,
    pub id: String,
    pub nonce: String,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub number: String,
    pub spec: Spec,
}
impl Envelope {
    pub fn new(machine_id: &str, spec: Spec, now: u64, approval_ttl_secs: u64) -> Result<Self> {
        Ok(Self {
            version: 2,
            machine_id: machine_id.into(),
            id: Uuid::new_v4().to_string(),
            nonce: hex::encode(OsRng.gen::<[u8; 32]>()),
            created_at: now,
            expires_at: now
                .checked_add(approval_ttl_secs)
                .context("approval expiry overflow")?,
            origin: None,
            number: OsRng.gen_range(10..=99).to_string(),
            spec,
        })
    }
    pub fn signing_payload(&self) -> Result<Vec<u8>> {
        fn text(s: &str) -> Cbor {
            Cbor::Text(s.into())
        }
        let command = match &self.spec.command {
            Command::Argv { argv } => Cbor::Array(vec![
                text("argv"),
                Cbor::Array(argv.iter().map(|s| text(s)).collect()),
            ]),
            Command::Script {
                interpreter,
                script,
            } => Cbor::Array(vec![text("script"), text(interpreter), text(script)]),
        };
        let env = Cbor::Array(
            self.spec
                .env
                .iter()
                .map(|(k, v)| Cbor::Array(vec![text(k), text(v)]))
                .collect(),
        );
        let mut payload = Cbor::Array(vec![
            text(DOMAIN),
            text(&self.machine_id),
            text(&self.id),
            text(&self.nonce),
            Cbor::Integer(self.created_at.into()),
            Cbor::Integer(self.expires_at.into()),
            text(&self.number),
            command,
            env,
            text(&self.spec.reason),
            Cbor::Integer(self.spec.timeout_secs.into()),
            Cbor::Bool(self.spec.output_needed),
        ]);
        if let (Some(origin), Cbor::Array(parts)) = (&self.origin, &mut payload) {
            parts.push(text("verified-origin/v1"));
            parts.push(text(origin));
        }
        let mut bytes = Vec::new();
        ciborium::into_writer(&payload, &mut bytes)?;
        Ok(bytes)
    }
    pub fn approval_payload(&self, share_output: bool) -> Result<Vec<u8>> {
        approval_payload(&self.signing_payload()?, share_output)
    }
    pub fn receipt_approval_payload(&self, share_output: bool) -> Result<Vec<u8>> {
        decision_payload(
            "sudo-relay/receipt-decision/v1",
            &self.signing_payload()?,
            share_output,
        )
    }
    pub fn view(&self) -> Result<PendingView> {
        let bytes = self.signing_payload()?;
        Ok(PendingView {
            envelope: self.clone(),
            digest: hex::encode(Sha256::digest(&bytes)),
            signing_payload: hex::encode(bytes),
        })
    }
}
pub fn approval_payload(request_payload: &[u8], share_output: bool) -> Result<Vec<u8>> {
    decision_payload("sudo-relay/decision/v2", request_payload, share_output)
}
fn decision_payload(domain: &str, request_payload: &[u8], share_output: bool) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(
        &Cbor::Array(vec![
            Cbor::Text(domain.into()),
            Cbor::Bytes(request_payload.to_vec()),
            Cbor::Bool(share_output),
        ]),
        &mut bytes,
    )?;
    Ok(bytes)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingView {
    pub envelope: Envelope,
    pub signing_payload: String,
    pub digest: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    DestinationInfo {},
    OriginExecution {
        spec: Spec,
        proof: crate::access::OriginProof,
    },
    RequestExecution {
        spec: Spec,
    },
    ExecutionStatus {
        id: String,
    },
    CancelExecution {
        id: String,
    },
    DenyExecution {
        id: String,
    },
    Approve {
        id: String,
        key_id: String,
        number: String,
        signature: String,
        share_output: bool,
    },
    /// Only the receipt-only socket dispatcher may consume this proof; never executes.
    ApproveReceipt {
        id: String,
        key_id: String,
        number: String,
        signature: String,
        share_output: bool,
    },
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Reply {
    Ok { ok: bool, value: serde_json::Value },
    Error { ok: bool, error: String },
}
impl Reply {
    pub fn success(value: impl Serialize) -> Self {
        match serde_json::to_value(value) {
            Ok(value) => Self::Ok { ok: true, value },
            Err(e) => Self::error(e.to_string()),
        }
    }
    pub fn error(error: impl Into<String>) -> Self {
        Self::Error {
            ok: false,
            error: error.into(),
        }
    }
    pub fn value(self) -> Result<serde_json::Value> {
        match self {
            Self::Ok { ok: true, value } => Ok(value),
            Self::Error { error, .. } => bail!("{error}"),
            _ => bail!("invalid response"),
        }
    }
}
