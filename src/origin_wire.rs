//! Wire types shared by the broker and standalone origin signer.
use anyhow::{ensure, Result};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
pub const MAX_EXECUTION_TIMEOUT_SECS: u64 = 86_400;
pub const MAX_SPEC_BYTES: usize = 16_384;
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Argv { argv: Vec<String> },
    Script { interpreter: String, script: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub command: Command,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub output_needed: bool,
}
fn default_timeout() -> u64 {
    300
}

fn safe_text(s: &str) -> bool {
    !s.chars().any(|c| {
        c.is_control() || matches!(c as u32, 0x200b..=0x200f | 0x202a..=0x202e | 0x2066..=0x2069)
    })
}
impl Spec {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            serde_json::to_vec(self)?.len() <= MAX_SPEC_BYTES,
            "request exceeds 16 KiB review limit"
        );
        ensure!(
            (1..=MAX_EXECUTION_TIMEOUT_SECS).contains(&self.timeout_secs),
            "timeout must be 1..86400 seconds"
        );
        ensure!(
            safe_text(&self.reason),
            "reason contains control or direction characters"
        );
        match &self.command {
            Command::Argv { argv } => {
                ensure!(
                    !argv.is_empty() && argv.len() <= 256,
                    "expected 1..256 arguments"
                );
                ensure!(
                    std::path::Path::new(&argv[0]).is_absolute(),
                    "executable must be absolute"
                );
                ensure!(
                    argv.iter().all(|a| safe_text(a)),
                    "arguments contain control or direction characters"
                );
            }
            Command::Script {
                interpreter,
                script,
            } => {
                ensure!(
                    matches!(interpreter.as_str(), "/bin/sh" | "/bin/bash"),
                    "unsupported interpreter"
                );
                ensure!(!script.is_empty(), "script is empty");
                // Scripts need line breaks, but terminal escapes and bidi controls are never needed.
                ensure!(
                    safe_text(&script.replace(['\n', '\t'], "")),
                    "script contains control or direction characters"
                );
            }
        }
        for (key, value) in &self.env {
            let allowed = matches!(key.as_str(), "LANG" | "TZ" | "TERM" | "DEBIAN_FRONTEND")
                || (key.starts_with("LC_")
                    && key.bytes().all(|c| c.is_ascii_uppercase() || c == b'_'));
            ensure!(
                allowed && safe_text(value),
                "environment variable not allowed: {key}"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize, Debug, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OriginProof {
    pub name: String,
    pub timestamp: u64,
    pub nonce: String,
    pub signature: String,
}
impl OriginProof {
    pub fn message(&self, target: &str, spec: &Spec) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "sudo-relay/origin/v1",
            target,
            &self.name,
            self.timestamp,
            &self.nonce,
            spec,
        ))?)
    }
}
