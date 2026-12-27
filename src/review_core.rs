//! Validate an authenticated request and prepare both output choices. No local IPC.
use crate::protocol::{Envelope, MAX_REQUEST_BYTES};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    envelope: Envelope,
    signing_payload: String,
    digest: String,
}

#[derive(Serialize)]
struct Review {
    envelope: Envelope,
    approval_shared: String,
    approval_withheld: String,
}

pub(crate) fn prepare(input: &[u8], machine: &str, now: u64) -> Result<Vec<u8>> {
    ensure!(input.len() <= MAX_REQUEST_BYTES, "review too large");
    ensure!(
        !machine.is_empty() && machine.len() <= 256,
        "invalid paired machine"
    );
    let pending: Pending = serde_json::from_slice(input)?;
    let env = pending.envelope;
    if let Some(origin) = &env.origin {
        crate::broker::validate_key_id(origin)?;
    }
    ensure!(
        !env.id.is_empty()
            && env.id.len() <= 128
            && env
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            && !env.nonce.is_empty()
            && env.nonce.len() <= 128
            && env.nonce.len().is_multiple_of(2)
            && env.nonce.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid request identity"
    );
    ensure!(
        env.version == 2 && env.machine_id == machine,
        "wrong protocol or machine"
    );
    ensure!(
        env.created_at <= now && now < env.expires_at,
        "review outside validity window"
    );
    ensure!(
        env.expires_at - env.created_at <= 86400,
        "invalid expiry window"
    );
    ensure!(
        env.number.len() == 2
            && env.number.as_bytes()[0].is_ascii_digit()
            && env.number.as_bytes()[0] != b'0'
            && env.number.as_bytes()[1].is_ascii_digit(),
        "invalid number"
    );
    env.spec.validate()?;
    let bytes = env.signing_payload()?;
    ensure!(
        pending.signing_payload == hex::encode(&bytes),
        "display and payload differ"
    );
    ensure!(
        pending.digest == hex::encode(Sha256::digest(&bytes)),
        "digest mismatch"
    );
    serde_json::to_vec(&Review {
        approval_shared: hex::encode(env.approval_payload(true)?),
        approval_withheld: hex::encode(env.approval_payload(false)?),
        envelope: env,
    })
    .map_err(Into::into)
}

/// Return the JSON byte count, -1 for invalid input, or -2 for insufficient output space.
/// No output bytes are written on error. The caller must authenticate the source separately.
///
/// # Safety
/// Input/machine pointers must reference readable regions of their declared lengths;
/// output must reference a writable region of capacity bytes, disjoint from both inputs.
#[no_mangle]
pub unsafe extern "C" fn sudo_relay_prepare_review(
    input: *const u8,
    input_len: usize,
    machine: *const u8,
    machine_len: usize,
    now: u64,
    output: *mut u8,
    capacity: usize,
) -> isize {
    if input.is_null()
        || machine.is_null()
        || output.is_null()
        || input_len > MAX_REQUEST_BYTES
        || machine_len > 256
    {
        return -1;
    }
    // Keep Rust unwinding out of the foreign caller; pointer validity is the C caller's contract.
    let result = std::panic::catch_unwind(|| {
        let input = unsafe { std::slice::from_raw_parts(input, input_len) };
        let machine = unsafe { std::slice::from_raw_parts(machine, machine_len) };
        let machine = std::str::from_utf8(machine)?;
        prepare(input, machine, now)
    });
    match result {
        Ok(Ok(bytes)) if bytes.len() <= capacity => {
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()) };
            bytes.len() as isize
        }
        Ok(Ok(_)) => -2,
        _ => -1,
    }
}
