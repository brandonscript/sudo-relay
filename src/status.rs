//! Client-independent execution reporting; never determines or grants approval.
use crate::{execution::Outcome, protocol::Envelope};
use serde_json::{json, Value};

pub fn machine_name(fallback: &str) -> String {
    let mut bytes = [0u8; 256];
    if unsafe { libc::gethostname(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return fallback.into();
    }
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    let name = String::from_utf8_lossy(&bytes[..end]);
    if name.is_empty() || name.len() > 100 || !name.bytes().all(|b| (32..=126).contains(&b)) {
        fallback.into()
    } else {
        name.into_owned()
    }
}

pub fn report(env: &Envelope, state: &str, shared: bool, outcome: Option<&Outcome>) -> Value {
    let approved = matches!(state, "consumed" | "running" | "complete" | "uncertain");
    let approval = match state {
        "pending" => "pending",
        "cancelled" => "cancelled",
        "denied" => "denied",
        "expired" => "expired",
        _ if approved => "approved",
        _ => "unknown",
    };
    let execution = match (state, outcome) {
        ("pending" | "cancelled" | "denied" | "expired", _) => "not_started",
        ("consumed", _) => "queued",
        ("running", _) => "running",
        ("complete", Some(out)) if out.timed_out => "timed_out",
        ("complete", Some(out))
            if out.error.is_some() || out.cleanup_error.is_some() || out.exit_code != Some(0) =>
        {
            "failed"
        }
        ("complete", Some(_)) => "completed",
        _ => "unknown",
    };
    let output = if !approved {
        "not_authorized"
    } else if !shared {
        "withheld"
    } else if let Some(out) = outcome {
        if out.stdout.is_empty() && out.stderr.is_empty() {
            "empty"
        } else {
            "available"
        }
    } else if matches!(state, "complete" | "uncertain") {
        "unavailable"
    } else {
        "not_yet_available"
    };
    json!({
        "execution_id":env.id,"target_id":env.machine_id,"machine_name":machine_name(&env.machine_id),"command":(approved && shared).then_some(&env.spec.command),
        "origin":env.origin,"approval_status":approval,"execution_status":execution,
        "selected_options":{"share_output":if approved {Some(shared)} else {None}},
        "output_status":output,
        "status_check":{"tool":"execution_status","arguments":{"id":env.id}},
        "wait_for_change":{"tool":"wait_execution","arguments":{"id":env.id}},
        "retry_safe":false
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Command, Spec};
    fn envelope() -> Envelope {
        Envelope::new(
            "host",
            Spec {
                command: Command::Argv {
                    argv: vec!["/usr/bin/id".into()],
                },
                env: Default::default(),
                reason: String::new(),
                timeout_secs: 5,
                output_needed: true,
            },
            1,
            60,
        )
        .unwrap()
    }
    #[test]
    fn status_only_echoes_arguments_with_consent() {
        let mut env = envelope();
        env.spec.command = Command::Argv {
            argv: vec!["/bin/echo".into(), "PRIVATE_TOKEN".into()],
        };
        for state in [
            "pending",
            "cancelled",
            "denied",
            "expired",
            "unknown",
            "consumed",
            "running",
            "complete",
            "uncertain",
        ] {
            assert!(!report(&env, state, false, None)
                .to_string()
                .contains("PRIVATE_TOKEN"));
        }
        assert!(report(&env, "denied", true, None)["command"].is_null());
        assert_eq!(
            report(&env, "complete", true, None)["command"]["argv"][1],
            "PRIVATE_TOKEN"
        );
    }
    #[test]
    fn approval_execution_and_consent_are_independent() {
        let env = envelope();
        let pending = report(&env, "pending", false, None);
        assert_eq!(pending["approval_status"], "pending");
        assert!(pending["selected_options"]["share_output"].is_null());
        assert_eq!(pending["execution_status"], "not_started");
        assert_eq!(
            report(&env, "running", false, None)["output_status"],
            "withheld"
        );
        assert_eq!(
            report(&env, "running", true, None)["execution_status"],
            "running"
        );
        assert_eq!(
            report(&env, "complete", true, None)["execution_status"],
            "unknown"
        );
        assert_eq!(
            report(&env, "complete", true, None)["output_status"],
            "unavailable"
        );
        for state in ["cancelled", "denied", "expired"] {
            assert_eq!(
                report(&env, state, false, None)["execution_status"],
                "not_started"
            );
        }
    }
    #[test]
    fn completion_failure_timeout_and_empty_output_are_distinct() {
        let env = envelope();
        let mut out = Outcome::error("failure");
        assert_eq!(
            report(&env, "complete", true, Some(&out))["execution_status"],
            "failed"
        );
        out.error = None;
        out.exit_code = Some(0);
        let completed = report(&env, "complete", true, Some(&out));
        assert_eq!(completed["execution_status"], "completed");
        assert_eq!(completed["output_status"], "empty");
        out.timed_out = true;
        assert_eq!(
            report(&env, "complete", true, Some(&out))["execution_status"],
            "timed_out"
        );
        assert_eq!(completed["status_check"]["arguments"]["id"], env.id);
    }
}
