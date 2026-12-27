//! Offline rule evaluation on the destination. Never starts a broker or command.
mod command_filter;
use anyhow::{ensure, Result};
use serde::Deserialize;
use std::io::Read;
use sudo_relay::protocol::Spec;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proposal {
    command_filter: command_filter::Filter,
    spec: Spec,
}

fn main() -> Result<()> {
    ensure!(
        unsafe { libc::getuid() != 0 && libc::geteuid() != 0 },
        "use the ordinary account"
    );
    let mut data = Vec::new();
    std::io::stdin().take(32769).read_to_end(&mut data)?;
    ensure!(data.len() <= 32768, "proposal exceeds 32 KiB");
    let input: Proposal = serde_json::from_slice(&data)?;
    input.command_filter.check(&input.spec)?;
    sudo_relay::execution::validate_executable(&input.spec, false)?;
    println!("Filter matched. No authorization, approval, or execution requested.");
    Ok(())
}
