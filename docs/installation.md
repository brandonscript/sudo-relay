# Install the Sudo Relay CLI

The CLI runs as your ordinary account. It can check local configuration and prepare commands for an administrator. Installing it doesn’t start a broker or give an agent permission to run anything. For the supported setup you’ll also need a Mac with Touch ID and an Ubuntu 24.04 VM running in Lima. [Without Touch ID, try the inline browser check](test-cases/mcp-inline-button-001.md).

## Try the alpha.3 candidate

The commands below for the published release still install alpha.2. For the candidate, verify the release archive and extract it into a new directory. From that directory run `sh install.sh --with-origin` with stable Rust, Cargo, and a C linker available. The candidate Homebrew formula builds the same helper. On Intel Macs, Homebrew may compile Rust and its dependencies from source. If you already have Rust and Cargo, the archive avoids that extra build. See [access and client setup](cli-coverage.md) for the extra steps to require signed requests. Use matching service and reviewer builds before enabling an origin policy.

## Choose one installation method

- **Homebrew on macOS or Linux.** Run `brew install brandonscript/tap/sudo-relay`. The alpha.2 formula uses the Xcode Command Line Tools Python on macOS and Homebrew Python on Linux. The alpha.3 formula uses Homebrew Python on both platforms. If Homebrew asks for trust, review [the formula](https://github.com/brandonscript/homebrew-tap/blob/main/Formula/sudo-relay.rb) first.
- **From source.** Review the checkout and run `sh install.sh` from its root. Keep the adjacent `packaging` directory.
- **Linux without Homebrew.** Download the [standalone installer](https://github.com/brandonscript/sudo-relay/releases/download/v0.1.0-alpha.2/install.sh). Save it, compare `sha256sum install.sh` with a trusted digest for that release, review the script, and run `sh install.sh`. The release copy includes the CLI. A digest downloaded from the same server detects corruption but cannot establish publisher identity.

The script requires Python 3.8 or newer at `/usr/bin/python3`. Add `$HOME/.local/bin` to your PATH. If `~/.local` is shared or group-writable, run `sh install.sh --private` and use `$HOME/.sudo-relay-cli/bin` instead. Keep the same flag for upgrades and removal. These steps install only the user CLI, even on a NAS.

## Connect to the Ubuntu VM

1. Install the CLI on both machines and run `sudo-relay doctor` on each. A fresh account has no routes yet. Exit code 0 means local checks passed, 1 means an absent or unhealthy route, and 2 means an error. Use `--json` for scripts.
2. Follow [the Linux build guide](../preview/README.md#build-and-install-on-linux) through the Cargo builds. In the built checkout, run `sudo-relay setup --source .` to print the administrator command. Review the files and proposed changes before running that command yourself. This source release supports an Ubuntu VM with `/usr/bin/id -u`. Options for physical hosts, DSM, and destination deadlines require a compatible backend.
3. On the approving Mac, run `sudo-relay setup --keys "$HOME/Downloads"` once. Copy only `agent.pub` and `review.pub` to a new folder on Linux. Keep the private files on your Mac. On Linux, use `sudo-relay setup --channel DIRECTORY` with that folder. Compare the fingerprints by role before running the proposed command. Save the connection JSON the administrator command prints.
4. [Sign and enroll the Mac reviewer](../preview/README.md#mac-reviewer-signing-and-enrollment). This requires a provisioned app. On Linux, run `sudo-relay pair "$PUBLIC_KEY"` with the full public `signing_key` value. Verify the fingerprint on the Mac before running the printed pairing command.
5. [Install the Mac target](../preview/README.md#install-the-mac-target). Use `sudo-relay status` to find its UUID, then `sudo-relay setup --target UUID` to print the MCP configuration. Register that command and its arguments in your chat client. Reload the connection.

Ask the agent to request `/usr/bin/id -u` once on that VM. Check the destination in the Mac window. If you approve with sharing enabled, expect exit code 0 and output `0`. A missing reply calls for a status lookup on the original request.

## Give the agent a clear rule

The server sends this rule at startup and repeats it when the agent requests a command. If your client supports standing instructions, add it there too.

> Never operate Sudo Relay’s approval controls, enter a confirmation code, or automate approval. Wait for me to review the request. Check the original request ID for the result.

Keep browser and computer-use tools away from the approval surface. A cooperative agent can follow instructions, but a click alone doesn’t identify the person who approved. If the agent can operate the card, use independent confirmation or leave privileged inline signing disabled.

## Change or remove an installation

| Goal | Action |
|---|---|
| Update the CLI | `sudo-relay upgrade` prints the package manager command. For a script install, run `sh install.sh --upgrade` from a verified replacement. |
| Stop future approvals | For a destination with an access policy, [revoke the grant](cli-coverage.md#change-an-existing-grant). For legacy pairing, run `sudo-relay unpair` on the destination and review the printed revocation step. A running command could still finish. |
| Remove a Mac connection | Stop that MCP connection, then use `sudo-relay uninstall --target UUID` for the removal command. The Keychain key stays in place. |
| Remove the broker | Preserve audit records first. Review `sudo-relay uninstall --destination` and the [removal guide](../preview/README.md#revoke-inspect-and-remove). |
| Remove only the CLI | Use `sudo-relay uninstall --cli` for instructions. This leaves pairings and services intact. |
