# sudo-relay

<img src="assets/icon/preview.webp" alt="sudo-relay relay-arrow logo" width="96">

## What is this?

When your coding agent gets stuck on a command that needs `sudo`, you can review that one command without handing over your password or opening a root shell. You choose whether the agent gets the output.

**What you can use today** — [Codex with Touch ID](#set-up-touch-id-approval) can run `/usr/bin/id -u` in an Ubuntu VM. That command prints the user ID, so you can verify the relay ran it as root when you see `0`. The public preview doesn’t install packages or run arbitrary commands.

**No Touch ID?** [Try the inline button](docs/test-cases/mcp-inline-button-001.md) locally with your own account. For privileged use in chat, your client needs a protected signing adapter. Installing the CLI alone won’t add an approval button to Codex.

## How it works

```mermaid
flowchart TD
    A["Agent requests a command"] --> H{"Review the request"}
    H -->|"Approve with Touch ID"| T["Mac reviewer signs the approval"]
    H -->|"Approve in chat"| C["Trusted host signs the approval"]
    H -->|"Deny or let expire"| N["Nothing runs"]
    T --> V["Relay verifies the signed approval"]
    C --> V
    V --> E["Run the approved command once"]
```

The agent sends a request. The relay on the destination checks the signature, the command, and the deadline before it runs anything.

### Approve in chat

In a compatible host, review the command and destination, choose whether to share output, and select **Approve once** or **Deny**. Some hosts ask you to type the two digits shown on the card first. The [receipt-only example below](security-lab/approval-host/README.md) records your choice without running the command.

<img src="docs/approval-code.png" alt="Inline approval card with a two-digit confirmation field" width="560">

### Approve with Touch ID

The request opens in a separate window on your Mac. You can check the command and the Linux machine it will run on before using Touch ID. Your fingerprint unlocks the signing step, and the Linux relay verifies the signed approval before running the command.

<img src="docs/approval-touch-id.png" alt="Mac approval window showing a Linux command and an Approve with Touch ID button" width="560">

### Which should you use?

Choose Touch ID for the supported Codex setup. It takes an extra build and signing step, but the fingerprint check happens outside chat.

Inline approval doesn’t require a Mac. It depends on the host keeping the signing key and approval controls away from the agent. In a [Codex experiment](docs/mcp-host-boundary-results.md), an agent could operate an expanded card and record an approval receipt. The two digits were visible to the agent too. If your agent can click the button, the host needs another way to verify that you approved.

## Understanding the risks of using this

**An agent that can click its own approval button can act as both sides of the conversation.** Only enable one-click approval if your host can keep the agent away from that control or verify your decision independently. The MCP server tells agents to leave approval to you when they connect and when they request a command. Those instructions can’t prevent a tool from clicking. If your client gives its agent control of the card, use a separate reviewer.

sudo-relay controls the commands it runs. If an agent already has root access through sudo, Docker, SSH, or another route, that access still exists. A command you approve as root can change the machine or expose data.

**What's been verified**

- **Approval:** Touch ID in Codex authorized the VM command. A separate automated Linux check ran commands with a software signer. The browser check below runs as your own user.
- **No execution:** Denied, cancelled, and expired requests stayed unexecuted. Replayed approvals were rejected, including after a broker restart.
- **Clean removal:** Ubuntu VM setup and uninstall passed, with the original sudo and PAM files intact.

**What remains unverified**

- Codex is the only chat client verified end to end. Approval in Claude Code, Pi, Cursor, and other MCP clients remains untested. A client may be able to request a command without supporting the approval card or a trusted signer.
- How well the approval boundary holds up across signing setups and real deployments. The project hasn't had an independent security audit.
- How the relay behaves under some failures, including power loss and restoring an older VM snapshot. An approval may become usable again after rollback.

See the [disclaimer](#disclaimer) and the [full security notes](docs/source-alpha-security.md) for the evidence and open questions. If you're evaluating the setup, use a disposable machine and throwaway credentials.

## Installing

The CLI helps you inspect connections, create Mac transport keys, and prepare pairing commands. It leaves privileged services and approval settings alone. The broker and signed Mac reviewer still need [separate setup](preview/README.md).

### Homebrew on macOS or Linux

```sh
brew install brandonscript/tap/sudo-relay
sudo-relay doctor
```

If `doctor` says “No local relay configuration found” on your first run, installation worked. [Connect a destination](docs/installation.md#connect-to-the-ubuntu-vm) next.

### Linux without Homebrew

Download [install.sh](https://github.com/brandonscript/sudo-relay/releases/download/v0.1.0-alpha.2/install.sh) from the [CLI prerelease](https://github.com/brandonscript/sudo-relay/releases/tag/v0.1.0-alpha.2). Check the digest, review the file, and run it as your ordinary user. You'll need Python 3.8 or newer at `/usr/bin/python3`.

```sh
echo '765c1db43b153e1187d74f227c8b59cc8161b75ca0d1aabc64ef302101e4922e  install.sh' | sha256sum -c - &&
  sh install.sh
"$HOME/.local/bin/sudo-relay" doctor
```

On a new machine, `doctor` reports no routes until you connect a destination. See [installation and removal](docs/installation.md) for the next steps. Agents can follow the [request checklist](AGENTS.md#follow-one-request).

### Build from source

For the walkthrough below, install a C compiler, stable Rust, Node.js 24, and npm. On macOS, use `brew install rust node@24` and `export PATH="$(brew --prefix node@24)/bin:$PATH"`. On Linux, install your distribution’s build tools, [Rustup](https://rustup.rs/), and [nvm](https://github.com/nvm-sh/nvm#installing-and-updating), then run `nvm install 24`.

To follow the examples, clone the project and build the broker and card. This step starts no services.

```sh
git clone https://github.com/brandonscript/sudo-relay.git
cd sudo-relay
sh build.sh
```

## Try it without root first

This is a quick way to see how a request gets from your chat to the approval card. The broker runs as your own user, and the reference host displays the card without signing an approval.

1. Open a terminal in the source checkout and start a broker under your own account. Keep track of the directory assigned to `SUDO_RELAY_SANDBOX`. You’ll need it in the next terminal.
   ```sh
   SUDO_RELAY_SANDBOX=$(mktemp -d)
   chmod 700 "$SUDO_RELAY_SANDBOX"
   printf 'SUDO_RELAY_SANDBOX="%s"\n' "$SUDO_RELAY_SANDBOX"
   target/debug/broker --development init \
     "$SUDO_RELAY_SANDBOX/config.json" \
     "$SUDO_RELAY_SANDBOX/state" \
     "$SUDO_RELAY_SANDBOX/run/broker.sock" \
     "$(id -u)" "$(id -u)" "$(id -g)"
   target/debug/broker --development serve "$SUDO_RELAY_SANDBOX/config.json"
   ```
2. Leave the broker running. Add the MCP server to your chat client. Replace the paths below with the absolute paths to your build and the socket inside the directory printed in step 1.
   ```json
   {
     "mcpServers": {
       "sudo-relay": {
         "command": "/absolute/path/target/debug/mcp-server",
         "args": ["/absolute/path/to/run/broker.sock", "/absolute/path/ui/dist/card.html"]
       }
     }
   }
   ```
   For several local instances, use a separate named connection and socket for each. See the [multiple-target guide](docs/multiple-targets.md).

3. Ask your agent to request `/usr/bin/printf` with `hello` as a separate argument. Copy the request ID.
4. In a second terminal, open the checkout. Paste the `SUDO_RELAY_SANDBOX=...` line printed in step 1, then start the reference host.
   ```sh
   BROKER_SOCKET="$SUDO_RELAY_SANDBOX/run/broker.sock" npm --prefix ui run demo
   ```
5. Open the local URL and paste the request ID. Check the command, click **Deny**, and ask the agent to check the same ID. Expect `cancelled`. This viewer has no signing key, so it can’t approve a command.
6. Stop both processes with Ctrl-C and remove the temporary directory from step 1.

To see **Approve once** run a harmless command with a temporary signing key, follow the [inline browser check](docs/test-cases/mcp-inline-button-001.md).

## Try it in a disposable test environment

Use this Docker environment to exercise signed approvals, execution, and rejection checks with separate agent and approver accounts. It starts the Linux broker in production mode and generates temporary signing keys inside the container. The tests drive approvals programmatically; there is no chat card or Touch ID window in this walkthrough.

1. Install Docker Engine and Docker Compose, then check that the engine is running. On macOS, Docker also needs a running Linux VM, such as Colima or Docker Desktop.
   ```sh
   docker info
   docker compose version
   ```
2. Open a terminal in the source checkout. Give this run a unique project name and define a shortcut for the commands below. Keep using the same terminal through cleanup.
   ```sh
   SUDO_RELAY_FIXTURE="sudo-relay-$(date +%Y%m%d%H%M%S)-$$"
   fixture() {
     docker compose -p "$SUDO_RELAY_FIXTURE" \
       -f security-lab/fixture/compose.yaml "$@"
   }
   fixture up --build -d --wait
   ```
   The first build downloads dependencies and compiles Rust. The container is ready when this command succeeds. Its runtime has no network access, host mounts, or published ports.
3. Inspect the generated configuration, then run the agent checks. These confirm that unapproved requests stay pending, cancellation prevents execution, and the agent cannot read or change protected files or approve its own request.
   ```sh
   fixture exec -T sandbox cat /lab/fixture.json
   fixture exec -T --user 10001:10001 sandbox \
     python /fixture/test_smoke.py
   ```
4. Run the signed approval, replay, and output-sharing checks. This controller switches between the container's agent and approver accounts, signs approvals with its temporary key, and executes commands inside the container. It checks that approved commands run once, altered or reused approvals are rejected, and output is shared only when approved. Run it after step 3 finishes.
   ```sh
   fixture exec -T sandbox python /fixture/test_replay.py
   ```
   Both suites should finish with `OK` and exit successfully. If either fails, inspect the broker logs with `fixture logs sandbox` before cleaning up.
5. Remove the environment when finished, including after a failed check.
   ```sh
   fixture down --volumes --remove-orphans
   ```
   Removing the container discards its keys, ledger, and runtime files. Docker retains the build image and cache for later runs.

See the [fixture guide](security-lab/fixture/README.md) for enrollment checks, account identities, isolation settings, and the limits of these tests.

## Use it with your chat client

The verified end-to-end setup is Codex with a Touch ID Mac approving commands on an Ubuntu 24.04 VM hosted by Lima on that Mac. It runs `/usr/bin/id -u` as root. The current installer requires a VM, and the relay accepts only that command. Support for arbitrary commands and physical Linux targets still needs implementation and verification.

### Set up Touch ID approval

1. [Build the source](#build-from-source) on your Mac and Linux target. The [Touch ID setup guide](preview/README.md#what-you-need) lists the additional dependencies and walks through the platform-specific build and setup commands.
2. Install the Linux relay as the account whose sudo permission will authorize execution. Follow [Build and install on Linux](preview/README.md#build-and-install-on-linux), then [prepare the transport identities](preview/README.md#prepare-the-macs-transport-identities). Keep the printed machine identity and SSH host fingerprint so you can compare them during Mac setup.
3. [Build and sign the Mac reviewer](preview/README.md#mac-reviewer-signing-and-enrollment) with your Apple Developer team, enroll with Touch ID, and [pair the public key](preview/README.md#pair-the-approving-key) on Linux. Keep your signing key outside the agent’s reach.
4. [Install the Mac target](preview/README.md#install-the-mac-target), checking the machine, account, and key fingerprints against the Linux setup output. Add the exact MCP command printed by setup to Codex, then restart that connection so it loads the configuration.
5. Open a chat with the connection enabled and ask the agent to request `/usr/bin/id -u` on your Ubuntu VM using sudo-relay. Review the target and command in the native Mac window. Choose whether to share the output, then approve with Touch ID, deny the request, or let it expire.
6. Ask the agent to check `execution_status`. An approved, successful run with output sharing enabled reports `0`. If you denied the request or it expired, the command stays unexecuted. See [Revoke, inspect and remove](preview/README.md#revoke-inspect-and-remove) when you want to withdraw access or uninstall.

### Approve without Touch ID

Your chat client needs to support MCP Apps and supply a [trusted signing adapter](ui/README.md#integrate-a-chat-host). The project includes the card and adapter interface. There’s no ready-made signer for general chat clients yet.

1. Check that the host protects the signing key and can distinguish your clicks from the agent’s actions. If it can’t, keep privileged approval disabled.
2. Check the destination, command, and output choice on the card. Enter the displayed digits if requested, then choose **Approve once** or **Deny**.
3. Ask for `execution_status` with the original request ID. Approval and completion are separate. If the connection drops, check that ID before requesting anything else.

## Verification results

Client checks have case IDs scoped to the AI client, its major version, and the platforms involved. The [verification case registry](docs/verification-cases.md) maps IDs to reproduction steps, expected results, and recorded evidence. Use these IDs when reporting a regression or suspected vulnerability.

Results below describe the recorded runs. Build and environment details, procedures, and coverage limits are in the linked reports and registry. The historical Codex reports omit its version, so those IDs use `unknown` until the version can be established.

### Codex

| Case ID | Check | Verified behavior | Recorded result | Runbook & results |
|---|---|---|---|---|
| `codex-unknown-macos-ubuntu-touchid-001` | Approve once | Status is complete, exit code is 0, stdout is `0\n`, and the audit records exactly one consumption and launch. | ✅ Pass | [Runbook](docs/test-cases/codex-unknown-macos-ubuntu-touchid-001.md) · [Results](docs/developer-preview-milestone.md#human-approved-actual-mcp-execution--november-13) |
| `codex-unknown-macos-ubuntu-close-001` | Close after remote cancellation | Window closes quietly, request stays cancelled, and execution outcome is null. | ✅ Pass | [Runbook](docs/test-cases/codex-unknown-macos-ubuntu-close-001.md) · [Results](docs/native-quiet-close.md#november-18-live-result) |
| `codex-unknown-macos-ubuntu-close-002` | Deny after remote cancellation | Window closes quietly, request stays cancelled, and execution outcome is null. | ✅ Pass | [Runbook](docs/test-cases/codex-unknown-macos-ubuntu-close-002.md) · [Results](docs/native-quiet-close.md#november-18-live-result) |
| `codex-unknown-macos-ubuntu-close-003` | Close while pending | Window closes quietly, request becomes cancelled, and execution outcome is null. | ✅ Pass | [Runbook](docs/test-cases/codex-unknown-macos-ubuntu-close-003.md) · [Results](docs/native-quiet-close.md#november-18-live-result) |
| `codex-unknown-macos-ubuntu-close-004` | Close after idle expiry | Window closes quietly, request remains expired, and execution outcome is null. | ✅ Pass | [Runbook](docs/test-cases/codex-unknown-macos-ubuntu-close-004.md) · [Results](docs/native-quiet-close.md#november-18-live-result) |

### Inline approval

| Case ID | Check | Recorded result | Runbook & results |
|---|---|---|---|
| `mcp-inline-button-001` | Chromium and an unprivileged broker on macOS | ✅ Shared, withheld, denied, and expired | [Runbook and results](docs/test-cases/mcp-inline-button-001.md) |

### Automated MCP integration

| Case ID | Check | Verified behavior | Recorded result | Runbook & results |
|---|---|---|---|---|
| `mcp-linux-software-001` | Approval and peer identity | Unprivileged submissions fail. The approver succeeds and MCP receives UID 0 output when sharing is enabled. | ✅ Pass | [Runbook](docs/test-cases/mcp-linux-software-001.md) · [Results](docs/mcp-sudo-milestone.md#acceptance-tests) |
| `mcp-linux-software-002` | Signed output choice | Changed decisions fail. Unshared streams are empty. Shared output obeys the cap and reports truncation. | ✅ Pass | [Runbook](docs/test-cases/mcp-linux-software-002.md) · [Results](docs/mcp-sudo-milestone.md#acceptance-tests) |
| `mcp-linux-software-003` | Proof substitution | Substituted proofs create no execution marker. | ✅ Pass | [Runbook](docs/test-cases/mcp-linux-software-003.md) · [Results](docs/mcp-sudo-milestone.md#acceptance-tests) |
| `mcp-linux-software-004` | Concurrent approval | Exactly one succeeds and the launch count increases by one. | ✅ Pass | [Runbook](docs/test-cases/mcp-linux-software-004.md) · [Results](docs/mcp-sudo-milestone.md#acceptance-tests) |
| `mcp-linux-software-005` | Cancellation and expiry | Neither request launches or produces an execution outcome. | ✅ Pass | [Runbook](docs/test-cases/mcp-linux-software-005.md) · [Results](docs/mcp-sudo-milestone.md#acceptance-tests) |
| `mcp-linux-software-006` | Revocation and NOPASSWD | Revoked authority prevents launch. NOPASSWD still requires an independent signed approval. | ✅ Pass | [Runbook](docs/test-cases/mcp-linux-software-006.md) · [Results](docs/mcp-sudo-milestone.md#acceptance-tests) |
| `mcp-linux-software-007` | Disconnect and reconnect | Execution completes once and replay causes no additional launch. | ✅ Pass | [Runbook](docs/test-cases/mcp-linux-software-007.md) · [Results](docs/mcp-sudo-milestone.md#acceptance-tests) |
| `mcp-linux-software-008` | Loss after consumption | State is uncertain, the marker is absent, and the approval cannot be reused. | ✅ Pass | [Runbook](docs/test-cases/mcp-linux-software-008.md) · [Results](docs/mcp-sudo-milestone.md#acceptance-tests) |

### Ubuntu VM lifecycle

| Case ID | Check | Verified behavior | Recorded result | Runbook & results |
|---|---|---|---|---|
| `vm-ubuntu-lifecycle-001` | Install and identify sponsor | Installer binds the invoking sponsor, creates separate role accounts, and starts the protected loopback channel. | ✅ Pass | [Runbook](docs/test-cases/vm-ubuntu-lifecycle-001.md) · [Results](docs/developer-preview-milestone.md#clean-installation-and-signed-reviewer-checkpoint--november-13) |
| `vm-ubuntu-lifecycle-002` | Restart and replay | Completed/consumed state survives, replay fails, and transient output is unavailable. | ✅ Pass | [Runbook](docs/test-cases/vm-ubuntu-lifecycle-002.md) · [Results](docs/developer-preview-milestone.md) |
| `vm-ubuntu-lifecycle-003` | Revoke and remove | Revocation prevents execution. Removal cleans relay state/services/accounts/policy, original files match, and ordinary sudo works. | ✅ Pass | [Runbook](docs/test-cases/vm-ubuntu-lifecycle-003.md) · [Results](docs/developer-preview-milestone.md) |

Have a test case to add? Open a pull request with a proposed runbook, even if it is still unverified. Better yet, include reproducible evidence from your own run, with the client and OS versions, source revision, expected result, and observed result. Use the [case registry](docs/verification-cases.md) for IDs and evidence details. Report suspected vulnerabilities privately through [SECURITY.md](SECURITY.md).

## What still needs checking

- **Human approval in chat.** In the earlier receipt experiment, an agent operating the expanded chat card could record an approval receipt. Nothing executed, but this demonstrated that the card alone could not establish who approved. The remaining check is whether each host's signing adapter reliably requires a human decision and keeps the key outside the agent's reach. See the [chat approval design](docs/chat-approval-design.md) and [receipt experiment](security-lab/approval-host/README.md).
- **Signing with your own team.** The execution reviewer can be built with a custom team and bundle ID. Independent provisioning, renewal, and enrollment checks across teams are still needed.
- **Failure and recovery.** Power loss, VM snapshot rollback, account/UID reuse, and some revocation races remain open. A rollback could make an old approval usable again. See the [full security notes](docs/source-alpha-security.md).
- **Roadmap and larger improvements**
  - Verify Claude Code, Pi, Cursor, and other MCP clients, including their approval UI and signer boundaries.
  - Build a portable inline signing adapter and a Linux desktop reviewer, with protected key storage and human authentication.
  - Extend passkey approval from receipt recording to signed command execution.
  - Explore iOS approval apps and web approval apps with authenticated device pairing and a clear display of the target and command.
  - Support broader command policies and physical Linux targets, then verify setup, revocation, and removal on those deployments.
  - Simplify signing, installation, and upgrades so setup does not depend on the original team's configuration.

## Disclaimer

Use sudo-relay at your own risk. It runs commands with elevated privileges, and an approved command can expose data, damage the system, or establish persistent access. The project is experimental and has not had an independent security audit. Passing cases establish the behavior observed in those environments; other clients, configurations, and failure conditions still need checking.

Keep the approving key and human authentication outside the agent's control. Production mode requires different agent and approver user IDs, and the signer still needs its own protection. Review the [security notes](docs/source-alpha-security.md), [pre-trial review](docs/pre-trial-review.md), and [MIT license](LICENSE) before granting access.

## Limits

### Supported setup

The verified interactive setup uses Codex, a Touch ID Mac, and an Ubuntu VM hosted by Lima. The preview installer requires a VM and accepts only `/usr/bin/id -u`. Automated Linux checks also exercise signed code approval, but a general-purpose inline adapter, Linux reviewer, and passkey execution path are still outstanding.

### What an approval permits

Approval authorizes one exact request. The relay binds the signature to the target, command, and output-sharing choice. A root command can still create lasting access or change files that affect later operations. Existing sudo, Docker, SSH, and other administrative access also remain available.

The wider protocol supports scripts, but freezing script text does not freeze the files, dependencies, or network responses it uses. That broader protocol support does not expand the preview's command allowlist.

### Output, storage, and recovery

| Area | Behavior and consequence |
|---|---|
| Output sharing | Each approval includes your sharing choice. With sharing off, the agent receives status information such as the exit code, but stdout and stderr are empty. The inline reference host remembers your last choice and starts with sharing off. The Mac reviewer starts with sharing on unless you disable it with the `shareCommandOutputByDefault` preference. Uncheck the box to keep a single result private. |
| Output retention | Shared output is held in memory, capped at 1 MiB per stream for up to 32 completions. The next completion clears that batch. Restarting also clears it. System administrator logging, including sudo I/O logs where enabled, can retain output separately. |
| Request ledger | Commands and scripts are stored in the private on-disk ledger. Keep secrets out of arguments, scripts, and explanations. At 10,000 records, the broker refuses new requests until an administrator archives and rotates the ledger. |
| Expiry and timeouts | The approval window and execution timeout are separate. Approval defaults to five minutes. The Touch ID preview bounds execution at five seconds. See the [protocol](docs/protocol.md#local-transport) for configuration details. |
| Restarts and disconnects | Restart cancels pending requests and preserves consumed/completed state, while transient results are lost. A disconnect after approval does not undo execution. If confirmation is lost, inspect status and the audit before requesting the command again. |

See the [security model](docs/security.md) and [protocol](docs/protocol.md) for the full behavior and remaining constraints.

## Feedback

If setup, approval, or removal gives you trouble, describe what you were trying to do, where you got stuck, and what showed up in chat or the review window. Include your OS and client version. See [CONTRIBUTING.md](CONTRIBUTING.md) to share feedback, or [SECURITY.md](SECURITY.md) to report a suspected vulnerability privately.

## License

[MIT](LICENSE).
