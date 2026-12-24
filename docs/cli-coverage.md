# Manage Sudo Relay from the terminal

These commands are in the alpha.3 candidate. The public checkout supports a Mac reviewer and an Ubuntu VM. Remote Mac destinations, DSM, persistent Mac services, and destination renewal require separate development builds. The published alpha.2 CLI and older service bundles lack the new access controls. Use a matching broker, MCP server, reviewer, and CLI. The examples assume you run the development CLI as your ordinary account.

A **destination** runs the command. An **origin** runs the chat client. An **approver** reviews the request and signs it. One Mac can fill all three roles. To let a chat on a Linux server ask your laptop for approval, give the server its own origin key and allow that origin under the laptop’s approval key.

## Upgrade the CLI

Run `sudo-relay upgrade` to see which installer owns the CLI. Alpha.2 users need to follow the [installation guide](installation.md) once to reach alpha.3. A CLI upgrade never migrates a running broker, signs a reviewer, or enables an access policy.

* For Homebrew, `sudo-relay upgrade --apply` asks before invoking Homebrew. Check the tap version first.
* From alpha.3 onward, preview a newer alpha archive with `sudo-relay upgrade --archive FILE --sha256 DIGEST`. Obtain the digest independently. The CLI checks the archive, version, and file list. Add `--apply` to run the verified installer after confirmation in Terminal. An existing origin helper is rebuilt with Cargo.
* Run `sudo-relay --version` and `sudo-relay doctor` afterward. Refresh the client connection after updating a helper. Keep the previous verified archive and a copy of the client config. Automatic downgrade is disabled.

## Inspect an existing route

1. Run `sudo-relay doctor` to check local files, service state, authorization deadlines, and any available Mac provisioning profiles. A profile warning starts seven days before expiry.
2. On a destination Mac, run `sudo-relay pairing-code`. On the approving Mac, run `sudo-relay pairing-code --target UUID` using the UUID from `sudo-relay status`. Compare both codes yourself. This comparison covers the original pairing. For additional or rotated keys, check the current access plan instead.
3. For an inventory, run `sudo-relay config --export > routes.json`. You can give each route a friendly `name` or keep its hostname. Run `sudo-relay config --check routes.json --installed` to compare the inventory with local enrollment files. The inventory’s `request_from` list is descriptive. Edit access grants on the destination to enforce it.

Anyone with the public pairing data can calculate its short code. Compare the full fingerprint over an independent channel before trusting a new device. Never give an agent a confirmation code, password, or private key.

## Prepare a remote Mac (development builds only)

Use [the installation guide](installation.md) for Linux and DSM. The remote Mac path currently requires an approving Mac with a local biometric enrollment, an existing signed target, a reviewed build archive, and SSH access to the destination through your SSH agent. The destination account must be logged in at the Mac console. Mac trials allow only `/usr/bin/id -u`.

From the reviewed checkout on the approving Mac, run `sudo-relay setup --source . --remote-mac mac.json`. This prints a command for review. Running that command separately signs the reviewer and prepares two uniquely named folders in Downloads. It does not install either one.

| Field in mac.json | Value |
| --- | --- |
| `archive`, `sha` | Absolute path to the reviewed build ZIP and its SHA-256 digest |
| `targets`, `identity` | Array of installed comparison target UUIDs and the 40-character signing certificate fingerprint |
| `host`, `account`, `uid` | Destination hostname without .local, console account, and numeric UID |
| `number` | Unused destination service UID and GID from 401 to 499 |
| `hostkey`, `public` | Destination Ed25519 SSH host public key and the SSH agent’s public identity, each on one line including its key type |
| `key_id` | `human` for the initial reviewer, or a distinct ID such as `device-laptop` |
| `existing` | Optional destination UUID. Include it for an additional reviewer to produce only the approving Mac kit. |

Keep each kit on its intended machine. Review the account, key, and UUID before running its install script. A new remote Mac starts with an empty access policy at revision 1. If either step fails, leave it locked. Each kit has a separate removal script. One machine cannot undo the other machine’s installation.

## Decide who can request and approve commands

1. On the chat host, use the candidate Homebrew formula or run `sh install.sh --with-origin` from the verified release archive. Choose a private directory and generate a new origin key once.

   ```sh
   key="$HOME/.sudo-relay-origin"
   sudo-relay origin generate --key "$key"
   ```

   Use `origin public` with the same options to recover the public value. Keep the private file on the chat host. The signature proves possession of that file. A process with access to it can submit requests for that origin. Every execution still needs a separate approval.

2. On the destination, export the current grants with `sudo-relay access --status --json > current.json`. This requires administrator authentication. Use revision 1 if the policy is null. Otherwise use the next revision.
3. On the approving Mac, replace UUID and PUBLIC_HEX below with the destination UUID and the chat host’s public value. For the first policy on the public Ubuntu VM, replace 2 with 1. This example activates a new remote Mac. For a destination with existing grants, use the amendment steps below to preserve them.

   ```sh
   sudo-relay access --draft UUID --revision 2 --origin Laptop \
     --public-key PUBLIC_HEX --days 30 --json > next.json
   sudo-relay access --verify next.json
   ```

   The default scope allows only the UID check. Linux and DSM reviewers already enrolled for individually reviewed commands can use `--scope approved-argv-v1`. A grant cannot expand the destination’s command policy.
4. Transfer the same plan to the destination and run `sudo-relay access --plan next.json`. Compare the UUID, full plan digest, keys, origins, scopes, and deadlines. If everything matches, run `sudo-relay access --plan next.json --apply` yourself in Terminal. Enter the comparison code from the other machine. Verify the resulting revision with `access --status`.

**Applying a plan replaces every grant on that destination.** It cancels pending requests and switches off legacy approval lookup. Updates stop if a command is queued, running, or has an uncertain outcome. An empty grant list locks the destination. Keep an independent administrator login available. Avoid downgrading to an older broker that still reads legacy keys.

### Change an existing grant

Start with a fresh status export. Pick one change and save the resulting plan to a new file. For example, `sudo-relay access --amend current.json --extend human 30 --json > next.json` extends that key’s deadline to 30 days from now.

| Option after `access --amend current.json` | Effect on the draft |
| --- | --- |
| `--add laptop.json` | Merge another approver’s draft for the same destination and next revision |
| `--allow-origin human Server PUBLIC_HEX` | Accept requests from Server for this approver |
| `--drop-origin Server` | Remove Server from all grants, including grants left with no origin |
| `--rotate human PUBLIC_KEY` | Replace a signing public key while retaining scope, origins, and expiry |
| `--revoke device-laptop` | Remove one approver |

Review the entire replacement before applying. Verify each retained reviewer with `access --verify next.json`. A removed reviewer should fail that check. For recovery, review a new revision based on the last known good plan and exclude any keys that should stay revoked.

## Connect a chat client

Use the same origin name and paths you used for setup. On a Linux chat host, include `--route ALIAS` for the existing forwarded socket. Choose `--platform linux` for Linux and DSM destinations.

```sh
sudo-relay client probe --target UUID --platform mac \
  --origin Laptop --key "$key"
```

The probe checks the connection, advertised tools, destination UUID, deadline, and origin. On an approving Mac it also compares the enrolled approval key. A Linux chat host reports the destination’s key information without independently checking a Mac enrollment. Legacy routes without an access policy omit the origin and key options.

* Replace `probe` with `add --name office` to preview a Codex entry. Use `--format json --file PATH` for clients that use an `mcpServers` object. Codex TOML editing requires Python 3.11 or newer.
* Add `--apply` to write the entry after a successful probe. The CLI saves a private backup. Refresh the server in the client or restart the client if it lacks a refresh action.
* Use `remove --name office` with the same options to preview removal, even when the endpoint is offline. Only matching entries can be removed.
* Only `probe --request-id-check` asks to submit a real UID check. Review it yourself. Sharing output lets the CLI verify UID 0. If the connection drops, check the original request ID before doing anything else. Never resend an uncertain request.

## Renew access or recover after a restart (development builds only)

On the destination, preview `sudo-relay renew --days 30`. Add `--apply` to confirm a later deadline within 30 days. The broker restarts and in-memory output is lost. Linux and DSM require an existing finite deadline. Older Mac trials need the updated protected helper. Renewing a destination leaves individual grants and Apple signing profiles unchanged.

On a Mac, inspect `sudo-relay boot status`. Preview `boot enable` or `boot disable` before adding `--apply`. Registration covers only the two relay jobs. Disable registration before removing a trial. Check loaded jobs and probe the route after a reboot.

## Verification boundaries

The local suite exercises policy replacement, replay prevention, stale revisions, key changes, installation payload checks, config backups, simulated service recovery, and a real development broker over MCP stdio. The signed submission stopped at pending. The read-only probe created zero requests. The separate development kit tests use a stand-in signer.

Live signing, installation, cross-device routing under the new policy, Touch ID, service restart, reboot, and removal still need a separate verification pass. The candidate Homebrew formula builds the origin helper. The Linux archive includes its source and lockfile. The standalone script only installs the Python CLI.
