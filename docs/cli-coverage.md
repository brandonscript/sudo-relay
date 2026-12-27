# Manage Sudo Relay from the terminal

Use a matching broker, MCP server, reviewer, and CLI from the same checkout. The alpha.2 release predates these commands. Run the CLI as your ordinary account. The Mac destination requires an existing signing setup and is limited to `/usr/bin/id -u`. See the [Mac broker review](../preview/mac-console-review.md) before pairing.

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

## Pair two Macs (development build)

Run the same development CLI on both Macs. If you used the private installer, substitute `~/.sudo-relay-cli/bin/sudo-relay` for `sudo-relay`. The public Homebrew prerelease lacks this workflow. Use the same console account you intend to authorize, and leave both Macs logged in. The approving Mac needs the development checkout, build tools, a local enrolled reviewer, and two installed reviewers signed by the same team. The destination needs Remote Login, a trusted SSH host key, and an unused service identity. Configure a single SSH IdentityFile whose public key is available in your agent. Both Macs must resolve the destination’s .local name.

1. From the reviewed checkout on the approving Mac, run `sudo-relay setup --remote-mac Office` to preview and add `--apply` to build, sign, and transfer the destination setup. The CLI checks the SSH route twice and stores the two roles separately. Leave the signing terminal open to compare the two setup digests.
2. On each Mac, run `sudo-relay setup --install-mac Office --apply`. Match the full digest for that role against the signing terminal. The destination creates two temporary jobs and an isolated account. The approving Mac installs its protected reviewer. The broker starts locked. If both roles are already installed and the broker reports an empty revision 1, start at step 3.
3. On the destination Mac, run `sudo-relay --enroll` in Terminal or an interactive SSH session (`ssh -t Office`). Verify the SSH host key first. Two terminals on the same computer cannot protect you against a compromise of that computer. For independent verification, compare the hashes directly on the two Macs. To filter offers by SSH source address, use `sudo-relay --enroll Laptop Laptop.local 192.0.2.8`. Any one match is enough. Short names use .local. The SSH helper reports the address, so this filter is for convenience only. Always compare the full hash. Leave Terminal open. It waits up to ten minutes for one offer over the existing SSH route. No extra network port opens.
4. On the approving Mac, run `sudo-relay --pair Office`. Check the name and IP address before sending. A hostname, UUID, or IP must identify one saved Mac. Compare the full pairing SHA-256 shown in both terminals, the command, and the expiry. If they match, type the code from the approving Mac into the waiting terminal on the destination and authenticate there. Press Return without a code to decline. Both terminals report success after the destination confirms revision 2. If confirmation is lost, check `sudo-relay access --status` on the destination before doing anything else.
5. On the approving Mac, run `sudo-relay client probe --mac Office`, then `sudo-relay client add --mac Office --apply` to register the route with Codex. The probe sends no execution request. Reload the client and verify a single request manually.

For removal, disable boot registration first. Use `sudo-relay setup --remove-mac Office` on each machine and review the effects before adding `--apply`. Removing the destination deletes its local trial data. The CLI keeps setup state in its private directory. Older manually installed roles lack this state and cannot use this removal path. The Apple signing profile can expire before the grant.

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

## Limit commands on a destination

[Write a YAML or JSON policy, review changes, and audit applied revisions](command-policy.md). Existing platform and pairing restrictions still apply.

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
