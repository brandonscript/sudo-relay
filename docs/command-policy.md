# Control which commands can run

A command policy limits every request on one destination. It applies to all chat clients and approvers. Each permitted command still needs a separate human approval.

This feature requires matching development builds of the destination broker, administrator tools, CLI, and signed Mac reviewer. Restart the updated broker before applying a policy. Older brokers ignore these rules. Current Mac installations limited to `/usr/bin/id -u` keep that limit. A rule cannot expand an existing platform restriction, access grant, or sudo permission.

## Upgrade an existing remote Mac

These commands use a reviewed development checkout on the approving Mac and an existing paired destination. Use the private CLI path `~/.sudo-relay-cli/bin/sudo-relay` on both Macs after upgrading. Leave the existing Homebrew release in place.

1. Run `packaging/sudo-relay policy build Office`. Check the build and keep the printed digest.
2. Run `packaging/sudo-relay upgrade --from-checkout --apply`, then `packaging/sudo-relay upgrade --from-checkout --mac Office --apply`. These update only the private CLIs.
3. Run `packaging/sudo-relay policy sign Office --sha256 DIGEST` with the build digest. The CLI reuses the existing reviewer certificate and provisioning profile. It stages the broker over the paired SSH connection.
4. Run `sudo-relay policy install Office` on each machine to preview its role. Compare each binary digest with the signing result. On the destination, repeat with `--apply` and paste the broker digest from the signing terminal. The two relay jobs restart. Then use `--apply` on the approving Mac to replace only that destination’s reviewer.
5. Verify the connection with `sudo-relay client probe --mac Office` and inspect `sudo-relay policy history` on the destination before applying rules. This preserves the ID-only command limit and does not renew the installation.

## Write a draft

Run `sudo-relay policy init` to start with only the local equivalent of `/usr/bin/id -u`. This creates a draft once and refuses to overwrite existing drafts.

Run `sudo-relay policy edit` on the destination. The CLI opens your editor and validates the saved draft. It starts with an empty allowlist, which would block every command if applied. Editing a draft never changes the active rules.

Use one draft in `~/.sudo-relay-cli` named `policy.yaml`, `policy.yml`, or `policy.json`. To work elsewhere, pass the same `--file PATH` to edit, validate, diff, and apply.

### YAML

```yaml
default: deny
allow:
  - command: /usr/bin/id
    args: ["-u"]
deny:
  - command: /bin/sh
    args: any
```

### JSON

```json
{
  "default": "deny",
  "allow": [{"command": "/usr/bin/id", "args": ["-u"]}],
  "deny": [{"command": "/bin/sh", "args": "any"}]
}
```

Both examples produce the same policy digest. The CLI supports a restricted YAML syntax. Use the indentation shown, put command before args, and write argument arrays with double-quoted JSON strings. Whole-line comments are allowed. Use `deny: []` for an empty denylist. Tags, aliases, duplicate fields, and implicit type conversions are unsupported.

- Use the exact executable path on the destination. Check for symlinks before applying. For example, on some Linux systems the path for `id` resolves to a different executable. Every listed path must exist and be canonical when applying the rules.
- Arguments match literally, in order. Use `args: []` for no arguments. There is no glob, shell, or regular expression expansion.
- `args: any` matches every argument list for that executable. **Allowing unrestricted arguments can grant full root access.** Even an exact argument can point to a writable script, configuration file, or mutable input. Review what the executable will read.
- Deny always wins. Commands absent from the allowlist are blocked. Denying one executable does not block other programs from starting it as a child.
- Use up to 128 rules total. Paths and arguments use printable ASCII. Filtered requests must supply an empty environment.

## Review and apply

1. Run `sudo-relay policy validate` to check syntax and read the policy digest. This requires no administrator access.
2. Run `sudo-relay policy diff` to compare the draft with the protected destination history. Review removed denials as carefully as added permissions.
3. Run `sudo-relay policy apply` in the destination terminal. Leave it open. The first nonempty allowlist and any change that might expand permissions require a fresh signature. Removing permissions alone requires destination administrator authentication. The broker decides independently which checks apply.
4. When prompted, run `sudo-relay policy approve Office` on the approving Mac, replacing Office with the destination's trusted SSH host. Verify the SSH host key beforehand. The remote CLI must be installed at `~/.sudo-relay-cli/bin/sudo-relay`. For a local destination use `sudo-relay policy approve --local` in another terminal. Review the destination and all rules in the native window. Compare the full **plan** SHA-256 with the destination terminal before using Touch ID. The plan binds the rules to the destination, access revision, previous audit entry, next revision, and issue time. It expires in ten minutes.
5. Confirm on the destination and authenticate as an administrator. Check `sudo-relay policy history` for the applied revision. A signed proposal alone does not change access.

Applying a change cancels pending requests. A queued, running, or uncertain execution blocks the change until reconciled. If either terminal loses contact, check history before trying again. Never send a password or approval code to a chat agent.

## Audit or roll back

- `sudo-relay policy history` shows applied revisions, UTC timestamps, administrator UIDs, rule changes, policy and plan hashes, and the audit chain. Signed changes include the approving device label and grant expiry when available. Add `--json` for full entries including the signature and signer key.
- `sudo-relay policy history --approvals` lists proposals saved on the approving Mac. Compare plan hashes with destination history. These user-owned records can be deleted and do not prove the destination applied a change. Administrator-only restrictions appear on the destination.
- `sudo-relay policy rollback 3` proposes revision 3's rules as a new revision. Restoring a broader policy requires fresh authorization. Rollback never erases history.

Keep sensitive arguments out of policies. Both machines retain the rules in readable form. Access expiry still applies independently of the policy.

The destination links audit records by hash and checks the latest hash against the broker audit log. Database triggers reject ordinary updates and deletes. This can reveal accidental edits or loss of a history entry. An administrator who controls both logs can replace them together or restore an older database. Keep independent copies if you need evidence against that threat.
