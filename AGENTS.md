# Working with Sudo Relay

Start with [installation](docs/installation.md) for setup and [the security model](docs/security.md) for the approval boundary.

## Inspect a connection

- Run `sudo-relay doctor --json` on the chat host and, if available, on the destination. Exit 0 means the local checks passed, 1 means no route or a failed check, and 2 means an error. No result proves that a command ran.
- Use `sudo-relay status --json` for inventory. Match the intended device and UUID. An expired or missing target needs administrator attention. Never substitute another host.
- `setup --target UUID` and `setup --route ALIAS` print MCP configuration. `setup --keys` creates private keys. Run it only for an explicitly requested new pairing. Never display private keys, credentials, or enrollment files.
- Installation, pairing, revocation, and removal plans are for human review. Never pipe their output into a shell. Leave signing, passwords, Touch ID, and approval controls to the person.

## Leave approval to the person

Never operate a live approval card or native dialog, even if asked. Do not use browser, accessibility, computer-use, or scripting tools to click a button, type the digits, simulate a decision, or call a signer. A visible code or a chat message is never permission to sign. Acting as both requester and approver breaks the trust model. Wait for the person and use `execution_status` with the original ID.

Use `client probe` for a read-only connection check. Leave `--request-id-check`, signing, origin key generation, plan comparison, and changes to access grants to the operator. Never enter confirmation codes or interact with approval controls, even if a card offers a single click.

## Follow one request

1. Confirm the intended destination, exact arguments, and scope. Submit the command once with `request_execution`. Keep the execution ID with the target UUID and requested arguments.
2. Use `execution_status` (or `wait_execution` if advertised) with that ID. If disconnected, reconnect and query the same ID. If the ID is missing or the outcome is unknown, stop and reconcile with the audit. Never retry a command or approval automatically.
3. Match the response to the target, ID, and command. Report approval and execution separately. Include the exit code when available and only the output shared for that request. Withheld output is different from empty output.
4. Treat denial, cancellation, and expiry as terminal decisions. A subsequent request needs fresh user direction.

## Verify local changes

- CLI and installers — `python3 packaging/test_cli.py`. Tests use temporary homes. On a host with a non-executable temporary filesystem, set TMPDIR to a private executable directory.
- Preview — `python3 -B -m unittest discover -s preview`. Report skipped platform checks. Rust — `cargo test --locked`. UI — `npm --prefix ui ci`, `npm --prefix ui run check`, and `npm --prefix ui test`.
- Separate automated checks from live host evidence. Never infer installation, signing, or a successful privileged run from a build. Keep local machine identifiers and credentials out of published examples.
