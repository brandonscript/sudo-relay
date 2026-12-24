# Sudo Relay CLI

Use this package to inspect routes, generate Mac transport keys, and prepare installation or pairing commands. You still need a signed reviewer and a configured destination to approve commands.

On Linux with Python 3.8+ at `/usr/bin/python3`, verify the archive against a trusted release digest, extract it, review `install.sh`, and run these commands from the extracted directory as your usual user.

```sh
sh install.sh
"$HOME/.local/bin/sudo-relay" doctor
```

A fresh machine reports no routes until setup. Add `$HOME/.local/bin` to your PATH for shorter commands. Use `sh install.sh --upgrade` from a verified replacement release or `sh install.sh --uninstall` to remove just this CLI. Neither touches authorization or services.

On DSM, use `sh install.sh --private` to install under `$HOME/.sudo-relay-cli/bin` instead. Keep `--private` before any upgrade or removal flag.

For setup, see `docs/installation.md` in the matching source checkout. Administrator steps print commands for review. Run them yourself only after checking the destination, files, and keys.
