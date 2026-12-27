# Publish an alpha

Merge one change at a time into `main`. Each push runs [Checks](../.github/workflows/checks.yml) on its tip. When all checks pass, GitHub tags that commit and publishes the exact archive tested by Homebrew. The [tap](https://github.com/brandonscript/homebrew-tap) checks for updates every 15 minutes. GitHub can delay scheduled jobs. To sync immediately, run the tap’s **Sync Sudo Relay** workflow.

Alpha numbers follow first-parent commits after `73616b7`, starting with `v0.1.0-alpha.3`. A rerun keeps the same number. A failed build or a push containing several commits can leave gaps. Squash before pushing to give each change its own tested release. The packaged CLI, standalone installer, formula, and tag all use the same number. A source checkout carries the development baseline.

## Recover a failed release

1. Open the failed job in GitHub Actions. If the GitHub upload failed, check Releases for an incomplete draft. Compare its target and files before removing a draft. Keep published tags and assets intact.
2. Rerun the failed job. If its artifact has expired, rerun the full workflow. A rerun compares the published files with the tested files and stops on a mismatch.
3. Check the tap’s workflow log and the version in `Formula/sudo-relay.rb`. The tap rejects a mismatched checksum and ignores older releases.
4. Run `brew update`, `brew upgrade brandonscript/tap/sudo-relay`, and `sudo-relay --version`.

GitHub can disable schedules after 60 days of inactivity in a public repository. Re-enable the tap workflow in Actions if it stops running.
