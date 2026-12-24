#!/bin/sh
# Test the release through Homebrew with a local file URL and an isolated tap.
set -eu
release=$(cd "${1:?provide a release directory}" && pwd)
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1
export HOMEBREW_NO_ANALYTICS=1 HOMEBREW_NO_AUTOREMOVE=1
prefix=$(brew --prefix)
if [ -e "$prefix/bin/sudo-relay-origin" ] || [ -L "$prefix/bin/sudo-relay-origin" ] || [ -e "$prefix/bin/sudo-relay" ] || [ -L "$prefix/bin/sudo-relay" ] || [ -e "$(brew --cellar)/sudo-relay" ]; then
    echo "An existing installation must be left alone" >&2
    exit 1
fi
work=$(mktemp -d)
export XDG_CONFIG_HOME="$work/config"
tap="relaytest/local$$"
formula="$tap/sudo-relay"
tapped=no
installing=no
cleanup() {
    if [ "$installing" = yes ] && [ -d "$(brew --cellar)/sudo-relay" ]; then
        brew uninstall --formula "$formula" || return 1
    fi
    if [ "$tapped" = yes ]; then brew untap "$tap" || return 1; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/Formula"
python3 - "$release" "$work" <<'PY'
import sys
from pathlib import Path
root, temp = map(Path, sys.argv[1:])
archive, = root.glob("sudo-relay-cli-*.tar.gz")
formula = (root / "Formula/sudo-relay.rb").read_text()
url, = [line.split('"')[1] for line in formula.splitlines() if line.startswith("  url ")]
if not url.endswith("/"+archive.name):
    raise ValueError("Formula does not reference this release")
(temp / "Formula/sudo-relay.rb").write_text(formula.replace(url, archive.as_uri()))
PY
git -C "$work" init -q
git -C "$work" add Formula
git -C "$work" -c user.name="CLI checks" -c user.email="cli@example.invalid" -c commit.gpgsign=false commit -qm "Local formula"
brew tap "$tap" "file://$work"
tapped=yes
if brew help trust >/dev/null 2>&1; then brew trust --formula "$formula"; fi
installing=yes
brew install --formula "$formula"
"$prefix/bin/sudo-relay" --version
"$prefix/bin/sudo-relay" origin generate --key "$work/ci.key" --json > "$work/generated"
"$prefix/bin/sudo-relay" origin public --key "$work/ci.key" --json > "$work/read"
cmp "$work/generated" "$work/read"
"$prefix/bin/sudo-relay" setup --help | grep -q -- "--source"
brew uninstall --formula "$formula"
installing=no
test ! -e "$prefix/bin/sudo-relay"
test ! -e "$prefix/bin/sudo-relay-origin"
