"""Build a reproducible CLI archive and its matching tap formula without publishing."""

import argparse
import gzip
import hashlib
import io
from pathlib import Path
import re
import tarfile

ROOT = Path(__file__).resolve().parents[1]


def build(out):
    cli = (ROOT / "packaging/sudo-relay").read_bytes()
    version = re.search(rb'^VERSION = "([0-9]+\.[0-9]+\.[0-9]+(?:-alpha\.[0-9]+)?)"$', cli, re.M)[1].decode()
    script = (ROOT / "install.sh").read_bytes()
    if script.count(b'digest = "SOURCE_TREE"') != 1 or script.count(b"embedded = None") != 1:
        raise ValueError("Installer template mismatch")
    script = script.replace(
        b'digest = "SOURCE_TREE"', b'digest = "' + hashlib.sha256(cli).hexdigest().encode() + b'"'
    )
    name = "sudo-relay-cli-" + version
    out.mkdir(mode=0o700)
    standalone = out / "install.sh"
    standalone.write_bytes(script.replace(b"embedded = None", b"embedded = " + repr(cli).encode()))
    standalone.chmod(0o755)
    (out / "install.sh.sha256").write_text(
        hashlib.sha256(standalone.read_bytes()).hexdigest() + "  install.sh\n"
    )
    archive = out / (name + ".tar.gz")
    files = {
        "packaging/sudo-relay": cli,
        "install.sh": script,
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
        "README.md": (ROOT / "packaging/README.md").read_bytes().replace(b"../docs/", b"docs/"),
        "docs/cli-coverage.md": (ROOT / "docs/cli-coverage.md").read_bytes(),
        "docs/installation.md": (ROOT / "docs/installation.md").read_bytes(),
    }
    # Source guide links in the CLI-only archive point at the matching release.
    base_url = f"https://github.com/brandonscript/sudo-relay/blob/v{version}/".encode()
    files["docs/installation.md"] = (
        files["docs/installation.md"]
        .replace(b"](../preview/", b"](" + base_url + b"preview/")
        .replace(b"](test-cases/", b"](" + base_url + b"docs/test-cases/")
    )
    for path in (
        "packaging/origin/Cargo.toml",
        "packaging/origin/Cargo.lock",
        "src/bin/sudo-relay-origin.rs",
        "src/origin_wire.rs",
    ):
        files[path] = (ROOT / path).read_bytes()
    with archive.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for path, data in sorted(files.items()):
                info = tarfile.TarInfo(name + "/" + path)
                info.mode = 0o755 if path in ("packaging/sudo-relay", "install.sh") else 0o644
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (out / (archive.name + ".sha256")).write_text(f"{digest}  {archive.name}\n")
    formula = out / "Formula"
    formula.mkdir()
    (formula / "sudo-relay.rb").write_text(f'''class SudoRelay < Formula
  desc "Prepare Sudo Relay pairing and check local approval routes"
  homepage "https://github.com/brandonscript/sudo-relay"
  url "https://github.com/brandonscript/sudo-relay/releases/download/v{version}/{archive.name}"
  version "{version}"
  sha256 "{digest}"
  license "MIT"

  depends_on "rust" => :build
  depends_on "python@3.14"

  def install
    inreplace "packaging/sudo-relay", "#!/usr/bin/python3 -I", "#!#{{Formula["python@3.14"].opt_bin}}/python3.14 -I"
    system "cargo", "build", "--locked", "--release", "--manifest-path", "packaging/origin/Cargo.toml", "--target-dir", "target"
    bin.install "packaging/sudo-relay", "target/release/sudo-relay-origin"
  end

  test do
    assert_equal version.to_s, shell_output("#{{bin}}/sudo-relay --version").strip
    assert_match(/^[0-9a-f]{{64}}$/, shell_output("#{{bin}}/sudo-relay-origin generate test.key").strip)
    assert_match "--source", shell_output("#{{bin}}/sudo-relay setup --help")
  end
end
''')
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_directory", type=Path)
    print(build(parser.parse_args().new_directory))
