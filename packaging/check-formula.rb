# Run with brew ruby. Exercise the formula install method and CLI in a temporary prefix.
require "formula"
require "tmpdir"
require "digest"
path = Pathname.new(ARGV.fetch(0)).realpath
formula = Formulary.from_contents("sudo-relay", path, path.read)
archive = path.parent.parent / File.basename(formula.stable.url)
raise "archive checksum mismatch" unless Digest::SHA256.file(archive).hexdigest == formula.stable.checksum.to_s
Dir.mktmpdir do |tmp|
  prefix = Pathname.new(tmp)
  formula.define_singleton_method(:bin) { prefix / "bin" }
  system("/usr/bin/tar", "-xzf", archive.to_s, "-C", tmp, "--strip-components=1", exception: true)
  Dir.chdir(tmp) do
    formula.install
    exe = (formula.bin / "sudo-relay").to_s
    raise "version mismatch" unless IO.popen([exe, "--version"], &:read).strip == formula.version.to_s
    raise "missing setup" unless IO.popen([exe, "setup", "--help"], &:read).include?("--source")
  end
end
puts "Passed #{formula.name} #{formula.version}"
