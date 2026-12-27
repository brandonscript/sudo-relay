# Run with brew ruby. Exercise the formula install method and CLI in a temporary prefix.
require "formula"
require "extend/ENV"
ENV.activate_extensions!(env: "std") unless ENV.respond_to?(:make_jobs)
ENV["PATH"] = "#{HOMEBREW_PREFIX}/bin:#{ENV.fetch("PATH")}"
require "tmpdir"
require "digest"
path = Pathname.new(ARGV.fetch(0)).realpath
formula = Formulary.from_contents("sudo-relay", path, path.read)
archive = path.parent.parent / File.basename(formula.stable.url)
raise "archive checksum mismatch" unless Digest::SHA256.file(archive).hexdigest == formula.stable.checksum.to_s
Dir.mktmpdir do |tmp|
  prefix = Pathname.new(tmp)
  formula.define_singleton_method(:logs) { prefix / "logs" }
  formula.define_singleton_method(:bin) { prefix / "bin" }
  system("/usr/bin/tar", "-xzf", archive.to_s, "-C", tmp, "--strip-components=1", exception: true)
  Dir.chdir(tmp) do
    formula.install
    exe = (formula.bin / "sudo-relay").to_s
    raise "version mismatch" unless IO.popen([exe, "--version"], &:read).strip == formula.version.to_s
    helper = (formula.bin / "sudo-relay-origin").to_s
    raise "missing helper" unless File.executable?(helper)
    key = (prefix / "check.key").to_s
    generated = IO.popen([exe, "origin", "generate", "--key", key, "--json"], &:read)
    recovered = IO.popen([exe, "origin", "public", "--key", key, "--json"], &:read)
    raise "origin key mismatch" unless generated.match?(/[0-9a-f]{64}/) && generated == recovered
    raise "missing setup" unless IO.popen([exe, "setup", "--help"], &:read).include?("--source")
  end
end
puts "Passed #{formula.name} #{formula.version}"
