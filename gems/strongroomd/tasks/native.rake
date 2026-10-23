# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "open3"
require "tmpdir"
require "strongroomd"
require_relative "../../../tools/gem_release"

module StrongroomdPackaging
  GEM_ROOT = File.expand_path("..", __dir__)
  WORKSPACE = File.expand_path("../../..", __dir__)
  PKG = File.join(GEM_ROOT, "pkg")
  GEMSPEC = "strongroomd.gemspec"
  TARGETS = {
    "arm64-darwin" => "aarch64-apple-darwin",
    "x86_64-darwin" => "x86_64-apple-darwin",
    "aarch64-linux-gnu" => "aarch64-unknown-linux-gnu",
    "x86_64-linux-gnu" => "x86_64-unknown-linux-gnu",
    "aarch64-linux-musl" => "aarch64-unknown-linux-musl",
    "x86_64-linux-musl" => "x86_64-unknown-linux-musl"
  }.freeze

  module_function

  def version = Strongroomd::VERSION

  def capture(*command, **options)
    output, status = Open3.capture2e(*command, **options)
    raise "#{command.join(" ")} failed:\n#{output}" unless status.success?

    output
  end

  def run(*command)
    system(*command, chdir: WORKSPACE, exception: true)
  end

  # Builds both executables natively; there is no cross-compilation.
  def build(platform)
    host = Strongroomd::Binary.platform
    raise "#{platform} gems are built natively; this host is #{host}" unless platform == host

    target = TARGETS.fetch(platform) { raise "no Rust target for #{platform}" }
    raise "rustc does not target #{target}" unless capture("rustc", "-vV").lines.include?("host: #{target}\n")

    metadata = JSON.parse(capture("cargo", "metadata", "--no-deps", "--format-version=1", chdir: WORKSPACE))
    crate = metadata.fetch("packages").find { it["name"] == "strongroomd" }
    raise "crate strongroomd #{crate&.fetch("version")} is not gem strongroomd #{version}" unless crate&.fetch("version") == version

    # release-please bumps Cargo.toml, not Cargo.lock: realign the workspace's own entries.
    run("cargo", "update", "--workspace")
    run("cargo", "build", "--release", "--locked", "-p", "strongroomd", "--bins")
    release = File.join(metadata.fetch("target_directory"), "release")
    Strongroomd::Binary::NAMES.to_h { [it, File.join(release, it)] }
  end

  def package(platform, binaries)
    binaries.each do |name, path|
      reported = capture(path, "--version").strip
      raise "#{path} reports #{reported.inspect}, not #{name} #{version}" unless reported == "#{name} #{version}"
    end
    spec = Gem::Specification.load(File.join(GEM_ROOT, GEMSPEC))
    raise "unset STRONGROOMD_GEM_PLATFORM before packaging" unless spec.platform.to_s == "ruby"

    output = File.join(PKG, "strongroomd-#{version}-#{platform}.gem")
    Dir.mktmpdir("strongroomd-package") do |stage|
      (spec.files + [GEMSPEC]).each do |relative|
        FileUtils.mkdir_p(File.dirname(File.join(stage, relative)))
        FileUtils.cp(File.join(GEM_ROOT, relative), File.join(stage, relative), preserve: true)
      end
      vendor = File.join(stage, "vendor", platform)
      FileUtils.mkdir_p(File.join(vendor, "bin"))
      digests = binaries.to_h do |name, path|
        FileUtils.install(path, File.join(vendor, "bin", name), mode: 0o755)
        [name, Digest::SHA256.file(path).hexdigest]
      end
      File.write(File.join(vendor, "manifest.json"), JSON.pretty_generate(
        version: version, platform: platform, target: TARGETS.fetch(platform), sha256: digests
      ))
      GemRelease.build(GEMSPEC, output, directory: stage, env: {"STRONGROOMD_GEM_PLATFORM" => platform})
    end
    puts output
    output
  end
end

namespace :gem do
  desc "Build the platformless gem: launchers only, for an explicitly configured binary"
  task :ruby do
    output = File.join(StrongroomdPackaging::PKG, "strongroomd-#{StrongroomdPackaging.version}.gem")
    GemRelease.build(StrongroomdPackaging::GEMSPEC, output, directory: StrongroomdPackaging::GEM_ROOT)
    puts output
  end

  desc "Build this host's platform gem with the strongroomd and strongroom-admin binaries"
  task :native, [:platform] do |_task, args|
    platform = args[:platform] || Strongroomd::Binary.platform
    StrongroomdPackaging.package(platform, StrongroomdPackaging.build(platform))
  end
end
