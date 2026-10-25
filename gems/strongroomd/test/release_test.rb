# frozen_string_literal: true

require_relative "test_helper"
require_relative "../tasks/release"
require "rake"
require "fileutils"
require "tmpdir"

class ReleaseTest < Minitest::Test
  VERSION = Strongroomd::VERSION
  NATIVE = "x86_64-linux-gnu"
  RELEASE = STRONGROOMD_RELEASE
  RAILS = GemRelease.new(gem: "strongroom-rails", version: VERSION, tag_prefix: "strongroom-rails-v", root: Dir.tmpdir)

  def test_verifies_source_and_platform_gems_and_puts_source_first
    with_release do |directory|
      artifacts = RELEASE.verify(directory, VERSION)
      assert_equal ["ruby", NATIVE], artifacts.map(&:platform)
      assert artifacts.all? { it.sha256 == Digest::SHA256.file(it.path).hexdigest }
    end
  end

  def test_rejects_a_platform_gem_whose_binaries_do_not_match_its_manifest
    with_release(binary: "tampered") do |directory|
      error = assert_raises(GemRelease::Error) { RELEASE.verify(directory, VERSION) }
      assert_includes error.message, NATIVE
    end
  end

  def test_rejects_corrupted_archives
    with_release do |directory|
      File.open(Dir["#{directory}/*.gem"].first, "ab") { it.write("tampered") }
      assert_raises(GemRelease::Error) { RELEASE.verify(directory, VERSION) }
    end
  end

  def test_rejects_missing_or_unlisted_gems
    with_release do |directory|
      File.rename(Dir["#{directory}/*.gem"].first, "#{directory}/unexpected.gem")
      assert_raises(GemRelease::Error) { RELEASE.verify(directory, VERSION) }
    end
  end

  def test_rejects_a_different_release_even_with_valid_checksums
    with_release do |directory|
      assert_raises(GemRelease::Error) { RELEASE.verify(directory, "9.9.9") }
    end
  end

  def test_rejects_duplicate_checksum_entries
    with_release do |directory|
      path = File.join(directory, "SHA256SUMS")
      File.open(path, "a") { it.write(File.readlines(path).first) }
      assert_raises(GemRelease::Error) { RELEASE.verify(directory, VERSION) }
    end
  end

  def test_resumes_only_when_published_bytes_match
    source = GemRelease::Artifact.new(path: "source.gem", platform: "ruby", sha256: "a" * 64)
    native = GemRelease::Artifact.new(path: "native.gem", platform: NATIVE, sha256: "b" * 64)
    published = [{"number" => VERSION, "platform" => "ruby", "sha" => source.sha256}]
    capture_io { assert_equal [native], RELEASE.pending([source, native], published, VERSION) }
    published.first["sha"] = "c" * 64
    assert_raises(GemRelease::Error) { RELEASE.pending([source, native], published, VERSION) }
  end

  def test_defines_the_hailer_release_tasks
    original = Rake.application
    Rake.application = Rake::Application.new
    RELEASE.define_tasks
    assert_equal %w[gems:fetch gems:push gems:push_all], Rake::Task.tasks.map(&:name).sort
    assert Rake::Task.tasks.all? { it.arg_names == [:tag] }
  ensure
    Rake.application = original
  end

  def test_release_tags_cannot_escape_the_release_or_package_paths
    assert_equal VERSION, RELEASE.version
    assert_equal VERSION, RELEASE.version("v#{VERSION}")
    assert_raises(GemRelease::Error) { RELEASE.version("../0.1.0") }
  end

  def test_the_repository_rakefile_releases_strongroomd_first
    original = Rake.application
    Rake.application = Rake::Application.new
    load File.expand_path("../../../Rakefile", __dir__)
    assert_equal %w[gems:fetch gems:push gems:push_all], Rake::Task.tasks.map(&:name).sort
    assert_equal %w[strongroomd strongroom-rails], GEM_RELEASES.map(&:gem)
  ensure
    Rake.application = original
  end

  def test_component_tags_carry_their_own_prefix
    assert_equal "v1.2.3", RELEASE.tag("1.2.3")
    assert_equal "strongroom-rails-v1.2.3", RAILS.tag("1.2.3")
    assert_equal "1.2.3", RAILS.version("strongroom-rails-v1.2.3")
    assert_raises(GemRelease::Error) { RAILS.version("v1.2.3") }
  end

  # A release PR that bumps only the root carries one untitled entry, which
  # release-please treats as a standalone PR: it tags only when the PR branch's
  # component (none, for the combined release-please--branches--master) equals
  # the root's, and a package-name makes that the package name. 0.1.1 was left
  # untagged that way ("PR component: undefined does not match ... strongroom").
  def test_a_root_only_release_pr_is_tagged
    config = JSON.parse(File.read(File.expand_path("../../../release-please-config.json", __dir__)))
    root, rails = config.fetch("packages").values_at(".", "gems/strongroom-rails")
    assert_equal false, root.fetch("include-component-in-tag"), "root tags stay v<version>"
    assert_empty root.slice("package-name", "component"), "the root must have no component"
    assert_equal "strongroom-rails", rails.fetch("component"), "gem tags stay strongroom-rails-v<version>"
    # release-please's ruby strategy hard-codes a "/" separator (strongroom-rails/v0.2.0), so the
    # gem releases as `simple`: version.txt plus the version.rb marker, and a "-" separator.
    assert_equal "simple", rails.fetch("release-type")
    assert_equal "-", rails.fetch("tag-separator")
    assert_includes rails.fetch("extra-files"), {"type" => "generic", "path" => "lib/strongroom/rails/version.rb"}
    rails_root = File.expand_path("../../strongroom-rails", __dir__)
    version = File.read(File.join(rails_root, "lib/strongroom/rails/version.rb"))[/VERSION = "([^"]+)"/, 1]
    assert_equal version, File.read(File.join(rails_root, "version.txt")).strip, "version.txt and version.rb agree"
    refute config.fetch("separate-pull-requests", false), "both trains share one release PR"
  end

  def test_a_source_only_release_refuses_platform_gems
    with_release(name: "strongroom-rails", platforms: [nil]) do |directory|
      assert_equal ["ruby"], RAILS.verify(directory, VERSION).map(&:platform)
    end
    with_release(name: "strongroom-rails") do |directory|
      error = assert_raises(GemRelease::Error) { RAILS.verify(directory, VERSION) }
      assert_includes error.message, "no platform gems"
    end
  end

  def test_checksums_must_name_this_gem
    with_release do |directory|
      assert_raises(GemRelease::Error) { RAILS.verify(directory, VERSION) }
    end
  end

  private

  def with_release(binary: nil, name: "strongroomd", platforms: [nil, NATIVE])
    Dir.mktmpdir("strongroom-release-test") do |directory|
      platforms.each { build_gem(directory, name, it, binary) }
      checksums = Dir["#{directory}/*.gem"].map { "#{Digest::SHA256.file(it).hexdigest}  #{File.basename(it)}\n" }
      File.write(File.join(directory, "SHA256SUMS"), checksums.join)
      yield directory
    end
  end

  def build_gem(directory, name, platform, tampered)
    Dir.mktmpdir("strongroom-release-stage") do |stage|
      files = platform ? vendor(stage, platform, tampered) : []
      spec = Gem::Specification.new do |gem|
        gem.name = name
        gem.version = VERSION
        gem.platform = platform if platform
        gem.summary = "Release verification fixture"
        gem.authors = ["Test"]
        gem.files = files
      end
      Dir.chdir(stage) { capture_io { Gem::Package.build(spec, true, false, File.join(directory, spec.file_name)) } }
    end
  end

  def vendor(stage, platform, tampered)
    digests = Strongroomd::Binary::NAMES.to_h do |name|
      path = File.join(stage, "vendor", platform, "bin", name)
      FileUtils.mkdir_p(File.dirname(path))
      File.write(path, "#{name} binary")
      FileUtils.chmod(0o755, path)
      [name, Digest::SHA256.file(path).hexdigest]
    end
    File.write(File.join(stage, "vendor", platform, "bin", "strongroomd"), tampered, mode: "a") if tampered
    File.write(File.join(stage, "vendor", platform, "manifest.json"),
      JSON.generate(version: VERSION, platform: platform, sha256: digests))
    Strongroomd::Binary::NAMES.map { "vendor/#{platform}/bin/#{it}" } + ["vendor/#{platform}/manifest.json"]
  end
end
