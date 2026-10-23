# frozen_string_literal: true

require_relative "test_helper"
require "fileutils"
require "rbconfig"
require "tmpdir"

class BinaryTest < Minitest::Test
  VERSION = Strongroomd::VERSION

  def test_maps_rubygems_platforms_to_release_platforms
    {"arm64-darwin-23" => "arm64-darwin", "x86_64-darwin-22" => "x86_64-darwin",
     "x86_64-linux" => "x86_64-linux-gnu", "aarch64-linux-gnu" => "aarch64-linux-gnu",
     "arm64-linux" => "aarch64-linux-gnu", "x86_64-linux-musl" => "x86_64-linux-musl"}.each do |local, expected|
      assert_equal expected, Strongroomd::Binary.platform(Gem::Platform.new(local))
    end
    assert_raises(Strongroomd::BinaryError) { Strongroomd::Binary.platform(Gem::Platform.new("x86_64-freebsd-15")) }
  end

  def test_override_must_report_exactly_this_version
    Dir.mktmpdir("strongroom-binary") do |directory|
      binary = script(directory, "strongroomd", "strongroomd #{VERSION}")
      assert_equal binary, Strongroomd::Binary.path("strongroomd", env: {"STRONGROOM_BINARY" => binary})
      admin = script(directory, "strongroom-admin", "strongroom-admin #{VERSION}")
      assert_equal admin, Strongroomd::Binary.path("strongroom-admin", env: {"STRONGROOM_ADMIN_BINARY" => admin})

      ["strongroomd 0.0.0", "strongroom-admin #{VERSION}", ""].each do |reported|
        script(directory, "strongroomd", reported)
        assert_raises(Strongroomd::BinaryError) { Strongroomd::Binary.path("strongroomd", env: {"STRONGROOM_BINARY" => binary}) }
      end
    end
  end

  def test_override_must_be_an_executable_file
    Dir.mktmpdir("strongroom-binary") do |directory|
      assert_raises(Strongroomd::BinaryError) { Strongroomd::Binary.path("strongroomd", env: {"STRONGROOM_BINARY" => directory}) }
      binary = script(directory, "strongroomd", "strongroomd #{VERSION}")
      FileUtils.chmod(0o644, binary)
      assert_raises(Strongroomd::BinaryError) { Strongroomd::Binary.path("strongroomd", env: {"STRONGROOM_BINARY" => binary}) }
    end
  end

  def test_missing_binary_never_falls_back_to_path
    Dir.mktmpdir("strongroom-binary") do |directory|
      script(directory, "strongroomd", "strongroomd #{VERSION}")
      error = assert_raises(Strongroomd::BinaryError) do
        Strongroomd::Binary.path("strongroomd", env: {"PATH" => directory}, root: directory)
      end
      assert_includes error.message, "STRONGROOM_BINARY"
    end
  end

  def test_bundled_binary_is_checked_against_its_manifest
    Dir.mktmpdir("strongroom-binary") do |root|
      paths = vendor(root)
      Strongroomd::Binary::NAMES.each do |name|
        assert_equal paths.fetch(name), Strongroomd::Binary.path(name, env: {}, root: root)
      end

      File.write(paths.fetch("strongroom-admin"), "tampered", mode: "a")
      assert_raises(Strongroomd::BinaryError) { Strongroomd::Binary.path("strongroom-admin", env: {}, root: root) }
      assert_equal paths.fetch("strongroomd"), Strongroomd::Binary.path("strongroomd", env: {}, root: root)
    end
  end

  def test_manifest_must_name_this_version_and_platform
    [{version: "0.0.0"}, {platform: "x86_64-unknown"}, {sha256: "0" * 64}, {sha256: nil}].each do |change|
      Dir.mktmpdir("strongroom-binary") do |root|
        vendor(root, **change)
        assert_raises(Strongroomd::BinaryError) { Strongroomd::Binary.path("strongroomd", env: {}, root: root) }
      end
    end
  end

  def test_missing_or_corrupt_manifest_is_refused
    Dir.mktmpdir("strongroom-binary") do |root|
      manifest = File.expand_path("../../manifest.json", vendor(root).fetch("strongroomd"))
      File.write(manifest, "{not json")
      assert_raises(Strongroomd::BinaryError) { Strongroomd::Binary.path("strongroomd", env: {}, root: root) }
      File.delete(manifest)
      assert_raises(Strongroomd::BinaryError) { Strongroomd::Binary.path("strongroomd", env: {}, root: root) }
    end
  end

  def test_only_the_two_daemon_executables_are_known
    assert_raises(Strongroomd::BinaryError) { Strongroomd::Binary.path("sh", env: {}) }
  end

  private

  def script(directory, name, reported)
    path = File.join(directory, name)
    File.write(path, "#!#{RbConfig.ruby}\nputs #{reported.inspect}\n")
    FileUtils.chmod(0o755, path)
    path
  end

  def vendor(root, **changes)
    platform = Strongroomd::Binary.platform
    bin = File.join(root, "vendor", platform, "bin")
    FileUtils.mkdir_p(bin)
    paths = Strongroomd::Binary::NAMES.to_h { |name| [name, script(bin, name, "#{name} #{VERSION}")] }
    manifest = {version: VERSION, platform: platform,
                sha256: paths.transform_values { Digest::SHA256.file(it).hexdigest }}
    File.write(File.join(root, "vendor", platform, "manifest.json"), JSON.generate(manifest.merge(changes)))
    paths
  end
end
