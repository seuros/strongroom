# frozen_string_literal: true

require_relative "../lib/strongroomd"
require_relative "../../../tools/gem_release"

# A platform gem must carry both executables, matching its own manifest.
STRONGROOMD_RELEASE = GemRelease.new(gem: "strongroomd", version: Strongroomd::VERSION, tag_prefix: "v",
  root: File.expand_path("..", __dir__)) do |directory, platform|
  Strongroomd::Binary::NAMES.each { Strongroomd::Binary.bundled(it, root: directory, platform: platform) }
rescue Strongroomd::BinaryError => error
  raise GemRelease::Error, "#{platform}: #{error.message}"
end
