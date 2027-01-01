# frozen_string_literal: true

require_relative "lib/strongroomd/version"

repository = "https://github.com/seuros/strongroom"

Gem::Specification.new do |spec|
  spec.name = "strongroomd"
  spec.version = Strongroomd::VERSION
  spec.authors = ["Abdelkader Boudih"]
  spec.email = ["terminale@gmail.com"]
  spec.summary = "The strongroomd authentication daemon and strongroom-admin CLI, prebuilt"
  spec.description = "Prebuilt binaries of strongroomd, a security coprocessor for your apps (one authentication " \
    "server for all of them, backed by PostgreSQL), and its strongroom-admin CLI. Each platform gem bundles both " \
    "executables with a SHA-256 manifest the launchers check before running them; the platformless gem runs " \
    "only an explicitly configured binary of the same version. Pair it with strongroom-rails."
  spec.homepage = repository
  spec.license = "BSD-3-Clause"
  spec.required_ruby_version = ">= 4.0"
  spec.files = Dir.chdir(__dir__) { Dir["lib/**/*.rb", "exe/*", "README.md", "LICENSE"] }
  spec.bindir = "exe"
  spec.executables = ["strongroomd", "strongroom-admin"]
  if (platform = ENV["STRONGROOMD_GEM_PLATFORM"])
    spec.platform = Gem::Platform.new(platform)
    spec.files += ["vendor/#{platform}/bin/strongroomd", "vendor/#{platform}/bin/strongroom-admin",
      "vendor/#{platform}/manifest.json"]
  end
  spec.require_paths = ["lib"]
  spec.metadata = {
    "homepage_uri" => repository,
    "source_code_uri" => "#{repository}/tree/master/gems/strongroomd",
    "changelog_uri" => "#{repository}/blob/master/CHANGELOG.md",
    "bug_tracker_uri" => "#{repository}/issues",
    "rubygems_mfa_required" => "true"
  }
  spec.add_development_dependency "minitest", "~> 6.1"
  spec.add_development_dependency "padded_cell", "~> 0.6.1"
  spec.add_development_dependency "rake", "~> 13.4"
end
