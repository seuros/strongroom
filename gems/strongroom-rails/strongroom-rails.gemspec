# frozen_string_literal: true

require_relative "lib/strongroom/rails/version"

repository = "https://github.com/seuros/strongroom"

Gem::Specification.new do |spec|
  spec.name = "strongroom-rails"
  spec.version = Strongroom::Rails::VERSION
  spec.authors = ["Abdelkader Boudih"]
  spec.email = ["terminale@gmail.com"]
  spec.summary = "Explicit Rails login/session adapter for the Strongroom kernel"
  spec.description = "Rails adapter for strongroomd, a security coprocessor for your apps: one authentication " \
    "server for all of them, backed by PostgreSQL. Rails never stores password hashes or session state. Ships a strict " \
    "HTTP client, encrypted-cookie login, rotation and logout helpers for ActionController::Base and " \
    "ActionController::API, a request-level resolver and an optional Warden strategy. The daemon ships " \
    "separately, as the strongroomd gem or crate; this gem only speaks to it over HTTP."
  spec.homepage = repository
  spec.license = "BSD-3-Clause"
  spec.required_ruby_version = ">= 4.0"
  spec.files = Dir.chdir(__dir__) { Dir["lib/**/*.rb", "README.md", "CHANGELOG.md", "LICENSE"] }
  spec.require_paths = ["lib"]
  spec.metadata = {
    "homepage_uri" => repository,
    "source_code_uri" => "#{repository}/tree/master/gems/strongroom-rails",
    "changelog_uri" => "#{repository}/blob/master/gems/strongroom-rails/CHANGELOG.md",
    "bug_tracker_uri" => "#{repository}/issues",
    "rubygems_mfa_required" => "true"
  }
  spec.add_dependency "actionpack", ">= 8.1.4", "< 9"
  spec.add_dependency "railties", ">= 8.1.4", "< 9"
  spec.add_dependency "base64", ">= 0.3"
  spec.add_dependency "json", ">= 2.18"
  spec.add_dependency "net-http", ">= 0.9"
  spec.add_development_dependency "minitest", "~> 6.1"
  spec.add_development_dependency "padded_cell", "~> 0.6.1"
  spec.add_development_dependency "pg", "~> 1.7", ">= 1.7.1"
  spec.add_development_dependency "rack-test", "~> 2.3"
  spec.add_development_dependency "rake", "~> 13.4"
  spec.add_development_dependency "warden", "~> 1.2", ">= 1.2.9"
end
