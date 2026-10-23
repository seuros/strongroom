# frozen_string_literal: true

require_relative "../lib/strongroom/rails/version"
require_relative "../../../tools/gem_release"

STRONGROOM_RAILS_RELEASE = GemRelease.new(gem: "strongroom-rails", version: Strongroom::Rails::VERSION,
  tag_prefix: "strongroom-rails-v", root: File.expand_path("..", __dir__))
