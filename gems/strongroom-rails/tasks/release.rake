# frozen_string_literal: true

require_relative "release"

STRONGROOM_RAILS_RELEASE.define_tasks

namespace :gem do
  desc "Build pkg/strongroom-rails-<version>.gem"
  task :build do
    root = STRONGROOM_RAILS_RELEASE.root
    puts GemRelease.build("strongroom-rails.gemspec",
      File.join(root, "pkg", "strongroom-rails-#{Strongroom::Rails::VERSION}.gem"), directory: root)
  end
end
