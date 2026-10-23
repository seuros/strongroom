# frozen_string_literal: true

require_relative "gems/strongroomd/tasks/release"
require_relative "gems/strongroom-rails/tasks/release"

# strongroomd first: strongroom-rails points at it.
GEM_RELEASES = [STRONGROOMD_RELEASE, STRONGROOM_RAILS_RELEASE].freeze

namespace :gems do
  desc "Fetch and checksum-verify both gems' current GitHub releases into gems/*/pkg/"
  task :fetch do
    GEM_RELEASES.each(&:fetch)
  end

  desc "Push strongroomd, then strongroom-rails, from their verified GitHub releases (resumable)"
  task :push_all do
    fetched = GEM_RELEASES.to_h { [it, it.fetch] }
    fetched.each { |release, artifacts| release.publish(artifacts) }
  end

  desc "Alias for gems:push_all"
  task push: :push_all
end
