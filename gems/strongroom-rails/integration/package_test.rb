# frozen_string_literal: true

require "json"
gem "strongroom-rails", "= #{ENV.fetch("STRONGROOM_TEST_GEM_VERSION")}"
require_relative "../test/test_helper"
require "strongroom/rails"

class InstalledPackageTest < Minitest::Test
  def test_entry_points_load_from_the_installed_archive
    context = JSON.parse(File.read(ENV.fetch("STRONGROOM_TEST_CONTEXT")))
    root = File.realpath(context.fetch("gem_root"))
    assert_equal root, File.realpath(Gem.loaded_specs.fetch("strongroom-rails").full_gem_path)
    assert_empty Gem.loaded_specs.fetch("strongroom-rails").extensions
    features = $LOADED_FEATURES.select { |path|
      path.end_with?("/strongroom/client.rb", "/strongroom/rails/authentication.rb", "/strongroom/delegation/service.rb",
        "/strongroom/delegation/rails.rb")
    }
    assert_equal 4, features.size
    assert features.all? { |path| File.realpath(path).start_with?("#{root}/lib/") },
      "load the installed archive, never the source checkout"
  end
end
