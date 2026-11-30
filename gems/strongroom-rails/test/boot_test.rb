# frozen_string_literal: true

require_relative "test_helper"
require_relative "support/rails_app"
require "open3"
require "rbconfig"

class BootValidationTest < Minitest::Test
  include Fixtures

  APP = <<~RUBY
    require "strongroom/rails"
    require "action_controller/railtie"
    require "logger"

    class BootUser
      def self.table_name = "users"
    end

    class BootApp < Rails::Application
      config.eager_load = false
      config.secret_key_base = "boot-test-key-" * 8
      config.logger = Logger.new(IO::NULL)
      %<config>s
    end

    begin
      BootApp.initialize!
      puts "booted warden=\#{defined?(::Warden).inspect} strategy=\#{defined?(Strongroom::Rails::WardenStrategy).inspect}"
    rescue Strongroom::ConfigurationError => error
      puts "refused: \#{error.message}"
    end
  RUBY

  REGISTRY = <<~RUBY
    config.to_prepare do
      client = Strongroom::Client.new(endpoint: "https://auth.example.test", issuer: "urn:strongroom:boot", namespace: "users",
        org_id: "00000000-0000-7000-8000-000000000001", app_id: "00000000-0000-7000-8000-000000000002")
      Rails.application.config.x.strongroom_accounts = Strongroom::Rails::Registry.new(
        Strongroom::Rails::Account.new(client: client, table: "users", model: BootUser, resolve: ->(_) {}, eligible: ->(_) { true }))
    end
  RUBY

  def boot(config)
    lib = File.dirname(File.dirname($LOADED_FEATURES.find { |path| path.end_with?("/strongroom/rails.rb") }))
    argv = [RbConfig.ruby, *("-rbundler/setup" if defined?(Bundler)), "-I", lib, "-e", format(APP, config: config)]
    output, status = Open3.capture2e({"RAILS_ENV" => "production"}, *argv)
    assert status.success?, output
    output.lines.last.to_s.strip
  end

  def test_boot_refuses_a_missing_registry_and_api_apps_without_cookie_middleware
    assert_equal "refused: config.x.strongroom_accounts is not set: assign a Strongroom::Rails::Registry in a to_prepare block",
      boot("")
    assert_equal "refused: ActionDispatch::Cookies middleware is required for Strongroom session cookies",
      boot("config.api_only = true\n#{REGISTRY}")
    assert_equal "booted warden=nil strategy=nil", boot("config.api_only = true\nconfig.middleware.use ActionDispatch::Cookies\n#{REGISTRY}")
    assert_equal "booted warden=nil strategy=nil", boot("config.strongroom.verify_on_boot = false")
    lazy = REGISTRY.sub("model: BootUser", 'model: -> { raise "model loaded at boot" }')
    assert_equal "booted warden=nil strategy=nil", boot("config.middleware.use ActionDispatch::Cookies\n#{lazy}")
  end

  def test_boot_verification_names_the_misconfiguration
    app = Rails.application
    assert_nil Strongroom::Rails::Railtie.verify!(app)
    {nil => /is not set/, ActiveSupport::OrderedOptions.new => /is not set/, {"users" => 1} => /not Hash/}.each do |value, message|
      app.config.x.strongroom_accounts = value
      error = assert_raises(Strongroom::ConfigurationError) { Strongroom::Rails::Railtie.verify!(app) }
      assert_match message, error.message
    end
    assert_match(/no Rails application/, assert_raises(Strongroom::ConfigurationError) { Strongroom::Rails::Registry.current(nil) }.message)
  end

  def test_account_and_registry_errors_name_the_offending_setting
    c = client(QueueTransport.new)
    valid = {client: c, table: "users", model: SyntheticUser, resolve: ->(_) {}, eligible: ->(_) { true }}
    {{client: Object.new} => /client must be a Strongroom::Client/,
     {table: "Users"} => /lowercase SQL identifier/,
     {table: "pg_authid"} => /PostgreSQL system name/,
     {model: "SyntheticUser"} => /model must be a class/,
     {model: ->(_) {}} => /model callable must take no arguments/,
     {table: "admin_users"} => /SyntheticUser.table_name is "users", not "admin_users"/,
     {resolve: nil} => /resolve must be callable/,
     {eligible: :yes} => /eligible must be callable/,
     {register: "false"} => /register must be true or false/,
     {register: true} => /register: true needs a client with service_endpoint: and service_key:/}.each do |override, message|
      error = assert_raises(Strongroom::ConfigurationError) { Strongroom::Rails::Account.new(**valid, **override) }
      assert_match message, error.message
    end
    assert_equal SyntheticUser, Strongroom::Rails::Account.new(**valid, model: -> { SyntheticUser }).model
    {-> { "SyntheticUser" } => /model must be a class/, -> { SyntheticAdmin } => /SyntheticAdmin.table_name is "admin_users"/}
      .each do |model, message|
        account = Strongroom::Rails::Account.new(**valid, model: model)
        assert_match message, assert_raises(Strongroom::ConfigurationError) { account.model }.message
      end
    users = Strongroom::Rails::Account.new(**valid)
    other = client(QueueTransport.new, namespace: "staff", org_id: SecureRandom.uuid, app_id: SecureRandom.uuid)
    staff = Strongroom::Rails::Account.new(**valid, client: other, table: "staff", model: SyntheticStaff)
    {[] => /one to sixteen accounts, got 0/, [users, nil] => /not NilClass/, [users, users] => /users is configured twice/,
     [users, Strongroom::Rails::Account.new(**valid, client: other)] => /share table users/}.each do |accounts, message|
      assert_match message, assert_raises(Strongroom::ConfigurationError) { Strongroom::Rails::Registry.new(*accounts) }.message
    end
    assert_match(/scope :admin must map/,
      assert_raises(Strongroom::ConfigurationError) { Strongroom::Rails::Registry.new(users, staff, warden_scopes: {admin: :admin}) }.message)
    assert_equal "staff", Strongroom::Rails::Registry.new(users, staff, warden_scopes: {admin: :staff}).for_scope(:admin).client.namespace
  end
end
