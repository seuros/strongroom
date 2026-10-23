# frozen_string_literal: true

require_relative "test_helper"
require_relative "support/rails_app"

class ApiAdapterTest < Minitest::Test
  include AdapterCase

  INTENT = {"HTTP_X_STRONGROOM_REQUEST" => "1"}.freeze

  def api(method, path, headers = {}, body: nil)
    @browser.public_send(method, "https://www.example.com/api/#{path}", body, headers)
    @browser.last_response
  end

  def api_login(headers = INTENT, password: "user-password")
    api(:post, "login", {"CONTENT_TYPE" => "application/json"}.merge(headers),
      body: JSON.generate(identity: "same@example.test", password: password))
  end

  def test_the_concern_includes_into_action_controller_api_without_view_helpers
    assert_operator AdapterApiController, :<, ActionController::API
    refute AdapterApiController.respond_to?(:helper_method)
    refute AdapterApiController.method_defined?(:verified_request?)
    assert_equal ["https://app.example.com"], AdapterApiController.strongroom_trusted_origins
    assert_raises(Strongroom::ConfigurationError) { Class.new(AdapterApiController).strongroom_trust_origins("http://app.example.com") }
    assert_raises(Strongroom::ConfigurationError) { Class.new(AdapterApiController).strongroom_trust_origins("https://*.example.com") }
  end

  def test_api_mutations_require_the_intent_header_and_a_same_or_trusted_origin
    [{}, {"HTTP_X_STRONGROOM_REQUEST" => "0"}, {"HTTP_X_STRONGROOM_REQUEST" => "1, 1"},
     INTENT.merge("HTTP_ORIGIN" => "https://evil.example"), INTENT.merge("HTTP_ORIGIN" => "null"),
     INTENT.merge("HTTP_ORIGIN" => "https://app.example.com:8443"),
     INTENT.merge("HTTP_SEC_FETCH_SITE" => "cross-site"), INTENT.merge("HTTP_SEC_FETCH_SITE" => "same-origin")]
      .each do |headers|
      assert_equal 422, api_login(headers).status, headers.inspect
    end
    assert_empty @users_transport.requests
    assert_nil @browser.cookie_jar["strongroom_users"]
    [INTENT, INTENT.merge("HTTP_ORIGIN" => "https://www.example.com", "HTTP_SEC_FETCH_SITE" => "same-origin"),
     INTENT.merge("HTTP_ORIGIN" => "https://app.example.com", "HTTP_SEC_FETCH_SITE" => "same-site")].each do |headers|
      reply = api_login(headers)
      assert_equal 200, reply.status, headers.inspect
      assert_equal({"id" => 42}, JSON.parse(reply.body))
      assert @browser.cookie_jar["strongroom_users"]
    end
  end

  def test_api_lookup_rotation_and_logout_use_cookie_or_bearer_credentials
    assert_equal 200, api_login.status
    assert_equal 200, api(:get, "me").status
    assert_equal "no-store", @browser.last_response.headers["cache-control"]
    bearer = {"HTTP_AUTHORIZATION" => "Bearer #{@users_transport.token}"}
    @browser.clear_cookies
    assert_equal 200, api(:get, "me", bearer).status
    assert_equal 200, api(:post, "rotate", bearer.merge(INTENT)).status
    assert_equal 401, api(:get, "me", bearer).status
    assert_equal 200, api(:get, "me").status
    assert_equal 401, api(:get, "me", {"HTTP_AUTHORIZATION" => "Bearer invalid"}).status
    assert_equal 422, api(:delete, "logout").status
    assert_equal 204, api(:delete, "logout", INTENT).status
    assert_equal 401, api(:get, "me").status
  end

  def test_lookups_are_memoized_per_request_and_namespace_and_reset_by_mutations
    me = [:get, "/accounts/users/me"]
    assert_equal 200, api_login.status
    lookups, bindings = @users_transport.requests.count(me), @resolved_subjects.size
    reply = api(:get, "repeated")
    assert_equal({"ids" => [42, 42, 42], "same" => true}, JSON.parse(reply.body))
    assert_equal lookups + 1, @users_transport.requests.count(me)
    assert_equal bindings + 1, @resolved_subjects.size
    @browser.clear_cookies
    reply = api(:post, "login_between_lookups", {"CONTENT_TYPE" => "application/json"}.merge(INTENT),
      body: JSON.generate(identity: "same@example.test", password: "user-password"))
    assert_equal({"before" => nil, "after" => 42}, JSON.parse(reply.body))
    reply = api(:delete, "logout_between_lookups", INTENT)
    assert_equal({"before" => 42, "after" => nil}, JSON.parse(reply.body))
  end

  def test_the_documented_per_ip_rate_limit_refuses_logins_before_they_reach_strongroomd
    attempt = ->(address, password = "user-password") {
      api(:post, "limited_login", {"CONTENT_TYPE" => "application/json", "REMOTE_ADDR" => address}.merge(INTENT),
        body: JSON.generate(identity: "same@example.test", password: password)).status
    }
    assert_equal [401, 401, 200, 429, 429], [attempt.("203.0.113.7", "wrong"), attempt.("203.0.113.7", "wrong"),
      attempt.("203.0.113.7"), attempt.("203.0.113.7"), attempt.("203.0.113.7", "wrong")]
    assert_equal 3, @users_transport.requests.count([:post, "/accounts/users/auth/login"])
    assert_equal 200, attempt.("203.0.113.8")
  end

  def test_base_controllers_keep_token_csrf_even_with_the_intent_header
    assert_equal 422, login(csrf: nil, headers: INTENT).status
    assert_equal 422, login(csrf: "invalid", headers: INTENT.merge("HTTP_ORIGIN" => "https://www.example.com")).status
    assert_empty @users_transport.requests
  end

  def test_warden_strategy_authenticates_namespaced_scopes_without_storing_sessions
    assert_equal Strongroom::Rails::WardenStrategy, Warden::Strategies[:strongroom]
    assert_equal 401, api(:get, "warden/user").status
    assert_empty @users_transport.requests
    assert_equal 200, api_login.status
    reply = api(:get, "warden/user")
    assert_equal({"id" => 42}, JSON.parse(reply.body))
    refute @browser.last_request.env.fetch("rack.session").key?("warden.user.user.key")
    assert_equal Fixtures::ISSUER, @resolved_subjects.last.issuer
    assert_equal 401, api(:get, "warden/admin").status
    assert_equal 200, login("/admin/login", password: "admin-password").status
    assert_equal({"id" => 7}, JSON.parse(api(:get, "warden/admin").body))
    @browser.clear_cookies
    assert_equal({"id" => 42}, JSON.parse(api(:get, "warden/user", {"HTTP_AUTHORIZATION" => "Bearer #{@users_transport.token}"}).body))
  end

  def test_a_strongroom_denial_halts_warden_but_foreign_credentials_fall_through
    assert_equal({"id" => 99}, JSON.parse(api(:get, "warden/fallback").body))
    assert_equal({"id" => 99}, JSON.parse(api(:get, "warden/fallback", {"HTTP_AUTHORIZATION" => "Bearer legacy.jwt"}).body))
    assert_empty @users_transport.requests
    assert_equal 200, api_login.status
    assert_equal({"id" => 42}, JSON.parse(api(:get, "warden/fallback").body))
    @user.active = false
    assert_equal 401, api(:get, "warden/fallback").status
    @user.active = true
    @users_transport.available = false
    assert_equal 503, api(:get, "warden/fallback").status
    @users_transport.available = true
    assert_equal 401, api(:get, "warden/fallback", {"HTTP_AUTHORIZATION" => "Bearer sr1_#{"A" * 43}"}).status
    assert_equal({"id" => 99}, JSON.parse(api(:get, "warden/fallback", {"HTTP_AUTHORIZATION" => "Bearer legacy.jwt"}).body))
  end
end
