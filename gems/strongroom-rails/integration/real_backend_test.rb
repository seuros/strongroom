# frozen_string_literal: true

require "json"

REAL_BACKEND = JSON.parse(File.read(ENV.fetch("STRONGROOM_TEST_CONTEXT")))
gem "strongroom-rails", "= #{ENV.fetch("STRONGROOM_TEST_GEM_VERSION")}"
require_relative "../test/test_helper"
require_relative "../test/support/rails_app"

module RealBackendFixture
  def account_data(name) = REAL_BACKEND.fetch("accounts").fetch(name)

  def backend_client(name)
    data = account_data(name)
    Strongroom::Client.new(endpoint: REAL_BACKEND.fetch("endpoint"), issuer: "urn:strongroom:integration", namespace: name,
      org_id: data.fetch("org_id"), app_id: data.fetch("app_id"))
  end

  def backend_login(client, name)
    data = account_data(name)
    client.login(identity: data.fetch("identity"), password: data.fetch("password"))
  end
end

class RealBackendClientTest < Minitest::Test
  include RealBackendFixture

  def test_installed_package_lifecycle_and_namespace_isolation
    users, admin = backend_client("users"), backend_client("admin")
    user_session = backend_login(users, "users")
    admin_session = backend_login(admin, "admin")
    assert_equal account_data("users").fetch("user_id"), user_session.session.user_id
    assert_equal account_data("admin").fetch("user_id"), admin_session.session.user_id
    refute_equal user_session.session.user_id, admin_session.session.user_id
    assert_equal user_session.session, users.session(token: user_session.token)
    assert_equal "users", users.subject(user_session.session).namespace
    refute user_session.inspect.include?(user_session.token.reveal), "credentials must stay redacted"

    assert_raises(Strongroom::Unauthorized) { users.session(token: admin_session.token) }
    assert_raises(Strongroom::Unauthorized) { users.rotate(token: admin_session.token) }
    assert_nil users.logout(token: admin_session.token)
    assert_equal admin_session.session, admin.session(token: admin_session.token),
      "foreign logout must not revoke the actual namespace's session"
    assert_raises(Strongroom::Unauthorized) {
      users.login(identity: account_data("users").fetch("identity"),
        password: account_data("admin").fetch("password"))
    }
    assert_raises(Strongroom::Unauthorized) {
      admin.login(identity: account_data("admin").fetch("identity"),
        password: account_data("users").fetch("password"))
    }

    replacement = users.rotate(token: user_session.token)
    refute replacement.token.reveal == user_session.token.reveal, "rotation must replace the token"
    refute_equal user_session.session.session_id, replacement.session.session_id
    assert_raises(Strongroom::Unauthorized) { users.session(token: user_session.token) }
    assert_equal replacement.session, users.session(token: replacement.token)
    assert_raises(Strongroom::Unauthorized) { users.rotate(token: user_session.token) }
    assert_raises(Strongroom::Unauthorized, "reusing a rotated token must end its whole family") {
      users.session(token: replacement.token)
    }
    assert_nil users.logout(token: replacement.token)
    assert_nil admin.logout(token: admin_session.token)
    assert_raises(Strongroom::Unauthorized) { admin.session(token: admin_session.token) }

    transport = Strongroom::NetHTTPTransport.new(endpoint: REAL_BACKEND.fetch("endpoint"))
    assert_equal 403, transport.call(:post, "/accounts/users/auth/login", headers: {}).status
    assert_equal 404, transport.call(:post, "/accounts/users/auth/register",
      headers: {"X-Strongroom-Request" => "1"}).status, "register=true must not create a route"
  end

  def test_login_and_me_report_the_same_stored_microsecond_expiry
    transport = Strongroom::NetHTTPTransport.new(endpoint: REAL_BACKEND.fetch("endpoint"))
    data = account_data("users")
    intent = {"X-Strongroom-Request" => "1"}
    login = transport.call(:post, "/accounts/users/auth/login",
      headers: intent.merge("Content-Type" => "application/json"),
      body: JSON.generate(identity_kind: "email", identity: data.fetch("identity"), password: data.fetch("password")))
    assert_equal 200, login.status
    name = backend_client("users").cookie_name
    pairs = login.headers.fetch("set-cookie").map { it.split(";", 2).first.split("=", 2) }
    assert_equal [name], pairs.map(&:first), "the kernel must issue the cookie the client reads"
    bearer = {"Authorization" => "Bearer #{pairs.first.last}"}
    me = transport.call(:get, "/accounts/users/me", headers: bearer)
    assert_equal 200, me.status
    declared, current = [login, me].map { JSON.parse(it.body).fetch("expires_at") }
    assert_equal declared, current, "login must report the stored expiry, not an app-clock estimate"
    assert_operator declared[/\.(\d+)/, 1].to_s.length, :<=, 6, "PostgreSQL stores microseconds: #{declared}"
    assert_equal 204, transport.call(:delete, "/accounts/users/auth/logout", headers: intent.merge(bearer)).status
    assert_equal 401, transport.call(:get, "/accounts/users/me", headers: bearer).status
  end

  def test_identity_budget_refuses_with_retry_after_and_spares_other_identities
    users = backend_client("users")
    limits = REAL_BACKEND.fetch("login_limits")
    limits.fetch("identity_burst").times do |attempt|
      assert_raises(Strongroom::Unauthorized, "attempt #{attempt + 1} is inside the burst") {
        users.login(identity: "throttled@example.test", password: "wrong-password")
      }
    end
    limited = assert_raises(Strongroom::RateLimited) {
      users.login(identity: "throttled@example.test", password: "wrong-password")
    }
    refute_kind_of Strongroom::Busy, limited
    assert_includes 1..limits.fetch("identity_period_seconds"), limited.retry_after
    issued = backend_login(users, "users")
    assert_equal account_data("users").fetch("user_id"), issued.session.user_id
    assert_nil users.logout(token: issued.token)
  end
end

class RealBackendRailsTest < Minitest::Test
  include RealBackendFixture

  def setup
    @user = SyntheticUser.new(42)
    client = backend_client("users")
    @expected = Strongroom::Subject.new(issuer: client.issuer, namespace: "users",
      org_id: client.org_id, app_id: client.app_id, user_id: account_data("users").fetch("user_id"))
    @subjects = []
    account = Strongroom::Rails::Account.new(client: client, table: "users", model: SyntheticUser,
      resolve: ->(subject) { @subjects << subject; @user if subject == @expected },
      eligible: ->(record) { record.active && record.confirmed && !record.mfa })
    Rails.application.config.x.strongroom_accounts = Strongroom::Rails::Registry.new(account)
    @browser = Rack::Test::Session.new(Rack::MockSession.new(AdapterTestApp, "www.example.com"))
    @browser.get("https://www.example.com/csrf")
    assert_equal 200, @browser.last_response.status
    @csrf = JSON.parse(@browser.last_response.body).fetch("token")
  end

  def login(csrf: @csrf)
    data = account_data("users")
    @browser.post("https://www.example.com/login",
      JSON.generate(identity: data.fetch("identity"), password: data.fetch("password")),
      {"CONTENT_TYPE" => "application/json", "HTTP_X_CSRF_TOKEN" => csrf})
    @browser.last_response
  end

  def current(headers = {})
    @browser.get("https://www.example.com/me", {}, headers)
    @browser.last_response
  end

  def restore_cookie(value)
    @browser.set_cookie("strongroom_users=#{value}; Path=/; Secure; HttpOnly", URI("https://www.example.com/"))
    assert_equal value, @browser.cookie_jar["strongroom_users"], "rack-test drops a Secure cookie set without an https URI"
  end

  def test_rails_cookies_trusted_binding_rotation_and_canonical_logout
    assert_equal 422, login(csrf: "invalid").status
    reply = login
    assert_equal 200, reply.status
    assert_equal({"id" => 42}, JSON.parse(reply.body))
    assert_equal "no-store", reply.headers["cache-control"]
    assert_includes reply.headers["vary"], "Authorization"
    cookie_header = Array(reply.headers["set-cookie"]).find { |value| value.start_with?("strongroom_users=") }
    assert cookie_header, "only issue a cookie after real upstream authentication"
    %w[secure httponly samesite=lax].each { |flag| assert cookie_header.downcase.include?(flag) }
    original = @browser.cookie_jar["strongroom_users"]
    assert original
    refute original.include?("sr1_"), "the browser cookie must be Rails-encrypted"
    assert_equal 200, current.status
    assert_equal @expected, @subjects.last
    assert_equal 401, current("HTTP_AUTHORIZATION" => "Bearer invalid").status
    assert_equal 200, current.status
    @user.mfa = true
    assert_equal 401, current.status, "fresh local eligibility must not downgrade MFA"
    @user.mfa = false
    assert_equal 200, current.status

    @browser.post("https://www.example.com/rotate", {}, {"HTTP_X_CSRF_TOKEN" => @csrf})
    assert_equal 200, @browser.last_response.status
    replacement = @browser.cookie_jar["strongroom_users"]
    refute original == replacement, "rotation must replace the encrypted browser credential"
    restore_cookie(original)
    assert_equal 401, current.status, "an old encrypted cookie must fail canonical lookup"
    restore_cookie(replacement)
    assert_equal 200, current.status
    @browser.delete("https://www.example.com/logout", {}, {"HTTP_X_CSRF_TOKEN" => @csrf})
    assert_equal 204, @browser.last_response.status
    assert_empty @browser.cookie_jar["strongroom_users"].to_s, "logout must expire the browser cookie"
    restore_cookie(replacement)
    assert_equal 401, current.status, "replaying the last cookie must not survive canonical logout"
  end
end
