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
      headers: {"X-Strongroom-Request" => "1"}).status, "the public listener has no registration route"
    assert_equal 404, transport.call(:post, "/accounts/users/service/registrations",
      headers: {"X-Strongroom-Service-Key" => REAL_BACKEND.fetch("service_key")}).status,
      "the service API never answers on the public listener"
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

class RealBackendRegistrationTest < Minitest::Test
  include RealBackendFixture

  IDENTITY = "registered@example.test"
  PASSWORD = "correct horse battery"

  def service_client
    data = account_data("users")
    Strongroom::Client.new(endpoint: REAL_BACKEND.fetch("endpoint"), issuer: "urn:strongroom:integration",
      namespace: "users", org_id: data.fetch("org_id"), app_id: data.fetch("app_id"),
      service_endpoint: REAL_BACKEND.fetch("service_endpoint"), service_key: REAL_BACKEND.fetch("service_key"))
  end

  def test_register_verify_by_link_then_log_in_with_a_verified_identity
    users = service_client
    created = users.register(external_id: "rails-7", identity: IDENTITY, password: PASSWORD)
    assert created.created
    assert_equal "Unverified", created.identity_state
    replay = users.register(external_id: "rails-7", identity: " Registered@Example.TEST", password: "another password")
    assert_equal created.with(created: false), replay, "a replay returns the receipt and changes nothing"
    assert_raises(Strongroom::BindingConflict) { users.register(external_id: "rails-7", identity: "other@example.test", password: PASSWORD) }
    assert_raises(Strongroom::IdentityTaken) { users.register(external_id: "rails-8", identity: IDENTITY, password: PASSWORD) }
    weak = assert_raises(Strongroom::InvalidPassword) { users.register(external_id: "rails-9", identity: "weak@example.test", password: "weak") }
    assert_equal "too_short", weak.reason

    # No grace: refused like a wrong password until the link is confirmed.
    assert_raises(Strongroom::Unauthorized) { users.login(identity: IDENTITY, password: PASSWORD) }
    link = users.issue_verification(user_id: created.user_id)
    refute_includes link.inspect, link.token.reveal
    assert_raises(Strongroom::NotFound) { users.issue_verification(user_id: SecureRandom.uuid) }
    transport = Strongroom::NetHTTPTransport.new(endpoint: REAL_BACKEND.fetch("endpoint"))
    # A mail scanner following the mailed link never reaches a verifying route.
    assert_equal 404, transport.call(:get, "/accounts/users/verify/#{link.token.reveal}", headers: {}).status
    confirm = ->(token, intent: true) {
      headers = {"Content-Type" => "application/json"}
      headers["X-Strongroom-Request"] = "1" if intent
      transport.call(:post, "/accounts/users/verify", headers: headers, body: JSON.generate(token: token))
    }
    assert_equal 403, confirm.(link.token.reveal, intent: false).status
    %w[verified already_verified].each do |status|
      # The person's click on the application's page, then a second click.
      confirmed = confirm.(link.token.reveal)
      assert_equal [200, {"status" => status}], [confirmed.status, JSON.parse(confirmed.body)]
    end
    refused = confirm.("srv1_#{"A" * 43}")
    assert_equal [400, {"error" => "invalid_token", "reason" => "invalid"}], [refused.status, JSON.parse(refused.body)]
    assert_raises(Strongroom::AlreadyVerified) { users.issue_verification(user_id: created.user_id) }
    assert_raises(Strongroom::AlreadyVerified) { users.cancel_registration(external_id: "rails-7") }

    issued = users.login(identity: IDENTITY, password: PASSWORD)
    assert_equal created.user_id, issued.session.user_id
    assert issued.session.identity_verified
    assert users.session(token: issued.token).identity_verified
    assert_nil users.logout(token: issued.token)

    # The feed waits for every older transaction on the server to finish; on a
    # shared server that can take a moment, never an event.
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 20
    feed = mine = nil
    loop do
      feed = users.events(limit: 500)
      mine = feed.events.select { it.user_id == created.user_id }.map(&:type)
      break if mine.include?("Revoke") || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
    assert_equal %w[Register VerificationIssue IdentityVerify Revoke], mine
    assert feed.events.all? { it.meta.is_a?(Hash) }
    refute_includes feed.inspect, link.token.reveal
    drained = users.events(after: feed.next)
    assert_equal [[], nil], [drained.events, drained.next]
    assert_kind_of Time, drained.oldest_at
  end

  def test_a_password_change_keeps_the_session_that_asked_and_ends_the_others
    users = service_client
    identity, renewed = "changer@example.test", "a changed passphrase"
    created = verified_registration(users, "rails-change", identity)
    asking = users.login(identity: identity, password: PASSWORD)
    other = users.login(identity: identity, password: PASSWORD)
    assert_raises(Strongroom::Unauthorized) {
      users.change_password(token: asking.token, current_password: "not the password", new_password: renewed)
    }
    assert_equal asking.session, users.session(token: asking.token), "a wrong current password changes nothing"
    weak = assert_raises(Strongroom::InvalidPassword) {
      users.change_password(token: asking.token, current_password: PASSWORD, new_password: "weak")
    }
    assert_equal "too_short", weak.reason
    changed = users.change_password(token: asking.token, current_password: PASSWORD, new_password: renewed)
    refute_equal asking.token.reveal, changed.token.reveal
    assert_equal created.user_id, changed.session.user_id
    assert_equal changed.session, users.session(token: changed.token), "the session that asked continues"
    [asking, other].each { |retired| assert_raises(Strongroom::Unauthorized) { users.session(token: retired.token) } }
    assert_raises(Strongroom::Unauthorized) { users.login(identity: identity, password: PASSWORD) }
    fresh = users.login(identity: identity, password: renewed)
    [fresh, changed].each { |session| assert_nil users.logout(token: session.token) }
    assert_includes feed_of(users, created.user_id, until_type: "PasswordChange"), "PasswordChange"
  end

  def test_a_recovery_ends_every_session_and_the_new_password_logs_in
    users = service_client
    identity, recovered = "recovering@example.test", "a recovered passphrase"
    created = verified_registration(users, "rails-recover", identity)
    sessions = Array.new(2) { users.login(identity: identity, password: PASSWORD) }
    assert_raises(Strongroom::NotFound) { users.issue_recovery(identity: "nobody@example.test") }
    link = users.issue_recovery(identity: " Recovering@Example.TEST")
    assert_equal created.user_id, link.user_id
    refute_includes link.inspect, link.token.reveal
    weak = complete_recovery(link.token.reveal, "weak")
    assert_equal [422, {"error" => "invalid_password", "reason" => "too_short"}], [weak.status, JSON.parse(weak.body)]
    sessions.each { |live| users.session(token: live.token) }
    done = complete_recovery(link.token.reveal, recovered)
    assert_equal [200, {"status" => "recovered"}], [done.status, JSON.parse(done.body)]
    again = complete_recovery(link.token.reveal, recovered)
    assert_equal [400, {"error" => "invalid_token", "reason" => "invalid"}], [again.status, JSON.parse(again.body)]
    sessions.each { |ended| assert_raises(Strongroom::Unauthorized) { users.session(token: ended.token) } }
    assert_raises(Strongroom::Unauthorized) { users.login(identity: identity, password: PASSWORD) }
    assert_nil users.logout(token: users.login(identity: identity, password: recovered).token)
    types = feed_of(users, created.user_id, until_type: "RecoveryComplete")
    assert_equal %w[RecoveryIssue RecoveryComplete Revoke Revoke], types.drop_while { it != "RecoveryIssue" }.first(4)

    # An address never verified may be anyone's: no link, cancel it instead.
    users.register(external_id: "rails-recover-unverified", identity: "unverified@example.test", password: PASSWORD)
    assert_raises(Strongroom::IdentityUnverified) { users.issue_recovery(identity: "unverified@example.test") }
    assert_nil users.cancel_registration(external_id: "rails-recover-unverified")
  end

  def test_a_suspension_ends_every_session_until_reinstated
    users = service_client
    identity = "suspended@example.test"
    created = verified_registration(users, "rails-suspend", identity)
    sessions = Array.new(2) { users.login(identity: identity, password: PASSWORD) }
    suspended = users.suspend(user_id: created.user_id)
    assert_equal Strongroom::AccountChange.new(state: "Suspended", changed: true, revoked_sessions: 2), suspended
    sessions.each { |ended| assert_raises(Strongroom::Unauthorized) { users.session(token: ended.token) } }
    assert_raises(Strongroom::Unauthorized) { users.login(identity: identity, password: PASSWORD) }
    assert_raises(Strongroom::NotFound) { users.issue_recovery(identity: identity) }
    refute users.suspend(user_id: created.user_id).changed
    assert users.reinstate(user_id: created.user_id).changed
    again = Array.new(2) { users.login(identity: identity, password: PASSWORD) }
    assert_equal 2, users.revoke_sessions(user_id: created.user_id)
    again.each { |ended| assert_raises(Strongroom::Unauthorized) { users.session(token: ended.token) } }
    assert_raises(Strongroom::NotFound) { users.suspend(user_id: "00000000-0000-7000-8000-0000000000ff") }
    types = feed_of(users, created.user_id, until_type: "AccountReinstate")
    assert_equal %w[AccountSuspend AccountReinstate], types & %w[AccountSuspend AccountReinstate]
  end

  def test_devices_are_declared_at_login_listed_relabelled_and_revoked
    users, data = service_client, account_data("users")
    user = data.fetch("user_id")
    login = ->(device) { users.login(identity: data.fetch("identity"), password: data.fetch("password"), device: device) }
    laptop = login.({id: "rails-laptop", label: "Work laptop", kind: "browser"})
    phone = login.({id: "rails-phone", label: "Pixel 9", kind: "native"})
    assert_equal phone.session.device_id, users.session(token: phone.token).device_id
    assert users.rename_device(user_id: user, device_id: phone.session.device_id, label: "My phone")
    assert_equal [[phone.session.device_id, "rails-phone", "My phone", "native", 1],
                  [laptop.session.device_id, "rails-laptop", "Work laptop", "browser", 1]],
      users.devices(user_id: user).map { [it.device_id, it.external_id, it.label, it.kind, it.sessions] }
    assert_equal Strongroom::DeviceRevocation.new(revoked: true, revoked_sessions: 1, revoked_grants: 0),
      users.revoke_device(user_id: user, device_id: phone.session.device_id)
    assert_raises(Strongroom::Unauthorized) { users.session(token: phone.token) }
    assert_equal laptop.session, users.session(token: laptop.token), "the other device stays signed in"
    # A revoked device still signs in, unlinked: it is a label, never a gate.
    again = login.({id: "rails-phone", label: "Pixel 9", kind: "native"})
    assert_nil again.session.device_id
    assert_equal [laptop.session.device_id], users.devices(user_id: user).map(&:device_id)
    [again, laptop].each { assert_nil users.logout(token: it.token) }
    assert_includes feed_of(users, user, until_type: "DeviceRevoked"), "DeviceRevoked"
  end

  def test_an_import_logs_in_and_takes_only_conditional_replacements
    users = service_client
    # Ruby bcrypt vectors, cost 04, for "legacy-pässword" and "replaced-pässword".
    legacy = "$2a$04$jM0YqAwAWqfbqYRKh4gvG.jwpNuYHxS6OeC/BTT7FGjhk1NxjzfW6"
    renewed = "$2a$04$rIBiYCHOK6JVlpcC0UDRDuZ82BnD1p6V8uXxMg7KeIme1UV5MLlxi"
    imported = users.import_account(source: "rails", external_id: "rails-import", identity: "imported-rails@example.test",
      password_hash: legacy, account_state: "Active", grant_state: "Granted", identity_state: "Verified",
      credential_state: "Active", mfa_required: false)
    assert imported.created
    refute users.import_account(source: "rails", external_id: "rails-import", identity: "imported-rails@example.test",
      password_hash: legacy, account_state: "Active", grant_state: "Granted", identity_state: "Verified",
      credential_state: "Active", mfa_required: false).created
    replaced = users.replace_imported_password(source: "rails", external_id: "rails-import",
      expected_password_hash: legacy, password_hash: renewed)
    assert_equal ["replaced", imported.credential_id], [replaced.status, replaced.revoked_credential_id]
    # The login upgrades the hash: the kernel owns the password from then on.
    assert_nil users.logout(token: users.login(identity: "imported-rails@example.test", password: "replaced-pässword").token)
    assert_raises(Strongroom::CredentialChanged) do
      users.replace_imported_password(source: "rails", external_id: "rails-import", expected_password_hash: renewed,
        password_hash: legacy)
    end
  end

  def test_an_imported_account_recovers_like_a_registered_one
    users, data = service_client, account_data("recovered")
    session = users.login(identity: data.fetch("identity"), password: data.fetch("password"))
    link = users.issue_recovery(identity: data.fetch("identity"))
    assert_equal data.fetch("user_id"), link.user_id
    assert_equal 200, complete_recovery(link.token.reveal, "an imported passphrase").status
    assert_raises(Strongroom::Unauthorized) { users.session(token: session.token) }
    assert_raises(Strongroom::Unauthorized) {
      users.login(identity: data.fetch("identity"), password: data.fetch("password"))
    }
    assert_nil users.logout(token: users.login(identity: data.fetch("identity"), password: "an imported passphrase").token)
  end

  def test_a_squatted_address_is_cancelled_and_registered_again
    users = service_client
    squat = users.register(external_id: "rails-squat", identity: "squatted@example.test", password: PASSWORD)
    assert_nil users.cancel_registration(external_id: "rails-squat")
    assert_raises(Strongroom::NotFound) { users.cancel_registration(external_id: "rails-squat") }
    owned = users.register(external_id: "rails-owner", identity: "squatted@example.test", password: PASSWORD)
    assert owned.created
    refute_equal squat.user_id, owned.user_id
    assert_nil users.cancel_registration(external_id: "rails-owner")
  end
end

module RealBackendRegistrationSupport
  # Registers `identity` and confirms its link as the application's page would.
  def verified_registration(users, external_id, identity)
    created = users.register(external_id: external_id, identity: identity, password: RealBackendRegistrationTest::PASSWORD)
    link = users.issue_verification(user_id: created.user_id)
    confirmed = public_post("/accounts/users/verify", token: link.token.reveal)
    raise "verification failed: #{confirmed.status}" unless confirmed.status == 200
    created
  end

  # `POST /accounts/users/recovery` from the application's page.
  def complete_recovery(token, password) = public_post("/accounts/users/recovery", token: token, password: password)

  def public_post(path, **body)
    transport = Strongroom::NetHTTPTransport.new(endpoint: REAL_BACKEND.fetch("endpoint"))
    transport.call(:post, path, headers: {"Content-Type" => "application/json", "X-Strongroom-Request" => "1"},
      body: JSON.generate(body))
  end

  # The types of the feed's events for `user_id`, once `until_type` is among
  # them: the feed waits for every older transaction on the server.
  def feed_of(users, user_id, until_type:)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 20
    loop do
      types = users.events(limit: 500).events.select { it.user_id == user_id }.map(&:type)
      return types if types.include?(until_type) || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.05
    end
  end
end

RealBackendRegistrationTest.include(RealBackendRegistrationSupport)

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
