# frozen_string_literal: true

require_relative "test_helper"
require_relative "support/rails_app"

class RailsAdapterTest < Minitest::Test
  include AdapterCase

  def test_login_current_account_and_logout_use_canonical_sessions
    reply = login
    assert_equal 200, reply.status
    assert_equal "no-store", reply.headers["cache-control"]
    assert_includes reply.headers["vary"], "Authorization"
    assert_equal({"id" => 42}, JSON.parse(reply.body))
    refute_includes reply.body, "sr1_"
    cookie = @browser.cookie_jar["strongroom_users"]
    assert cookie
    refute_includes cookie, "sr1_"
    @browser.get("https://www.example.com/me")
    assert_equal 200, @browser.last_response.status
    assert_equal "no-store", @browser.last_response.headers["cache-control"]
    assert_equal Fixtures::ISSUER, @resolved_subjects.last.issuer
    assert_equal "users", @resolved_subjects.last.namespace
    refute @resolved_subjects.last.respond_to?(:email), "binding receives a subject, never an email"
    @browser.delete("https://www.example.com/logout", {}, {"HTTP_X_CSRF_TOKEN" => @csrf})
    assert_equal 204, @browser.last_response.status
    @browser.get("https://www.example.com/me")
    assert_equal 401, @browser.last_response.status
  end

  def test_both_namespaces_can_login_without_crossing_model_or_cookie_boundaries
    assert_equal 200, login.status
    assert_equal 200, login("/admin/login", password: "admin-password").status
    assert @browser.cookie_jar["strongroom_users"]
    assert @browser.cookie_jar["strongroom_admin"]
    @browser.get("https://www.example.com/admin/me")
    assert_equal({"id" => 7}, JSON.parse(@browser.last_response.body))
    @browser.delete("https://www.example.com/logout", {}, {"HTTP_X_CSRF_TOKEN" => @csrf})
    assert_equal 204, @browser.last_response.status
    @browser.get("https://www.example.com/admin/me")
    assert_equal 200, @browser.last_response.status
  end

  def test_logout_revokes_the_cookie_session_even_when_authorization_is_foreign
    assert_equal 200, login.status
    cookie = @browser.cookie_jar["strongroom_users"]
    @browser.delete("https://www.example.com/logout", {},
      {"HTTP_X_CSRF_TOKEN" => @csrf, "HTTP_AUTHORIZATION" => "Bearer legacy.jwt.token"})
    assert_equal 204, @browser.last_response.status
    assert_equal [:delete, "/accounts/users/auth/logout"], @users_transport.requests.last
    assert_nil @users_transport.token
    assert_empty @browser.cookie_jar["strongroom_users"].to_s
    @browser.set_cookie("strongroom_users=#{cookie}; Path=/; Secure; HttpOnly", URI("https://www.example.com/"))
    assert_equal cookie, @browser.cookie_jar["strongroom_users"], "replay the revoked cookie, not an empty jar"
    @browser.get("https://www.example.com/me")
    assert_equal 401, @browser.last_response.status
  end

  def test_logout_never_claims_success_for_a_credential_it_cannot_revoke
    @browser.delete("https://www.example.com/logout", {},
      {"HTTP_X_CSRF_TOKEN" => @csrf, "HTTP_AUTHORIZATION" => "Bearer legacy.jwt.token"})
    assert_equal 401, @browser.last_response.status
    assert_empty @users_transport.requests
    @browser.delete("https://www.example.com/logout", {}, {"HTTP_X_CSRF_TOKEN" => @csrf})
    assert_equal 204, @browser.last_response.status
    assert_empty @users_transport.requests
  end

  def test_invalid_explicit_authorization_never_falls_back_to_a_valid_cookie
    assert_equal 200, login.status
    count = @users_transport.requests.size
    @browser.get("https://www.example.com/me", {}, {"HTTP_AUTHORIZATION" => "Bearer invalid"})
    assert_equal 401, @browser.last_response.status
    assert_equal count, @users_transport.requests.size
    @browser.get("https://www.example.com/me")
    assert_equal 200, @browser.last_response.status
  end

  def test_csrf_is_required_even_if_the_application_turns_its_protection_off
    assert_equal 422, login(csrf: "invalid").status
    assert_empty @users_transport.requests
    AdapterTestController.allow_forgery_protection = false
    assert_equal 422, login.status
    assert_empty @users_transport.requests
  ensure
    AdapterTestController.allow_forgery_protection = true
  end

  def test_structured_credential_params_are_rejected_as_bad_requests
    @browser.post("https://www.example.com/login", "identity=same%40example.test&password[x]=1",
      {"CONTENT_TYPE" => "application/x-www-form-urlencoded", "HTTP_X_CSRF_TOKEN" => @csrf})
    assert_equal 400, @browser.last_response.status
    assert_empty @users_transport.requests
    assert_nil @browser.cookie_jar["strongroom_users"]
  end

  def test_ineligible_or_wrong_local_models_do_not_receive_a_cookie
    @user.mfa = true
    assert_equal 401, login.status
    assert_nil @browser.cookie_jar["strongroom_users"]
    assert_equal [:delete, "/accounts/users/auth/logout"], @users_transport.requests.last
    @user = @admin
    assert_equal 401, login.status
    assert_nil @browser.cookie_jar["strongroom_users"]
  end

  def test_failed_cleanup_after_a_refused_binding_keeps_the_original_refusal
    @user.mfa = true
    @users_transport.revocable = false
    assert_equal 401, login.status
    assert_nil @browser.cookie_jar["strongroom_users"]
    assert_equal [:delete, "/accounts/users/auth/logout"], @users_transport.requests.last
  end

  def test_current_account_rechecks_eligibility_and_does_not_authenticate_stale_local_state
    assert_equal 200, login.status
    @user.active = false
    @browser.get("https://www.example.com/me")
    assert_equal 401, @browser.last_response.status
    @user.active = true
    @users_transport.available = false
    @browser.get("https://www.example.com/me")
    assert_equal 503, @browser.last_response.status, "no local/legacy fallback on service failure"
  end

  def test_rotation_replaces_cookie_but_failed_logout_does_not_claim_revocation
    assert_equal 200, login.status
    old = @browser.cookie_jar["strongroom_users"]
    @browser.post("https://www.example.com/rotate", {}, {"HTTP_X_CSRF_TOKEN" => @csrf})
    assert_equal 200, @browser.last_response.status
    replacement = @browser.cookie_jar["strongroom_users"]
    refute_equal old, replacement
    @users_transport.available = false
    @browser.delete("https://www.example.com/logout", {}, {"HTTP_X_CSRF_TOKEN" => @csrf})
    assert_equal 503, @browser.last_response.status
    assert_equal replacement, @browser.cookie_jar["strongroom_users"]
  end

  def test_only_registering_accounts_reach_the_registration_routes
    users = Rails.application.config.x.strongroom_accounts.fetch(:users)
    admin = Rails.application.config.x.strongroom_accounts.fetch(:admin)
    receipt = {"user_id" => SecureRandom.uuid, "identity_id" => SecureRandom.uuid, "identity_state" => "Unverified"}
    @service_transport.instance_variable_get(:@responses) << response(status: 201, data: receipt)
    @service_transport.instance_variable_get(:@responses) << response(status: 201, data: receipt)
    registered = users.register_account(external_id: "app-1", identity: "new@example.test", password: "correct horse")
    assert registered.created
    assert users.register_account(external_id: "app-2", identity: "bare@example.test").created
    refute JSON.parse(@service_transport.requests.last[:body]).key?("password")
    assert_equal ["/accounts/users/service/registrations"] * 2, @service_transport.requests.map { it[:path] }
    [-> { admin.register_account(external_id: "x", identity: "x@example.test", password: "x" * 12) },
     -> { admin.cancel_registration(external_id: "x") },
     -> { admin.issue_verification(user_id: SecureRandom.uuid) }].each do |call|
      assert_match(/not enabled for admin/, assert_raises(Strongroom::ConfigurationError, &call).message)
    end
    assert_match(/no service_endpoint/, assert_raises(Strongroom::ConfigurationError) { admin.events }.message)
    assert_equal 2, @service_transport.requests.size, "refusals never reach the kernel"
  end

  def test_configuration_is_explicit_and_registration_is_policy_only
    admin = Rails.application.config.x.strongroom_accounts.fetch(:admin)
    refute admin.register
    assert Rails.application.config.x.strongroom_accounts.fetch(:users).register
    assert_raises(Strongroom::ConfigurationError) { Rails.application.config.x.strongroom_accounts.fetch(:unknown) }
    assert_raises(Strongroom::ConfigurationError) { Strongroom::Rails::Registry.new(admin, admin) }
    relabelled = Strongroom::Client.new(endpoint: Fixtures::ENDPOINT, issuer: "urn:strongroom:relabelled", namespace: "staff",
      org_id: @users_client.org_id, app_id: SecureRandom.uuid, transport: QueueTransport.new)
    staff = Strongroom::Rails::Account.new(client: relabelled, table: "staff", model: SyntheticStaff,
      resolve: ->(_) { nil }, eligible: ->(_) { true })
    assert_raises(Strongroom::ConfigurationError) {
      Strongroom::Rails::Registry.new(Rails.application.config.x.strongroom_accounts.fetch(:users), staff)
    }
    assert_raises(Strongroom::ConfigurationError) {
      Strongroom::Rails::Account.new(client: @users_client, table: "admin_users", model: SyntheticUser,
        resolve: ->(_) { @user }, eligible: ->(_) { true })
    }
    assert_raises(ActionController::RoutingError) { AdapterTestApp.routes.recognize_path("/register", method: :post) }
    refute_includes ActiveSupport::JSON.encode(Strongroom::Token.new(wire)), wire
    filter = ActiveSupport::ParameterFilter.new(Rails.application.config.filter_parameters)
    filtered = filter.filter("identity" => "same@example.test", "password" => "x", "identity_kind" => "email",
      "current_password" => "x", "new_password" => "y", "recovery_token" => "srr1_x")
    assert_equal ["[FILTERED]"], filtered.values.uniq
  end

  def test_password_change_replaces_the_cookie_and_keeps_the_user_signed_in
    assert_equal 200, login.status
    old = @browser.cookie_jar["strongroom_users"]
    change = ->(current, new, csrf: @csrf) {
      @browser.post("https://www.example.com/password", JSON.generate(current_password: current, new_password: new),
        {"CONTENT_TYPE" => "application/json", "HTTP_X_CSRF_TOKEN" => csrf})
      @browser.last_response
    }
    assert_equal({"error" => "csrf required"}, JSON.parse(change.("user-password", "a new password", csrf: "x").body))
    assert_equal 401, change.("wrong-password", "a new password").status
    assert_equal old, @browser.cookie_jar["strongroom_users"], "a refused change keeps the session's cookie"
    reply = change.("user-password", "a new password")
    assert_equal [200, {"id" => 42}], [reply.status, JSON.parse(reply.body)]
    assert_equal [[:post, "/accounts/users/auth/password"], [:get, "/accounts/users/me"]],
      @users_transport.requests.last(2), "the rotated session is confirmed before its cookie is issued"
    replacement = @browser.cookie_jar["strongroom_users"]
    refute_equal old, replacement
    refute_includes replacement, "sr1_"
    @browser.get("https://www.example.com/me")
    assert_equal 200, @browser.last_response.status, "the user stays signed in"
    @browser.set_cookie("strongroom_users=#{old}; Path=/; Secure; HttpOnly", URI("https://www.example.com/"))
    @browser.get("https://www.example.com/me")
    assert_equal 401, @browser.last_response.status
    assert_equal 401, login.status, "the old password is gone"
    assert_equal 200, login(password: "a new password").status
  end

  def test_recovery_links_need_only_the_service_key_never_registration
    service = service_transport(response(status: 201, data: {"token" => "srr1_#{"A" * 42}Q",
      "expires_at" => "2099-01-01T00:00:00Z", "user_id" => fixture("session")["user_id"]}))
    keyed = client(QueueTransport.new, namespace: "staff", org_id: SecureRandom.uuid, app_id: SecureRandom.uuid,
      service: service)
    staff = Strongroom::Rails::Account.new(client: keyed, table: "staff", model: SyntheticStaff,
      resolve: ->(_) {}, eligible: ->(_) { true })
    refute staff.register
    recovery = staff.issue_recovery(identity: "staff@example.test")
    assert_kind_of Strongroom::Recovery, recovery
    assert_equal ["/accounts/staff/service/recoveries"], service.requests.map { it[:path] }
    admin = Rails.application.config.x.strongroom_accounts.fetch(:admin)
    assert_match(/no service_endpoint/, assert_raises(Strongroom::ConfigurationError) {
      admin.issue_recovery(identity: "admin@example.test")
    }.message)
  end

  def test_account_control_needs_only_the_service_key
    user = fixture("session")["user_id"]
    service = service_transport(response(data: {"state" => "Suspended", "changed" => true, "revoked_sessions" => 1}),
      response(data: {"state" => "Active", "changed" => true}), response(data: {"revoked_sessions" => 0}),
      response(data: {"devices" => []}), response(data: {"changed" => true}),
      response(data: {"revoked" => true, "revoked_sessions" => 1, "revoked_grants" => 0}))
    keyed = client(QueueTransport.new, namespace: "staff", org_id: SecureRandom.uuid, app_id: SecureRandom.uuid,
      service: service)
    staff = Strongroom::Rails::Account.new(client: keyed, table: "staff", model: SyntheticStaff,
      resolve: ->(_) {}, eligible: ->(_) { true })
    assert_equal 1, staff.suspend(user_id: user).revoked_sessions
    assert staff.reinstate(user_id: user).changed
    assert_equal 0, staff.revoke_sessions(user_id: user)
    device = SecureRandom.uuid
    assert_empty staff.devices(user_id: user)
    assert staff.rename_device(user_id: user, device_id: device, label: "Desk")
    assert staff.revoke_device(user_id: user, device_id: device).revoked
    assert_equal %w[suspensions reinstatements revocations devices devices/labels devices/revocations]
      .map { "/accounts/staff/service/#{it}" }, service.requests.map { it[:path].split("?").first }
  end
end
