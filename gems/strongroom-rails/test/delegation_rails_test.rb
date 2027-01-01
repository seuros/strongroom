# frozen_string_literal: true

require_relative "test_helper"
require_relative "support/rails_app"
require "active_support/cache"

class DelegationRailsTest < Minitest::Test
  include AdapterCase
  D = Strongroom::Delegation

  ORIGIN = "https://www.example.com"
  RESOURCE = "#{ORIGIN}/mcp"
  CLIENT = "0193a0b0-0000-7000-8000-000000000001"
  TOKEN_ID = "0193a0b0-0000-7000-8000-000000000003"
  REDIRECT = "https://claude.ai/api/mcp/auth_callback"
  CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  APPROVAL = {"redirect_uri" => REDIRECT, "client_name" => "<b>Claude</b>", "client_origin" => "dynamic"}.freeze

  MEMBER_B = "00000000-0000-7000-8000-0000000000b2"

  def setup
    super
    member_a = fixture("session")["user_id"]
    @user_b = SyntheticUser.new(43)
    users = account(@users_client, SyntheticUser, register: true) { |subject|
      {member_a => @user, MEMBER_B => @user_b}[subject.user_id]
    }
    Rails.application.config.x.strongroom_accounts = Strongroom::Rails::Registry.new(users)
    @cache = ActiveSupport::Cache::MemoryStore.new
    config = D::Config.new(issuer: ORIGIN, resources: [RESOURCE], scopes_supported: %w[mcp mcp:write],
      resource_default_scopes: {RESOURCE => ["mcp"]})
    Rails.application.config.x.strongroom_delegation = D::Adapter.new(config: config, client: @users_client,
      store: D::CacheStore.new(@cache))
  end

  def teardown
    Rails.application.config.x.strongroom_delegation = nil
  end

  # The kernel now answers for another member of the same namespace.
  def switch_member(user_id)
    metadata = @users_transport.instance_variable_get(:@metadata)
    @users_transport.instance_variable_set(:@metadata, metadata.merge("user_id" => user_id))
  end

  def session_cookie = @browser.cookie_jar["_strongroom_test_session"]

  def restore_session_cookie(value)
    @browser.set_cookie("_strongroom_test_session=#{value}; Path=/; Secure; HttpOnly", URI("#{ORIGIN}/"))
  end

  def code_issued(byte = 9)
    code = secret("sra1_", byte)
    @service_transport.push(response(status: 201, data: {"code" => code, "expires_at" => "2099-01-01T00:00:00Z"}))
    code
  end

  def codes_requested = @service_transport.requests.count { it[:path].end_with?("/codes") }

  def secret(prefix, byte = 9) = "#{prefix}#{Base64.urlsafe_encode64(byte.chr * 32, padding: false)}"
  def last = @browser.last_response
  def json = JSON.parse(last.body)

  def authorize_query(extra = "")
    "response_type=code&client_id=#{CLIENT}&redirect_uri=#{CGI.escape(REDIRECT)}&code_challenge=#{CHALLENGE}" \
      "&code_challenge_method=S256&state=xyz#{extra}"
  end

  def consent(extra = "")
    @service_transport.push(response(data: APPROVAL))
    @browser.get("#{ORIGIN}/oauth/authorize?#{authorize_query(extra)}")
    assert_equal 200, last.status, last.body
    json
  end

  def decide(transaction, decision, csrf: @csrf, browser: @browser, extra: {})
    browser.post("#{ORIGIN}/oauth/authorize", {transaction: transaction, decision: decision,
                                               authenticity_token: csrf}.merge(extra))
    browser.last_response
  end

  def test_discovery_documents_come_from_configuration
    @browser.get("#{ORIGIN}/.well-known/oauth-authorization-server")
    assert_equal 200, last.status
    assert_equal "no-store", last.headers["cache-control"]
    assert_equal ORIGIN, json["issuer"]
    assert_equal "#{ORIGIN}/oauth/token", json["token_endpoint"]
    assert_equal true, json["authorization_response_iss_parameter_supported"]
    @browser.get("#{ORIGIN}/.well-known/oauth-protected-resource/mcp")
    assert_equal({"resource" => RESOURCE, "authorization_servers" => [ORIGIN], "scopes_supported" => %w[mcp mcp:write],
                  "bearer_methods_supported" => ["header"]}, json)
    @browser.get("#{ORIGIN}/.well-known/oauth-protected-resource/other")
    assert_equal 404, last.status
    @browser.get("#{ORIGIN}/.well-known/oauth-protected-resource")
    assert_equal 404, last.status
    assert_empty @service_transport.requests
  end

  def test_registration_validates_then_registers_a_dynamic_client
    @service_transport.push(response(status: 201, data: {"client_id" => CLIENT, "name" => "Claude",
      "redirect_uris" => [REDIRECT]}))
    body = {client_name: "Claude", redirect_uris: [REDIRECT], token_endpoint_auth_method: "none", origin: "preregistered"}
    @browser.post("#{ORIGIN}/oauth/register", JSON.generate(body), {"CONTENT_TYPE" => "application/json"})
    assert_equal 201, last.status
    assert_equal [CLIENT, "none"], [json["client_id"], json["token_endpoint_auth_method"]]
    assert_equal({"name" => "Claude", "redirect_uris" => [REDIRECT]}, JSON.parse(@service_transport.requests.last[:body]))
    @browser.post("#{ORIGIN}/oauth/register", JSON.generate(body.except(:token_endpoint_auth_method)),
      {"CONTENT_TYPE" => "application/json"})
    assert_equal [400, "invalid_client_metadata"], [last.status, json["error"]]
    @browser.post("#{ORIGIN}/oauth/register", "x" * 20_000, {"CONTENT_TYPE" => "application/json"})
    assert_equal 400, last.status
    @service_transport.push(response(status: 429, data: {"error" => "client_quota_exceeded"},
      headers: {"retry-after" => "60"}))
    @browser.post("#{ORIGIN}/oauth/register", JSON.generate(body), {"CONTENT_TYPE" => "application/json"})
    assert_equal [503, "temporarily_unavailable", "60"], [last.status, json["error"], last.headers["retry-after"]]
    assert_equal 2, @service_transport.requests.size
  end

  def test_the_token_endpoint_is_form_only_and_never_cached
    tokens = {"grant_id" => CLIENT, "access_token" => secret("srd1_"), "access_expires_at" => (Time.now + 3600).utc.iso8601,
              "refresh_token" => secret("srf1_"), "refresh_expires_at" => (Time.now + 86_400).utc.iso8601,
              "resource" => RESOURCE, "scope" => "mcp"}
    @service_transport.push(response(data: tokens), response(status: 400, data: {"error" => "invalid_grant"}))
    form = "grant_type=authorization_code&client_id=#{CLIENT}&code=sra1_c&code_verifier=#{"v" * 43}"
    @browser.post("#{ORIGIN}/oauth/token", form, {"CONTENT_TYPE" => "application/x-www-form-urlencoded"})
    assert_equal 200, last.status
    assert_equal ["no-store", "no-cache"], [last.headers["cache-control"], last.headers["pragma"]]
    assert_equal [secret("srd1_"), "Bearer", "mcp"], json.values_at("access_token", "token_type", "scope")
    assert_includes 3598..3600, json["expires_in"]
    @browser.post("#{ORIGIN}/oauth/token", form, {"CONTENT_TYPE" => "application/x-www-form-urlencoded"})
    assert_equal [400, {"error" => "invalid_grant"}], [last.status, json]
    @browser.post("#{ORIGIN}/oauth/token", JSON.generate(grant_type: "authorization_code"),
      {"CONTENT_TYPE" => "application/json"})
    assert_equal [400, "invalid_request"], [last.status, json["error"]]
    @browser.get("#{ORIGIN}/oauth/token")
    assert_equal 404, last.status
    assert_equal 2, @service_transport.requests.size
  end

  def test_consent_keeps_the_transaction_server_side_and_approval_uses_only_its_fields
    assert_equal 200, login.status
    page = consent("&scope=mcp")
    assert_equal ["<b>Claude</b>", "claude.ai", false, "mcp"], page.values_at("client_name", "host", "verified", "scope")
    assert_equal "no-store", last.headers["cache-control"]
    assert_nil last.headers["access-control-allow-origin"]
    check = JSON.parse(@service_transport.requests.last[:body])
    assert_equal RESOURCE, check["resource"], "an omitted resource is the configured default"
    cookie = @browser.cookie_jar["_strongroom_test_session"].to_s
    refute_empty cookie
    refute_includes cookie, page["transaction"]
    code = secret("sra1_")
    @service_transport.push(response(status: 201, data: {"code" => code, "expires_at" => "2099-01-01T00:00:00Z"}))
    device = SecureRandom.uuid
    ["not-a-uuid", Strongroom::Client::NIL_UUID].each do |bad|
      assert_equal [400, {"error" => "transaction_invalid"}],
        [decide(page["transaction"], "approve", extra: {device: bad}).status, json],
        "a malformed device leaves the transaction in place"
    end
    reply = decide(page["transaction"], "approve", extra: {redirect_uri: "https://evil.test/cb",
      scope: "mcp mcp:write", client_id: "other", resource: "https://evil.test", device: device})
    assert_equal 302, reply.status
    assert_equal "#{REDIRECT}?code=#{code}&state=xyz&iss=https%3A%2F%2Fwww.example.com", reply.headers["location"]
    assert_equal "no-store", reply.headers["cache-control"]
    sent = JSON.parse(@service_transport.requests.last[:body])
    assert_equal({"session_token" => @users_transport.token, "client_id" => CLIENT, "redirect_uri" => REDIRECT,
                  "resource" => RESOURCE, "code_challenge" => CHALLENGE, "approved_scope" => "mcp",
                  "client_device_id" => device}, sent)
    requests = @service_transport.requests.size
    assert_equal [400, {"error" => "transaction_invalid"}], [decide(page["transaction"], "approve").status, json],
      "a transaction is consumed once"
    assert_equal requests, @service_transport.requests.size
  end

  def test_an_omitted_scope_gets_the_resources_default
    assert_equal 200, login.status
    assert_equal "mcp", consent["scope"]
  end

  def test_deny_redirects_with_access_denied_and_asks_strongroom_nothing
    assert_equal 200, login.status
    page = consent
    requests = @service_transport.requests.size
    reply = decide(page["transaction"], "deny", extra: {device: ""})
    assert_equal 302, reply.status
    assert_equal "#{REDIRECT}?error=access_denied&state=xyz&iss=https%3A%2F%2Fwww.example.com", reply.headers["location"]
    assert_equal requests, @service_transport.requests.size
  end

  def test_a_valid_request_without_a_member_asks_for_login_and_keeps_nothing
    @service_transport.push(response(data: APPROVAL))
    @browser.get("#{ORIGIN}/oauth/authorize?#{authorize_query}")
    assert_equal [400, {"error" => "login_required"}], [last.status, json]
    assert_equal 0, @cache.instance_variable_get(:@data).size
  end

  def test_the_decision_needs_this_browser_and_csrf
    assert_equal 200, login.status
    page = consent
    assert_equal 422, decide(page["transaction"], "approve", csrf: "forged").status
    other = Rack::Test::Session.new(Rack::MockSession.new(AdapterTestApp, "www.example.com"))
    other.get("#{ORIGIN}/csrf")
    other_csrf = JSON.parse(other.last_response.body)["token"]
    assert_equal({"error" => "no_browser_session"}, JSON.parse(decide(page["transaction"], "approve", csrf: other_csrf,
      browser: other).body))
    assert_equal({"error" => "transaction_invalid"}, JSON.parse(decide(page["transaction"], "maybe").body))
    assert_equal 0, codes_requested
    code = code_issued
    reply = decide(page["transaction"], "approve")
    assert_equal 302, reply.status, "still in place for its own browser and member"
    assert_includes reply.headers["location"], "code=#{code}"
  end

  def test_a_consent_left_open_across_a_member_switch_cannot_issue_a_code
    assert_equal 200, login.status
    page = consent
    form_session = session_cookie
    switch_member(MEMBER_B)
    assert_equal 200, login.status
    assert_equal({"id" => 43}, json)
    # Login dropped the browser nonce the old consent was bound to...
    assert_equal({"error" => "no_browser_session"}, JSON.parse(decide(page["transaction"], "approve").body))
    # ...and with the nonce back (a session the helper did not clear), the
    # transaction is still A's: B's session cannot consume it.
    restore_session_cookie(form_session)
    assert_equal({"error" => "transaction_invalid"}, JSON.parse(decide(page["transaction"], "approve").body))
    assert_equal({"error" => "transaction_invalid"}, JSON.parse(decide(page["transaction"], "deny").body))
    assert_equal 0, codes_requested
    # B approves only a consent B saw, with B's own session token.
    page = consent
    code_issued
    assert_equal 302, decide(page["transaction"], "approve").status
    assert_equal @users_transport.token, JSON.parse(@service_transport.requests.last[:body])["session_token"]
  end

  def test_a_consume_refused_inside_a_database_transaction_leaves_the_consent
    open = true
    connection = Object.new
    connection.define_singleton_method(:transaction_open?) { open }
    handler = Struct.new(:pools) { def connection_pool_list = pools }.new([Struct.new(:active_connection?).new(connection)])
    delete = D::CacheStore.outside_transactions(->(name) { @cache.delete(name) }, connection_handler: handler)
    adapter = Rails.application.config.x.strongroom_delegation
    Rails.application.config.x.strongroom_delegation = D::Adapter.new(config: adapter.config, client: adapter.client,
      store: D::CacheStore.new(@cache, atomic_delete: delete))
    assert_equal 200, login.status
    page = consent
    reply = decide(page["transaction"], "approve")
    assert_equal [503, {"error" => "temporarily_unavailable"}], [reply.status, JSON.parse(reply.body)]
    assert_equal 0, codes_requested
    open = false
    code_issued
    assert_equal 302, decide(page["transaction"], "approve").status, "left in place, consumed once outside"
    assert_equal({"error" => "transaction_invalid"}, JSON.parse(decide(page["transaction"], "approve").body))
  end

  def test_rotation_keeps_a_pending_consent_and_logout_drops_it
    assert_equal 200, login.status
    page = consent
    before = @users_transport.token
    @browser.post("#{ORIGIN}/rotate", {}, {"HTTP_X_CSRF_TOKEN" => @csrf})
    assert_equal 200, last.status
    refute_equal before, @users_transport.token
    code_issued
    assert_equal 302, decide(page["transaction"], "approve").status, "the same member after rotation"
    assert_equal @users_transport.token, JSON.parse(@service_transport.requests.last[:body])["session_token"]
    page = consent
    @browser.delete("#{ORIGIN}/logout", {}, {"HTTP_X_CSRF_TOKEN" => @csrf})
    assert_equal 204, last.status
    assert_equal({"error" => "no_browser_session"}, JSON.parse(decide(page["transaction"], "approve").body))
    assert_equal 1, codes_requested
  end

  def test_errors_stay_local_unless_strongroom_validated_the_redirect
    @service_transport.push(response(status: 400, data: {"error" => "invalid_request", "reason" => "unknown_client"}))
    @browser.get("#{ORIGIN}/oauth/authorize?#{authorize_query}")
    assert_equal [400, {"error" => "unknown_client"}], [last.status, json]
    assert_nil last.headers["location"]
    @browser.get("#{ORIGIN}/oauth/authorize?#{authorize_query}&client_id=#{CLIENT}")
    assert_equal({"error" => "missing_client"}, json)
    @service_transport.push(response(status: 400, data: {"error" => "invalid_target", "reason" => "unlisted_resource",
      "redirect_uri" => "http://127.0.0.1:5000/cb"}))
    @browser.get("#{ORIGIN}/oauth/authorize?#{authorize_query}")
    assert_equal 302, last.status
    assert_equal "http://127.0.0.1:5000/cb?error=invalid_target&state=xyz&iss=https%3A%2F%2Fwww.example.com",
      last.headers["location"]
    @service_transport.push(response(status: 503, data: {"error" => "server busy"}))
    @browser.get("#{ORIGIN}/oauth/authorize?#{authorize_query}")
    assert_equal [503, {"error" => "temporarily_unavailable"}], [last.status, json]
  end

  def grant_item = {"grant_id" => TOKEN_ID, "client_id" => CLIENT, "client_name" => "Claude", "client_origin" => "dynamic",
                    "resource" => RESOURCE, "approved_scope" => "mcp", "created_at" => "2026-12-01T00:00:00Z",
                    "last_used_at" => nil}

  def test_connected_apps_are_the_members_own_and_disconnect_retries_one_operation
    @browser.get("#{ORIGIN}/settings/apps")
    assert_equal 401, last.status
    assert_equal 200, login.status
    user = fixture("session")["user_id"]
    @service_transport.push(response(data: {"grants" => [grant_item], "next_cursor" => nil}))
    @browser.get("#{ORIGIN}/settings/apps?user_id=00000000-0000-7000-8000-000000000099&limit=10")
    assert_equal [{"client_id" => CLIENT, "name" => "Claude"}], json["apps"]
    assert_equal "/accounts/users/service/delegation/grants?user_id=#{user}&limit=10",
      @service_transport.requests.last[:path], "the session's member, never a user_id parameter"
    @service_transport.push(response(status: 503, data: {"error" => "server busy"}, headers: {"retry-after" => "1"}),
      response(data: {"revoked_grants" => 1}))
    @browser.post("#{ORIGIN}/settings/apps/disconnect", {client_id: CLIENT, authenticity_token: @csrf})
    assert_equal({"revoked" => 1}, json)
    bodies = @service_transport.requests.last(2).map { JSON.parse(it[:body]) }
    assert_equal bodies.first, bodies.last, "a retry reuses the click's operation ID"
    assert_match D::UUID_V7, bodies.first["operation_id"]
    assert_equal user, bodies.first["user_id"]
    requests = @service_transport.requests.size
    @browser.post("#{ORIGIN}/settings/apps/disconnect", {client_id: CLIENT, authenticity_token: "forged"})
    assert_equal 422, last.status
    assert_equal requests, @service_transport.requests.size
  end

  def test_one_grant_is_ended_for_the_sessions_member_only
    assert_equal 200, login.status
    @service_transport.push(response(data: {"revoked" => true}))
    @browser.post("#{ORIGIN}/settings/apps/grants/revoke", {grant_id: CLIENT, user_id: MEMBER_B, authenticity_token: @csrf})
    assert_equal({"revoked" => true}, json)
    request = @service_transport.requests.last
    assert_equal "/accounts/users/service/delegation/grants/revocations", request[:path]
    assert_equal({"user_id" => fixture("session")["user_id"], "grant_id" => CLIENT}, JSON.parse(request[:body]),
      "the session's member, never a user_id parameter")
    requests = @service_transport.requests.size
    @browser.post("#{ORIGIN}/settings/apps/grants/revoke", {grant_id: CLIENT, authenticity_token: "forged"})
    assert_equal 422, last.status
    assert_equal requests, @service_transport.requests.size
  end

  def test_the_revocation_endpoint_is_routed_form_only_and_answers_preflights
    @service_transport.push(response(data: {"revoked" => true}))
    form = {"CONTENT_TYPE" => "application/x-www-form-urlencoded"}
    @browser.post("#{ORIGIN}/oauth/revoke", "client_id=#{CLIENT}&token=srf1_x", form)
    assert_equal [200, "", "no-store", "*"], [last.status, last.body, last.headers["cache-control"],
      last.headers["access-control-allow-origin"]]
    assert_equal({"client_id" => CLIENT, "token" => "srf1_x"}, JSON.parse(@service_transport.requests.last[:body]))
    @browser.post("#{ORIGIN}/oauth/revoke", JSON.generate(token: "srf1_x"), {"CONTENT_TYPE" => "application/json"})
    assert_equal [400, "invalid_request"], [last.status, json["error"]]
    ["/oauth/revoke", "/oauth/token", "/oauth/register", "/.well-known/oauth-authorization-server",
     "/.well-known/oauth-protected-resource/mcp"].each do |path|
      @browser.options("#{ORIGIN}#{path}", {}, {"HTTP_ORIGIN" => "https://client.example",
        "HTTP_ACCESS_CONTROL_REQUEST_METHOD" => "POST"})
      assert_equal [204, "*", "600"], [last.status, last.headers["access-control-allow-origin"],
        last.headers["access-control-max-age"]], path
    end
    @browser.options("#{ORIGIN}/oauth/authorize")
    assert_equal 404, last.status, "the authorization endpoint is never readable across origins"
    @browser.get("#{ORIGIN}/.well-known/oauth-authorization-server")
    assert_equal ["#{ORIGIN}/oauth/revoke", "*"], [json["revocation_endpoint"], last.headers["access-control-allow-origin"]]
    assert_equal 1, @service_transport.requests.size
  end

  def test_personal_tokens_are_managed_with_the_members_session
    assert_equal 200, login.status
    token = secret("srp1_")
    @service_transport.push(response(status: 201, data: {"token_id" => TOKEN_ID, "token" => token,
      "expires_at" => "2099-01-01T00:00:00Z"}))
    @browser.post("#{ORIGIN}/settings/tokens", {name: "Claude Code", authenticity_token: @csrf})
    assert_equal({"id" => TOKEN_ID, "token" => token}, json)
    assert_equal({"session_token" => @users_transport.token, "name" => "Claude Code", "scope" => "mcp",
                  "resource" => RESOURCE}, JSON.parse(@service_transport.requests.last[:body]))
    requests = @service_transport.requests.size
    @browser.post("#{ORIGIN}/settings/tokens", {name: "x", scope: "admin", authenticity_token: @csrf})
    assert_equal 400, last.status, "a scope outside the resource's allowlist"
    assert_equal requests, @service_transport.requests.size
    @service_transport.push(response(data: {"expires_at" => "2099-02-01T00:00:00Z"}),
      response(data: {"token_id" => CLIENT, "token" => secret("srp1_", 3), "expires_at" => "2099-02-01T00:00:00Z"}),
      response(status: 204, headers: {"content-type" => nil}),
      response(status: 404, data: {"error" => "not_found"}),
      response(data: {"personal_tokens" => [], "next_cursor" => nil}))
    @browser.post("#{ORIGIN}/settings/tokens/#{TOKEN_ID}/renew", {authenticity_token: @csrf})
    assert_equal "2099-02-01T00:00:00Z", Time.iso8601(json["expires_at"]).utc.iso8601
    @browser.post("#{ORIGIN}/settings/tokens/#{TOKEN_ID}/rotate", {authenticity_token: @csrf})
    assert_equal CLIENT, json["id"]
    @browser.delete("#{ORIGIN}/settings/tokens/#{TOKEN_ID}", {authenticity_token: @csrf})
    assert_equal 204, last.status
    @browser.post("#{ORIGIN}/settings/tokens/#{TOKEN_ID}/renew", {authenticity_token: @csrf})
    assert_equal 404, last.status
    @browser.get("#{ORIGIN}/settings/tokens")
    assert_equal({"tokens" => []}, json)
    @browser.post("#{ORIGIN}/settings/tokens/#{TOKEN_ID}/renew", {authenticity_token: "forged"})
    assert_equal 422, last.status
  end

  def introspection(scope)
    {"active" => true, "kind" => "grant", "grant_id" => TOKEN_ID, "client_id" => CLIENT,
     "user_id" => fixture("session")["user_id"], "scope" => scope, "expires_at" => "2099-01-01T00:00:00Z",
     "identity_verified" => true}
  end

  def test_the_protected_resource_introspects_with_the_configured_resource
    challenge = %(Bearer resource_metadata="#{ORIGIN}/.well-known/oauth-protected-resource/mcp")
    @browser.get("#{ORIGIN}/mcp")
    assert_equal [401, challenge], [last.status, last.headers["www-authenticate"]]
    @service_transport.push(response(data: introspection("mcp")), response(data: introspection("mcp")),
      response(data: introspection("mcp mcp:write")), response(status: 503, data: {"error" => "server busy"}))
    @browser.get("#{ORIGIN}/mcp", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x", "HTTP_HOST" => "www.example.com"})
    assert_equal({"kind" => "grant", "user_id" => fixture("session")["user_id"], "scope" => "mcp"}, json)
    assert_equal({"access_token" => "srd1_x", "resource" => RESOURCE}, JSON.parse(@service_transport.requests.last[:body]))
    @browser.post("#{ORIGIN}/mcp/write", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x"})
    assert_equal 403, last.status
    assert_equal %(Bearer error="insufficient_scope", scope="mcp:write", resource_metadata="#{ORIGIN}/.well-known/oauth-protected-resource/mcp"),
      last.headers["www-authenticate"]
    @browser.post("#{ORIGIN}/mcp/write", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x"})
    assert_equal 204, last.status
    @browser.get("#{ORIGIN}/mcp", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x"})
    assert_equal 503, last.status, "fail closed"
    @browser.get("#{ORIGIN}/me", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x"})
    assert_equal 401, last.status, "outside path: the middleware does nothing"
    assert_equal 4, @service_transport.requests.size
  end

  def test_no_spelling_of_the_protected_path_reaches_the_action_without_a_token
    challenge = %(Bearer resource_metadata="#{ORIGIN}/.well-known/oauth-protected-resource/mcp")
    McpController.served = 0
    ["/mcp", "//mcp", "/mcp/", "/%6Dcp", "/%6dcp", "/x/../mcp", "/./mcp", "///mcp//", "/tools"].each do |path|
      @browser.get("#{ORIGIN}#{path}")
      assert_includes [401, 404], last.status, path
      assert_equal challenge, last.headers["www-authenticate"], path if last.status == 401
    end
    assert_equal 0, McpController.served, "the protected action never ran"
    assert_empty @service_transport.requests
    # Off the middleware's path, the route-bound guard introspects by itself.
    @service_transport.push(response(data: introspection("mcp")), response(data: {"active" => false}),
      response(data: introspection("other")))
    @browser.get("#{ORIGIN}/tools", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x"})
    assert_equal [200, fixture("session")["user_id"]], [last.status, json["user_id"]]
    assert_equal({"access_token" => "srd1_x", "resource" => RESOURCE}, JSON.parse(@service_transport.requests.last[:body]))
    @browser.get("#{ORIGIN}/tools", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x"})
    assert_equal 401, last.status
    @browser.get("#{ORIGIN}/tools", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x"})
    assert_equal 403, last.status, "the guard's own scope"
    assert_equal 1, McpController.served
  end

  def test_the_guard_reuses_the_middlewares_principal
    @service_transport.push(response(data: introspection("mcp")))
    @browser.get("#{ORIGIN}//mcp/", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x"})
    assert_equal 200, last.status
    assert_equal 1, @service_transport.requests.size, "introspected once, by the middleware"
  end

  def test_a_principal_is_reused_only_by_the_adapter_that_established_it
    partner_service = service_transport
    partner_client = client(QueueTransport.new, namespace: "partners", service: partner_service,
      org_id: "00000000-0000-7000-8000-000000000021", app_id: "00000000-0000-7000-8000-000000000022")
    default = Rails.application.config.x.strongroom_delegation
    Rails.application.config.x.strongroom_partner_delegation = D::Adapter.new(config: default.config,
      client: partner_client, store: D::MemoryStore.new)
    # The middleware's adapter accepts the token; the action's own refuses it.
    @service_transport.push(response(data: introspection("mcp")))
    partner_service.push(response(data: {"active" => false}))
    @browser.get("#{ORIGIN}/mcp/partner", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x"})
    assert_equal 401, last.status
    assert_includes last.headers["www-authenticate"], %(error="invalid_token")
    assert_equal 1, @service_transport.requests.size, "the middleware asked its adapter"
    assert_equal 1, partner_service.requests.size, "and the action asked its own"
    assert_equal "/accounts/partners/service/delegation/introspections", partner_service.requests.first[:path]
    assert_equal({"access_token" => "srd1_x", "resource" => RESOURCE}, JSON.parse(partner_service.requests.first[:body]))
    # Accepted by both: each asked once, the action answers with its own principal.
    @service_transport.push(response(data: introspection("mcp")))
    partner_service.push(response(data: introspection("mcp").merge("user_id" => MEMBER_B)))
    @browser.get("#{ORIGIN}/mcp/partner", {}, {"HTTP_AUTHORIZATION" => "Bearer srd1_x"})
    assert_equal [200, {"user_id" => MEMBER_B}], [last.status, json]
    assert_equal [2, 2], [@service_transport.requests.size, partner_service.requests.size]
  ensure
    Rails.application.config.x.strongroom_partner_delegation = nil
  end

  def test_a_principal_from_another_token_is_never_reused
    adapter = Rails.application.config.x.strongroom_delegation
    principal = D::Principal.new(kind: :grant, user_id: MEMBER_B, grant_id: TOKEN_ID, client_id: CLIENT, token_id: nil,
      scope: "mcp", expires_at: Time.now + 60, identity_verified: true)
    verdict = D::BearerAuth::Verdict.new(adapter: adapter, resource: RESOURCE, token_digest: D::BearerAuth.digest("srd1_other"))
    assert verdict.for?(adapter, RESOURCE, "srd1_other")
    refute verdict.for?(adapter, RESOURCE, "srd1_x")
    refute verdict.for?(adapter, "https://www.example.com/other", "srd1_other")
    refute verdict.for?(D::Adapter.new(config: adapter.config, client: adapter.client, store: D::MemoryStore.new), RESOURCE,
      "srd1_other"), "an equal adapter is not the same adapter"
    refute verdict.for?(adapter, RESOURCE, :missing)
    refute_includes verdict.inspect, "srd1_other"
    @service_transport.push(response(data: {"active" => false}))
    env = {D::BearerAuth::ENV_KEY => principal, D::BearerAuth::RESOURCE_KEY => RESOURCE, D::BearerAuth::VERDICT_KEY => verdict,
           "HTTP_AUTHORIZATION" => "Bearer srd1_x"}
    @browser.get("#{ORIGIN}/tools", {}, env)
    assert_equal 401, last.status, "a planted principal for another token is introspected again"
    assert_equal 1, @service_transport.requests.size
  end

  def test_credentials_are_filtered_from_parameters
    filters = Rails.application.config.filter_parameters
    %i[session_token access_token refresh_token code_verifier client_secret].each { assert_includes filters, it }
    filtered = ActiveSupport::ParameterFilter.new(filters).filter(
      "code" => "sra1_x", "postcode" => "1000", "country_code" => "MA", "code_verifier" => "v", "codes" => "a"
    )
    assert_equal({"code" => "[FILTERED]", "postcode" => "1000", "country_code" => "MA", "code_verifier" => "[FILTERED]",
                  "codes" => "a"}, filtered)
  end
end
