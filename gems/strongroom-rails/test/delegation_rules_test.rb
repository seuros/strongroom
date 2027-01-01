# frozen_string_literal: true

require_relative "test_helper"
require "active_support"
require "active_support/cache"
require "rack/mock"

# The adapter's own rules and answers, beside the shared conformance vectors.
class DelegationRulesTest < Minitest::Test
  include Fixtures
  D = Strongroom::Delegation

  ISSUER = "https://rog.usaid.com"
  RESOURCE = "https://rog.usaid.com/mcp"
  CLIENT = "0193a0b0-0000-7000-8000-000000000001"
  REDIRECT = "https://claude.ai/api/mcp/auth_callback"
  CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  USER = "00000000-0000-7000-8000-000000000004"

  def config(**options) = D::Config.new(issuer: ISSUER, resources: [RESOURCE], scopes_supported: %w[mcp read], **options)

  def validated(state: "xyz")
    D::Authorization::ValidatedRequest.new(client_id: CLIENT, redirect_uri: REDIRECT, resource: RESOURCE,
      code_challenge: CHALLENGE, scope: "mcp", state: state, client_name: "Claude", client_origin: "dynamic")
  end

  def test_resources_have_one_canonical_spelling
    ["https://rog.usaid.com/mcp", "https://rog.usaid.com", "https://a.test/mcp/", "https://a.test:8443/mcp",
     "https://127.0.0.1/mcp", "https://a.test/a%20b"].each { assert D::Resource.canonical?(it), it }
    ["", "https://a.test/#{"x" * 512}", "http://a.test/mcp", "HTTPS://a.test/mcp", "https://a.test/mcp#x",
     "https://a.test/mcp?x=1", "https://a.test/mcp?", "https://u@a.test/mcp", "https://a.test/m p", "mcp", "https://",
     "https://A.test/mcp", "https://a.test:443/mcp", "https://a.test/", "https://a.test/a/../mcp", "https://127.1/mcp",
     "https://a.test:0/mcp", "https://a.test:08443/mcp", "https://a.test\\mcp", nil].each do
      refute D::Resource.canonical?(it), it.inspect
    end
  end

  def test_scope_syntax_follows_rfc_6749
    ["", "read", "read write", "mcp:tools files/read", "a!#[]~", "a" * 1024].each { assert D::Scope.valid?(it), it }
    [" ", "read ", " read", "read  write", "re\"ad", "re\\ad", "réad", "a\tb", "read read", "a" * 1025, nil].each do
      refute D::Scope.valid?(it), it.inspect
    end
    assert D::Scope.subset?("write read", "read write")
    assert D::Scope.subset?("", "")
    refute D::Scope.subset?("read", "")
    refute D::Scope.subset?("read  write", "read write"), "malformed requests are never subsets"
    assert_equal %w[a b], D::Scope.tokens("a b")
  end

  def test_pkce_is_s256_only
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert_equal CHALLENGE, D::PKCE.s256_challenge(verifier)
    assert D::PKCE.verifier_matches?(verifier, CHALLENGE)
    refute D::PKCE.verifier_matches?(verifier, verifier), "plain is refused"
    refute D::PKCE.verifier_matches?("short", CHALLENGE)
    assert D::PKCE.verifier?("Az09-._~" * 16)
    refute D::PKCE.verifier?("a" * 42)
    refute D::PKCE.verifier?("a" * 129)
    ["+", "/", "=", " ", "%", "é"].each { refute D::PKCE.verifier?("a" * 43 + it) }
    refute D::PKCE.challenge?("A" * 42 + "=")
  end

  def test_configuration_is_canonical_and_documents_follow_it
    [["http://rog.usaid.com", [RESOURCE]], [ISSUER, []], [ISSUER, ["https://ROG.usaid.com/mcp"]],
     [ISSUER, [RESOURCE, RESOURCE]], [ISSUER, Array.new(17) { "https://a.test/#{it}" }]].each do |issuer, resources|
      assert_raises(Strongroom::ConfigurationError) { D::Config.new(issuer: issuer, resources: resources, scopes_supported: []) }
    end
    assert_raises(Strongroom::ConfigurationError) { config(resource_scopes: {RESOURCE => ["admin"]}) }
    assert_raises(Strongroom::ConfigurationError) { config(resource_scopes: {"https://other.test" => ["mcp"]}) }
    assert_raises(Strongroom::ConfigurationError) { config(resource_default_scopes: {RESOURCE => []}) }
    assert_raises(Strongroom::ConfigurationError) do
      config(resource_scopes: {RESOURCE => ["mcp"]}, resource_default_scopes: {RESOURCE => ["read"]})
    end
    server = config.authorization_server_metadata
    assert_equal({"issuer" => ISSUER, "authorization_endpoint" => "#{ISSUER}/oauth/authorize",
                  "token_endpoint" => "#{ISSUER}/oauth/token", "registration_endpoint" => "#{ISSUER}/oauth/register",
                  "revocation_endpoint" => "#{ISSUER}/oauth/revoke",
                  "revocation_endpoint_auth_methods_supported" => ["none"],
                  "scopes_supported" => %w[mcp read], "response_types_supported" => ["code"],
                  "response_modes_supported" => %w[query fragment],
                  "grant_types_supported" => %w[authorization_code refresh_token],
                  "code_challenge_methods_supported" => ["S256"], "token_endpoint_auth_methods_supported" => ["none"],
                  "authorization_response_iss_parameter_supported" => true}, server)
    # Advertised only when the application says Strongroom accepts them.
    advertising = config(client_id_metadata_documents: true).authorization_server_metadata
    assert_equal server.merge("client_id_metadata_document_supported" => true), advertising
    assert_equal({"resource" => RESOURCE, "authorization_servers" => [ISSUER], "scopes_supported" => %w[mcp read],
                  "bearer_methods_supported" => ["header"]}, config.protected_resource_metadata(RESOURCE))
    assert_nil config.protected_resource_metadata("https://other.test")
    assert_equal "/.well-known/oauth-protected-resource/mcp", D::Config.protected_resource_metadata_path(RESOURCE)
    assert_equal "/.well-known/oauth-protected-resource", D::Config.protected_resource_metadata_path(ISSUER)
    assert_equal "#{ISSUER}/.well-known/oauth-protected-resource/mcp", D::Config.resource_metadata_url(RESOURCE)
    assert_equal "https://a.test:8443/.well-known/oauth-protected-resource/x",
      D::Config.resource_metadata_url("https://a.test:8443/x")
    # The allowlist is a ceiling, never a default.
    assert_nil config.default_scopes(RESOURCE)
    assert_equal "mcp", config(resource_scopes: {RESOURCE => ["mcp"]}).default_scopes(RESOURCE)
    assert_equal "read", config(resource_default_scopes: {RESOURCE => ["read"]}).default_scopes(RESOURCE)
  end

  def test_a_local_problem_waits_for_strongroom_to_vouch_and_then_wins
    params = D::Authorization.parse("response_type=code&client_id=#{CLIENT}&redirect_uri=x&code_challenge=#{CHALLENGE}" \
      "&code_challenge_method=S256&scope=mcp&state=a&state=b")
    assert_equal "invalid_request", params.problem
    assert_nil params.state, "a repeated state is never sent back"
    refusal = D::CheckRefusal.new(error: "invalid_target", reason: "unlisted_resource", redirect_uri: REDIRECT)
    location = D::Authorization.decide(config, params, refusal).location
    assert_equal "#{REDIRECT}?error=invalid_request&iss=https%3A%2F%2Frog.usaid.com", location
    [Strongroom::Busy.new, Strongroom::Unavailable.new("x"), Strongroom::ProtocolError.new("x")].each do |failure|
      assert_equal D::Authorization::LocalError.new(error: "temporarily_unavailable"),
        D::Authorization.decide(config, params, failure)
    end
    approval = D::Approval.new(redirect_uri: "#{REDIRECT}?tenant=a", client_name: "C", client_origin: "dynamic")
    assert D::Authorization.decide(config, params, approval).location.start_with?("#{REDIRECT}?tenant=a&error=")
  end

  def test_answers_never_show_their_body_or_location
    redirect = D::Answer.redirect("#{REDIRECT}?code=sra1_SECRET&state=xyz")
    json = D::Answer.json(200, {"access_token" => "srd1_SECRET"})
    [redirect, json, D::Authorization::Redirect.new(location: "#{REDIRECT}?code=sra1_SECRET")].each do |answer|
      refute_includes answer.inspect, "SECRET"
      refute_includes answer.inspect, "claude.ai"
    end
    assert_equal "no-store", redirect.headers["cache-control"]
    assert_equal({"error" => "temporarily_unavailable"}, JSON.parse(D::OAuthError.unavailable(2.5).answer.body))
    assert_equal "3", D::OAuthError.unavailable(2.5).answer.headers["retry-after"]
  end

  def test_token_requests_need_exactly_a_form_content_type
    ["application/x-www-form-urlencoded", "Application/X-WWW-Form-Urlencoded; charset=UTF-8",
     "application/x-www-form-urlencoded;charset=utf-8", "application/x-www-form-urlencoded ; charset=\"utf-8\""].each do
      assert D::TokenEndpoint.form?([it]), it
    end
    [[], ["application/json"], ["text/plain"], ["application/x-www-form-urlencoded", "application/json"],
     ["application/x-www-form-urlencoded"] * 2, ["application/x-www-form-urlencoded; charset=latin1"],
     ["application/x-www-form-urlencoded; charset=utf-8; charset=utf-8"],
     ["application/x-www-form-urlencoded; boundary=x"], ["application/x-www-form-urlencoded;"],
     ["application/x-www-form-urlencoded; charset"], ["application/x-www-form-urlencoded; ch@rset=utf-8"],
     ["application/x-www-form-urlencoded-extra"], ["application /x-www-form-urlencoded"],
     ["application/x-www-form-urlencoded\xff".b], ["application/x-www-form-urlencoded\r\n"],
     ["application/x-www-form-urlencoded; charset=\""], [nil]].each do
      refute D::TokenEndpoint.form?(it), it.inspect
    end
    c = client(QueueTransport.new, service: service_transport)
    answer = D::TokenEndpoint.call(c, ["application/json"], "grant_type=refresh_token")
    assert_equal [400, "invalid_request"], [answer.status, JSON.parse(answer.body)["error"]]
    assert_equal 400, D::TokenEndpoint.call(c, ["application/x-www-form-urlencoded"], "grant_type=\xff".b).status
  end

  def test_bearer_tokens_and_challenges
    assert_equal "srd1_x", D::Bearer.token(["Bearer srd1_x"])
    assert_equal "srd1_x", D::Bearer.token(["bearer srd1_x"])
    assert_equal :missing, D::Bearer.token([])
    [["Basic x"], ["Bearer"], ["Bearer "], ["Bearer a", "Bearer b"], ["Bearer a b"], ["Bearer a, Bearer b"],
     ["Bearer #{"x" * 1025}"], ["Bearer sré"]].each do
      assert_equal :malformed, D::Bearer.token(it), it.inspect
    end
    metadata = "https://rog.usaid.com/.well-known/oauth-protected-resource/mcp"
    assert_equal %(Bearer resource_metadata="#{metadata}"), D::Bearer.unauthorized(RESOURCE, false).headers["www-authenticate"]
    assert_equal %(Bearer error="invalid_token", resource_metadata="#{metadata}"),
      D::Bearer.unauthorized(RESOURCE, true).headers["www-authenticate"]
    scope = D::Bearer.insufficient_scope(RESOURCE, "mcp:write")
    assert_equal 403, scope.status
    assert_equal %(Bearer error="insufficient_scope", scope="mcp:write", resource_metadata="#{metadata}"),
      scope.headers["www-authenticate"]
    assert_raises(Strongroom::ConfigurationError) { D::BearerAuth.new(->(_) {}, resource: "https://A.test/mcp") }
    assert_raises(Strongroom::ConfigurationError) { D::BearerAuth.new(->(_) {}, resource: RESOURCE, scope: "a  b") }
    assert_raises(Strongroom::ConfigurationError) { D::BearerAuth.new(->(_) {}, resource: RESOURCE, path: "/mcp/") }
    assert_raises(Strongroom::ConfigurationError) { D::BearerAuth.new(->(_) {}, resource: RESOURCE, path: "/a//b") }
    {"/mcp" => "/mcp", "//mcp" => "/mcp", "/mcp/" => "/mcp", "/%6Dcp" => "/mcp", "/%6dcp" => "/mcp",
     "/x/../mcp" => "/mcp", "/./mcp" => "/mcp", "/%2e%2e/mcp" => "/mcp", "/mcp%2Fx" => "/mcp%2Fx", "" => "/",
     "/../../mcp/tools" => "/mcp/tools"}.each { |raw, normal| assert_equal normal, D::BearerAuth.normalize(raw), raw }
    covered = []
    guarded = D::BearerAuth.new(->(env) { covered << env["PATH_INFO"]; [200, {}, []] }, resource: RESOURCE, path: "/mcp",
      adapter: -> { raise "introspection reached" })
    ["//mcp", "/mcp/", "/%6Dcp", "/x/../mcp", "/mcp/tools"].each do |path|
      assert_raises(RuntimeError, path) { guarded.call(Rack::MockRequest.env_for("https://rog.usaid.com#{path}")) }
    end
    guarded.call(Rack::MockRequest.env_for("https://rog.usaid.com/mcpx"))
    assert_equal ["/mcpx"], covered
  end

  def test_approval_sends_the_transactions_fields_and_redirects_with_code_state_and_iss
    code = "sra1_#{Base64.urlsafe_encode64("\x07" * 32, padding: false)}"
    service = service_transport(response(status: 201, data: {"code" => code, "expires_at" => "2099-01-01T00:00:00Z"}),
      response(status: 401, data: {"error" => "invalid_session"}),
      response(status: 400, data: {"error" => "invalid_target"}),
      response(status: 401, data: {"error" => "invalid_client"}),
      response(status: 400, data: {"error" => "invalid_device"}),
      response(status: 503, data: {"error" => "server busy"}))
    c = client(QueueTransport.new, service: service)
    transaction = D::Transaction.start(validated, "b", member: USER)
    location = D::Decision.approve(c, config, transaction, wire).location
    assert_equal "#{REDIRECT}?code=#{code}&state=xyz&iss=https%3A%2F%2Frog.usaid.com", location
    assert_equal({"session_token" => wire, "client_id" => CLIENT, "redirect_uri" => REDIRECT, "resource" => RESOURCE,
                  "code_challenge" => CHALLENGE, "approved_scope" => "mcp"}, JSON.parse(service.requests.first[:body]))
    assert_equal "login_required", D::Decision.approve(c, config, transaction, wire).error
    assert_includes D::Decision.approve(c, config, transaction, wire).location, "error=invalid_target"
    assert_includes D::Decision.approve(c, config, transaction, wire).location, "error=invalid_request"
    assert_equal "invalid_device",
      D::Decision.approve(c, config, transaction, wire, client_device_id: SecureRandom.uuid).error
    assert_equal "temporarily_unavailable", D::Decision.approve(c, config, transaction, wire).error
    assert_equal "login_required", D::Decision.approve(c, config, transaction, "sr1_not-a-session").error
    assert_equal 6, service.requests.size
    assert_equal "#{REDIRECT}?error=access_denied&iss=https%3A%2F%2Frog.usaid.com",
      D::Decision.deny(config, D::Transaction.start(validated(state: nil), "b", member: USER)).location
  end

  def test_one_grant_and_one_token_are_revoked_through_the_service
    service = service_transport(response(data: {"revoked" => true}), response(data: {"revoked" => false}),
      response(data: {"revoked" => true}), response(data: {"revoked" => "yes"}))
    c = client(QueueTransport.new, service: service)
    assert c.revoke_grant(user_id: USER, grant_id: CLIENT)
    refute c.revoke_grant(user_id: USER, grant_id: CLIENT), "a retry finds it already over"
    assert c.revoke_token(client_id: CLIENT, token: "srf1_x")
    assert_raises(Strongroom::ProtocolError) { c.revoke_token(client_id: CLIENT, token: "srf1_x") }
    assert_equal %w[grants/revocations grants/revocations token-revocations token-revocations]
      .map { "/accounts/users/service/delegation/#{it}" }, service.requests.map { it[:path] }
    assert_equal({"user_id" => USER, "grant_id" => CLIENT}, JSON.parse(service.requests.first[:body]))
    assert_equal({"client_id" => CLIENT, "token" => "srf1_x"}, JSON.parse(service.requests[2][:body]))
    assert_raises(Strongroom::InvalidRequest) { c.revoke_grant(user_id: USER, grant_id: "not-a-uuid") }
    assert_raises(Strongroom::InvalidRequest) { c.revoke_token(client_id: CLIENT, token: nil) }
    assert_equal 4, service.requests.size
  end

  def test_revocation_answers_200_whatever_ended_and_fails_closed_only_when_undecided
    form = ["application/x-www-form-urlencoded"]
    body = "client_id=#{CLIENT}&token=srf1_x&token_type_hint=refresh_token"
    assert_equal D::Revocation::Request.new(client_id: CLIENT, token: "srf1_x"), D::Revocation.parse(body)
    refute_includes D::Revocation.parse(body).inspect, "srf1_x"
    {"token=srf1_x" => 400, "client_id=#{CLIENT}" => 400, "client_id=#{CLIENT}&token=" => 400,
     "client_id=#{CLIENT}&token=a&token=b" => 400, "#{body}&token_type_hint=x" => 400, "token=\xff".b => 400,
     "#{body}&client_secret=s" => 401}.each do |refused, status|
      assert_equal status, D::Revocation.parse(refused).status, refused
    end
    service = service_transport(response(data: {"revoked" => true}), response(data: {"revoked" => false}),
      response(status: 400, data: {"error" => "invalid_request"}),
      response(status: 401, data: {"error" => "invalid_client"}),
      response(status: 429, data: {"error" => "rate limited"}, headers: {"retry-after" => "7"}),
      response(status: 503, data: {"error" => "server busy"}, headers: {"retry-after" => "2"}),
      response(status: 500, data: {"error" => "boom"}), response(status: 404, data: {"error" => "not found"}))
    c = client(QueueTransport.new, service: service)
    4.times do
      answer = D::Revocation.call(c, form, body)
      assert_equal [200, "", "no-store", nil], [answer.status, answer.body, answer.headers["cache-control"],
        answer.headers["content-type"]]
    end
    assert_equal [503, "7"], D::Revocation.call(c, form, body).then { [it.status, it.headers["retry-after"]] }
    assert_equal [503, "2"], D::Revocation.call(c, form, body).then { [it.status, it.headers["retry-after"]] }
    2.times { assert_equal 500, D::Revocation.call(c, form, body).status, "an answer the wire does not document" }
    assert_equal 400, D::Revocation.call(c, ["application/json"], body).status
    assert_equal 400, D::Revocation.call(c, form, "token=srf1_x").status
    assert_equal 8, service.requests.size, "a refused request never reaches Strongroom"
  end

  def test_client_called_endpoints_are_readable_from_any_origin_and_answer_preflights
    c = client(QueueTransport.new, service: service_transport(response(data: {"revoked" => true})))
    adapter = D::Adapter.new(config: config, client: c, store: D::MemoryStore.new)
    call = ->(endpoint, method, **options) do
      endpoint.new(adapter: adapter).call(Rack::MockRequest.env_for("#{ISSUER}/x", method: method, **options))
    end
    {D::Endpoints::AuthorizationServerMetadata => "GET", D::Endpoints::ProtectedResourceMetadata => "GET",
     D::Endpoints::Register => "POST", D::Endpoints::Token => "POST", D::Endpoints::Revoke => "POST"}.each do |endpoint, method|
      status, headers, body = call.(endpoint, "OPTIONS")
      assert_equal [204, [""]], [status, body], endpoint.name
      assert_equal({"access-control-allow-methods" => method,
                    "access-control-allow-headers" => "content-type, mcp-protocol-version",
                    "access-control-max-age" => "600", "access-control-allow-origin" => "*"}, headers, endpoint.name)
    end
    status, headers, = call.(D::Endpoints::AuthorizationServerMetadata, "GET")
    assert_equal [200, "*", nil], [status, headers["access-control-allow-origin"], headers["access-control-allow-credentials"]]
    status, headers, = call.(D::Endpoints::Token, "POST", input: "x", "CONTENT_TYPE" => "application/json")
    assert_equal [400, "*"], [status, headers["access-control-allow-origin"]], "an error is readable too"
    status, headers, body = call.(D::Endpoints::Revoke, "POST", input: "client_id=#{CLIENT}&token=srf1_x",
      "CONTENT_TYPE" => "application/x-www-form-urlencoded")
    assert_equal [200, "*", [""]], [status, headers["access-control-allow-origin"], body]
    assert_equal 405, call.(D::Endpoints::Revoke, "GET").first
  end

  def test_a_decision_goes_back_in_the_requests_response_mode
    fragment = D::Transaction.start(validated.with(response_mode: "fragment"), "b", member: USER)
    assert_equal "#{REDIRECT}#error=access_denied&state=xyz&iss=https%3A%2F%2Frog.usaid.com",
      D::Decision.deny(config, fragment).location
    # A transaction stored before the field existed goes back in the query.
    stored = fragment.to_store
    assert_equal "fragment", D::Transaction.from_store(stored).request.response_mode
    stored["request"].delete("response_mode")
    older = D::Transaction.from_store(stored)
    assert_equal "query", older.request.response_mode
    assert_equal "#{REDIRECT}?error=access_denied&state=xyz&iss=https%3A%2F%2Frog.usaid.com",
      D::Decision.deny(config, older).location
    assert_raises(ArgumentError) { D::Authorization.redirect_back(REDIRECT, [], nil, ISSUER, mode: "form_post") }
  end

  def test_transactions_are_bound_to_one_browser_and_one_consumer
    [D::MemoryStore.new, D::CacheStore.new(ActiveSupport::Cache::MemoryStore.new)].each do |store|
      transaction = D::Transaction.start(validated, "browser-a", member: USER)
      store.put(transaction)
      assert_nil store.consume(transaction.id, "browser-b"), "another browser gets nothing"
      assert_equal transaction, store.consume(transaction.id, "browser-a"), "and left it in place"
      assert_nil store.consume(transaction.id, "browser-a")
      expired = D::Transaction.start(validated, "browser-a", member: USER, ttl: 0)
      store.put(expired)
      assert_nil store.consume(expired.id, "browser-a")
      assert_nil store.consume("unknown", "browser-a")
      refute_includes transaction.inspect, transaction.id
    end
    full = D::MemoryStore.new(capacity: 1)
    full.put(D::Transaction.start(validated, "b", member: USER))
    assert_raises(D::StoreError) { full.put(D::Transaction.start(validated, "b", member: USER)) }
    refusing = Object.new
    def refusing.read(*) = nil
    def refusing.write(*, **) = false
    assert_raises(D::StoreError) do
      D::CacheStore.new(refusing, atomic_delete: ->(_) { true }).put(D::Transaction.start(validated, "b", member: USER))
    end
    assert_raises(Strongroom::ConfigurationError) { D::CacheStore.new(Object.new) }
  end

  def test_the_cache_store_takes_only_backends_whose_delete_is_verified
    assert_raises(Strongroom::ConfigurationError, "an unknown backend") do
      D::CacheStore.new(ActiveSupport::Cache::NullStore.new)
    end
    subclass = Class.new(ActiveSupport::Cache::MemoryStore) { def delete(*) = true }
    assert_raises(Strongroom::ConfigurationError, "a subclass may change delete") { D::CacheStore.new(subclass.new) }
    assert_raises(Strongroom::ConfigurationError) { D::CacheStore.new(subclass.new, atomic_delete: :nope) }
    assert_equal %w[ActiveSupport::Cache::MemoryStore ActiveSupport::Cache::RedisCacheStore],
      D::CacheStore::VERIFIED_BACKENDS.keys.sort
    # File.delete is not a single winner everywhere (concurrent unlink on APFS).
    Dir.mktmpdir do |directory|
      assert_raises(Strongroom::ConfigurationError) { D::CacheStore.new(ActiveSupport::Cache::FileStore.new(directory)) }
    end
    %w[SolidCache::Store ActiveSupport::Cache::MemCacheStore].each do |name|
      named = Class.new(ActiveSupport::Cache::MemoryStore) { define_singleton_method(:name) { name } }
      error = assert_raises(Strongroom::ConfigurationError, name) { D::CacheStore.new(named.new) }
      assert_includes error.message, "RedisStore"
    end
    # Only exactly true or the Integer 1 wins; Ruby truthiness never does.
    [true, 1].each { assert D.won_delete?(it), it.inspect }
    [0, 2, "1", "OK", :ok, 1.0, nil, false, [1]].each { refute D.won_delete?(it), it.inspect }
    [0, 2, "OK", nil].each do |answer|
      cache = ActiveSupport::Cache::MemoryStore.new
      store = D::CacheStore.new(cache, atomic_delete: ->(_) { answer })
      transaction = D::Transaction.start(validated, "b", member: USER)
      store.put(transaction)
      assert_nil store.consume(transaction.id, "b"), answer.inspect
    end
  end

  # MOCKED: a database connection whose transaction a cache on the same
  # connection joins (as Solid Cache on the application's database does): a
  # rollback restores every write and delete made inside it.
  class SharedConnection
    def initialize(data)
      @data, @depth = data, 0
    end

    def transaction_open? = @depth.positive?

    def transaction(rollback:)
      snapshot = @data.dup
      @depth += 1
      yield
    ensure
      @depth -= 1
      @data.replace(snapshot) if rollback
    end
  end

  # MOCKED: a Solid-Cache-like store on that connection; delete answers true
  # for the caller that removed the row, inside whatever transaction is open.
  class SharedConnectionCache
    attr_reader :data

    def initialize = @data = {}
    def read(name) = @data[name]

    def write(name, value, **)
      @data[name] = value
      true
    end

    def delete(name) = !@data.delete(name).nil?
  end

  Pool = Struct.new(:leased) { def active_connection? = leased }
  Handler = Struct.new(:pools) { def connection_pool_list = pools }

  def test_a_delete_that_joins_a_rolled_back_transaction_never_wins_twice
    cache = SharedConnectionCache.new
    connection = SharedConnection.new(cache.data)
    handler = Handler.new([Pool.new(nil), Pool.new(connection)])
    # The hazard: trusting the shared-connection delete lets a rolled-back
    # consume win, and the restored entry win again.
    naive = D::CacheStore.new(cache, atomic_delete: ->(name) { cache.delete(name) })
    transaction = D::Transaction.start(validated, "b", member: USER)
    naive.put(transaction)
    wins = []
    connection.transaction(rollback: true) { wins << naive.consume(transaction.id, "b") }
    wins << naive.consume(transaction.id, "b")
    assert_equal 2, wins.compact.size, "the hazard this guard exists for"
    # Guarded: refused inside the transaction, nothing deleted, one win after.
    guarded = D::CacheStore.new(cache, atomic_delete: D::CacheStore.outside_transactions(->(name) { cache.delete(name) },
      connection_handler: handler))
    transaction = D::Transaction.start(validated, "b", member: USER)
    guarded.put(transaction)
    connection.transaction(rollback: true) do
      error = assert_raises(D::TransactionOpen) { guarded.consume(transaction.id, "b") }
      assert_kind_of D::StoreError, error
    end
    assert_equal transaction, guarded.consume(transaction.id, "b")
    assert_nil guarded.consume(transaction.id, "b")
    assert_raises(Strongroom::ConfigurationError) { D::CacheStore.outside_transactions(:nope) }
  end

  def test_the_adapter_takes_only_stores_that_declare_an_atomic_consume
    c = client(QueueTransport.new, service: service_transport)
    undeclared = Object.new
    def undeclared.put(*) = nil
    def undeclared.consume(*) = nil
    truthy = Class.new(D::MemoryStore) { def atomic_consume? = :yes }.new
    [undeclared, truthy].each do |store|
      assert_raises(Strongroom::ConfigurationError) { D::Adapter.new(config: config, client: c, store: store) }
    end
    [D::MemoryStore.new, D::CacheStore.new(ActiveSupport::Cache::MemoryStore.new)].each do |store|
      assert_kind_of D::Adapter, D::Adapter.new(config: config, client: c, store: store)
    end
    require "active_support/core_ext/object/with"
    assert Object.new.respond_to?(:with), "ActiveSupport gives every object #with"
    assert_raises(Strongroom::ConfigurationError) { D::RedisStore.new(Object.new) }
    assert_raises(Strongroom::ConfigurationError) { D::RedisStore.new(Struct.new(:set, :get).new) }
  end

  def test_metadata_for_resources_differing_only_by_port_follows_the_full_origin
    first, second = "https://a.test/mcp", "https://a.test:8443/mcp"
    c = client(QueueTransport.new, service: service_transport)
    config = D::Config.new(issuer: "https://a.test", resources: [first, second], scopes_supported: ["mcp"])
    adapter = D::Adapter.new(config: config, client: c, store: D::MemoryStore.new)
    endpoint = D::Endpoints::ProtectedResourceMetadata.new(adapter: adapter)
    served = ->(url) do
      status, _, body = endpoint.call(Rack::MockRequest.env_for(url))
      [status, JSON.parse(body.join)["resource"]]
    end
    assert_equal [200, first], served.("https://a.test/.well-known/oauth-protected-resource/mcp")
    assert_equal [200, first], served.("https://a.test:443/.well-known/oauth-protected-resource/mcp")
    assert_equal [200, second], served.("https://a.test:8443/.well-known/oauth-protected-resource/mcp")
    assert_equal [404, nil], served.("https://a.test:9443/.well-known/oauth-protected-resource/mcp")
    assert_equal [404, nil], served.("http://a.test:8443/.well-known/oauth-protected-resource/mcp")
    assert_equal [404, nil], served.("https://b.test/.well-known/oauth-protected-resource/mcp")
    assert_equal "https://a.test:8443", D::Config.origin(second)
  end

  def test_the_cache_store_keeps_no_transaction_id_and_a_lost_delete_loses
    cache = ActiveSupport::Cache::MemoryStore.new
    store = D::CacheStore.new(cache)
    transaction = D::Transaction.start(validated, "browser-a", member: USER)
    store.put(transaction)
    keys = cache.instance_variable_get(:@data).keys
    assert_equal 1, keys.size
    refute_includes keys.first, transaction.id
    # A racer whose delete removed nothing (another consumer won) gets nothing.
    def cache.delete(*) = false
    assert_nil store.consume(transaction.id, "browser-a")
  end
end
