# frozen_string_literal: true

require_relative "test_helper"

class DelegationServiceTest < Minitest::Test
  include Fixtures
  D = Strongroom::Delegation

  USER = "00000000-0000-7000-8000-000000000004"
  CLIENT = "0193a0b0-0000-7000-8000-000000000001"
  GRANT = "0193a0b0-0000-7000-8000-000000000002"
  TOKEN_ID = "0193a0b0-0000-7000-8000-000000000003"
  RESOURCE = "https://commonshare.example/mcp"
  CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  CURSOR = "AQAAAAAAAAAB_____________________w"
  def secret(prefix, byte = 9) = "#{prefix}#{Base64.urlsafe_encode64(byte.chr * 32, padding: false)}"

  def delegating(*responses)
    service = service_transport(*responses)
    [client(QueueTransport.new, service: service), service]
  end

  def sent(service, index = 0)
    request = service.requests.fetch(index)
    [request[:method], request[:path], request[:body] && JSON.parse(request[:body])]
  end

  def grant_answer
    {"grant_id" => GRANT, "access_token" => secret("srd1_"), "access_expires_at" => "2099-01-01T01:00:00.123456789Z",
     "refresh_token" => secret("srf1_", 8), "refresh_expires_at" => "2099-01-31T00:00:00Z", "resource" => RESOURCE,
     "scope" => "mcp"}
  end

  def test_every_route_goes_to_the_service_listener_with_the_key
    c, service = delegating(response(status: 201, data: {"client_id" => CLIENT, "name" => "Claude",
      "redirect_uris" => ["https://claude.ai/cb"]}))
    registered = c.register_client(name: "Claude", redirect_uris: ["https://claude.ai/cb"])
    assert_equal D::RegisteredClient.new(client_id: CLIENT, name: "Claude", redirect_uris: ["https://claude.ai/cb"]), registered
    assert_equal [:post, "/accounts/users/service/delegation/clients",
      {"name" => "Claude", "redirect_uris" => ["https://claude.ai/cb"]}], sent(service)
    headers = service.requests.first[:headers]
    assert_equal SERVICE_KEY, headers["X-Strongroom-Service-Key"]
    assert_equal "no-store", headers["Cache-Control"]
    %w[Authorization Origin Cookie X-Strongroom-Request].each { refute headers.key?(it), it }
  end

  def test_client_lookup_answers_nil_for_unknown_or_malformed_ids
    info = {"client_id" => CLIENT, "name" => "Claude Code", "redirect_uris" => ["http://127.0.0.1/cb"],
            "origin" => "preregistered"}
    c, service = delegating(response(data: info), response(status: 404, data: {"error" => "not_found"}))
    assert_equal "preregistered", c.delegation_client(CLIENT).origin
    assert_nil c.delegation_client(CLIENT)
    assert_nil c.delegation_client("../../events")
    assert_equal 2, service.requests.size
    assert_equal "/accounts/users/service/delegation/clients/#{CLIENT}", service.requests.first[:path]
    c, = delegating(response(data: info.merge("origin" => "self-declared")))
    assert_raises(Strongroom::ProtocolError) { c.delegation_client(CLIENT) }
  end

  def test_resource_is_a_string_for_one_an_array_for_several_and_omitted_for_none
    c, service = delegating(*Array.new(3) { response(data: grant_answer) })
    c.exchange(client_id: CLIENT, code: "sra1_c", code_verifier: "v", resource: RESOURCE)
    c.exchange(client_id: CLIENT, code: "sra1_c", code_verifier: "v", resource: [RESOURCE, "https://b.test"],
      redirect_uri: "https://claude.ai/cb")
    c.exchange(client_id: CLIENT, code: "sra1_c", code_verifier: "v")
    bodies = service.requests.map { JSON.parse(it[:body]) }
    assert_equal RESOURCE, bodies[0]["resource"]
    assert_equal [RESOURCE, "https://b.test"], bodies[1]["resource"]
    assert_equal "https://claude.ai/cb", bodies[1]["redirect_uri"]
    refute bodies[2].key?("resource")
    refute bodies[2].key?("redirect_uri")
    assert_raises(Strongroom::InvalidRequest) { c.exchange(client_id: CLIENT, code: "c", code_verifier: "v", resource: [1]) }
  end

  def test_codes_take_the_members_session_token_and_redact_the_code
    code = secret("sra1_")
    c, service = delegating(response(status: 201, data: {"code" => code, "expires_at" => "2099-01-01T00:05:00Z"}))
    issued = c.issue_code(session_token: wire, client_id: CLIENT, redirect_uri: "https://claude.ai/cb",
      resource: RESOURCE, code_challenge: CHALLENGE, approved_scope: "mcp")
    assert_equal code, issued.code.reveal
    assert_equal({"session_token" => wire, "client_id" => CLIENT, "redirect_uri" => "https://claude.ai/cb",
                  "resource" => RESOURCE, "code_challenge" => CHALLENGE, "approved_scope" => "mcp"}, sent(service)[2])
    [issued.inspect, issued.to_s, issued.code.inspect, YAML.dump(issued.code), JSON.generate(issued.code)].each do |text|
      refute_includes text, code
    end
    assert_raises(TypeError) { Marshal.dump(issued.code) }
    assert_raises(TypeError) { issued.as_json }
    assert_raises(TypeError) { Marshal.dump(issued) }
    c, service = delegating
    assert_raises(Strongroom::InvalidSession) do
      c.issue_code(session_token: "not-a-session", client_id: CLIENT, redirect_uri: "https://claude.ai/cb",
        resource: RESOURCE, code_challenge: CHALLENGE, approved_scope: "mcp")
    end
    assert_empty service.requests, "a malformed session token never leaves the process"
  end

  def test_exchange_and_refresh_return_redacted_tokens_with_parsed_expiries
    c, service = delegating(response(data: grant_answer), response(data: grant_answer.merge("scope" => "")))
    tokens = c.exchange(client_id: CLIENT, code: "sra1_c", code_verifier: "v" * 43)
    assert_equal [GRANT, RESOURCE, "mcp"], [tokens.grant_id, tokens.resource, tokens.scope]
    assert_equal secret("srd1_"), tokens.access_token.reveal
    assert_equal Time.iso8601("2099-01-01T01:00:00.123456789Z"), tokens.access_expires_at
    [tokens.inspect, tokens.access_token.inspect, tokens.refresh_token.inspect].each do |text|
      refute_includes text, secret("srd1_")
      refute_includes text, secret("srf1_", 8)
    end
    refreshed = c.refresh(client_id: CLIENT, refresh_token: secret("srf1_", 8), scope: "")
    assert_equal "", refreshed.scope
    assert_equal({"client_id" => CLIENT, "refresh_token" => secret("srf1_", 8), "scope" => ""}, sent(service, 1)[2])
    {grant_answer.merge("access_token" => secret("srf1_")) => "an access token of the wrong kind",
     grant_answer.merge("extra" => 1) => "an undocumented field",
     grant_answer.merge("scope" => "a  b") => "a malformed scope",
     grant_answer.merge("access_expires_at" => "tomorrow") => "a malformed time"}.each do |answer, why|
      c, = delegating(response(data: answer))
      assert_raises(Strongroom::ProtocolError, why) { c.exchange(client_id: CLIENT, code: "c", code_verifier: "v") }
    end
  end

  def test_documented_refusals_become_typed_errors
    {response(status: 400, data: {"error" => "invalid_grant"}) => Strongroom::InvalidGrant,
     response(status: 400, data: {"error" => "invalid_target"}) => Strongroom::InvalidTarget,
     response(status: 400, data: {"error" => "invalid_scope"}) => Strongroom::InvalidScope,
     response(status: 400, data: {"error" => "invalid_request"}) => Strongroom::InvalidRequest,
     response(status: 400, data: {"error" => "invalid json"}) => Strongroom::InvalidRequest,
     response(status: 401, data: {"error" => "invalid_client"}) => Strongroom::InvalidClient,
     response(status: 401, data: {"error" => "invalid_session"}) => Strongroom::InvalidSession,
     response(status: 401, data: {"error" => "invalid service key"}) => Strongroom::ProtocolError,
     response(status: 403, data: {"error" => "registration_closed"}) => Strongroom::RegistrationClosed,
     response(status: 403, data: {"error" => "request not allowed"}) => Strongroom::ProtocolError,
     response(status: 404, data: {"error" => "not_found"}) => Strongroom::NotFound,
     response(status: 409, data: {"error" => "operation_conflict"}) => Strongroom::OperationConflict,
     response(status: 409, data: {"error" => "personal_token_limit"}) => Strongroom::PersonalTokenLimit,
     response(status: 409, data: {"error" => "made_up"}) => Strongroom::ProtocolError,
     response(status: 429, data: {"error" => "client_quota_exceeded"}, headers: {"retry-after" => "60"}) =>
       Strongroom::ClientQuotaExceeded,
     response(status: 429, data: {"error" => "refresh_too_soon"}, headers: {"retry-after" => "30"}) =>
       Strongroom::RefreshTooSoon,
     response(status: 429, data: {"error" => "too many requests"}) => Strongroom::RateLimited,
     response(status: 503, data: {"error" => "server busy"}, headers: {"retry-after" => "1"}) => Strongroom::Busy,
     response(status: 500, data: {"error" => "internal error"}) => Strongroom::ProtocolError,
     response(status: 502) => Strongroom::ProtocolError}.each do |reply, type|
      c, = delegating(reply)
      error = assert_raises(type) { c.refresh(client_id: CLIENT, refresh_token: secret("srf1_")) }
      assert_instance_of type, error
      refute_includes error.message, secret("srf1_")
      assert_equal Integer(reply.headers["retry-after"].first, 10), error.retry_after if reply.headers["retry-after"]
    end
    c, = delegating(response(status: 400, data: {"error" => "invalid_target", "reason" => "several_resources"}))
    assert_equal "several_resources", assert_raises(Strongroom::InvalidTarget) {
      c.refresh(client_id: CLIENT, refresh_token: "srf1_r", resource: %w[a b])
    }.reason
    c, = delegating(response(status: 400, data: {"error" => "invalid query"}))
    assert_equal "invalid query", assert_raises(Strongroom::InvalidRequest) { c.grants(user_id: USER) }.reason
  end

  def test_the_authorization_check_answers_an_approval_or_a_refusal
    approval = {"redirect_uri" => "http://127.0.0.1:5000/cb", "client_name" => "Claude", "client_origin" => "dynamic"}
    refusal = {"error" => "invalid_target", "reason" => "unlisted_resource", "redirect_uri" => "https://claude.ai/cb"}
    c, service = delegating(response(data: approval), response(status: 400, data: refusal),
      response(status: 400, data: {"error" => "invalid_request", "reason" => "unknown_client"}),
      response(status: 400, data: {"error" => "invalid_request", "redirect_uri" => "javascript:alert(1)"}),
      response(status: 503, data: {"error" => "server busy"}))
    ask = -> { c.check_authorization(client_id: CLIENT, response_type: "code", redirect_uri: "http://127.0.0.1/cb",
      resource: [RESOURCE], code_challenge: CHALLENGE, code_challenge_method: "S256", scope: "mcp") }
    assert_equal D::Approval.new(**approval.transform_keys(&:to_sym)), ask.call
    assert_equal %w[client_id response_type redirect_uri resource code_challenge code_challenge_method scope],
      JSON.parse(service.requests.first[:body]).keys
    assert_equal D::CheckRefusal.new(error: "invalid_target", reason: "unlisted_resource",
      redirect_uri: "https://claude.ai/cb"), ask.call
    assert_nil ask.call.redirect_uri
    assert_raises(Strongroom::ProtocolError, "a refusal must not point anywhere but http(s)") { ask.call }
    assert_raises(Strongroom::Busy) { ask.call }
  end

  def test_introspection_types_the_principal_and_inactive_is_nil
    active = {"active" => true, "kind" => "personal", "token_id" => TOKEN_ID, "user_id" => USER, "scope" => "mcp",
              "expires_at" => "2099-01-01T00:00:00Z", "identity_verified" => false}
    c, service = delegating(response(data: active), response(data: {"active" => false}),
      response(data: active.merge("kind" => "session")), response(data: active.merge("grant_id" => GRANT)))
    principal = c.introspect(access_token: "srp1_x", resource: RESOURCE)
    assert principal.personal?
    assert_equal [USER, TOKEN_ID, nil, false], [principal.user_id, principal.token_id, principal.grant_id,
      principal.identity_verified]
    assert principal.allows?("mcp")
    refute principal.allows?("mcp:write")
    assert_equal({"access_token" => "srp1_x", "resource" => RESOURCE}, sent(service)[2])
    assert_nil c.introspect(access_token: "srd1_x", resource: RESOURCE)
    2.times { assert_raises(Strongroom::ProtocolError) { c.introspect(access_token: "srd1_x", resource: RESOURCE) } }
  end

  def test_lists_are_paged_and_validated
    item = {"grant_id" => GRANT, "client_id" => CLIENT, "client_name" => "Claude", "client_origin" => "dynamic",
            "resource" => RESOURCE, "approved_scope" => "mcp", "created_at" => "2026-12-01T00:00:00Z",
            "last_used_at" => nil}
    token = {"token_id" => TOKEN_ID, "name" => "Claude Code", "resource" => RESOURCE, "scope" => "mcp",
             "created_at" => "2026-12-01T00:00:00Z", "expires_at" => "2026-12-31T00:00:00Z",
             "last_used_at" => "2026-12-02T00:00:00Z"}
    c, service = delegating(response(data: {"grants" => [item], "next_cursor" => CURSOR}),
      response(data: {"personal_tokens" => [token], "next_cursor" => nil}))
    page = c.grants(user_id: USER, limit: 1)
    assert_equal [GRANT, CURSOR, nil], [page.grants.first.grant_id, page.next_cursor, page.grants.first.last_used_at]
    assert_equal "/accounts/users/service/delegation/grants?user_id=#{USER}&limit=1", service.requests[0][:path]
    tokens = c.personal_tokens(user_id: USER, cursor: CURSOR)
    assert_equal Time.iso8601("2026-12-02T00:00:00Z"), tokens.personal_tokens.first.last_used_at
    assert_nil tokens.next_cursor
    assert_equal "/accounts/users/service/delegation/personal-tokens?user_id=#{USER}&cursor=#{CURSOR}",
      service.requests[1][:path]
    assert_equal :get, service.requests[1][:method]
    [{user_id: "nope"}, {user_id: USER, limit: 0}, {user_id: USER, limit: 201}, {user_id: USER, cursor: "a&b=c"}].each do |args|
      assert_raises(Strongroom::InvalidRequest) { c.grants(**args) }
    end
    assert_equal 2, service.requests.size
    c, = delegating(response(data: {"grants" => [item.merge("secret" => "x")], "next_cursor" => nil}))
    assert_raises(Strongroom::ProtocolError) { c.grants(user_id: USER) }
  end

  def test_disconnect_needs_a_uuidv7_operation_id
    operation = Strongroom::Delegation.operation_id
    assert_match D::UUID_V7, operation
    c, service = delegating(response(data: {"revoked_grants" => 2}))
    assert_equal 2, c.disconnect(user_id: USER, client_id: CLIENT, operation_id: operation)
    assert_equal [:post, "/accounts/users/service/delegation/revocations",
      {"operation_id" => operation, "user_id" => USER, "client_id" => CLIENT}], sent(service)
    [SecureRandom.uuid, "0193a0b0-0000-7000-8000-00000000000Z", nil].each do |bad|
      assert_raises(Strongroom::InvalidRequest) { c.disconnect(user_id: USER, client_id: CLIENT, operation_id: bad) }
    end
    assert_raises(Strongroom::InvalidRequest) { c.disconnect(user_id: "x", client_id: CLIENT, operation_id: operation) }
    assert_equal 1, service.requests.size
  end

  def test_personal_tokens_are_created_renewed_rotated_and_revoked_with_the_members_session
    issued = {"token_id" => TOKEN_ID, "token" => secret("srp1_"), "expires_at" => "2099-01-01T00:00:00Z"}
    rotated = issued.merge("token_id" => GRANT, "token" => secret("srp1_", 7))
    c, service = delegating(response(status: 201, data: issued), response(data: {"expires_at" => "2099-02-01T00:00:00Z"}),
      response(data: rotated), response(status: 204, headers: {"content-type" => nil}))
    token = c.create_personal_token(session_token: wire, name: "Claude Code", resource: RESOURCE, scope: "mcp")
    assert_equal [TOKEN_ID, secret("srp1_")], [token.token_id, token.token.reveal]
    refute_includes token.inspect, secret("srp1_")
    assert_equal({"session_token" => wire, "name" => "Claude Code", "scope" => "mcp", "resource" => RESOURCE},
      sent(service, 0)[2])
    assert_equal Time.iso8601("2099-02-01T00:00:00Z"), c.renew_personal_token(session_token: wire, token_id: TOKEN_ID)
    assert_equal GRANT, c.rotate_personal_token(session_token: wire, token_id: TOKEN_ID).token_id
    assert_nil c.revoke_personal_token(session_token: wire, token_id: TOKEN_ID)
    assert_equal %w[personal-tokens personal-tokens/renewals personal-tokens/rotations personal-tokens/revocations],
      service.requests.map { it[:path].delete_prefix("/accounts/users/service/delegation/") }
    assert_equal({"session_token" => wire, "token_id" => TOKEN_ID}, sent(service, 3)[2])
    c, = delegating(response(status: 409, data: {"error" => "personal_token_limit"}),
      response(status: 404, data: {"error" => "not_found"}),
      response(status: 201, data: issued.merge("token" => secret("srd1_"))))
    assert_raises(Strongroom::PersonalTokenLimit) do
      c.create_personal_token(session_token: wire, name: "n", resource: RESOURCE, scope: "mcp")
    end
    assert_raises(Strongroom::NotFound) { c.renew_personal_token(session_token: wire, token_id: TOKEN_ID) }
    assert_raises(Strongroom::ProtocolError, "a personal token answer holding another kind of secret") do
      c.create_personal_token(session_token: wire, name: "n", resource: RESOURCE, scope: "mcp")
    end
    assert_raises(Strongroom::InvalidRequest) { c.renew_personal_token(session_token: wire, token_id: "1") }
  end

  def test_delegation_needs_a_service_configuration
    assert_raises(Strongroom::ConfigurationError) do
      client(QueueTransport.new).introspect(access_token: "srd1_x", resource: RESOURCE)
    end
    c, = delegating(response(data: {"active" => false}, headers: {"cache-control" => "max-age=60"}))
    assert_raises(Strongroom::ProtocolError) { c.introspect(access_token: "srd1_x", resource: RESOURCE) }
  end
end
