# frozen_string_literal: true

require_relative "test_helper"

class ClientTest < Minitest::Test
  include Fixtures

  def issued_headers = {"set-cookie" => "__Host-strongroom_session_users=#{wire}; Path=/; Secure; HttpOnly"}

  def test_passkey_factor_relays_options_and_publishes_session_after_finish
    challenge, ceremony = "srm1_#{"A" * 43}", "sr1_#{"C" * 43}"
    transport = QueueTransport.new(
      response(data: {"ceremony" => ceremony, "options" => {"publicKey" => {"challenge" => "browser"}}}),
      response(data: fixture("login"), headers: issued_headers),
      response(data: fixture("session"))
    )
    auth = client(transport)
    pending = Strongroom::Client::MfaRequired.new(challenge)
    options = auth.begin_passkey_factor(challenge: pending)
    assert_equal "browser", options.dig("options", "publicKey", "challenge")
    issued = auth.finish_passkey_factor(challenge: pending, ceremony: options.fetch("ceremony"), assertion: {"id" => "browser-id"})
    assert_equal wire, issued.token.reveal
    assert_equal "/accounts/users/auth/mfa/passkey/finish", transport.requests[1][:path]
    assert_equal({"challenge" => challenge, "ceremony" => ceremony, "assertion" => {"id" => "browser-id"}},
      JSON.parse(transport.requests[1][:body]))
  end

  def test_managed_oidc_redirects_require_https
    urls = ["https://id.example/authorize", "http://id.example/authorize", "https://user@id.example/"]
    transport = QueueTransport.new(*urls.map do |url|
      response(status: 200, data: {"transaction" => "t" * 43, "authorization_url" => url})
    end)
    sr = client(transport)
    assert_equal urls.first, sr.begin_oidc_login(provider: "corp")["authorization_url"]
    2.times { assert_raises(Strongroom::ProtocolError) { sr.begin_oidc_login(provider: "corp") } }
  end

  def test_managed_google_login
    pending = {"transaction" => "t" * 43, "authorization_url" => "https://accounts.google.com/auth"}
    transport = QueueTransport.new(response(status: 200, data: pending),
      response(status: 202, data: {"mfa_required" => true, "challenge" => "srm1_#{"A" * 43}"}))
    sr = client(transport)
    assert_equal pending, sr.begin_oidc_login(provider: "google")
    assert sr.complete_oidc_login(provider: "google", transaction: pending["transaction"],
      code: "code", state: "state").mfa_required?
    assert_equal %w[/accounts/users/auth/oidc/google/begin /accounts/users/auth/oidc/google/complete],
      transport.requests.map { |r| r[:path] }
    assert_equal({"transaction" => "t" * 43, "code" => "code", "state" => "state"},
      JSON.parse(transport.requests.last[:body]))
  end

  def test_federated_login_handles_mfa_without_publishing_a_session
    transport = QueueTransport.new(
      response(status: 202, data: {"mfa_required" => true, "challenge" => "srm1_#{"A" * 43}"})
    )
    answer = client(transport).federated_login(provider: "google", id_token: "test.jwt.value", nonce: "expected")
    assert answer.mfa_required?
    assert_equal 1, transport.requests.size
    assert_equal "/accounts/users/auth/oidc", transport.requests.first[:path]
    assert_equal({"provider" => "google", "id_token" => "test.jwt.value", "nonce" => "expected"},
      JSON.parse(transport.requests.first[:body]))
  end

  def test_login_requires_mfa_before_publishing_a_session
    challenge = "srm1_#{"A" * 43}"
    transport = QueueTransport.new(
      response(status: 202, data: {"mfa_required" => true, "challenge" => challenge}),
      response(data: fixture("login"), headers: issued_headers),
      response(data: fixture("session"))
    )
    auth = client(transport)
    pending = auth.login(identity: "synthetic@example.test", password: "test-password")
    assert pending.mfa_required?
    refute_includes pending.inspect, challenge
    assert_equal 1, transport.requests.size
    issued = auth.submit_mfa(challenge: pending, code: "123456")
    assert_equal wire, issued.token.reveal
    assert_equal "/accounts/users/auth/mfa", transport.requests[1][:path]
    assert_equal({"challenge" => challenge, "code" => "123456"}, JSON.parse(transport.requests[1][:body]))
  end

  DEVICE = "00000000-0000-7000-8000-0000000000d1"

  def test_a_declared_device_travels_with_the_login_and_names_the_session
    device = {id: "phone-1", label: "Pixel 9", kind: :native}
    transport = QueueTransport.new(
      response(data: fixture("login").merge("device_id" => DEVICE), headers: issued_headers),
      response(data: fixture("session").merge("device_id" => DEVICE))
    )
    issued = client(transport).login(identity: "synthetic@example.test", password: "test-password", device: device)
    assert_equal DEVICE, issued.session.device_id
    assert_equal({"id" => "phone-1", "label" => "Pixel 9", "kind" => "native"},
      JSON.parse(transport.requests.first[:body])["device"])
    # Declared but not linked (a revoked device): signed in, on no device.
    transport = QueueTransport.new(
      response(data: fixture("login").merge("device_id" => nil), headers: issued_headers),
      response(data: fixture("session"))
    )
    issued = client(transport).login(identity: "synthetic@example.test", password: "test-password", device: device)
    assert_nil issued.session.device_id
    [{id: "", label: "x", kind: "cli"}, {id: "x", label: "x", kind: "toaster"}, {id: "x", label: "x"},
      {id: "x", label: "a\nb", kind: "cli"}, {"id" => "x", :label => "x", :kind => "cli"},
      {id: "x", label: "\xff", kind: "cli"}, "phone-1"].each do |bad|
      assert_raises(Strongroom::InvalidRequest, bad.inspect) do
        client(QueueTransport.new).login(identity: "a@example.test", password: "p", device: bad)
      end
    end
    transport = QueueTransport.new(response(data: fixture("session").merge("device_id" => "nope")))
    assert_raises(Strongroom::ProtocolError) { client(transport).session(token: wire) }
  end

  def test_login_confirms_audience_and_never_returns_credentials_as_metadata
    transport = QueueTransport.new(
      response(data: fixture("login"), headers: issued_headers),
      response(data: fixture("session"))
    )
    issued = client(transport).login(identity: "synthetic@example.test", password: "test-password")
    assert_equal fixture("session")["user_id"], issued.session.user_id
    assert_equal wire, issued.token.reveal
    refute_includes issued.inspect, wire
    first, second = transport.requests
    assert_equal "/accounts/users/auth/login", first[:path]
    assert_equal %w[identity identity_kind password], JSON.parse(first[:body]).keys.sort
    assert_equal "1", first[:headers]["X-Strongroom-Request"]
    assert_equal "identity", first[:headers]["Accept-Encoding"]
    assert_equal "Bearer #{wire}", second[:headers]["Authorization"]
    assert_equal "/accounts/users/me", second[:path]
    subject = client(QueueTransport.new).subject(issued.session)
    assert_equal Fixtures::ISSUER, subject.issuer
    assert_equal "users", subject.namespace
  end

  def test_malformed_and_noncanonical_tokens_are_rejected_before_transport
    transport = QueueTransport.new
    [nil, "", "00000000-0000-7000-8000-000000000001", "#{wire}=", wire.sub(/.$/, "F")].each do |value|
      assert_raises(Strongroom::Unauthorized) { client(transport).session(token: value) }
    end
    assert_empty transport.requests
    token = Strongroom::Token.new(wire)
    refute_includes token.inspect, wire
    refute_includes JSON.generate(token), wire
    assert_raises(TypeError) { Marshal.dump(token) }
    assert_nil Strongroom::Token.from_authorization("Bearer invalid, Bearer #{wire}")
    assert_nil Strongroom::Token.from_authorization("")
  end

  def test_tokens_and_raw_responses_are_redacted_in_every_serialization
    token = Strongroom::Token.new(wire)
    issued = Strongroom::IssuedSession.new(session: Strongroom::Session.new(**fixture("session").transform_keys(&:to_sym)),
      token: token)
    [token, issued, [token], {"credential" => token}].each do |value|
      dumped = YAML.dump(value)
      refute_includes dumped, wire
      assert_includes dumped, "[FILTERED]"
    end
    assert_raises(TypeError) { YAML.unsafe_load(YAML.dump(token)) }
    raw = response(data: fixture("login"), headers: issued_headers.merge("authorization" => "Bearer #{wire}"))
    [raw.to_h.inspect, YAML.dump(raw), raw.inspect, JSON.generate(raw.as_json)].each { |text| refute_includes text, wire }
    assert_equal ["no-store"], raw.to_h[:headers]["cache-control"]
    assert_includes raw.headers["set-cookie"].first, wire
    assert_raises(TypeError) { Marshal.dump(raw) }
    assert_raises(TypeError) { YAML.unsafe_load(YAML.dump(raw)) }
    assert_equal 503, raw.with(status: 503).status
  end

  def test_foreign_audience_and_expired_sessions_cannot_create_subjects
    [["org_id", "00000000-0000-7000-8000-000000000011"],
     ["app_id", "00000000-0000-7000-8000-000000000012"]].each do |key, value|
      transport = QueueTransport.new(response(data: fixture("session").merge(key => value)))
      assert_raises(Strongroom::ProtocolError) { client(transport).session(token: wire) }
    end
    transport = QueueTransport.new(response(data: fixture("session").merge("expires_at" => "2000-01-01T00:00:00Z")))
    assert_raises(Strongroom::Unauthorized) { client(transport).session(token: wire) }
  end

  def test_ambiguous_issued_cookies_and_inconsistent_login_are_refused
    transport = QueueTransport.new(response(data: fixture("login"),
      headers: {"set-cookie" => [issued_headers["set-cookie"], issued_headers["set-cookie"]]}))
    assert_raises(Strongroom::ProtocolError) { client(transport).login(identity: "x", password: "x") }
    assert_equal 1, transport.requests.size
    transport = QueueTransport.new(
      response(data: fixture("login"), headers: issued_headers),
      response(data: fixture("session").merge("session_id" => SecureRandom.uuid)),
      response(status: 204)
    )
    assert_raises(Strongroom::ProtocolError) { client(transport).login(identity: "x", password: "x") }
  end

  def test_default_cookie_base_is_the_kernel_default_cookie_name
    assert_equal "__Host-strongroom_session_users", client(QueueTransport.new).cookie_name
    unprefixed = {"set-cookie" => "strongroom_session_users=#{wire}; Path=/; Secure; HttpOnly"}
    transport = QueueTransport.new(response(data: fixture("login"), headers: unprefixed))
    assert_raises(Strongroom::ProtocolError) { client(transport).login(identity: "x", password: "x") }
    renamed = Strongroom::Client.new(endpoint: Fixtures::ENDPOINT, issuer: Fixtures::ISSUER, namespace: "users",
      org_id: fixture("session")["org_id"], app_id: fixture("session")["app_id"], cookie_base: "strongroom_session",
      transport: QueueTransport.new(response(data: fixture("login"), headers: unprefixed), response(data: fixture("session"))))
    assert_equal wire, renamed.login(identity: "x", password: "x").token.reveal
  end

  def test_login_accepts_issued_nanoseconds_against_stored_microseconds
    stored = fixture("session_microseconds")
    [stored, stored.merge("expires_at" => "2099-01-01T00:00:00.123457Z")].each do |canonical|
      transport = QueueTransport.new(response(data: fixture("login_nanoseconds"), headers: issued_headers),
        response(data: canonical))
      issued = client(transport).login(identity: "x", password: "x")
      assert_equal Time.iso8601(canonical["expires_at"]), issued.session.expires_at
      assert_equal 2, transport.requests.size
    end
    transport = QueueTransport.new(response(data: fixture("login_nanoseconds"), headers: issued_headers),
      response(data: stored.merge("expires_at" => "2099-01-01T00:00:00.123458Z")), response(status: 204))
    assert_raises(Strongroom::ProtocolError) { client(transport).login(identity: "x", password: "x") }
  end

  def test_rotation_accepts_sub_microsecond_differences_only
    declared = fixture("session").merge("expires_at" => "2099-01-01T00:00:00.123456789Z")
    transport = QueueTransport.new(response(data: declared, headers: issued_headers),
      response(data: fixture("session_microseconds")))
    assert_equal wire, client(transport).rotate(token: wire).token.reveal
    transport = QueueTransport.new(response(data: declared, headers: issued_headers),
      response(data: fixture("session_microseconds").merge("expires_at" => "2099-01-01T00:00:01.123456Z")),
      response(status: 204))
    assert_raises(Strongroom::ProtocolError) { client(transport).rotate(token: wire) }
  end

  def test_unconfirmed_issued_sessions_are_revoked_before_raising
    {response(status: 500) => Strongroom::Unavailable,
     response(status: 401) => Strongroom::Unauthorized,
     response(data: fixture("session").merge("user_id" => SecureRandom.uuid)) => Strongroom::ProtocolError,
     response(data: fixture("session").merge("app_id" => "00000000-0000-7000-8000-000000000099")) => Strongroom::ProtocolError}
      .each do |confirmation, type|
      transport = QueueTransport.new(response(data: fixture("login"), headers: issued_headers), confirmation,
        response(status: 204))
      assert_raises(type) { client(transport).login(identity: "x", password: "x") }
      cleanup = transport.requests.last
      assert_equal [:delete, "/accounts/users/auth/logout", "Bearer #{wire}"],
        [cleanup[:method], cleanup[:path], cleanup[:headers]["Authorization"]]
    end
    transport = QueueTransport.new(response(data: fixture("session"), headers: issued_headers),
      response(status: 500), response(status: 204))
    assert_raises(Strongroom::Unavailable) { client(transport).rotate(token: wire) }
    assert_equal :delete, transport.requests.last[:method]
  end

  def test_cleanup_failure_never_masks_the_original_error
    transport = QueueTransport.new(response(data: fixture("login"), headers: issued_headers),
      response(status: 503, headers: {"retry-after" => "3"}), response(status: 500))
    error = assert_raises(Strongroom::Busy) { client(transport).login(identity: "x", password: "x") }
    assert_equal 3, error.retry_after
    assert_equal 3, transport.requests.size
  end

  def test_redirects_unavailable_and_retry_hints_never_trigger_fallback_or_retries
    {302 => Strongroom::ProtocolError, 401 => Strongroom::Unauthorized, 403 => Strongroom::ProtocolError, 500 => Strongroom::Unavailable,
     429 => Strongroom::RateLimited, 503 => Strongroom::Busy}.each do |status, type|
      transport = QueueTransport.new(response(status: status, data: {"secret" => "not-for-errors"},
        headers: {"retry-after" => "2", "location" => "https://other.example.test"}))
      error = assert_raises(type) { client(transport).session(token: wire) }
      refute_includes error.message, "not-for-errors"
      assert_equal 1, transport.requests.size
      assert_equal 2, error.retry_after if error.respond_to?(:retry_after)
    end
    transport = QueueTransport.new(response(status: 429, headers: {"retry-after" => "infinite"}))
    error = assert_raises(Strongroom::RateLimited) { client(transport).session(token: wire) }
    assert_nil error.retry_after
  end

  def test_malformed_or_oversized_response_does_not_echo_payload_or_cause
    bad = Strongroom::TransportResponse.new(status: 200,
      headers: {"content-type" => "application/json", "cache-control" => "no-store"},
      body: '{"password":"never-echo-this",')
    error = assert_raises(Strongroom::ProtocolError) { client(QueueTransport.new(bad)).session(token: wire) }
    refute_includes error.message, "never-echo-this"
    assert_nil error.cause
    large = Strongroom::TransportResponse.new(status: 200, headers: {}, body: "x" * 65_537)
    assert_raises(Strongroom::ProtocolError) { client(QueueTransport.new(large)).session(token: wire) }
  end

  def test_non_string_or_unencodable_credentials_are_invalid_requests_before_transport
    transport = QueueTransport.new
    [{identity: {"x" => "1"}, password: "x"}, {identity: "x", password: ["1"]},
     {identity: "x", password: "x", identity_kind: nil}, {identity: "x", password: "\xFF".b},
     {identity: "x", password: "x" * 16_384}].each do |credentials|
      error = assert_raises(Strongroom::InvalidRequest) { client(transport).login(**credentials) }
      assert_kind_of Strongroom::Error, error
      assert_nil error.cause
    end
    assert_empty transport.requests
  end

  def test_media_types_match_case_insensitively_but_exactly
    ["Application/JSON; Charset=UTF-8", "application/json", " APPLICATION/json ;charset=utf-8"].each do |type|
      transport = QueueTransport.new(response(data: fixture("session"), headers: {"content-type" => type}))
      assert_equal fixture("session")["user_id"], client(transport).session(token: wire).user_id
    end
    ["application/jsonp", "text/json", "application/json+x"].each do |type|
      transport = QueueTransport.new(response(data: fixture("session"), headers: {"content-type" => type}))
      assert_raises(Strongroom::ProtocolError) { client(transport).session(token: wire) }
    end
  end

  def test_version_lives_under_the_adapter_namespace_and_metadata_is_complete
    refute Strongroom.const_defined?(:VERSION, false)
    assert_match(/\A\d+\.\d+\.\d+\z/, Strongroom::Rails::VERSION)
    spec = Gem.loaded_specs["strongroom-rails"] || Gem::Specification.load(File.expand_path("../strongroom-rails.gemspec", __dir__))
    assert_equal Strongroom::Rails::VERSION, spec.version.to_s
    assert_operator spec.description.to_s.length, :>, spec.summary.length
    refute_empty spec.email
    %w[homepage_uri source_code_uri changelog_uri bug_tracker_uri].each do |key|
      assert spec.metadata.fetch(key).start_with?(spec.homepage), key
    end
    assert_equal "true", spec.metadata["rubygems_mfa_required"]
    refute_includes spec.files, "lib/strongroom/version.rb"
  end

  def test_explicit_rotation_and_logout_use_fixed_mutation_routes
    transport = QueueTransport.new(response(data: fixture("session"), headers: issued_headers),
                                  response(data: fixture("session")),
                                  response(status: 204))
    c = client(transport)
    issued = c.rotate(token: wire)
    assert_nil c.logout(token: issued.token)
    assert_equal [:post, :get, :delete], transport.requests.map { |request| request[:method] }
    assert_equal ["/accounts/users/auth/rotate", "/accounts/users/me", "/accounts/users/auth/logout"],
      transport.requests.map { |request| request[:path] }
  end

  def audience_reply(**overrides)
    {"token" => "eyJhbGciOiJFZERTQSJ9.eyJhdWQiOiJtYXBzIn0.c2ln", "token_type" => "Bearer", "audience" => "maps",
     "expires_at" => (Time.now + 600).utc.iso8601}.merge(overrides)
  end

  def test_audience_tokens_are_minted_from_the_session_and_stay_redacted
    transport = QueueTransport.new(response(data: audience_reply))
    minted = client(transport).audience_token(token: wire, audience: "maps")
    assert_equal audience_reply["token"], minted.reveal
    assert_equal "maps", minted.audience
    assert_operator minted.expires_at, :>, Time.now
    request = transport.requests.first
    assert_equal [:post, "/accounts/users/token"], [request[:method], request[:path]]
    assert_equal "Bearer #{wire}", request[:headers]["Authorization"]
    assert_equal "1", request[:headers]["X-Strongroom-Request"]
    assert_equal({"audience" => "maps"}, JSON.parse(request[:body]))
    [minted.inspect, minted.to_s, YAML.dump(minted)].each { |text| refute_includes text, minted.reveal }
    refute_includes JSON.generate(minted), minted.reveal
    assert_raises(TypeError) { minted.as_json }
    assert_raises(TypeError) { Marshal.dump(minted) }
  end

  def test_audience_token_refusals
    [nil, "", "Maps", "a" * 65, "maps\n"].each do |audience|
      transport = QueueTransport.new
      assert_raises(Strongroom::InvalidRequest) { client(transport).audience_token(token: wire, audience: audience) }
      assert_empty transport.requests
    end
    assert_raises(Strongroom::Unauthorized) { client(QueueTransport.new).audience_token(token: "nope", audience: "maps") }
    {400 => Strongroom::InvalidRequest, 401 => Strongroom::Unauthorized, 503 => Strongroom::Busy}.each do |status, error|
      transport = QueueTransport.new(response(status: status, data: {"error" => "refused"}))
      assert_raises(error) { client(transport).audience_token(token: wire, audience: "maps") }
    end
    [audience_reply("audience" => "other"), audience_reply("token_type" => "DPoP"), audience_reply("token" => "a.b"),
     audience_reply("token" => "a.b.c d"), audience_reply("extra" => 1), audience_reply.except("expires_at")].each do |data|
      transport = QueueTransport.new(response(data: data))
      assert_raises(Strongroom::ProtocolError) { client(transport).audience_token(token: wire, audience: "maps") }
    end
    expired = QueueTransport.new(response(data: audience_reply("expires_at" => (Time.now - 1).utc.iso8601)))
    assert_raises(Strongroom::Unauthorized) { client(expired).audience_token(token: wire, audience: "maps") }
  end

  def test_issuer_is_explicit_and_independent_of_the_network_endpoint
    moved = Strongroom::Client.new(endpoint: "https://auth-2.example.test", issuer: Fixtures::ISSUER, namespace: "users",
      org_id: fixture("session")["org_id"], app_id: fixture("session")["app_id"],
      transport: Strongroom::NetHTTPTransport.new(endpoint: "https://AUTH-2.example.test/"))
    session = client(QueueTransport.new(response(data: fixture("session")))).session(token: wire)
    assert_equal client(QueueTransport.new).subject(session), moved.subject(session)
    assert_equal "https://auth-2.example.test", moved.endpoint
    defaults = {endpoint: Fixtures::ENDPOINT, namespace: "users", org_id: fixture("session")["org_id"],
                app_id: fixture("session")["app_id"]}
    assert_raises(ArgumentError) { Strongroom::Client.new(**defaults) }
    [nil, "", "auth.example.test", "https://auth.example.test/with space", "HTTPS://auth.example.test", "x:#{"y" * 256}"]
      .each do |issuer|
      assert_raises(Strongroom::ConfigurationError) { Strongroom::Client.new(**defaults, issuer: issuer) }
    end
    error = assert_raises(Strongroom::ConfigurationError) {
      Strongroom::Client.new(**defaults, issuer: Fixtures::ISSUER,
        transport: Strongroom::NetHTTPTransport.new(endpoint: "https://other.example.test"))
    }
    assert_match(/transport endpoint/, error.message)
    assert_raises(Strongroom::ConfigurationError) { Strongroom::Client.new(**defaults, issuer: Fixtures::ISSUER, transport: Object.new) }
  end

  def test_only_https_or_literal_loopback_http_origins_are_allowed
    %w[https://auth.example.test http://localhost:8080 http://127.0.0.1:8080 http://[::1]:8080].each do |endpoint|
      assert Strongroom::NetHTTPTransport.endpoint(endpoint)
    end
    ["http://remote.example.test", "https://user:secret@example.test", "https://auth.example.test/path",
     "https://auth.example.test?x=y", "https://auth.example.test/#fragment", "https://auth.example.test\\evil"].each do |endpoint|
      assert_raises(Strongroom::ConfigurationError) { Strongroom::NetHTTPTransport.endpoint(endpoint) }
    end
    assert_raises(Strongroom::ConfigurationError) {
      Strongroom::NetHTTPTransport.new(endpoint: "https://auth.example.test", read_timeout: 0)
    }
    assert_raises(Strongroom::ConfigurationError) { client(QueueTransport.new, namespace: "../admin") }
  end
  def test_password_change_rotates_the_session_and_types_its_refusals
    rotated = fixture("session").merge("session_id" => "00000000-0000-7000-8000-0000000000bb")
    transport = QueueTransport.new(response(data: rotated, headers: issued_headers), response(data: rotated))
    changed = client(transport).change_password(token: wire, current_password: "old password", new_password: "new password")
    assert_equal [wire, rotated["session_id"]], [changed.token.reveal, changed.session.session_id]
    first, second = transport.requests
    assert_equal [:post, "/accounts/users/auth/password"], [first[:method], first[:path]]
    assert_equal ["Bearer #{wire}", "1"], [first[:headers]["Authorization"], first[:headers]["X-Strongroom-Request"]]
    assert_equal({"current_password" => "old password", "new_password" => "new password"}, JSON.parse(first[:body]))
    assert_equal "/accounts/users/me", second[:path], "the rotated session is confirmed through /me"
    refute_includes changed.inspect, wire

    { response(status: 401, data: {"error" => "invalid credentials"}) => Strongroom::Unauthorized,
      response(status: 409, data: {"error" => "identity_unverified"}) => Strongroom::IdentityUnverified,
      response(status: 409, data: {"error" => "credential_changed"}) => Strongroom::CredentialChanged,
      response(status: 409, data: {"error" => "made_up"}) => Strongroom::ProtocolError,
      response(status: 422, data: {"error" => "invalid_password", "reason" => "made_up"}) => Strongroom::ProtocolError,
      response(status: 429, headers: {"retry-after" => "7"}) => Strongroom::RateLimited,
      response(status: 503, headers: {"retry-after" => "1"}) => Strongroom::Busy }.each do |reply, type|
      error = assert_raises(type) {
        client(QueueTransport.new(reply)).change_password(token: wire, current_password: "a", new_password: "b")
      }
      assert_equal 7, error.retry_after if reply.status == 429
      refute_includes error.message, "old password"
    end
    error = assert_raises(Strongroom::InvalidPassword) {
      client(QueueTransport.new(response(status: 422, data: {"error" => "invalid_password", "reason" => "too_short"})))
        .change_password(token: wire, current_password: "a", new_password: "b")
    }
    assert_equal "too_short", error.reason
    # A rotated session that /me does not confirm is revoked, never returned.
    transport = QueueTransport.new(response(data: rotated, headers: issued_headers), response(data: fixture("session")),
      response(status: 204))
    assert_raises(Strongroom::ProtocolError) {
      client(transport).change_password(token: wire, current_password: "a", new_password: "b")
    }
    assert_equal [:delete, "/accounts/users/auth/logout"], [transport.requests.last[:method], transport.requests.last[:path]]
    [[nil, "b"], ["a", 7]].each do |current, new|
      assert_raises(Strongroom::InvalidRequest) {
        client(QueueTransport.new).change_password(token: wire, current_password: current, new_password: new)
      }
    end
    assert_raises(Strongroom::Unauthorized) {
      client(QueueTransport.new).change_password(token: "srr1_#{"A" * 43}", current_password: "a", new_password: "b")
    }
  end
end
