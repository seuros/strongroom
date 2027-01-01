# frozen_string_literal: true

require_relative "test_helper"
require "pp"

# TOTP enrollment, passkey ceremonies and step-up proofs against the kernel's
# public routes (crates/strongroom-http/src/public/{mfa,passkey,oidc}.rs).
class FactorsClientTest < Minitest::Test
  include Fixtures

  SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
  URI_REPLY = "otpauth://totp/Strongroom:00000000-0000-7000-8000-000000000004?secret=#{SECRET}" \
    "&issuer=Strongroom&algorithm=SHA1&digits=6&period=30"
  CODES = Array.new(10) { |i| Base64.urlsafe_encode64(i.chr * 20, padding: false) }.freeze
  CEREMONY = "sr1_#{"C" * 43}"
  CHALLENGE = "srm1_#{"A" * 43}"
  CREDENTIAL = "00000000-0000-7000-8000-0000000000c1"
  IDENTITY = "00000000-0000-7000-8000-0000000000d1"
  ASSERTION = {"id" => "cred", "rawId" => "cred", "type" => "public-key",
               "response" => {"authenticatorData" => "AA", "clientDataJSON" => "AA", "signature" => "AA"}}.freeze
  OPTIONS = {"ceremony" => CEREMONY, "options" => {"publicKey" => {"challenge" => "browser"}}}.freeze

  def issued_headers = {"set-cookie" => "__Host-strongroom_session_users=#{wire}; Path=/; Secure; HttpOnly"}
  def body(request) = JSON.parse(request[:body])

  def assert_member_request(request, path)
    assert_equal [:post, "/accounts/users/#{path}"], [request[:method], request[:path]]
    assert_equal "Bearer #{wire}", request[:headers]["Authorization"]
    assert_equal "1", request[:headers]["X-Strongroom-Request"]
  end

  def assert_redacted(value, *secrets)
    texts = [value.inspect, value.to_s, YAML.dump(value), YAML.dump([value]), PP.pp(value, +"")]
    texts.each { |text| secrets.each { |secret| refute_includes text, secret } }
    assert_includes YAML.dump(value), "[FILTERED]"
    assert_raises(TypeError) { Marshal.dump(value) }
    assert_raises(TypeError) { JSON.generate(value) }
    assert_raises(TypeError) { JSON.generate({"nested" => value}) }
    assert_raises(TypeError) { value.as_json }
    assert value.frozen?
  end

  def test_mfa_enrollment_returns_a_redacted_secret_and_uri
    transport = QueueTransport.new(response(data: {"secret" => SECRET, "otpauth_uri" => URI_REPLY}))
    enrollment = client(transport).begin_mfa(token: wire)
    assert_equal [SECRET, URI_REPLY], [enrollment.secret, enrollment.otpauth_uri]
    request = transport.requests.first
    assert_member_request(request, "auth/mfa/begin")
    assert_nil request[:body], "the kernel reads no body on /auth/mfa/begin"
    assert_redacted(enrollment, SECRET, URI_REPLY)
  end

  def test_mfa_enrollment_refuses_malformed_replies_and_types_conflicts
    good = {"secret" => SECRET, "otpauth_uri" => URI_REPLY}
    [good.merge("secret" => "lowercase#{SECRET}"), good.merge("secret" => 7),
     good.merge("otpauth_uri" => "https://evil.example.test/?secret=#{SECRET}"),
     good.merge("otpauth_uri" => URI_REPLY.sub(SECRET, "A" * 32)),
     good.merge("otpauth_uri" => URI_REPLY.sub("secret=", "xsecret=")),
     good.merge("otpauth_uri" => "#{URI_REPLY}&#{"x" * 2048}"),
     good.merge("extra" => "x"), good.except("otpauth_uri")].each do |data|
      error = assert_raises(Strongroom::ProtocolError, data.inspect) { client(QueueTransport.new(response(data: data))).begin_mfa(token: wire) }
      refute_includes error.message, SECRET
    end
    {response(status: 409, data: {"error" => "mfa_enrolled"}) => Strongroom::MfaEnrolled,
     response(status: 401, data: {"error" => "invalid session"}) => Strongroom::Unauthorized,
     response(status: 404, data: {"error" => "not found"}) => Strongroom::ProtocolError}.each do |reply, type|
      assert_raises(type) { client(QueueTransport.new(reply)).begin_mfa(token: wire) }
    end
    assert_kind_of Strongroom::Conflict, Strongroom::MfaEnrolled.new
    transport = QueueTransport.new
    assert_raises(Strongroom::Unauthorized) { client(transport).begin_mfa(token: "not-a-token") }
    assert_empty transport.requests
  end

  def test_mfa_confirmation_returns_redacted_recovery_codes
    transport = QueueTransport.new(response(data: {"recovery_codes" => CODES}), response(data: {"recovery_codes" => []}))
    auth = client(transport)
    codes = auth.confirm_mfa(token: Strongroom::Token.new(wire), code: "123456")
    assert_equal CODES, codes.to_a
    assert_equal [10, false], [codes.size, codes.empty?]
    assert_equal CODES.first, codes.first
    assert_member_request(transport.requests.first, "auth/mfa/confirm")
    assert_equal({"code" => "123456"}, body(transport.requests.first))
    assert_redacted(codes, *CODES)
    assert codes.to_a.frozen? && codes.to_a.all?(&:frozen?)
    assert auth.confirm_mfa(token: wire, code: "654321").empty?, "another factor already holds the recovery set"
  end

  def test_mfa_confirmation_refusals
    [{"recovery_codes" => CODES + [CODES.first]}, {"recovery_codes" => CODES.map { "#{it}=" }},
     {"recovery_codes" => ["short"]}, {"recovery_codes" => "x"}, {"recovery_codes" => [7]}, {"codes" => CODES}].each do |data|
      assert_raises(Strongroom::ProtocolError, data.inspect) {
        client(QueueTransport.new(response(data: data))).confirm_mfa(token: wire, code: "123456")
      }
    end
    error = assert_raises(Strongroom::InvalidRequest) {
      client(QueueTransport.new(response(status: 400, data: {"error" => "invalid MFA code"}))).confirm_mfa(token: wire, code: "000000")
    }
    refute_includes error.message, "000000"
    transport = QueueTransport.new
    [nil, "", 123_456, "x" * 28, "\xFF".b].each do |code|
      assert_raises(Strongroom::InvalidRequest, code.inspect) { client(transport).confirm_mfa(token: wire, code: code) }
    end
    assert_empty transport.requests
  end

  # Every guarded change accepts the same step-up fields; absent ones are
  # omitted, never sent as null (the kernel denies unknown fields).
  GUARDED = {
    remove_mfa: ["auth/mfa/remove", {}, {}, 204],
    link_oidc: ["oidc/link", {provider: "google", id_token: "a.b.c", nonce: "n"},
      {"provider" => "google", "id_token" => "a.b.c", "nonce" => "n"}, 201],
    unlink_oidc: ["oidc/unlink", {identity_id: IDENTITY}, {"identity_id" => IDENTITY}, 204],
    remove_passkey: ["auth/passkey/remove", {credential_id: CREDENTIAL}, {"credential_id" => CREDENTIAL}, 204],
    begin_passkey_registration: ["auth/passkey/register/begin", {}, {}, 200]
  }.freeze

  PROOFS = [
    [{}, {}],
    [{password: "pw"}, {"password" => "pw"}],
    [{password: "pw", code: "123456"}, {"password" => "pw", "code" => "123456"}],
    [{code: CODES.first}, {"code" => CODES.first}],
    [{ceremony: CEREMONY, assertion: ASSERTION}, {"ceremony" => CEREMONY, "assertion" => ASSERTION}],
    [{password: "pw", ceremony: CEREMONY, assertion: ASSERTION},
      {"password" => "pw", "ceremony" => CEREMONY, "assertion" => ASSERTION}]
  ].freeze

  def guarded_reply(method, status)
    case method
    when :link_oidc then response(status: status, data: {"identity_id" => IDENTITY})
    when :begin_passkey_registration then response(data: OPTIONS)
    else response(status: status)
    end
  end

  def test_every_guarded_change_takes_password_code_or_passkey_step_up_without_nulls
    GUARDED.each do |method, (path, arguments, fields, status)|
      PROOFS.each do |proof, sent|
        transport = QueueTransport.new(guarded_reply(method, status))
        result = client(transport).public_send(method, token: wire, **arguments, **proof)
        request = transport.requests.first
        assert_member_request(request, path)
        assert_equal fields.merge(sent), body(request), "#{method} #{proof.keys}"
        refute_includes request[:body], "null"
        case method
        when :link_oidc then assert_equal IDENTITY, result
        when :begin_passkey_registration then assert_equal OPTIONS, result
        else assert_nil result
        end
      end
    end
  end

  def test_malformed_step_up_proofs_never_reach_the_kernel
    transport = QueueTransport.new
    [{ceremony: CEREMONY}, {assertion: ASSERTION}, {ceremony: "handle", assertion: ASSERTION},
     {ceremony: CEREMONY, assertion: "json"}, {password: 7}, {code: 123_456}, {code: ""}, {code: "1" * 28},
     {password: "\xFF".b}, {password: "x" * 16_384}].each do |proof|
      GUARDED.each do |method, (_, arguments, _, _)|
        error = assert_raises(Strongroom::InvalidRequest, "#{method} #{proof.inspect}") {
          client(transport).public_send(method, token: wire, **arguments, **proof)
        }
        assert_nil error.cause
      end
    end
    assert_raises(Strongroom::InvalidRequest) { client(transport).unlink_oidc(token: wire, identity_id: "x") }
    assert_raises(Strongroom::InvalidRequest) { client(transport).remove_passkey(token: wire, credential_id: nil) }
    assert_empty transport.requests
  end

  def test_guarded_change_refusals_are_typed
    {401 => Strongroom::Unauthorized, 400 => Strongroom::InvalidRequest, 429 => Strongroom::RateLimited,
     503 => Strongroom::Busy}.each do |status, type|
      GUARDED.each do |method, (_, arguments, _, _)|
        transport = QueueTransport.new(response(status: status, data: {"error" => "refused"}))
        assert_raises(type, "#{method} #{status}") {
          client(transport).public_send(method, token: wire, **arguments, password: "pw")
        }
      end
    end
  end

  def test_passkey_step_up_begins_on_the_session_and_freezes_its_options
    transport = QueueTransport.new(response(data: OPTIONS))
    options = client(transport).begin_passkey_step_up(token: wire)
    assert_equal OPTIONS, options
    assert options.frozen? && options["options"]["publicKey"].frozen?
    assert_member_request(transport.requests.first, "auth/passkey/step-up/begin")
    assert_equal({}, body(transport.requests.first))
    assert_raises(Strongroom::Unauthorized) { client(QueueTransport.new).begin_passkey_step_up(token: nil) }
  end

  def test_passkey_options_refuse_malformed_replies
    [OPTIONS.merge("ceremony" => "handle"), OPTIONS.merge("options" => {"challenge" => "x"}),
     OPTIONS.merge("options" => "x"), OPTIONS.merge("extra" => 1), OPTIONS.except("ceremony")].each do |data|
      transport = QueueTransport.new(response(data: data))
      assert_raises(Strongroom::ProtocolError, data.inspect) { client(transport).begin_passkey_step_up(token: wire) }
    end
    text = Strongroom::TransportResponse.new(status: 200, headers: {"cache-control" => "no-store",
      "content-type" => "text/html"}, body: JSON.generate(OPTIONS))
    assert_raises(Strongroom::ProtocolError) { client(QueueTransport.new(text)).begin_passkey_login }
  end

  def test_passkey_registration_names_the_account_and_returns_redacted_codes
    transport = QueueTransport.new(response(data: OPTIONS), response(data: OPTIONS),
      response(status: 201, data: {"credential_id" => CREDENTIAL, "recovery_codes" => CODES}))
    auth = client(transport)
    options = auth.begin_passkey_registration(token: wire, password: "pw", display_name: "Ada's laptop")
    assert_equal({"password" => "pw", "display_name" => "Ada's laptop"}, body(transport.requests.first))
    auth.begin_passkey_registration(token: wire, password: "pw", second_factor_only: true)
    assert_equal({"password" => "pw", "second_factor_only" => true}, body(transport.requests.last))
    assert_raises(Strongroom::InvalidRequest) do
      auth.begin_passkey_registration(token: wire, password: "pw", second_factor_only: "yes")
    end
    registered = auth.finish_passkey_registration(token: wire, ceremony: options["ceremony"],
      attestation: {"id" => "new", "response" => {"attestationObject" => "AA"}}, label: "Laptop")
    assert_member_request(transport.requests.last, "auth/passkey/register/finish")
    assert_equal({"ceremony" => CEREMONY, "attestation" => {"id" => "new", "response" => {"attestationObject" => "AA"}},
      "label" => "Laptop"}, body(transport.requests.last))
    assert_equal CREDENTIAL, registered.credential_id
    assert_equal CODES, registered.recovery_codes.to_a
    assert_includes registered.inspect, CREDENTIAL
    assert_redacted(registered, *CODES)
  end

  def test_passkey_registration_refusals
    transport = QueueTransport.new
    ["", "   ", "tab\tname", "x" * 129, "\xFF".b, 7].each do |name|
      assert_raises(Strongroom::InvalidRequest, name.inspect) {
        client(transport).begin_passkey_registration(token: wire, display_name: name)
      }
      assert_raises(Strongroom::InvalidRequest, name.inspect) {
        client(transport).finish_passkey_registration(token: wire, ceremony: CEREMONY, attestation: {}, label: name)
      }
    end
    assert_raises(Strongroom::InvalidRequest) {
      client(transport).finish_passkey_registration(token: wire, ceremony: CEREMONY, attestation: "x", label: "Laptop")
    }
    assert_empty transport.requests
    [{"credential_id" => "x", "recovery_codes" => []}, {"credential_id" => CREDENTIAL},
     {"credential_id" => CREDENTIAL, "recovery_codes" => ["x"]}].each do |data|
      transport = QueueTransport.new(response(status: 201, data: data))
      assert_raises(Strongroom::ProtocolError, data.inspect) {
        client(transport).finish_passkey_registration(token: wire, ceremony: CEREMONY, attestation: {}, label: "Laptop")
      }
    end
    transport = QueueTransport.new(response(data: {"credential_id" => CREDENTIAL, "recovery_codes" => []}))
    assert_raises(Strongroom::ProtocolError, "registration answers 201") {
      client(transport).finish_passkey_registration(token: wire, ceremony: CEREMONY, attestation: {}, label: "Laptop")
    }
  end

  def test_passkey_login_issues_a_confirmed_session_and_never_an_mfa_challenge
    transport = QueueTransport.new(response(data: OPTIONS), response(data: fixture("login"), headers: issued_headers),
      response(data: fixture("session")))
    auth = client(transport)
    options = auth.begin_passkey_login
    assert_equal({}, body(transport.requests.first))
    assert_nil transport.requests.first[:headers]["Authorization"]
    issued = auth.finish_passkey_login(ceremony: options["ceremony"], assertion: ASSERTION)
    assert_equal wire, issued.token.reveal
    assert_equal [:post, "/accounts/users/auth/passkey/finish"], transport.requests[1].values_at(:method, :path)
    assert_equal({"ceremony" => CEREMONY, "assertion" => ASSERTION}, body(transport.requests[1]))
    assert_equal "/accounts/users/me", transport.requests[2][:path]
    pending = QueueTransport.new(response(status: 202, data: {"mfa_required" => true, "challenge" => CHALLENGE}))
    assert_raises(Strongroom::ProtocolError) { client(pending).finish_passkey_login(ceremony: CEREMONY, assertion: ASSERTION) }
    refused = QueueTransport.new(response(status: 401, data: {"error" => "invalid credentials"}))
    assert_raises(Strongroom::Unauthorized) { client(refused).finish_passkey_login(ceremony: CEREMONY, assertion: ASSERTION) }
  end

  def test_passkey_ceremony_inputs_are_checked_before_transport
    transport = QueueTransport.new
    c = client(transport)
    assert_raises(Strongroom::InvalidRequest) { c.finish_passkey_login(ceremony: "handle", assertion: ASSERTION) }
    assert_raises(Strongroom::InvalidRequest) { c.finish_passkey_login(ceremony: CEREMONY, assertion: nil) }
    assert_raises(Strongroom::InvalidRequest) { c.finish_passkey_login(ceremony: CEREMONY, assertion: {"x" => "\xFF".b}) }
    assert_raises(Strongroom::InvalidRequest) { c.begin_passkey_factor(challenge: "srm1_short") }
    assert_raises(Strongroom::InvalidRequest) {
      c.finish_passkey_factor(challenge: CHALLENGE, ceremony: CEREMONY, assertion: {"x" => "y" * 16_384})
    }
    assert_empty transport.requests
  end

  def test_the_feed_carries_second_factor_and_federation_events
    types = %w[MfaEnrolled MfaLocked OidcLinked PasskeyRegistered PasskeyRemoved]
    events = types.map do |type|
      {"id" => "00000000-0000-7000-8000-0000000000aa", "type" => type, "user_id" => fixture("session")["user_id"],
       "identity_id" => nil, "at" => "2099-01-01T00:00:00Z", "meta" => {}}
    end
    service = service_transport(response(data: {"events" => events, "next" => "AQAAAAAAAAAB_____________________w",
      "oldest_at" => nil}))
    assert_equal types, client(QueueTransport.new, service: service).events.events.map(&:type)
  end
end
