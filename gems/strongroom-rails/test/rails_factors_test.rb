# frozen_string_literal: true

require_relative "test_helper"
require_relative "support/rails_app"

class RailsFactorsTest < Minitest::Test
  include AdapterCase

  CEREMONY = "sr1_#{"C" * 43}"
  CHALLENGE = "srm1_#{"A" * 43}"
  CREDENTIAL = "00000000-0000-7000-8000-0000000000c1"
  IDENTITY = "00000000-0000-7000-8000-0000000000d1"
  ASSERTION = {"id" => "cred", "type" => "public-key", "response" => {"signature" => "AA", "transports" => ["usb"]}}.freeze
  OPTIONS = {"ceremony" => CEREMONY, "options" => {"publicKey" => {"challenge" => "browser"}}}.freeze
  CODES = Array.new(10) { |i| Base64.urlsafe_encode64(i.chr * 20, padding: false) }.freeze

  def post(path, data = {}, csrf: @csrf, **fields)
    @browser.post("https://www.example.com#{path}", JSON.generate(data.merge(fields)),
      {"CONTENT_TYPE" => "application/json", "HTTP_X_CSRF_TOKEN" => csrf})
    @browser.last_response
  end

  def kernel = @users_transport
  def sent = JSON.parse(kernel.bodies.last)

  def test_passkey_login_publishes_the_session_cookie_like_a_password_login
    kernel.on(:post, "auth/passkey/begin") { response(data: OPTIONS) }
    kernel.on(:post, "auth/passkey/finish") { |body:, **| body["ceremony"] == CEREMONY ? kernel.issue(login: true) : response(status: 401) }
    reply = post("/passkey/login/begin")
    assert_equal [200, OPTIONS], [reply.status, JSON.parse(reply.body)]
    reply = post("/passkey/login", ceremony: CEREMONY, assertion: ASSERTION)
    assert_equal [200, {"id" => 42}], [reply.status, JSON.parse(reply.body)]
    assert_equal({"ceremony" => CEREMONY, "assertion" => ASSERTION}, JSON.parse(kernel.bodies[-2]),
      "params reach the kernel as the browser's plain credential JSON")
    assert_equal [[:post, "/accounts/users/auth/passkey/finish"], [:get, "/accounts/users/me"]], kernel.requests.last(2)
    cookie = @browser.cookie_jar["strongroom_users"]
    assert cookie
    refute_includes cookie, "sr1_"
    @browser.get("https://www.example.com/me")
    assert_equal 200, @browser.last_response.status
  end

  def test_passkey_factor_completes_an_mfa_login_and_publishes_its_cookie
    kernel.on(:post, "auth/mfa/passkey/begin") { |body:, **| body == {"challenge" => CHALLENGE} ? response(data: OPTIONS) : response(status: 400) }
    kernel.on(:post, "auth/mfa/passkey/finish") { kernel.issue(login: true) }
    assert_equal OPTIONS, JSON.parse(post("/passkey/factor/begin", challenge: CHALLENGE).body)
    reply = post("/passkey/factor", challenge: CHALLENGE, ceremony: CEREMONY, assertion: ASSERTION)
    assert_equal [200, {"id" => 42}], [reply.status, JSON.parse(reply.body)]
    assert_equal({"challenge" => CHALLENGE, "ceremony" => CEREMONY, "assertion" => ASSERTION}, JSON.parse(kernel.bodies[-2]))
    assert @browser.cookie_jar["strongroom_users"]
  end

  def test_an_ineligible_passkey_login_gets_no_cookie_and_its_session_is_discarded
    @user.mfa = true
    kernel.on(:post, "auth/passkey/finish") { kernel.issue(login: true) }
    assert_equal 401, post("/passkey/login", ceremony: CEREMONY, assertion: ASSERTION).status
    assert_nil @browser.cookie_jar["strongroom_users"]
    assert_equal [:delete, "/accounts/users/auth/logout"], kernel.requests.last
  end

  def test_every_factor_helper_requires_verified_mutation_intent
    login
    count = kernel.requests.size
    ["/passkey/login/begin", "/passkey/login", "/passkey/factor/begin", "/passkey/factor", "/mfa/begin",
     "/mfa/confirm", "/mfa/remove", "/step_up", "/passkeys/begin", "/passkeys", "/passkeys/remove", "/oidc/link",
     "/oidc/unlink"].each do |path|
      reply = post(path, {ceremony: CEREMONY, assertion: ASSERTION, challenge: CHALLENGE, code: "123456",
        attestation: {}, label: "x", credential_id: CREDENTIAL, identity_id: IDENTITY, provider: "google",
        id_token: "a.b.c"}, csrf: "forged")
      assert_equal 422, reply.status, path
    end
    assert_equal count, kernel.requests.size, "nothing reached the kernel"
  end

  def test_member_helpers_need_a_session
    ["/mfa/begin", "/step_up", "/passkeys/begin"].each do |path|
      assert_equal 401, post(path).status, path
    end
    assert_empty kernel.requests
  end

  def test_mfa_enrollment_and_removal_act_on_the_cookie_session
    uri = "otpauth://totp/Strongroom:x?secret=#{"A" * 32}&issuer=Strongroom"
    kernel.on(:post, "auth/mfa/begin") { |authorized:, **| authorized ? response(data: {"secret" => "A" * 32, "otpauth_uri" => uri}) : response(status: 401) }
    kernel.on(:post, "auth/mfa/confirm") { |authorized:, **| authorized ? response(data: {"recovery_codes" => CODES}) : response(status: 401) }
    kernel.on(:post, "auth/mfa/remove") { |authorized:, **| response(status: authorized ? 204 : 401) }
    login
    assert_equal({"uri" => uri}, JSON.parse(post("/mfa/begin").body))
    assert_nil kernel.bodies.last
    assert_equal({"codes" => CODES}, JSON.parse(post("/mfa/confirm", code: "123456").body))
    assert_equal({"code" => "123456"}, sent)
    assert_equal 204, post("/mfa/remove", password: "user-password", code: "654321").status
    assert_equal({"password" => "user-password", "code" => "654321"}, sent)
    assert_equal 204, post("/mfa/remove", password: "user-password", ceremony: CEREMONY, assertion: ASSERTION).status
    assert_equal({"password" => "user-password", "ceremony" => CEREMONY, "assertion" => ASSERTION}, sent)
    assert_equal 400, post("/mfa/remove", ceremony: CEREMONY).status, "half a passkey proof"
    @browser.get("https://www.example.com/me")
    assert_equal 200, @browser.last_response.status, "removal keeps the session"
  end

  def test_passkey_step_up_registration_and_removal
    kernel.on(:post, "auth/passkey/step-up/begin") { |authorized:, **| authorized ? response(data: OPTIONS) : response(status: 401) }
    kernel.on(:post, "auth/passkey/register/begin") { |authorized:, **| authorized ? response(data: OPTIONS) : response(status: 401) }
    kernel.on(:post, "auth/passkey/register/finish") do |authorized:, **|
      authorized ? response(status: 201, data: {"credential_id" => CREDENTIAL, "recovery_codes" => []}) : response(status: 401)
    end
    kernel.on(:post, "auth/passkey/remove") { |authorized:, **| response(status: authorized ? 204 : 401) }
    login
    assert_equal OPTIONS, JSON.parse(post("/step_up").body)
    assert_equal({}, sent)
    assert_equal OPTIONS, JSON.parse(post("/passkeys/begin", ceremony: CEREMONY, assertion: ASSERTION,
      display_name: "Ada").body)
    assert_equal({"ceremony" => CEREMONY, "assertion" => ASSERTION, "display_name" => "Ada"}, sent)
    reply = post("/passkeys", ceremony: CEREMONY, attestation: {"id" => "new"}, label: "Laptop")
    assert_equal [201, {"credential_id" => CREDENTIAL, "recovery_codes" => []}], [reply.status, JSON.parse(reply.body)]
    assert_equal({"ceremony" => CEREMONY, "attestation" => {"id" => "new"}, "label" => "Laptop"}, sent)
    assert_equal 204, post("/passkeys/remove", credential_id: CREDENTIAL, password: "user-password").status
    assert_equal({"credential_id" => CREDENTIAL, "password" => "user-password"}, sent)
  end

  def test_oidc_link_and_unlink_carry_the_step_up
    kernel.on(:post, "oidc/link") { |authorized:, **| authorized ? response(status: 201, data: {"identity_id" => IDENTITY}) : response(status: 401) }
    kernel.on(:post, "oidc/unlink") { |authorized:, **| response(status: authorized ? 204 : 401) }
    login
    reply = post("/oidc/link", provider: "google", id_token: "a.b.c", ceremony: CEREMONY, assertion: ASSERTION)
    assert_equal [201, {"identity_id" => IDENTITY}], [reply.status, JSON.parse(reply.body)]
    assert_equal({"provider" => "google", "id_token" => "a.b.c", "nonce" => "kept-server-side", "ceremony" => CEREMONY,
      "assertion" => ASSERTION}, sent)
    assert_equal 204, post("/oidc/unlink", identity_id: IDENTITY, password: "user-password", code: "123456").status
    assert_equal({"identity_id" => IDENTITY, "password" => "user-password", "code" => "123456"}, sent)
  end

  def test_one_time_secrets_refuse_active_support_serialization
    codes = Strongroom::RecoveryCodes.new(CODES)
    [codes, Strongroom::MfaEnrollment.new(secret: "A" * 32, otpauth_uri: "otpauth://totp/x?secret=#{"A" * 32}"),
     Strongroom::PasskeyRegistration.new(credential_id: CREDENTIAL, recovery_codes: codes),
     Strongroom::Client::MfaRequired.new("srm1_#{"A" * 43}")].each do |secret|
      assert_raises(TypeError) { secret.as_json }
      assert_raises(TypeError) { secret.to_json }
      assert_raises(TypeError) { ActiveSupport::JSON.encode(secret) }
      assert_raises(TypeError) { ActiveSupport::JSON.encode({"nested" => [secret]}) }
    end
  end

  def test_the_railtie_filters_id_tokens
    filter = ActiveSupport::ParameterFilter.new(Rails.application.config.filter_parameters)
    assert_equal({"id_token" => "[FILTERED]", "code" => "[FILTERED]", "provider" => "google"},
      filter.filter("id_token" => "a.b.c", "code" => "123456", "provider" => "google"))
  end
end
