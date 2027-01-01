# frozen_string_literal: true

require "json"
require "uri"

module Strongroom
  class Client
    UUID = /\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/
    NIL_UUID = "00000000-0000-0000-0000-000000000000"
    TIMESTAMP = /\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\z/
    MICROSECOND = Rational(1, 1_000_000)
    ISSUER = /\A[a-z][a-z0-9+.-]*:[!-~]{1,255}\z/
    CURSOR = /\A[A-Za-z0-9_-]{34}\z/
    IDENTITY_STATES = %w[Unverified Verified Disabled].freeze
    # The default of #register's `password:`, telling "left out" from `nil`.
    NO_PASSWORD = Object.new.freeze
    private_constant :NO_PASSWORD
    # Any kernel event type, so a consumer survives the kernel adding one; the
    # feed never carries session churn (Issue, Rotate).
    EVENT_TYPE = /\A[A-Z][A-Za-z]{0,63}\z/
    SESSION_CHURN = %w[Issue Rotate].freeze
    MFA_CHALLENGE = /\Asrm1_[A-Za-z0-9_-]{43}\z/
    # A six-digit TOTP code or a 27-character recovery code.
    MFA_CODE_BYTES = 27
    RECOVERY_CODE = /\A[A-Za-z0-9_-]{27}\z/
    TOTP_SECRET = /\A[A-Z2-7]{16,128}\z/
    OTPAUTH = %r{\Aotpauth://totp/[!-~]+\?[!-~]+\z}
    # A passkey ceremony handle, one-time and bound to the kernel's stored state.
    CEREMONY = /\Asr1_[A-Za-z0-9_-]{43}\z/
    LOGIN = {"session_id" => :uuid, "user_id" => :uuid, "expires_at" => :timestamp,
             "identity_verified" => :boolean}.freeze
    METADATA = LOGIN.merge("org_id" => :uuid, "app_id" => :uuid).freeze
    # Present only when a login declared a device; nil when it was not linked.
    DEVICE_ID = {"device_id" => :uuid_or_nil}.freeze
    DEVICE_KINDS = %w[browser native cli other].freeze
    SERVICE_KEY_HEADER = "X-Strongroom-Service-Key"
    AUDIENCE = /\A[a-z][a-z0-9._-]{0,63}\z/
    COMPACT_JWS = /\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/
    AUDIENCE_TOKEN = {"token" => :string, "token_type" => :string, "audience" => :string,
                      "expires_at" => :timestamp}.freeze
    attr_reader :endpoint, :issuer, :namespace, :org_id, :app_id, :cookie_name, :service_endpoint

    def initialize(endpoint:, issuer:, namespace:, org_id:, app_id:, cookie_base: "__Host-strongroom_session",
      transport: nil, service_endpoint: nil, service_key: nil, service_transport: nil)
      @endpoint = NetHTTPTransport.endpoint(endpoint)
      unless issuer.is_a?(String) && issuer.match?(ISSUER)
        raise ConfigurationError, "explicit issuer URI required (stable binding identity, not the network endpoint)"
      end
      @issuer = issuer.dup.freeze
      @namespace = namespace.to_s.dup.freeze
      unless @namespace.match?(/\A[a-z][a-z0-9_]{0,31}\z/) &&
          cookie_base.is_a?(String) && cookie_base.match?(/\A[A-Za-z0-9_.-]{1,128}\z/)
        raise ConfigurationError, "invalid account namespace or cookie base"
      end
      @org_id, @app_id = [org_id, app_id].map { |value| configured_uuid(value) }
      @cookie_name = "#{cookie_base}_#{@namespace}".freeze
      @transport = transport || NetHTTPTransport.new(endpoint: @endpoint)
      unless serves_endpoint?(@transport, @endpoint)
        raise ConfigurationError, "transport endpoint does not match the client endpoint"
      end
      configure_service(service_endpoint, service_key, service_transport)
      freeze
    end

    def inspect
      service = service? ? " service_endpoint=#{service_endpoint}" : ""
      "#<Strongroom::Client issuer=#{issuer} endpoint=#{endpoint}#{service} namespace=#{namespace}>"
    end

    def pretty_print(printer) = printer.text(inspect)

    def encode_with(coder)
      coder.map = {"issuer" => issuer, "endpoint" => endpoint, "namespace" => namespace}
    end

    def marshal_dump
      raise TypeError, "clients must not be serialized"
    end

    # Whether this client can reach the namespace's service API.
    def service? = !@service_key.nil?

    # Pass `device: {id:, label:, kind:}` (kind: browser, native, cli or
    # other) on the call that completes the sign-in, second factor included.
    # `id` is a random value you keep on the device. A revoked device still
    # signs in, with a nil `device_id`.
    def login(identity:, password:, identity_kind: "email", device: nil)
      unless [identity, password, identity_kind].all? { |value| value.is_a?(String) }
        raise InvalidRequest, "credentials must be strings"
      end
      fields = on_device({identity_kind: identity_kind, identity: identity, password: password}, device)
      body = json_body(fields, "login")
      login_answer(request(:post, "auth/login", body: body, status: [200, 202]))
    end

    def begin_oidc_login(provider:)
      path = managed_oidc_path(provider)
      result = object(request(:post, "#{path}/begin", body: "{}"),
        {"authorization_url" => :string, "transaction" => :string})
      uri = URI.parse(result["authorization_url"])
      unless uri.is_a?(URI::HTTPS) && !uri.host.to_s.empty? && !uri.userinfo && !uri.fragment &&
          result["transaction"].match?(/\A[A-Za-z0-9_-]{43}\z/)
        raise ProtocolError, "invalid OIDC login response"
      end
      result
    rescue URI::InvalidURIError
      raise ProtocolError, "invalid OIDC login response", cause: nil
    end

    def complete_oidc_login(provider:, transaction:, state:, code: nil, error: nil, device: nil)
      fields = {transaction: transaction, state: state, code: code, error: error}.compact
      unless transaction.is_a?(String) && state.is_a?(String) &&
          fields.values.all? { |v| v.is_a?(String) && !v.empty? } && fields.size == 3
        raise InvalidRequest, "invalid OIDC callback"
      end
      login_answer(request(:post, "#{managed_oidc_path(provider)}/complete",
        body: json_body(on_device(fields, device), "OIDC callback"), status: [200, 202]))
    end

    private def managed_oidc_path(provider)
      unless provider.is_a?(String) && provider.match?(/\A[A-Za-z0-9_-]{1,255}\z/)
        raise InvalidRequest, "invalid OIDC provider"
      end
      "auth/oidc/#{provider}"
    end

    # Redeems an ID token the application obtained and whose `nonce` it kept
    # server-side. Returns an `IssuedSession`, or `MfaRequired` when the
    # account holds a second factor.
    def federated_login(provider:, id_token:, nonce:, device: nil)
      body = oidc_body(provider, id_token, nonce, **on_device({}, device))
      login_answer(request(:post, "auth/oidc", body: body, status: [200, 202]))
    end

    # Links a verified OIDC identity to `token`'s member and returns its
    # `identity_id`. Needs a step-up proof: the current `password:` when the
    # member has one, plus `code:` (TOTP or recovery) or `ceremony:` and
    # `assertion:` (from `begin_passkey_step_up`) when a second factor is active.
    def link_oidc(token:, provider:, id_token:, nonce:, password: nil, code: nil, ceremony: nil, assertion: nil)
      proof = step_up_proof(password, code, ceremony, assertion)
      body = oidc_body(provider, id_token, nonce, **proof)
      response = request(:post, "oidc/link", token: Token.coerce(token), body: body, status: 201, refusable: true)
      object(response, {"identity_id" => :uuid}).fetch("identity_id")
    end

    # Unlinks an OIDC identity and ends the sessions it authenticated. Needs a
    # step-up proof; the kernel refuses to remove the member's last login.
    def unlink_oidc(token:, identity_id:, password: nil, code: nil, ceremony: nil, assertion: nil)
      raise InvalidRequest, "invalid identity ID" unless canonical_uuid?(identity_id)
      fields = {identity_id: identity_id}.merge(step_up_proof(password, code, ceremony, assertion))
      request(:post, "oidc/unlink", token: Token.coerce(token), body: json_body(fields, "OIDC unlink"), status: 204,
        refusable: true)
      nil
    end

    def oidc_body(provider, id_token, nonce, **proof)
      unless [provider, id_token, nonce].all? { |value| value.is_a?(String) && !value.empty? }
        raise InvalidRequest, "invalid OIDC assertion"
      end
      json_body({provider: provider, id_token: id_token, nonce: nonce}.merge(proof), "OIDC")
    end
    private :oidc_body

    def login_answer(response)
      if response.status == 202
        values = object(response, {"mfa_required" => :boolean, "challenge" => :string})
        unless values["mfa_required"] && MFA_CHALLENGE.match?(values["challenge"])
          raise ProtocolError, "invalid MFA challenge response"
        end
        return MfaRequired.new(values["challenge"])
      end
      authenticated(response)
    end
    private :login_answer

    class MfaRequired
      # Redacted in JSON too: `render json: result` must not leak the challenge.
      include OneTimeSecret
      attr_reader :challenge
      def initialize(challenge) = (@challenge = challenge.freeze)
      def mfa_required? = true
      def inspect = "#<Strongroom::Client::MfaRequired challenge=[redacted]>"
      def pretty_print(printer) = printer.text(inspect)
      def encode_with(coder) = (coder.scalar = "[FILTERED]")
      def marshal_dump = raise(TypeError, "MFA challenges must not be serialized")
    end

    def submit_mfa(challenge:, code:, device: nil)
      challenge = mfa_challenge(challenge)
      raise InvalidRequest, "invalid MFA proof" unless code.is_a?(String) && code.bytesize <= MFA_CODE_BYTES
      fields = on_device({challenge: challenge, code: code}, device)
      authenticated(request(:post, "auth/mfa", body: json_body(fields, "MFA")))
    end

    # Starts TOTP enrollment for `token`'s member and returns a redacted
    # `MfaEnrollment`: show its `otpauth_uri` as a QR code (and `secret` for
    # manual entry), then `confirm_mfa` with a code from the authenticator.
    # Beginning again replaces a pending seed; an active one raises `MfaEnrolled`.
    def begin_mfa(token:)
      response = request(:post, "auth/mfa/begin", token: Token.coerce(token), refusable: true)
      values = object(response, {"secret" => :string, "otpauth_uri" => :string})
      secret, uri = values["secret"], values["otpauth_uri"]
      unless secret.match?(TOTP_SECRET) && uri.bytesize <= 2048 && uri.match?(OTPAUTH) &&
          uri.split("?", 2).last.split("&").include?("secret=#{secret}")
        raise ProtocolError, "invalid MFA enrollment response"
      end
      MfaEnrollment.new(secret: secret, otpauth_uri: uri)
    end

    # Activates the pending TOTP seed with a current `code` and returns the
    # redacted `RecoveryCodes`: ten, or none when another second factor
    # already holds a set. A wrong code raises `InvalidRequest`.
    def confirm_mfa(token:, code:)
      raise InvalidRequest, "invalid MFA code" unless mfa_code?(code)
      response = request(:post, "auth/mfa/confirm", token: Token.coerce(token), body: json_body({code: code}, "MFA"),
        refusable: true)
      RecoveryCodes.new(object(response, {"recovery_codes" => :recovery_codes}).fetch("recovery_codes"))
    end

    # Removes TOTP (and its recovery codes, unless a passkey still relies on
    # them). Existing sessions stay. Needs a step-up proof, as `link_oidc`.
    def remove_mfa(token:, password: nil, code: nil, ceremony: nil, assertion: nil)
      body = json_body(step_up_proof(password, code, ceremony, assertion), "MFA removal")
      request(:post, "auth/mfa/remove", token: Token.coerce(token), body: body, status: 204, refusable: true)
      nil
    end

    # Passkey ceremonies. Each `begin_*` returns a frozen Hash: the opaque
    # `"ceremony"` handle to send back with the browser's credential, and the
    # browser `"options"` (`{"publicKey" => ...}`) for
    # `navigator.credentials.get` (login, factor, step-up) or `.create`
    # (registration). The browser's credential JSON is the `assertion:` or
    # `attestation:` Hash.

    # Passwordless login with a discoverable passkey.
    def begin_passkey_login
      passkey_options("auth/passkey/begin", {})
    end

    # Returns the `IssuedSession` a verified login assertion opens. A passkey
    # login is already multi-factor: it never answers `MfaRequired`.
    def finish_passkey_login(ceremony:, assertion:, device: nil)
      body = json_body(on_device(ceremony_proof(ceremony, assertion), device), "passkey login")
      authenticated(request(:post, "auth/passkey/finish", body: body, refusable: true))
    end

    # A passkey as the second factor of an `MfaRequired` login.
    def begin_passkey_factor(challenge:)
      passkey_options("auth/mfa/passkey/begin", {challenge: mfa_challenge(challenge)})
    end

    def finish_passkey_factor(challenge:, ceremony:, assertion:, device: nil)
      fields = on_device({challenge: mfa_challenge(challenge)}.merge(ceremony_proof(ceremony, assertion)), device)
      authenticated(request(:post, "auth/mfa/passkey/finish", body: json_body(fields, "passkey factor"),
        refusable: true))
    end

    # A passkey step-up bound to `token`'s session: run it in the browser,
    # then pass `ceremony:` and `assertion:` to a guarded change (OIDC
    # link/unlink, passkey registration/removal, MFA removal) made with the
    # same session.
    def begin_passkey_step_up(token:)
      passkey_options("auth/passkey/step-up/begin", {}, token: Token.coerce(token))
    end

    # Registers a passkey for `token`'s member. Needs a step-up proof, as
    # `link_oidc`; `display_name:` is the account name the authenticator shows.
    # `second_factor_only: true` is for a hardware key: it is asked for a
    # non-resident credential where it supports one, sparing its slots, and
    # answers the second factor and step-up but never signs in alone.
    def begin_passkey_registration(token:, password: nil, code: nil, ceremony: nil, assertion: nil, display_name: nil,
      second_factor_only: false)
      raise InvalidRequest, "invalid display name" unless display_name.nil? || passkey_name?(display_name)
      raise InvalidRequest, "second_factor_only must be true or false" unless kind?(second_factor_only, :boolean)
      fields = step_up_proof(password, code, ceremony, assertion)
      fields[:display_name] = display_name unless display_name.nil?
      fields[:second_factor_only] = true if second_factor_only
      passkey_options("auth/passkey/register/begin", fields, token: Token.coerce(token))
    end

    # Completes a registration with the browser's attestation and the member's
    # `label` for the passkey. Returns a redacted `PasskeyRegistration`.
    def finish_passkey_registration(token:, ceremony:, attestation:, label:)
      unless ceremony?(ceremony) && attestation.is_a?(Hash) && passkey_name?(label)
        raise InvalidRequest, "invalid passkey registration"
      end
      body = json_body({ceremony: ceremony, attestation: attestation, label: label}, "passkey registration")
      response = request(:post, "auth/passkey/register/finish", token: Token.coerce(token), body: body, status: 201,
        refusable: true)
      values = object(response, {"credential_id" => :uuid, "recovery_codes" => :recovery_codes})
      PasskeyRegistration.new(credential_id: values["credential_id"],
        recovery_codes: RecoveryCodes.new(values["recovery_codes"]))
    end

    # Removes one of the member's passkeys and ends the sessions it opened.
    # Needs a step-up proof; the kernel refuses to remove the last login.
    def remove_passkey(token:, credential_id:, password: nil, code: nil, ceremony: nil, assertion: nil)
      raise InvalidRequest, "invalid credential ID" unless canonical_uuid?(credential_id)
      fields = {credential_id: credential_id}.merge(step_up_proof(password, code, ceremony, assertion))
      request(:post, "auth/passkey/remove", token: Token.coerce(token), body: json_body(fields, "passkey removal"),
        status: 204, refusable: true)
      nil
    end

    def authenticated(response)
      issue(response) do |token|
        declared = object(response, LOGIN, optional: DEVICE_ID)
        current = session(token: token)
        raise ProtocolError, "inconsistent authentication response" unless same_login?(declared, current)
        current
      end
    rescue JSON::GeneratorError
      raise InvalidRequest, "invalid login payload", cause: nil
    end

    def passkey_options(path, fields, token: nil)
      response = request(:post, path, token: token, body: json_body(fields, "passkey"), refusable: true)
      values = object(response, {"ceremony" => :string, "options" => :hash})
      unless ceremony?(values["ceremony"]) && values["options"]["publicKey"].is_a?(Hash)
        raise ProtocolError, "invalid passkey options"
      end
      deep_freeze(values)
    end

    # The optional step-up fields a guarded change accepts, without nulls. A
    # passkey proof is `ceremony` and `assertion` together.
    def step_up_proof(password, code, ceremony, assertion)
      unless (password.nil? || password.is_a?(String)) && (code.nil? || mfa_code?(code)) &&
          (ceremony.nil? && assertion.nil? || ceremony?(ceremony) && assertion.is_a?(Hash))
        raise InvalidRequest, "invalid step-up proof"
      end
      {password: password, code: code, ceremony: ceremony, assertion: assertion}.compact
    end

    def ceremony_proof(ceremony, assertion)
      raise InvalidRequest, "invalid passkey assertion" unless ceremony?(ceremony) && assertion.is_a?(Hash)
      {ceremony: ceremony, assertion: assertion}
    end

    def mfa_challenge(challenge)
      challenge = challenge.challenge if challenge.is_a?(MfaRequired)
      raise InvalidRequest, "invalid MFA challenge" unless challenge.is_a?(String) && MFA_CHALLENGE.match?(challenge)
      challenge
    end

    def mfa_code?(code) = code.is_a?(String) && !code.empty? && code.bytesize <= MFA_CODE_BYTES
    def ceremony?(value) = value.is_a?(String) && CEREMONY.match?(value)

    # The kernel's rule for passkey labels and display names.
    def passkey_name?(name)
      return false unless name.is_a?(String) && name.bytesize <= 128
      name = name.dup.force_encoding(Encoding::UTF_8)
      name.valid_encoding? && !name.match?(/\A[[:space:]]*\z/) && !name.match?(/\p{Cc}/)
    end

    # `fields` with the declared device, checked against the kernel's bounds.
    def on_device(fields, device)
      return fields if device.nil?
      id, label, kind = device.values_at(:id, :label, :kind) if device.is_a?(Hash) && device.size == 3
      unless [id, label].all? { it.is_a?(String) && (1..128).cover?(it.bytesize) && it.valid_encoding? && !it.match?(/[[:cntrl:]]/) } &&
          DEVICE_KINDS.include?(kind.to_s)
        raise InvalidRequest, "device: must be {id:, label:, kind:}, kind one of #{DEVICE_KINDS.join(", ")}"
      end
      fields.merge(device: {id: id, label: label, kind: kind.to_s})
    end

    # A JSON body within the kernel's 16 KiB request bound.
    def json_body(fields, what)
      body = JSON.generate(fields)
      raise InvalidRequest, "#{what} request too large" if body.bytesize > 16_384
      body
    rescue JSON::GeneratorError, EncodingError
      raise InvalidRequest, "invalid #{what} payload", cause: nil
    end
    private :authenticated, :passkey_options, :step_up_proof, :ceremony_proof, :mfa_challenge, :mfa_code?,
      :ceremony?, :passkey_name?, :json_body, :on_device

    def session(token:)
      metadata(request(:get, "me", token: Token.coerce(token)))
    end

    def rotate(token:)
      confirmed_rotation(request(:post, "auth/rotate", token: Token.coerce(token)), "rotation")
    end

    # Changes the password of the identity `token`'s session was issued for and
    # returns that session rotated onto it, confirmed through `/me` as rotation
    # is. Every other session of the user in the org ends. A wrong
    # `current_password` raises `Unauthorized` and leaves the session as it was;
    # an unverified identity raises `IdentityUnverified`, a session issued with
    # a password the identity no longer logs in with `CredentialChanged`. If
    # the change went through but `/me` does not confirm the rotated session,
    # that session is logged out before `ProtocolError` is raised: the new
    # password is set and the user signs in with it.
    def change_password(token:, current_password:, new_password:)
      unless [current_password, new_password].all? { |value| value.is_a?(String) }
        raise InvalidRequest, "passwords must be strings"
      end
      body = json_body({current_password: current_password, new_password: new_password}, "password change")
      confirmed_rotation(request(:post, "auth/password", token: Token.coerce(token), body: body), "password change")
    end

    def logout(token:)
      request(:delete, "auth/logout", token: Token.coerce(token), status: 204)
      nil
    end

    def audience_token(token:, audience:)
      raise InvalidRequest, "invalid audience" unless audience.is_a?(String) && audience.match?(AUDIENCE)
      response = request(:post, "token", token: Token.coerce(token), body: JSON.generate(audience: audience),
        refusable: true)
      values = object(response, AUDIENCE_TOKEN)
      minted = values["token"]
      unless values["token_type"] == "Bearer" && values["audience"] == audience &&
          minted.bytesize <= 8192 && minted.match?(COMPACT_JWS)
        raise ProtocolError, "invalid token response"
      end
      raise Unauthorized, "session expired" unless values["expires_at"] > Time.now
      AudienceToken.new(value: minted, audience: audience, expires_at: values["expires_at"])
    end

    def discard(token:)
      logout(token: token)
      true
    rescue Error
      false
    end

    def subject(session)
      unless session.is_a?(Session) && session.org_id == org_id && session.app_id == app_id &&
          session.expires_at > Time.now
        raise Unauthorized, "authentication failed"
      end
      Subject.new(issuer: issuer, namespace: namespace, org_id: org_id, app_id: app_id, user_id: session.user_id)
    end

    # Creates an account with an unverified email identity or, where enabled,
    # a verified username with a password. The account is keyed by your own
    # `external_id`. Replaying the same external ID and identity returns the
    # original receipt (`created: false`) and changes nothing.
    #
    # For email, leave `password:` out and the account has no password until the person
    # sets a first one through a recovery link, which needs the address
    # verified first. An explicit `nil` is refused, so a missing form field
    # never silently registers an account without one; an empty string is a
    # password, and the kernel refuses it.
    def register(external_id:, identity:, identity_kind: "email", password: NO_PASSWORD)
      passwordless = NO_PASSWORD.equal?(password)
      unless [external_id, identity, identity_kind].all? { |value| value.is_a?(String) } && (passwordless || password.is_a?(String))
        raise InvalidRequest, "registration fields must be strings"
      end
      raise InvalidRequest, "username registration requires a password" if identity_kind == "username" && passwordless
      fields = {external_id: external_id, identity_kind: identity_kind, identity: identity}
      fields[:password] = password unless passwordless
      response = service_request(:post, "registrations", body: json_body(fields, "registration"), statuses: [200, 201])
      values = object(response, {"user_id" => :uuid, "identity_id" => :uuid, "identity_state" => :string})
      raise ProtocolError, "invalid registration response" unless IDENTITY_STATES.include?(values["identity_state"])
      Registration.new(user_id: values["user_id"], identity_id: values["identity_id"],
        identity_state: values["identity_state"], created: response.status == 201)
    end

    # Withdraws a registration whose address was never verified: the account
    # it created is deleted, and the address and external ID are free again.
    def cancel_registration(external_id:)
      raise InvalidRequest, "external_id must be a string" unless external_id.is_a?(String)
      body = JSON.generate(external_id: external_id)
      response = service_request(:post, "registrations/cancel", body: body, statuses: [200])
      unless object(response, {"status" => :string})["status"] == "cancelled"
        raise ProtocolError, "invalid service response"
      end
      nil
    rescue JSON::GeneratorError
      raise InvalidRequest, "invalid external_id", cause: nil
    end

    # A fresh verification link for `user_id`'s email identity; earlier links
    # stop working. The browser confirms it: POST {"token"} to
    # `/accounts/<namespace>/verify` on the kernel's public listener.
    def issue_verification(user_id:)
      raise InvalidRequest, "user_id must be a canonical UUID" unless canonical_uuid?(user_id)
      response = service_request(:post, "verifications", body: JSON.generate(user_id: user_id), statuses: [201])
      values = object(response, {"token" => :string, "expires_at" => :timestamp})
      Verification.new(token: VerificationToken.new(values["token"]), expires_at: values["expires_at"])
    end

    # A recovery link for the account holding the email address `identity` in
    # this namespace; earlier recovery links of that address stop working. The
    # browser completes it: POST {"token", "password"} to
    # `/accounts/<namespace>/recovery` on the kernel's public listener. Raises
    # `NotFound` when no usable account holds the address, and
    # `IdentityUnverified` when the address was registered but never verified:
    # whoever registered it may not own it, so cancel that registration and let
    # the owner register afresh rather than recover it. Answer your users the
    # same way in every case.
    def issue_recovery(identity:)
      raise InvalidRequest, "identity must be a string" unless identity.is_a?(String)
      body = json_body({identity_kind: "email", identity: identity}, "recovery")
      response = service_request(:post, "recoveries", body: body, statuses: [201])
      values = object(response, {"token" => :string, "expires_at" => :timestamp, "user_id" => :uuid})
      Recovery.new(token: RecoveryToken.new(values["token"]), expires_at: values["expires_at"],
        user_id: values["user_id"].freeze)
    end

    # Suspends the account of `user_id` in this namespace's org: every session
    # it holds there ends, its verification and recovery links stop working,
    # and it authenticates nowhere in the org until `reinstate`. Raises
    # `NotFound`, `AccountDisabled`, or `Busy` while one of its sessions is
    # being rotated or logged out (retry).
    def suspend(user_id:)
      account_change("suspensions", user_id, "Suspended")
    end

    # Lifts a suspension. The sessions and links it ended stay ended.
    def reinstate(user_id:)
      account_change("reinstatements", user_id, "Active")
    end

    # Ends every live session of `user_id` in this namespace's org, whatever
    # its account's state, and returns how many ended. `Busy` as for `suspend`.
    def revoke_sessions(user_id:)
      raise InvalidRequest, "user_id must be a canonical UUID" unless canonical_uuid?(user_id)
      response = service_request(:post, "revocations", body: JSON.generate(user_id: user_id), statuses: [200])
      object(response, {"revoked_sessions" => :count})["revoked_sessions"]
    end

    # Gives `user_id` another username. Their sessions, grants and tokens go on
    # working; the name left behind stays reserved for them and is refused to
    # everyone else. Raises `InvalidRequest` (reason `invalid_username`),
    # `NotFound`, `IdentityTaken`, `NoUsername` (an email-only member) or
    # `AccountInactive`. Strongroom checks the service key, not the member's
    # password: ask for it first when a rename should need one.
    def change_username(user_id:, username:)
      unless canonical_uuid?(user_id) && username.is_a?(String)
        raise InvalidRequest, "user_id must be a canonical UUID and username a string"
      end
      response = service_request(:post, "usernames", body: JSON.generate(user_id: user_id, username: username),
        statuses: [200])
      values = object(response, {"identity_id" => :uuid, "changed" => :boolean})
      UsernameChange.new(identity_id: values["identity_id"].freeze, changed: values["changed"])
    rescue JSON::GeneratorError
      raise InvalidRequest, "invalid username payload", cause: nil
    end

    # Closes the account of `user_id`, for good: its identities are disabled
    # and stay reserved, its credentials revoked, and every session, link,
    # delegated grant and personal token ends. Nothing reinstates a closed
    # account. Raises `NotFound`, or `Busy` while one of its sessions is being
    # rotated or logged out (retry).
    def close_account(user_id:)
      raise InvalidRequest, "user_id must be a canonical UUID" unless canonical_uuid?(user_id)
      response = service_request(:post, "closures", body: JSON.generate(user_id: user_id), statuses: [200])
      values = object(response, {"state" => :string, "changed" => :boolean, "revoked_sessions" => :count})
      raise ProtocolError, "invalid service response" unless values["state"] == "Disabled"
      AccountClosure.new(changed: values["changed"], revoked_sessions: values["revoked_sessions"])
    end

    # The live sessions of `user_id` in the namespace, newest sign-in first,
    # at most 100. Mark the member's own by its `session_id`.
    def sessions(user_id:)
      raise InvalidRequest, "user_id must be a canonical UUID" unless canonical_uuid?(user_id)
      response = service_request(:get, "sessions?user_id=#{user_id}", statuses: [200])
      listed = parse(response)
      unless listed.is_a?(Hash) && listed.keys == ["sessions"] && listed["sessions"].is_a?(Array) &&
          listed["sessions"].size <= 100
        raise ProtocolError, "invalid service response"
      end
      listed["sessions"].map { live_session(it) }.freeze
    end

    # Ends one sign-in of `user_id`, by the `family_id` `sessions` listed.
    # Delegated grants and personal tokens are left alone, as a logout leaves
    # them. Whether anything ended: false for a family that is not the user's
    # or is already over. `Busy` as for `suspend`.
    def revoke_session(user_id:, family_id:)
      unless canonical_uuid?(user_id) && canonical_uuid?(family_id)
        raise InvalidRequest, "user_id and family_id must be canonical UUIDs"
      end
      response = service_request(:post, "sessions/revocations",
        body: JSON.generate(user_id: user_id, family_id: family_id), statuses: [200])
      object(response, {"revoked" => :boolean})["revoked"]
    end

    DEVICE = {"device_id" => :uuid, "external_id" => :string, "label" => :string, "kind" => :string,
              "created_at" => :timestamp, "last_seen_at" => :timestamp, "sessions" => :count,
              "grants" => :count}.freeze
    PASSKEY = {"credential_id" => :uuid, "label" => :string, "created_at" => :timestamp,
               "last_used_at" => :timestamp_or_nil, "second_factor_only" => :boolean,
               "backup_eligible" => :boolean, "backed_up" => :boolean, "aaguid" => :uuid_or_nil,
               "model" => :string_or_nil}.freeze
    # What a kernel from before attested models leaves out.
    UNATTESTED = {"aaguid" => nil, "model" => nil}.freeze
    private_constant :DEVICE, :PASSKEY, :UNATTESTED

    # The active devices of `user_id` in the namespace, most recently seen
    # first, at most 100: a `Strongroom::Device` each.
    def devices(user_id:)
      listing("devices", user_id, DEVICE, Device)
    end

    # The user's active passkeys and security keys, oldest first, at most
    # 64: a `Strongroom::Passkey` each. Remove one with `remove_passkey`.
    def passkeys(user_id:)
      listing("passkeys", user_id, PASSKEY, Passkey, defaults: UNATTESTED)
    end

    # Gives a device another label (1 to 128 bytes). Whether it changed.
    def rename_device(user_id:, device_id:, label:)
      unless canonical_uuid?(user_id) && canonical_uuid?(device_id) && label.is_a?(String)
        raise InvalidRequest, "user_id and device_id must be canonical UUIDs and label a string"
      end
      response = service_request(:post, "devices/labels",
        body: json_body({user_id: user_id, device_id: device_id, label: label}, "device"), statuses: [200])
      object(response, {"changed" => :boolean})["changed"]
    end

    # Ends a device for good: its sessions, the delegated grants issued to it
    # and its pending codes, at once. The same `id` is never linked again.
    # Returns a `Strongroom::DeviceRevocation`. `Busy` as for `suspend`.
    def revoke_device(user_id:, device_id:)
      unless canonical_uuid?(user_id) && canonical_uuid?(device_id)
        raise InvalidRequest, "user_id and device_id must be canonical UUIDs"
      end
      response = service_request(:post, "devices/revocations",
        body: JSON.generate(user_id: user_id, device_id: device_id), statuses: [200])
      values = object(response, {"revoked" => :boolean, "revoked_sessions" => :count, "revoked_grants" => :count})
      DeviceRevocation.new(**values.transform_keys(&:to_sym))
    end

    # Imports one account with a pre-hashed password (bcrypt or Argon2id), keyed
    # by your `source` and `external_id`, as `strongroom-admin provision` does;
    # the namespace needs `import = true`. Every state is explicit: the kernel
    # refuses MFA and unverified identities. Replaying the same import returns
    # its receipt (`created: false`); a changed one raises `BindingConflict`,
    # an address another account holds `IdentityTaken`.
    def import_account(source:, external_id:, identity:, password_hash:, account_state:, grant_state:,
      identity_state:, credential_state:, mfa_required:, identity_kind: "email")
      fields = {source: source, external_id: external_id, identity_kind: identity_kind, identity: identity,
                account_state: account_state, grant_state: grant_state, identity_state: identity_state,
                credential_state: credential_state, password_hash: password_hash}
      unless fields.values.all?(String) && [true, false].include?(mfa_required)
        raise InvalidRequest, "import fields must be strings and mfa_required a boolean"
      end
      body = json_body(fields.merge(mfa_required: mfa_required), "import")
      response = service_request(:post, "imports", body: body, statuses: [200, 201])
      values = object(response, {"user_id" => :uuid, "identity_id" => :uuid, "credential_id" => :uuid})
      Import.new(user_id: values["user_id"], identity_id: values["identity_id"],
        credential_id: values["credential_id"], created: response.status == 201)
    end

    # Replaces the password of the account an import bound to `source` and
    # `external_id` with `password_hash`, but only while its active credential
    # still holds `expected_password_hash`, the hash you imported or last
    # replaced. Once the kernel owns the password (a login upgraded its hash, a
    # recovery or password change replaced it) this raises `CredentialChanged`
    # and changes nothing. Its sessions end with the old credential.
    def replace_imported_password(source:, external_id:, expected_password_hash:, password_hash:)
      fields = {source: source, external_id: external_id, expected_password_hash: expected_password_hash,
                password_hash: password_hash}
      raise InvalidRequest, "replacement fields must be strings" unless fields.values.all?(String)
      response = service_request(:post, "imports/password", body: json_body(fields, "replacement"), statuses: [200])
      values = object(response, {"status" => :string, "user_id" => :uuid, "identity_id" => :uuid,
                                 "credential_id" => :uuid, "revoked_credential_id" => :uuid_or_nil})
      unless (values["status"] == "replaced") == !values["revoked_credential_id"].nil? &&
          %w[replaced unchanged].include?(values["status"])
        raise ProtocolError, "invalid service response"
      end
      PasswordReplacement.new(**values.transform_keys(&:to_sym))
    end

    # One page of the namespace's event feed, in commit-safe order.
    def events(after: nil, limit: 100)
      unless (after.nil? || (after.is_a?(String) && after.match?(CURSOR))) &&
          limit.is_a?(Integer) && (1..500).cover?(limit)
        raise InvalidRequest, "after: must be a feed cursor and limit: 1 to 500"
      end
      query = after ? "after=#{after}&limit=#{limit}" : "limit=#{limit}"
      response = service_request(:get, "events?#{query}", statuses: [200])
      page = parse(response)
      unless page.is_a?(Hash) && page.keys.sort == %w[events next oldest_at] && page["events"].is_a?(Array) &&
          (page["next"].nil? || (page["next"].is_a?(String) && page["next"].match?(CURSOR)))
        raise ProtocolError, "invalid event feed"
      end
      EventPage.new(events: page["events"].map { |event| feed_event(event) }.freeze, next: page["next"]&.freeze,
        oldest_at: page["oldest_at"]&.then { timestamp(it) })
    end

    private

    LIVE_SESSION = %w[amr expires_at family_id rotated_at session_id signed_in_at].freeze
    private_constant :LIVE_SESSION

    def live_session(entry)
      unless entry.is_a?(Hash) && (entry.keys - ["device_id"]).sort == LIVE_SESSION &&
          kind?(entry["device_id"], :uuid_or_nil) && canonical_uuid?(entry["session_id"]) &&
          canonical_uuid?(entry["family_id"]) && entry["amr"].is_a?(Array) && entry["amr"].size <= 8 &&
          entry["amr"].all? { it.is_a?(String) && it.match?(/\A[a-z0-9_]{1,32}\z/) }
        raise ProtocolError, "invalid service response"
      end
      LiveSession.new(session_id: entry["session_id"].freeze, family_id: entry["family_id"].freeze,
        signed_in_at: timestamp(entry["signed_in_at"]), rotated_at: entry["rotated_at"]&.then { timestamp(it) },
        expires_at: timestamp(entry["expires_at"]), amr: entry["amr"].map { it.dup.freeze }.freeze,
        device_id: entry["device_id"].freeze)
    end

    def account_change(suffix, user_id, state)
      raise InvalidRequest, "user_id must be a canonical UUID" unless canonical_uuid?(user_id)
      response = service_request(:post, suffix, body: JSON.generate(user_id: user_id), statuses: [200])
      schema = {"state" => :string, "changed" => :boolean}
      schema["revoked_sessions"] = :count if state == "Suspended"
      values = object(response, schema)
      raise ProtocolError, "invalid service response" unless values["state"] == state
      AccountChange.new(state: state, changed: values["changed"], revoked_sessions: values.fetch("revoked_sessions", 0))
    end

    def configure_service(endpoint, key, transport)
      if endpoint.nil? && key.nil? && transport.nil?
        @service_endpoint = @service_key = @service_transport = nil
        return
      end
      raise ConfigurationError, "service_endpoint: and service_key: go together" if endpoint.nil? || key.nil?
      @service_endpoint = NetHTTPTransport.endpoint(endpoint)
      @service_key = ServiceKey.new(key)
      @service_transport = transport || NetHTTPTransport.new(endpoint: @service_endpoint)
      unless serves_endpoint?(@service_transport, @service_endpoint)
        raise ConfigurationError, "service transport endpoint does not match the service endpoint"
      end
    end

    def issue(response)
      token = issued_token(response)
      IssuedSession.new(session: yield(token), token: token)
    rescue Error => error
      discard(token: token) if token
      raise error
    end

    # The successor session a rotation or password change issued, confirmed
    # through `/me` as the declared one; otherwise it is logged out.
    def confirmed_rotation(response, what)
      issue(response) do |successor|
        declared = metadata(response)
        current = session(token: successor)
        raise ProtocolError, "inconsistent #{what} response" unless same_session?(declared, current)
        current
      end
    end

    def same_login?(declared, current)
      declared["session_id"] == current.session_id && declared["user_id"] == current.user_id &&
        (!declared.key?("device_id") || declared["device_id"] == current.device_id) &&
        declared["identity_verified"] == current.identity_verified &&
        same_instant?(declared["expires_at"], current.expires_at)
    end

    def same_session?(declared, current)
      declared.to_h.except(:expires_at) == current.to_h.except(:expires_at) &&
        same_instant?(declared.expires_at, current.expires_at)
    end

    def same_instant?(left, right)
      (left.to_r - right.to_r).abs < MICROSECOND
    end

    def timestamp(stamp)
      unless stamp.is_a?(String) && stamp.match?(TIMESTAMP)
        raise ProtocolError, "invalid authentication response"
      end
      Time.iso8601(stamp).freeze
    rescue ArgumentError
      raise ProtocolError, "invalid authentication response", cause: nil
    end

    def serves_endpoint?(transport, endpoint)
      transport.respond_to?(:call) && transport.respond_to?(:endpoint) &&
        NetHTTPTransport.endpoint(transport.endpoint) == endpoint
    rescue ConfigurationError
      false
    end

    def configured_uuid(value)
      unless canonical_uuid?(value)
        raise ConfigurationError, "explicit canonical org/app UUIDs required"
      end
      value.dup.freeze
    end

    def canonical_uuid?(value)
      value.is_a?(String) && value.match?(UUID) && value != NIL_UUID
    end

    def request(method, suffix, token: nil, body: nil, status: 200, refusable: false)
      headers = kernel_headers(body, "X-Strongroom-Request" => "1")
      headers["Authorization"] = "Bearer #{token.reveal}" if token
      response = @transport.call(method, "/accounts/#{namespace}/#{suffix}", headers: headers, body: body)
      bounded!(response)
      case response.status
      when 400 then raise InvalidRequest, "request refused" if refusable
      when 401 then raise Unauthorized, "authentication failed"
      when 403 then raise ProtocolError, "authentication request refused by service policy"
      else kernel_refusal!(response)
      end
      expected!(response, Array(status))
      raise ProtocolError, "unexpected logout body" if status == 204 && !response.body.empty?
      response
    end

    # The namespace's service API: a server-to-server call with the service
    # key, never a browser's. Kernel refusals become typed errors.
    # `refuse` names the method that turns a refusal into a typed error.
    def service_request(method, suffix, statuses:, body: nil, refuse: :refused!)
      raise ConfigurationError, "no service_endpoint: or service_key: configured for #{namespace}" unless service?
      headers = kernel_headers(body, SERVICE_KEY_HEADER => @service_key.reveal)
      response = @service_transport.call(method, "/accounts/#{namespace}/service/#{suffix}", headers: headers, body: body)
      bounded!(response)
      send(refuse, response) unless statuses.include?(response.status)
      expected!(response, statuses)
      response
    end

    def refused!(response)
      case response.status
      when 400
        code = service_error(response)&.fetch("error", nil)
        raise InvalidRequest.new("service request refused", reason: (code unless code == "invalid_request"))
      when 401, 403 then raise ProtocolError, "service key or caller refused by the kernel"
      when 404 then raise NotFound, "not found in this namespace"
      else kernel_refusal!(response)
      end
    end

    # What both listeners refuse alike: conflicts, password policy, rate
    # limits and outages. Any other status is left to `expected!`.
    def kernel_refusal!(response)
      case response.status
      when 409 then conflict!(response)
      when 422 then invalid_password!(response)
      when 429 then raise RateLimited.new(retry_after: retry_after(response))
      when 503 then raise Busy.new(retry_after: retry_after(response))
      when 500..599 then raise Unavailable, "authentication service unavailable"
      end
    end

    # A JSON exchange's request headers, `extra` naming the caller.
    def kernel_headers(body, extra)
      headers = {"Accept" => "application/json", "Accept-Encoding" => "identity", "Cache-Control" => "no-store"}
      headers.merge!(extra)
      headers["Content-Type"] = "application/json" if body
      headers
    end

    def invalid_password!(response)
      reason = service_error(response)&.fetch("reason", nil)
      raise InvalidPassword.new(reason: reason) if InvalidPassword::REASONS.include?(reason)
      raise ProtocolError, "invalid authentication response"
    end

    def conflict!(response)
      case service_error(response)&.fetch("error", nil)
      when "identity_taken" then raise IdentityTaken, "identity already belongs to another account"
      when "binding_conflict" then raise BindingConflict, "external_id is bound to a different identity"
      when "already_verified" then raise AlreadyVerified, "identity is already verified"
      when "identity_disabled" then raise IdentityDisabled, "identity is disabled"
      when "cursor_ahead" then raise CursorAhead, "feed cursor is ahead of the kernel's database"
      when "identity_unverified" then raise IdentityUnverified, "identity is not verified"
      when "credential_changed" then raise CredentialChanged, "the identity's password credential changed"
      when "account_disabled" then raise AccountDisabled, "account is disabled"
      when "account_inactive" then raise AccountInactive, "account is not active"
      when "no_username" then raise NoUsername, "the member has no username"
      when "no_active_credential" then raise NoActiveCredential, "account has no active password"
      when "mfa_enrolled" then raise MfaEnrolled, "TOTP is already enrolled"
      else raise ProtocolError, "invalid service response"
      end
    end

    def service_error(response)
      error = parse(response)
      error if error.is_a?(Hash) && error.values.all?(String)
    rescue ProtocolError
      nil
    end

    def bounded!(response)
      unless response.is_a?(TransportResponse) && response.body.bytesize <= NetHTTPTransport::MAX_RESPONSE_BYTES
        raise ProtocolError, "invalid authentication response"
      end
    end

    def expected!(response, statuses)
      cache = response.headers.fetch("cache-control", []).join(",").split(",").map(&:strip)
      unless statuses.include?(response.status) && cache.include?("no-store") &&
          response.headers.fetch("content-encoding", ["identity"]) == ["identity"]
        raise ProtocolError, "unexpected authentication response"
      end
    end

    def retry_after(response)
      values = response.headers.fetch("retry-after", [])
      return unless values.length == 1 && values[0].match?(/\A[0-9]{1,5}\z/)
      value = Integer(values[0], 10)
      value if (1..86_400).cover?(value)
    end

    def parse(response)
      types = response.headers.fetch("content-type", [])
      unless types.length == 1 && types[0].split(";").first.to_s.strip.casecmp?("application/json")
        raise ProtocolError, "invalid authentication response"
      end
      JSON.parse(response.body)
    rescue JSON::ParserError, EncodingError
      raise ProtocolError, "invalid authentication response", cause: nil
    end

    # Exactly `schema`'s keys, each of its kind, plus any of `optional`'s;
    # timestamps parsed.
    def object(response, schema, optional: {})
      result = parse(response)
      unless result.is_a?(Hash) && (result.keys - optional.keys).sort == schema.keys.sort &&
          schema.all? { |key, kind| kind?(result[key], kind) } &&
          optional.all? { |key, kind| !result.key?(key) || kind?(result[key], kind) }
        raise ProtocolError, "invalid authentication response"
      end
      result.to_h { |key, value| [key, schema[key] == :timestamp ? timestamp(value) : value] }
    end

    # `GET <name>?user_id=`: `{<name> => [...]}`, at most 100 entries of
    # exactly `schema`'s keys (`defaults` fills absent ones), each built into
    # a `type`.
    def listing(name, user_id, schema, type, defaults: {})
      raise InvalidRequest, "user_id must be a canonical UUID" unless canonical_uuid?(user_id)
      listed = parse(service_request(:get, "#{name}?user_id=#{user_id}", statuses: [200]))
      entries = listed[name].map { it.is_a?(Hash) ? defaults.merge(it) : it } if listed.is_a?(Hash) &&
        listed.keys == [name] && listed[name].is_a?(Array) && listed[name].size <= 100
      unless entries&.all? { |entry|
        entry.is_a?(Hash) && entry.keys.sort == schema.keys.sort && schema.all? { |key, kind| kind?(entry[key], kind) }
      }
        raise ProtocolError, "invalid service response"
      end
      entries.map { |entry|
        type.new(**entry.to_h { |key, value|
          stamp = %i[timestamp timestamp_or_nil].include?(schema[key]) && !value.nil?
          [key.to_sym, stamp ? timestamp(value) : value.freeze]
        })
      }.freeze
    end

    def kind?(value, kind)
      case kind
      when :timestamp_or_nil, :string_or_nil then value.nil? || value.is_a?(String)
      when :uuid then canonical_uuid?(value)
      when :boolean then value == true || value == false
      when :uuid_or_nil then value.nil? || canonical_uuid?(value)
      when :count then value.is_a?(Integer) && value >= 0
      when :hash then value.is_a?(Hash)
      when :recovery_codes then value.is_a?(Array) && value.size <= 10 && value.all? { kind?(it, :recovery_code) }
      when :recovery_code then value.is_a?(String) && value.match?(RECOVERY_CODE)
      else value.is_a?(String)
      end
    end

    def metadata(response)
      values = object(response, METADATA, optional: DEVICE_ID)
      unless values["org_id"] == org_id && values["app_id"] == app_id
        raise ProtocolError, "unexpected session audience"
      end
      expiry = values.fetch("expires_at")
      raise Unauthorized, "session expired" unless expiry > Time.now
      Session.new(session_id: values["session_id"].freeze, user_id: values["user_id"].freeze,
                  org_id: org_id, app_id: app_id, expires_at: expiry, identity_verified: values["identity_verified"],
                  device_id: values["device_id"].freeze)
    end

    EVENT = {"id" => :uuid, "type" => :string, "user_id" => :uuid_or_nil, "identity_id" => :uuid_or_nil,
             "at" => :timestamp, "meta" => :meta}.freeze
    private_constant :EVENT

    def feed_event(event)
      unless event.is_a?(Hash) && event.keys.sort == EVENT.keys.sort && event["type"].is_a?(String) && EVENT_TYPE.match?(event["type"]) &&
          !SESSION_CHURN.include?(event["type"]) &&
          event["meta"].is_a?(Hash) && EVENT.all? { |key, kind| kind == :meta || kind?(event[key], kind) }
        raise ProtocolError, "invalid event feed"
      end
      Event.new(id: event["id"].freeze, type: event["type"].freeze, user_id: event["user_id"]&.freeze,
        identity_id: event["identity_id"]&.freeze, at: timestamp(event["at"]), meta: deep_freeze(event["meta"]))
    end

    def deep_freeze(value)
      case value
      when Hash then value.to_h { |key, item| [key.freeze, deep_freeze(item)] }.freeze
      when Array then value.map { |item| deep_freeze(item) }.freeze
      else value.freeze
      end
    end

    def issued_token(response)
      matches = response.headers.fetch("set-cookie", []).filter_map do |cookie|
        pair = cookie.split(";", 2).first
        name, value = pair.to_s.split("=", 2)
        value if name == cookie_name
      end
      raise ProtocolError, "ambiguous session cookie" unless matches.length == 1
      Token.new(matches[0])
    rescue Unauthorized
      raise ProtocolError, "invalid issued credential", cause: nil
    end
  end
end
