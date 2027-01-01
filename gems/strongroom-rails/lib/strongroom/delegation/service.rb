# frozen_string_literal: true

require "json"
require "securerandom"

module Strongroom
  module Delegation
    UUID_V7 = /\A[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/
    LIST_CURSOR = /\A[A-Za-z0-9_-]{1,128}\z/
    ORIGINS = %w[dynamic preregistered metadata_document].freeze

    # A fresh UUIDv7 for a disconnect: mint one per member click and reuse it
    # only to retry that click. Strongroom accepts it for 60 minutes.
    def self.operation_id = SecureRandom.uuid_v7

    # The delegation and personal-token routes of the service API
    # (`/accounts/<name>/service/delegation`), on `Strongroom::Client`: the
    # same service endpoint, key, transport and response checks as
    # registrations. Answers are typed; secrets come back as `Secret`; refusals
    # raise the error named by the kernel's documented code.
    module Service
      MAX_BODY_BYTES = 16_384

      # `POST /clients`: always a dynamic client. `RegistrationClosed`,
      # `ClientQuotaExceeded`, `InvalidRequest`.
      def register_client(name:, redirect_uris:)
        unless name.is_a?(String) && redirect_uris.is_a?(Array) && redirect_uris.all?(String)
          raise InvalidRequest, "name must be a string and redirect_uris an array of strings"
        end
        values = delegation_post("clients", {name: name, redirect_uris: redirect_uris}, statuses: [201],
          schema: {"client_id" => :uuid, "name" => :string, "redirect_uris" => :strings})
        RegisteredClient.new(**values)
      end

      # `GET /clients/<client_id>`: nil when unknown or retired.
      def delegation_client(client_id)
        return unless canonical_uuid?(client_id)
        response = service_request(:get, "delegation/clients/#{client_id}", statuses: [200],
          refuse: :delegation_refused!)
        values = shaped(parse(response), {"client_id" => :uuid, "name" => :string, "redirect_uris" => :strings,
                                          "origin" => :origin})
        ClientInfo.new(**values)
      rescue NotFound
        nil
      end

      # `POST /authorizations/check`: an `Approval`, or a `CheckRefusal` that
      # carries the validated redirect URI only when the refusal may be sent
      # back there. Raises on anything else (429, 503, an undocumented answer).
      def check_authorization(client_id:, response_type:, redirect_uri:, resource:, code_challenge:,
        code_challenge_method:, scope:)
        fields = {client_id: client_id, response_type: response_type, redirect_uri: redirect_uri,
                  code_challenge: code_challenge, code_challenge_method: code_challenge_method, scope: scope}
        strings!(fields)
        body = delegation_body(with_resource(fields, resource, after: :redirect_uri))
        response = service_request(:post, "delegation/authorizations/check", body: body, statuses: [200, 400],
          refuse: :delegation_refused!)
        result = parse(response)
        if response.status == 200
          values = shaped(result, {"redirect_uri" => :redirect, "client_name" => :string, "client_origin" => :origin})
          return Approval.new(**values)
        end
        unless result.is_a?(Hash) && result.key?("error") && (result.keys - %w[error reason redirect_uri]).empty? &&
            result.values.all?(String) && %w[invalid_request invalid_target].include?(result["error"]) &&
            (!result.key?("redirect_uri") || redirect?(result["redirect_uri"]))
          raise ProtocolError, "invalid delegation response"
        end
        CheckRefusal.new(error: result["error"].freeze, reason: result["reason"]&.freeze,
          redirect_uri: result["redirect_uri"]&.freeze)
      end

      # `POST /codes`: a code for the member's consent, with their own session
      # token and the fields of the validated authorization transaction.
      # `InvalidSession`, `InvalidClient`, `InvalidTarget`, `InvalidRequest`.
      # `client_device_id:` names the member's device the grant is for (a
      # `Strongroom::Device#device_id`): revoking that device ends the grant.
      def issue_code(session_token:, client_id:, redirect_uri:, resource:, code_challenge:, approved_scope:,
        client_device_id: nil)
        fields = {client_id: client_id, redirect_uri: redirect_uri, code_challenge: code_challenge,
                  approved_scope: approved_scope}
        strings!(fields)
        unless client_device_id.nil? || canonical_uuid?(client_device_id)
          raise InvalidRequest, "client_device_id must be a canonical UUID"
        end
        body = {session_token: session_wire(session_token)}.merge(with_resource(fields, resource, after: :redirect_uri))
        body[:client_device_id] = client_device_id if client_device_id
        values = delegation_post("codes", body, statuses: [201], schema: {"code" => :string, "expires_at" => :timestamp})
        IssuedCode.new(code: Secret.new(values[:code], prefix: "sra1_"), expires_at: values[:expires_at])
      end

      # `POST /exchanges`: redeem a code. Never retry one whose answer was
      # lost: a second exchange is a replay and ends the grant.
      def exchange(client_id:, code:, code_verifier:, redirect_uri: nil, resource: [])
        fields = {client_id: client_id, code: code, code_verifier: code_verifier}
        strings!(fields)
        raise InvalidRequest, "redirect_uri must be a string" unless redirect_uri.nil? || redirect_uri.is_a?(String)
        fields[:redirect_uri] = redirect_uri if redirect_uri
        grant_tokens(delegation_post("exchanges", with_resource(fields, resource), statuses: [200], schema: GRANT))
      end

      # `POST /refreshes`. `RefreshTooSoon` inside the grant's minimum
      # interval. Never retry one whose answer was lost, unless the namespace
      # sets `refresh_retry_grace_seconds`: without it a spent refresh token
      # presented again ends the grant.
      def refresh(client_id:, refresh_token:, scope: nil, resource: [])
        fields = {client_id: client_id, refresh_token: refresh_token}
        strings!(fields)
        raise InvalidRequest, "scope must be a string" unless scope.nil? || scope.is_a?(String)
        fields[:scope] = scope if scope
        grant_tokens(delegation_post("refreshes", with_resource(fields, resource), statuses: [200], schema: GRANT))
      end

      # `POST /introspections`: the `Principal` a live token belongs to, or nil
      # when it is unknown, expired, revoked, denied or for another resource.
      # `resource` comes from your own configuration, never from the request.
      # Raises when Strongroom cannot answer: fail closed.
      def introspect(access_token:, resource:)
        strings!(access_token: access_token, resource: resource)
        response = service_request(:post, "delegation/introspections",
          body: delegation_body({access_token: access_token, resource: resource}), statuses: [200],
          refuse: :delegation_refused!)
        result = parse(response)
        return if result == {"active" => false}
        raise ProtocolError, "invalid delegation response" unless result.is_a?(Hash) && result["active"] == true
        principal(result)
      end

      # `GET /grants`: one page of the member's live grants, oldest first.
      def grants(user_id:, limit: nil, cursor: nil)
        result = list("delegation/grants", user_id, limit, cursor, "grants")
        GrantPage.new(grants: result.fetch(:items).map { |item| GrantItem.new(**with_device_id(item, GRANT_ITEM)) }.freeze,
          next_cursor: result.fetch(:next_cursor))
      end

      # `POST /revocations`: disconnect a client for a member, ending all of
      # their grants for it. `operation_id` is a UUIDv7 minted per member click
      # (`Strongroom::Delegation.operation_id`), reused only to retry that
      # click: a retry returns the recorded count and revokes nothing. How many
      # grants ended. `OperationConflict`, `InvalidRequest` (a stale ID).
      def disconnect(user_id:, client_id:, operation_id:)
        unless canonical_uuid?(user_id) && canonical_uuid?(client_id)
          raise InvalidRequest, "user_id and client_id must be canonical UUIDs"
        end
        raise InvalidRequest, "operation_id must be a UUIDv7" unless operation_id.is_a?(String) && operation_id.match?(UUID_V7)
        body = {operation_id: operation_id, user_id: user_id, client_id: client_id}
        delegation_post("revocations", body, statuses: [200], schema: {"revoked_grants" => :count})[:revoked_grants]
      end

      # `POST /grants/revocations`: the member ends one grant of theirs ("sign
      # out this device"), leaving the client's other grants and its pending
      # codes. Whether a live grant ended: false for an unknown grant, another
      # member's or one already over, so a retry is harmless.
      def revoke_grant(user_id:, grant_id:)
        unless canonical_uuid?(user_id) && canonical_uuid?(grant_id)
          raise InvalidRequest, "user_id and grant_id must be canonical UUIDs"
        end
        delegation_post("grants/revocations", {user_id: user_id, grant_id: grant_id}, statuses: [200],
          schema: {"revoked" => :boolean})[:revoked]
      end

      # `POST /token-revocations`: a client ends its own grant by presenting
      # one of the grant's tokens, access or refresh (RFC 7009). Whether a live
      # grant ended: false for an unknown token, another client's or a grant
      # already over. Answer the client alike either way.
      def revoke_token(client_id:, token:)
        strings!(client_id: client_id, token: token)
        delegation_post("token-revocations", {client_id: client_id, token: token}, statuses: [200],
          schema: {"revoked" => :boolean})[:revoked]
      end

      # `POST /personal-tokens`: the secret is shown once.
      # `InvalidSession`, `InvalidTarget`, `InvalidRequest`, `PersonalTokenLimit`.
      def create_personal_token(session_token:, name:, resource:, scope:)
        strings!(name: name, scope: scope)
        body = {session_token: session_wire(session_token), name: name}.merge(with_resource({scope: scope}, resource))
        issued_personal_token(delegation_post("personal-tokens", body, statuses: [201], schema: ISSUED_PERSONAL))
      end

      # `GET /personal-tokens`: one page of the member's tokens, oldest first.
      def personal_tokens(user_id:, limit: nil, cursor: nil)
        result = list("delegation/personal-tokens", user_id, limit, cursor, "personal_tokens")
        items = result.fetch(:items).map { |item| PersonalTokenItem.new(**shaped(item, PERSONAL_ITEM)) }
        PersonalTokenPage.new(personal_tokens: items.freeze, next_cursor: result.fetch(:next_cursor))
      end

      # `POST /personal-tokens/renewals`: the new expiry; the secret and ID
      # stay. `NotFound` unless the member's active, unexpired token.
      def renew_personal_token(session_token:, token_id:)
        delegation_post("personal-tokens/renewals", token_action(session_token, token_id), statuses: [200],
          schema: {"expires_at" => :timestamp})[:expires_at]
      end

      # `POST /personal-tokens/rotations`: the replacement's new ID and secret;
      # the old one stops at once. `NotFound` as for renewal.
      def rotate_personal_token(session_token:, token_id:)
        issued_personal_token(delegation_post("personal-tokens/rotations", token_action(session_token, token_id),
          statuses: [200], schema: ISSUED_PERSONAL))
      end

      # `POST /personal-tokens/revocations`: idempotent; names one token, never another.
      def revoke_personal_token(session_token:, token_id:)
        response = service_request(:post, "delegation/personal-tokens/revocations",
          body: delegation_body(token_action(session_token, token_id)), statuses: [204], refuse: :delegation_refused!)
        raise ProtocolError, "unexpected revocation body" unless response.body.empty?
        nil
      end

      GRANT = {"grant_id" => :uuid, "access_token" => :string, "access_expires_at" => :timestamp,
               "refresh_token" => :string, "refresh_expires_at" => :timestamp, "resource" => :string,
               "scope" => :scope}.freeze
      ISSUED_PERSONAL = {"token_id" => :uuid, "token" => :string, "expires_at" => :timestamp}.freeze
      GRANT_ITEM = {"grant_id" => :uuid, "client_id" => :uuid, "client_name" => :string, "client_origin" => :origin,
                    "resource" => :string, "approved_scope" => :scope, "created_at" => :timestamp,
                    "last_used_at" => :timestamp_or_nil}.freeze
      PERSONAL_ITEM = {"token_id" => :uuid, "name" => :string, "resource" => :string, "scope" => :scope,
                       "created_at" => :timestamp, "expires_at" => :timestamp,
                       "last_used_at" => :timestamp_or_nil}.freeze
      ACTIVE = {"grant" => {"active" => :boolean, "kind" => :string, "grant_id" => :uuid, "client_id" => :uuid,
                            "user_id" => :uuid, "scope" => :scope, "expires_at" => :timestamp,
                            "identity_verified" => :boolean}.freeze,
                "personal" => {"active" => :boolean, "kind" => :string, "token_id" => :uuid, "user_id" => :uuid,
                               "scope" => :scope, "expires_at" => :timestamp, "identity_verified" => :boolean}.freeze}.freeze
      private_constant :GRANT, :ISSUED_PERSONAL, :GRANT_ITEM, :PERSONAL_ITEM, :ACTIVE

      private

      def delegation_post(suffix, fields, statuses:, schema:)
        response = service_request(:post, "delegation/#{suffix}", body: delegation_body(fields), statuses: statuses,
          refuse: :delegation_refused!)
        shaped(parse(response), schema)
      end

      def delegation_body(fields) = json_body(fields, "delegation")

      def strings!(fields)
        stray = fields.find { |_, value| !value.is_a?(String) }
        raise InvalidRequest, "#{stray.first} must be a string" if stray
      end

      # `resource` as the wire takes it: one as a string, several as an array,
      # none omitted. Strongroom decides what a route accepts.
      def with_resource(fields, resource, after: nil)
        resources = resource.is_a?(String) ? [resource] : resource
        unless resources.is_a?(Array) && resources.all?(String)
          raise InvalidRequest, "resource must be a string or an array of strings"
        end
        return fields if resources.empty?
        value = (resources.length == 1) ? resources.first : resources
        return fields.merge(resource: value) unless after
        fields.each_with_object({}) do |(key, item), ordered|
          ordered[key] = item
          ordered[:resource] = value if key == after
        end
      end

      def session_wire(session_token)
        Token.coerce(session_token).reveal
      rescue Unauthorized
        raise InvalidSession, "invalid session credential", cause: nil
      end

      def token_action(session_token, token_id)
        raise InvalidRequest, "token_id must be a canonical UUID" unless canonical_uuid?(token_id)
        {session_token: session_wire(session_token), token_id: token_id}
      end

      def list(path, user_id, limit, cursor, field)
        raise InvalidRequest, "user_id must be a canonical UUID" unless canonical_uuid?(user_id)
        unless (limit.nil? || (limit.is_a?(Integer) && (1..200).cover?(limit))) &&
            (cursor.nil? || (cursor.is_a?(String) && cursor.match?(LIST_CURSOR)))
          raise InvalidRequest, "limit: must be 1 to 200 and cursor: a next_cursor from a previous page"
        end
        query = ["user_id=#{user_id}"]
        query << "limit=#{limit}" if limit
        query << "cursor=#{cursor}" if cursor
        response = service_request(:get, "#{path}?#{query.join("&")}", statuses: [200], refuse: :delegation_refused!)
        page = parse(response)
        unless page.is_a?(Hash) && page.keys.sort == [field, "next_cursor"].sort && page[field].is_a?(Array) &&
            (page["next_cursor"].nil? || (page["next_cursor"].is_a?(String) && page["next_cursor"].match?(LIST_CURSOR)))
          raise ProtocolError, "invalid delegation response"
        end
        {items: page[field], next_cursor: page["next_cursor"]&.freeze}
      end

      def grant_tokens(values)
        GrantTokens.new(grant_id: values[:grant_id], access_token: Secret.new(values[:access_token], prefix: "srd1_"),
          access_expires_at: values[:access_expires_at], refresh_expires_at: values[:refresh_expires_at],
          refresh_token: Secret.new(values[:refresh_token], prefix: "srf1_"), resource: values[:resource],
          scope: values[:scope])
      end

      def issued_personal_token(values)
        IssuedPersonalToken.new(token_id: values[:token_id], token: Secret.new(values[:token], prefix: "srp1_"),
          expires_at: values[:expires_at])
      end

      def principal(result)
        schema = ACTIVE.fetch(result["kind"]) { raise ProtocolError, "invalid delegation response" }
        values = with_device_id(result, schema)
        Principal.new(device_id: values[:device_id], kind: values[:kind].to_sym, user_id: values[:user_id], grant_id: values[:grant_id],
          client_id: values[:client_id], token_id: values[:token_id], scope: values[:scope],
          expires_at: values[:expires_at], identity_verified: values[:identity_verified])
      end

      # `shaped`, for an answer that names a device only when it has one.
      def with_device_id(value, schema)
        schema = schema.merge("device_id" => :uuid) if value.is_a?(Hash) && value.key?("device_id")
        shaped(value, schema)
      end

      # Exactly `schema`'s keys, each of its kind; symbol keys, frozen values,
      # timestamps parsed.
      def shaped(value, schema)
        unless value.is_a?(Hash) && value.keys.sort == schema.keys.sort &&
            schema.all? { |key, kind| shape?(value[key], kind) }
          raise ProtocolError, "invalid delegation response"
        end
        value.to_h do |key, item|
          converted = case schema[key]
          when :timestamp then timestamp(item)
          when :timestamp_or_nil then item&.then { timestamp(it) }
          when :strings then item.map { it.dup.freeze }.freeze
          when :string, :scope, :origin, :redirect, :uuid then item.dup.freeze
          else item
          end
          [key.to_sym, converted]
        end
      end

      def shape?(value, kind)
        case kind
        when :string then value.is_a?(String) && !value.empty?
        when :strings then value.is_a?(Array) && value.all? { it.is_a?(String) && !it.empty? }
        when :scope then Scope.valid?(value)
        when :origin then ORIGINS.include?(value)
        when :redirect then redirect?(value)
        when :timestamp then value.is_a?(String) && value.match?(Client::TIMESTAMP)
        when :timestamp_or_nil then value.nil? || shape?(value, :timestamp)
        else kind?(value, kind)
        end
      end

      # A URI Strongroom matched against a registration: sane enough to send a
      # browser to. Strongroom's registration rules are authoritative.
      def redirect?(value)
        value.is_a?(String) && value.bytesize <= RedirectURI::MAX_BYTES && Delegation.visible_ascii?(value) &&
          value.start_with?("https://", "http://") && !value.include?("#")
      end

      # The delegation routes' refusals, by their documented code. An answer
      # the wire does not document fails closed as `ProtocolError`.
      def delegation_refused!(response)
        refusal = service_error(response) || {}
        code, reason, wait = refusal["error"], refusal["reason"], retry_after(response)
        case response.status
        when 400
          case code
          when "invalid_grant" then raise InvalidGrant, "invalid_grant"
          when "invalid_target" then raise InvalidTarget.new("invalid_target", reason: reason)
          when "invalid_scope" then raise InvalidScope, "invalid_scope"
          else raise InvalidRequest.new("delegation request refused",
            reason: reason || (code unless code == "invalid_request"))
          end
        when 401, 403
          raise InvalidClient, "invalid_client" if response.status == 401 && code == "invalid_client"
          raise InvalidSession, "invalid_session" if response.status == 401 && code == "invalid_session"
          raise RegistrationClosed, "dynamic client registration is disabled" if code == "registration_closed"
          raise ProtocolError, "service key or caller refused by the kernel"
        when 404 then raise NotFound, "not found in this namespace"
        when 409
          raise OperationConflict, "operation ID recorded for another member or client" if code == "operation_conflict"
          raise PersonalTokenLimit, "personal token limit reached" if code == "personal_token_limit"
          conflict!(response)
        when 422 then invalid_password!(response)
        when 429
          case code
          when "client_quota_exceeded" then raise ClientQuotaExceeded.new(retry_after: wait)
          when "refresh_too_soon" then raise RefreshTooSoon.new(retry_after: wait)
          else raise RateLimited.new(retry_after: wait)
          end
        when 503 then raise Busy.new(retry_after: wait)
        else raise ProtocolError, "unexpected delegation answer"
        end
      end
    end
  end

  class Client
    include Delegation::Service
  end
end
