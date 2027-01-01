# frozen_string_literal: true

module Strongroom
  module Delegation
    # A bearer secret Strongroom handed out for delegation: an authorization
    # code (`sra1_`), an access token (`srd1_`), a refresh token (`srf1_`) or a
    # personal access token (`srp1_`). Only its prefix is ever shown; it is no
    # JSON, YAML or Marshal payload. Hand `reveal` to its one recipient.
    class Secret
      PREFIXES = %w[sra1_ srd1_ srf1_ srp1_].freeze
      MAX_BYTES = 512

      attr_reader :prefix

      def initialize(value, prefix:)
        unless PREFIXES.include?(prefix) && value.is_a?(String) && value.start_with?(prefix) &&
            value.bytesize <= MAX_BYTES && Delegation.visible_ascii?(value)
          raise ProtocolError, "invalid delegation secret", cause: nil
        end
        @wire, @prefix = value.dup.freeze, prefix
        freeze
      end

      def reveal = @wire
      def inspect = "#<Strongroom::Delegation::Secret #{prefix}[FILTERED]>"
      alias to_s inspect
      def as_json(*) = "[FILTERED]"
      def pretty_print(printer) = printer.text(inspect)

      def encode_with(coder)
        coder.map = {"prefix" => prefix, "wire" => "[FILTERED]"}
      end

      def init_with(_coder)
        raise TypeError, "delegation secrets must not be deserialized"
      end

      def _dump(_depth)
        raise TypeError, "delegation secrets must not be serialized"
      end
    end

    # A client `POST /delegation/clients` registered (always dynamic).
    RegisteredClient = Data.define(:client_id, :name, :redirect_uris)

    # A client as `GET /delegation/clients/<id>` answers; `origin` is
    # "dynamic" (an unverified label) or "preregistered".
    ClientInfo = Data.define(:client_id, :name, :redirect_uris, :origin)

    # Strongroom let an authorization request proceed: `redirect_uri` is the
    # concrete URI to keep and send the member back to.
    Approval = Data.define(:redirect_uri, :client_name, :client_origin)

    # Strongroom refused an authorization request. `redirect_uri` is present
    # exactly when the refusal may be sent back to the client, and is then the
    # only URI the adapter may redirect to.
    CheckRefusal = Data.define(:error, :reason, :redirect_uri)

    # A member's live grant, as listed (never a secret).
    # `device_id` is the member's device it was issued to, or nil.
    GrantItem = Data.define(:grant_id, :client_id, :client_name, :client_origin, :resource, :approved_scope,
      :created_at, :last_used_at, :device_id) do
      def initialize(device_id: nil, **rest) = super
    end

    # One page of a member's grants; pass `next_cursor` back for the next one
    # (nil on the last page).
    GrantPage = Data.define(:grants, :next_cursor)

    # A member's personal token, as listed (never its secret).
    PersonalTokenItem = Data.define(:token_id, :name, :resource, :scope, :created_at, :expires_at, :last_used_at)

    PersonalTokenPage = Data.define(:personal_tokens, :next_cursor)

    # Whose a live bearer token is, from introspection: `kind` is :grant (with
    # `grant_id` and `client_id`) or :personal (with `token_id`). `scope` is
    # what this token carries: enforce it on every protected operation.
    Principal = Data.define(:kind, :user_id, :grant_id, :client_id, :token_id, :scope, :expires_at,
      :identity_verified, :device_id) do
      # The device a grant was issued to, when its consent named one.
      def initialize(device_id: nil, **rest) = super

      def grant? = kind == :grant
      def personal? = kind == :personal

      # Whether the token carries every scope token of `required`.
      def allows?(required) = Scope.subset?(required, scope)

      def scopes = Scope.tokens(scope)
    end

    # Holds secrets: shows only what is safe and is never serialized.
    module SecretHolder
      def as_json(*)
        raise TypeError, "#{self.class.name} carries secrets and must not be serialized"
      end

      def marshal_dump
        raise TypeError, "#{self.class.name} carries secrets and must not be serialized"
      end

      def pretty_print(printer) = printer.text(inspect)
    end

    # A code for the member's consent, to send back to the client once.
    class IssuedCode
      include SecretHolder
      attr_reader :code, :expires_at

      def initialize(code:, expires_at:)
        @code, @expires_at = code, expires_at
        freeze
      end

      def inspect = "#<Strongroom::Delegation::IssuedCode expires_at=#{expires_at.iso8601} code=[FILTERED]>"
      alias to_s inspect
    end

    # A grant's fresh secrets, to hand to the client once.
    class GrantTokens
      include SecretHolder
      attr_reader :grant_id, :access_token, :access_expires_at, :refresh_token, :refresh_expires_at, :resource, :scope

      def initialize(grant_id:, access_token:, access_expires_at:, refresh_token:, refresh_expires_at:, resource:, scope:)
        @grant_id, @access_token, @access_expires_at = grant_id, access_token, access_expires_at
        @refresh_token, @refresh_expires_at, @resource, @scope = refresh_token, refresh_expires_at, resource, scope
        freeze
      end

      def inspect
        "#<Strongroom::Delegation::GrantTokens grant_id=#{grant_id} resource=#{resource} scope=#{scope} [FILTERED]>"
      end
      alias to_s inspect
    end

    # A personal token's ID and secret: show it to the member once.
    class IssuedPersonalToken
      include SecretHolder
      attr_reader :token_id, :token, :expires_at

      def initialize(token_id:, token:, expires_at:)
        @token_id, @token, @expires_at = token_id, token, expires_at
        freeze
      end

      def inspect
        "#<Strongroom::Delegation::IssuedPersonalToken token_id=#{token_id} expires_at=#{expires_at.iso8601} " \
          "token=[FILTERED]>"
      end
      alias to_s inspect
    end
  end
end
