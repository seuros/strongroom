# frozen_string_literal: true

require "rack/request"

module Strongroom
  module Delegation
    # The application's OAuth side: its `Config`, the namespace's
    # `Strongroom::Client` (with `service_endpoint:` and `service_key:`), the
    # server-side transaction store and how long a member has to decide.
    class Adapter
      attr_reader :config, :client, :store, :transaction_ttl

      # The adapter an endpoint was given: itself, a callable answering one,
      # or (nil) the Rails application's `config.x.strongroom_delegation`.
      def self.resolve(given)
        adapter = given.respond_to?(:call) && !given.is_a?(self) ? given.call : (given || current)
        raise ConfigurationError, "expected a Strongroom::Delegation::Adapter, not #{adapter.class}" unless adapter.is_a?(self)
        adapter
      end

      def self.current(app = (::Rails.application if defined?(::Rails)))
        raise ConfigurationError, "no Rails application is defined" unless app
        adapter = app.config.x.strongroom_delegation
        return adapter if adapter.is_a?(self)
        raise ConfigurationError, "config.x.strongroom_delegation is not set: assign a Strongroom::Delegation::Adapter " \
          "in a to_prepare block"
      end

      def initialize(config:, client:, store:, transaction_ttl: Transaction::DEFAULT_TTL)
        raise ConfigurationError, "config must be a Strongroom::Delegation::Config" unless config.is_a?(Config)
        unless client.is_a?(Client) && client.service?
          raise ConfigurationError, "client must be a Strongroom::Client with service_endpoint: and service_key:"
        end
        unless %i[put consume].all? { store.respond_to?(it) } && store.respond_to?(:atomic_consume?) &&
            store.atomic_consume?.equal?(true)
          raise ConfigurationError, "store must be a server-side transaction store with put, an atomic consume and " \
            "atomic_consume? answering true (see Strongroom::Delegation::MemoryStore, CacheStore, RedisStore)"
        end
        unless transaction_ttl.is_a?(Integer) && (60..3600).cover?(transaction_ttl)
          raise ConfigurationError, "transaction_ttl must be 60 to 3600 seconds"
        end
        @config, @client, @store, @transaction_ttl = config, client, store, transaction_ttl
        freeze
      end

      def namespace = client.namespace

      # `GET /oauth/authorize`: `Authorization::Consent`, `LocalError` or `Redirect`.
      def authorize(query) = Authorization.authorize(client, config, query)

      # Keeps a validated request for `member`'s decision (their Strongroom
      # user ID), bound to `browser_session`.
      def start(request, browser_session, member:)
        transaction = Transaction.start(request, browser_session, member: member, ttl: transaction_ttl)
        store.put(transaction)
        transaction
      end

      # The transaction `id` if it is `browser_session`'s, unexpired and not
      # consumed by anyone else; nil otherwise. Atomic.
      def consume(id, browser_session)
        return unless id.is_a?(String) && id.match?(Transaction::ID) && browser_session.is_a?(String)
        store.consume(id, browser_session)
      end

      def approve(transaction, session_token, client_device_id: nil)
        Decision.approve(client, config, transaction, session_token, client_device_id: client_device_id)
      end

      def deny(transaction) = Decision.deny(config, transaction)

      def register(body) = Registration.register(client, body)
      def token(content_types, body) = TokenEndpoint.call(client, content_types, body)
      def revoke(content_types, body) = Revocation.call(client, content_types, body)

      # The `Principal`, or the `Answer` to send instead.
      def protect(authorization, resource:, scope: nil)
        unless config.resources.include?(resource)
          raise ConfigurationError, "#{resource} is not one of the configured resources"
        end
        Bearer.protect(client, resource, authorization, scope)
      end

      def inspect = "#<Strongroom::Delegation::Adapter namespace=#{namespace} issuer=#{config.issuer}>"
    end

    # Rack endpoints for the protocol routes. Each takes `adapter:` as
    # `Adapter.resolve` does, so routes can be drawn before the adapter is
    # configured. Bodies are read up to 16 KiB.
    #
    # These are the endpoints a client calls by itself: they take no cookie
    # and no credential a browser adds, so a page on any origin may read their
    # answers (`Access-Control-Allow-Origin: *`) and they answer a preflight.
    # That is what lets an MCP client running in a browser tab discover,
    # register, exchange its code and revoke. The authorization endpoint is a
    # navigation carrying the member's cookies: it is not one of these and is
    # never readable across origins.
    module Endpoints
      MAX_BODY_BYTES = 16_384
      ANY_ORIGIN = {"access-control-allow-origin" => "*"}.freeze
      # What a client sends: a JSON or form body, and the protocol version an
      # MCP client adds to its discovery requests.
      PREFLIGHT_HEADERS = "content-type, mcp-protocol-version"
      PREFLIGHT_MAX_AGE = "600"

      class Base
        def initialize(adapter: nil)
          @adapter = adapter
        end

        def call(env)
          return preflight.to_rack if env["REQUEST_METHOD"] == "OPTIONS"
          return Answer.json(405, {"error" => "method_not_allowed"}, {"allow" => allowed.join(", ")}).to_rack unless
            allowed.include?(env["REQUEST_METHOD"])
          answer(Adapter.resolve(@adapter), env).with_headers(ANY_ORIGIN).to_rack
        end

        private

        # The answer to a preflight: the method the endpoint takes and the
        # headers a client sends, cacheable for ten minutes.
        def preflight
          Answer.new(204, {"access-control-allow-methods" => allowed.first,
                           "access-control-allow-headers" => PREFLIGHT_HEADERS,
                           "access-control-max-age" => PREFLIGHT_MAX_AGE}.merge(ANY_ORIGIN), "")
        end

        def body(env)
          input = env["rack.input"] or return ""
          input.rewind if input.respond_to?(:rewind)
          data = input.read(MAX_BODY_BYTES + 1) || ""
          data.bytesize > MAX_BODY_BYTES ? nil : data
        rescue IOError, SystemCallError
          nil
        end

        # A client's form POST: its Content-Type values and bounded body,
        # yielded once both are acceptable; otherwise `invalid_request`.
        def form(env)
          content_types = env.key?("CONTENT_TYPE") ? [env["CONTENT_TYPE"]] : []
          return OAuthError.invalid_request(TokenEndpoint::FORM_ONLY).answer unless TokenEndpoint.form?(content_types)
          data = body(env) or return OAuthError.invalid_request.answer
          yield content_types, data
        end
      end

      # `GET /.well-known/oauth-authorization-server` (RFC 8414).
      class AuthorizationServerMetadata < Base
        private

        def allowed = %w[GET HEAD]
        def answer(adapter, _env) = Answer.json(200, adapter.config.authorization_server_metadata)
      end

      # `GET /.well-known/oauth-protected-resource[/<resource path>]` (RFC 9728),
      # for the configured resource whose metadata lives at the request path.
      class ProtectedResourceMetadata < Base
        private

        def allowed = %w[GET HEAD]

        def answer(adapter, env)
          request = Rack::Request.new(env)
          origin = begin
            Config.origin("#{request.scheme}://#{request.host_with_port}")
          rescue URI::Error, ArgumentError, NoMethodError
            nil
          end
          resource = adapter.config.resource_for_metadata("#{request.script_name}#{request.path_info}", origin: origin)
          return Answer.json(404, {"error" => "not_found"}) unless resource
          Answer.json(200, adapter.config.protected_resource_metadata(resource))
        end
      end

      # `POST /oauth/register` (RFC 7591).
      class Register < Base
        private

        def allowed = %w[POST]

        def answer(adapter, env)
          data = body(env) or return OAuthError.new(status: 400, error: "invalid_client_metadata",
            description: "the body is too large").answer
          adapter.register(data)
        end
      end

      # `POST /oauth/token`.
      class Token < Base
        private

        def allowed = %w[POST]
        def answer(adapter, env) = form(env) { |content_types, data| adapter.token(content_types, data) }
      end

      # `POST /oauth/revoke` (RFC 7009).
      class Revoke < Base
        private

        def allowed = %w[POST]
        def answer(adapter, env) = form(env) { |content_types, data| adapter.revoke(content_types, data) }
      end
    end
  end
end
