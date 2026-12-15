# frozen_string_literal: true

require "digest"
require "openssl"

module Strongroom
  module Delegation
    # The protected resource: each request's bearer token introspected against
    # the resource from the application's own configuration (never the
    # request's host), and the `WWW-Authenticate` challenges of RFC 6750 and
    # RFC 9728. Fails closed: when Strongroom cannot answer, nothing passes.
    module Bearer
      MAX_TOKEN_BYTES = 1024

      module_function

      # The token of the request's one `Authorization: Bearer <token>` header
      # (scheme case-insensitive), :missing without one, :malformed for
      # several, another scheme or a token that is not visible ASCII. Tokens
      # in a query or body are never read.
      def token(values)
        values = Array(values)
        return :missing if values.empty?
        return :malformed unless values.size == 1 && values.first.is_a?(String)
        scheme, separator, rest = values.first.partition(" ")
        token = rest.strip
        unless !separator.empty? && scheme.casecmp?("bearer") && !token.empty? &&
            token.bytesize <= MAX_TOKEN_BYTES && Delegation.visible_ascii?(token)
          return :malformed
        end
        token
      end

      # 401 with `WWW-Authenticate: Bearer resource_metadata="..."`, and
      # `error="invalid_token"` when a token was presented and refused.
      def unauthorized(resource, invalid_token)
        metadata = Config.resource_metadata_url(resource)
        challenge = if invalid_token
          %(Bearer error="invalid_token", resource_metadata="#{metadata}")
        else
          %(Bearer resource_metadata="#{metadata}")
        end
        Answer.json(401, {"error" => invalid_token ? "invalid_token" : "unauthorized"},
          {"www-authenticate" => challenge})
      end

      # 403 with `WWW-Authenticate: Bearer error="insufficient_scope",
      # scope="<needed>", resource_metadata="..."`.
      def insufficient_scope(resource, scope)
        metadata = Config.resource_metadata_url(resource)
        Answer.json(403, {"error" => "insufficient_scope", "scope" => scope},
          {"www-authenticate" => %(Bearer error="insufficient_scope", scope="#{scope}", resource_metadata="#{metadata}")})
      end

      # A guard's `resource:` (a canonical resource URI) and `scope:` (nil or a
      # non-empty scope), checked and frozen.
      def configured(resource, scope)
        unless Resource.canonical?(resource)
          raise ConfigurationError, "resource: must be a canonical resource URI from your configuration"
        end
        unless scope.nil? || (Scope.valid?(scope) && !scope.empty?)
          raise ConfigurationError, "scope: must be a non-empty RFC 6749 scope"
        end
        [resource.dup.freeze, scope&.dup&.freeze]
      end

      # Strongroom could not answer: fail closed.
      def unavailable
        Answer.json(503, {"error" => "temporarily_unavailable"}, {"retry-after" => "1"})
      end

      # Authenticates one request to `resource`: the `Principal` when its
      # bearer token is live for it and carries every token of
      # `required_scope`; otherwise the `Answer` to send instead.
      def protect(client, resource, authorization, required_scope = nil)
        presented = token(authorization)
        return unauthorized(resource, false) if presented == :missing
        return unauthorized(resource, true) if presented == :malformed
        principal = client.introspect(access_token: presented, resource: resource)
        return unauthorized(resource, true) if principal.nil?
        return insufficient_scope(resource, required_scope) if required_scope && !principal.allows?(required_scope)
        principal
      rescue Strongroom::Error
        unavailable
      end
    end

    # Rack middleware introspecting bearer tokens for `resource`, which must be
    # one of the adapter's configured resources, before the app sees the
    # request; the app finds the `Principal` in
    # `env["strongroom.delegation.principal"]`. 401 with the challenge
    # without a live token, 403 `insufficient_scope` without `scope:`, 503
    # when Strongroom cannot answer.
    #
    # With `path:` it covers only that prefix, matched after the path is
    # normalized at least as far as Rails' router does (duplicate slashes,
    # a trailing slash, percent-encoding, dot segments), so it errs towards
    # covering more. It is still an optimization, not the boundary: guard the
    # protected actions themselves with `Strongroom::Delegation::Rails::Protected`
    # (`strongroom_protect`), which requires a principal for the matched route.
    #
    #   config.middleware.use Strongroom::Delegation::BearerAuth,
    #     resource: "https://app.example/mcp", scope: "mcp", path: "/mcp"
    class BearerAuth
      ENV_KEY = "strongroom.delegation.principal"
      RESOURCE_KEY = "strongroom.delegation.resource"
      VERDICT_KEY = "strongroom.delegation.verdict"

      # What a principal in the env was established with: the exact adapter
      # instance, the resource and a digest of the presented token. A guard
      # reuses the principal only when all three are its own.
      Verdict = Data.define(:adapter, :resource, :token_digest) do
        def inspect = "#<Strongroom::Delegation::BearerAuth::Verdict adapter=#{adapter.inspect} resource=#{resource}>"
        alias_method :to_s, :inspect

        def for?(adapter, resource, token)
          self.adapter.equal?(adapter) && self.resource == resource && token.is_a?(String) &&
            OpenSSL.fixed_length_secure_compare(token_digest, BearerAuth.digest(token))
        end
      end

      def self.digest(token) = Digest::SHA256.hexdigest("strongroom:delegation-bearer:v1:#{token}")

      # Records `principal` in `env` as established by `adapter` for
      # `resource` from the presented `token`.
      def self.record(env, principal, adapter, resource, token)
        env[ENV_KEY] = principal
        env[RESOURCE_KEY] = resource
        env[VERDICT_KEY] = Verdict.new(adapter: adapter, resource: resource, token_digest: digest(token))
      end
      UNRESERVED_ESCAPE = /%(2[DdEe]|3[0-9]|[46][1-9A-Fa-f]|[57][0-9Aa]|5[Ff]|7[Ee])/

      # Warden (and Devise) replace any 401 from inside them with their failure
      # app, which would drop the challenge (or redirect to a login page):
      # this answer's 401 is ours.
      def self.keep_challenge(env, answer)
        warden = env["warden"]
        warden.custom_failure! if answer.status == 401 && warden.respond_to?(:custom_failure!)
      end

      # `path` as routing will see it, then some: Rails' own normalization
      # when it is loaded, escaped unreserved characters decoded, dot
      # segments resolved, slashes squeezed, no trailing slash.
      def self.normalize(path)
        path = path.to_s
        path = ::ActionDispatch::Journey::Router::Utils.normalize_path(path) if defined?(::ActionDispatch::Journey::Router::Utils)
        path = path.gsub(UNRESERVED_ESCAPE) { Regexp.last_match(1).hex.chr }
        segments = []
        path.split("/").each do |segment|
          case segment
          when "", "." then next
          when ".." then segments.pop
          else segments << segment
          end
        end
        "/#{segments.join("/")}"
      end

      # `adapter:` an `Adapter`, or a callable answering one (default: the
      # application's `config.x.strongroom_delegation`, looked up per request).
      def initialize(app, resource:, scope: nil, path: nil, adapter: nil)
        @resource, @scope = Bearer.configured(resource, scope)
        unless path.nil? || (path.is_a?(String) && path.start_with?("/") && !path.end_with?("/") && self.class.normalize(path) == path)
          raise ConfigurationError, "path: must be a normalized path starting with / and not ending with one"
        end
        @app, @path, @adapter = app, path&.dup&.freeze, adapter
      end

      def call(env)
        return @app.call(env) unless covers?(env)
        adapter = Adapter.resolve(@adapter)
        unless adapter.config.resources.include?(@resource)
          raise ConfigurationError, "#{@resource} is not one of the delegation adapter's resources"
        end
        authorization = env.key?("HTTP_AUTHORIZATION") ? [env["HTTP_AUTHORIZATION"]] : []
        verdict = Bearer.protect(adapter.client, @resource, authorization, @scope)
        if verdict.is_a?(Answer)
          BearerAuth.keep_challenge(env, verdict)
          return verdict.to_rack
        end
        BearerAuth.record(env, verdict, adapter, @resource, Bearer.token(authorization))
        @app.call(env)
      end

      def inspect = "#<Strongroom::Delegation::BearerAuth resource=#{@resource} scope=#{@scope.inspect} path=#{@path.inspect}>"

      private

      def covers?(env)
        return true unless @path
        path = self.class.normalize("#{env["SCRIPT_NAME"]}#{env["PATH_INFO"]}")
        path == @path || path.start_with?("#{@path}/")
      end
    end
  end
end
