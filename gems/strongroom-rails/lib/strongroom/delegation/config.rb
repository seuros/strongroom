# frozen_string_literal: true

require "json"
require "uri"

module Strongroom
  module Delegation
    AUTHORIZATION_SERVER_METADATA_PATH = "/.well-known/oauth-authorization-server"
    PROTECTED_RESOURCE_METADATA_PATH = "/.well-known/oauth-protected-resource"
    AUTHORIZE_PATH = "/oauth/authorize"
    TOKEN_PATH = "/oauth/token"
    REGISTER_PATH = "/oauth/register"
    REVOKE_PATH = "/oauth/revoke"

    # What the application serves OAuth for: the issuer (never derived from a
    # request), the resources it protects (the first is the default for a
    # client that omits `resource`), the scopes it advertises, and per resource
    # the scopes a client may ask for (a ceiling, never a default) and what an
    # omitted or empty scope means.
    class Config
      attr_reader :issuer, :resources, :scopes_supported

      # `resource_scopes`: {resource => [scope]}, narrowing what a client may
      # ask for it (default: every supported scope). `resource_default_scopes`:
      # {resource => [scope]}, what an omitted or empty scope means; without
      # one, a resource allowing exactly one scope defaults to it and any
      # other refuses the request with `invalid_scope`.
      # `client_id_metadata_documents`: advertise them in discovery, for a
      # namespace whose Strongroom has `client_id_metadata_documents = true`.
      # Nothing else changes here: a URL-form `client_id` goes to Strongroom
      # like any other, and Strongroom fetches the document.
      def initialize(issuer:, resources:, scopes_supported:, resource_scopes: {}, resource_default_scopes: {},
        client_id_metadata_documents: false)
        unless Resource.canonical?(issuer)
          raise ConfigurationError, "the issuer must be a canonical https URI without query or fragment"
        end
        unless resources.is_a?(Array) && (1..16).cover?(resources.size) && resources.uniq.size == resources.size &&
            resources.all? { Resource.canonical?(it) }
          raise ConfigurationError, "resources must be 1 to 16 canonical https URIs, each once"
        end
        unless scopes_supported.is_a?(Array) && scopes_supported.all?(String) && Scope.valid?(scopes_supported.join(" "))
          raise ConfigurationError, "scopes must be distinct RFC 6749 scope tokens"
        end
        @issuer = issuer.dup.freeze
        @resources = resources.map { it.dup.freeze }.freeze
        @scopes_supported = scopes_supported.map { it.dup.freeze }.freeze
        @allowed = @resources.to_h { [it, @scopes_supported] }
        @defaults = {}
        @client_id_metadata_documents = client_id_metadata_documents == true
        narrow(resource_scopes)
        defaults(resource_default_scopes)
        @allowed.freeze
        @defaults.freeze
        freeze
      end

      def default_resource = resources.first

      # The scopes a client may ask for `resource`; nil for an unlisted one.
      def allowed_scopes(resource) = @allowed[resource]

      # What an omitted or empty scope means for `resource`: its configured
      # default, or its one allowed scope; nil otherwise (refused).
      def default_scopes(resource)
        return unless @allowed.key?(resource)
        return @defaults[resource].join(" ") if @defaults.key?(resource)
        @allowed[resource].first if @allowed[resource].size == 1
      end

      def endpoint(path) = "#{issuer.delete_suffix("/")}#{path}"

      # RFC 8414 authorization server metadata.
      def authorization_server_metadata
        {"issuer" => issuer, "authorization_endpoint" => endpoint(AUTHORIZE_PATH),
         "token_endpoint" => endpoint(TOKEN_PATH), "registration_endpoint" => endpoint(REGISTER_PATH),
         "revocation_endpoint" => endpoint(REVOKE_PATH), "revocation_endpoint_auth_methods_supported" => ["none"],
         "scopes_supported" => scopes_supported, "response_types_supported" => ["code"],
         "response_modes_supported" => Authorization::RESPONSE_MODES,
         "grant_types_supported" => %w[authorization_code refresh_token],
         "code_challenge_methods_supported" => [PKCE::S256], "token_endpoint_auth_methods_supported" => ["none"],
         "authorization_response_iss_parameter_supported" => true}
          .merge(@client_id_metadata_documents ? {"client_id_metadata_document_supported" => true} : {})
      end

      # RFC 9728 protected resource metadata for one of the resources; nil for
      # any other.
      def protected_resource_metadata(resource)
        scopes = allowed_scopes(resource) or return
        {"resource" => resource, "authorization_servers" => [issuer], "scopes_supported" => scopes,
         "bearer_methods_supported" => ["header"]}
      end

      # The resource whose metadata document lives at `path`. When several
      # resources share that path, the one whose origin (scheme, host and
      # effective port) is the request's `origin`; none when it matches none.
      def resource_for_metadata(path, origin: nil)
        candidates = resources.select { self.class.protected_resource_metadata_path(it) == path }
        return candidates.first if candidates.size <= 1
        candidates.find { self.class.origin(it) == origin }
      end

      # `scheme://host[:port]`, the port only when not the scheme's default.
      def self.origin(uri)
        parsed = URI(uri)
        port = (parsed.port == parsed.default_port) ? "" : ":#{parsed.port}"
        "#{parsed.scheme}://#{parsed.host.downcase}#{port}"
      end

      # The path, on the resource's host, of its metadata document.
      def self.protected_resource_metadata_path(resource)
        path = URI(resource).path
        "#{PROTECTED_RESOURCE_METADATA_PATH}#{path unless path == "/"}"
      end

      # The absolute URL of a resource's metadata document, for the
      # `resource_metadata` parameter of a challenge.
      def self.resource_metadata_url(resource)
        "#{origin(resource)}#{protected_resource_metadata_path(resource)}"
      end

      def inspect = "#<Strongroom::Delegation::Config issuer=#{issuer} resources=#{resources.inspect}>"

      private

      def scope_list(resource, scopes)
        unless @allowed.key?(resource) && scopes.is_a?(Array) && scopes.all?(String) && Scope.valid?(scopes.join(" ")) &&
            (scopes - scopes_supported).empty?
          raise ConfigurationError, "a resource's scopes must be supported scopes of a listed resource"
        end
        scopes.map { it.dup.freeze }.freeze
      end

      def narrow(mapping)
        raise ConfigurationError, "resource_scopes must be a Hash" unless mapping.is_a?(Hash)
        mapping.each { |resource, scopes| @allowed[resource] = scope_list(resource, scopes) }
      end

      def defaults(mapping)
        raise ConfigurationError, "resource_default_scopes must be a Hash" unless mapping.is_a?(Hash)
        mapping.each do |resource, scopes|
          list = scope_list(resource, scopes)
          unless !list.empty? && (list - @allowed.fetch(resource)).empty?
            raise ConfigurationError, "a default scope must be a non-empty subset of what #{resource} allows"
          end
          @defaults[resource] = list
        end
      end
    end

    # A framework-neutral answer: status, headers and body. Bodies carry
    # tokens and `Location` carries codes, so `inspect` shows only the status
    # and header names.
    class Answer
      attr_reader :status, :headers, :body

      def initialize(status, headers, body)
        @status, @headers, @body = status, headers.freeze, body.freeze
        freeze
      end

      # A JSON answer, never cached.
      def self.json(status, value, headers = {})
        new(status, {"content-type" => "application/json", "cache-control" => "no-store", "pragma" => "no-cache"}
          .merge(headers), JSON.generate(value))
      end

      # A 302 to `location`, never cached.
      def self.redirect(location)
        new(302, {"location" => location, "cache-control" => "no-store"}, "")
      end

      # The same answer with `extra` headers added (or replaced).
      def with_headers(extra) = self.class.new(status, headers.merge(extra), body)

      def to_rack = [status, headers.dup, [body]]
      def inspect = "#<Strongroom::Delegation::Answer status=#{status} headers=#{headers.keys.inspect}>"
      alias to_s inspect
    end

    # An OAuth error: `{"error": code}` with its status, `error_description`
    # when fixed text helps, and `Retry-After` when retrying may. Never carries
    # account state.
    OAuthError = Data.define(:status, :error, :description, :retry_after) do
      def initialize(status:, error:, description: nil, retry_after: nil) = super

      def answer
        body = {"error" => error}
        body["error_description"] = description if description
        headers = retry_after ? {"retry-after" => [Integer(retry_after.ceil), 1].max.to_s} : {}
        Answer.json(status, body, headers)
      end

      def self.invalid_request(description = nil) = new(status: 400, error: "invalid_request", description: description)

      # Strongroom busy or unreachable: fail closed, retry later.
      def self.unavailable(retry_after = nil)
        new(status: 503, error: "temporarily_unavailable", retry_after: retry_after || 1)
      end

      def self.server_error = new(status: 500, error: "server_error")
    end
  end
end
