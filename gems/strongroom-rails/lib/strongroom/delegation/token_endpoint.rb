# frozen_string_literal: true

module Strongroom
  module Delegation
    # The token endpoint: `application/x-www-form-urlencoded` requests for the
    # authorization_code and refresh_token grants of public clients,
    # Strongroom's answers in the RFC 6749 shapes, `Cache-Control: no-store`
    # on all of them. `invalid_request`, `invalid_client`, `invalid_grant`,
    # `invalid_target`, `invalid_scope` and `unsupported_grant_type` stay
    # distinct; no answer reveals account state.
    module TokenEndpoint
      # A parsed request. `inspect` never shows a code, verifier or token.
      AuthorizationCodeRequest = Data.define(:client_id, :code, :code_verifier, :redirect_uri, :resources) do
        def grant_type = "authorization_code"

        def inspect
          "#<#{self.class.name} client_id=#{client_id} redirect_uri=#{redirect_uri.inspect} resources=#{resources.inspect} [FILTERED]>"
        end
        alias_method :to_s, :inspect
      end

      RefreshTokenRequest = Data.define(:client_id, :refresh_token, :scope, :resources) do
        def grant_type = "refresh_token"

        def inspect
          "#<#{self.class.name} client_id=#{client_id} scope=#{scope.inspect} resources=#{resources.inspect} [FILTERED]>"
        end
        alias_method :to_s, :inspect
      end

      FORM_ONLY = "the body must be application/x-www-form-urlencoded"

      module_function

      # Whether the request's Content-Type header values announce a form body:
      # exactly one header of visible ASCII (and tabs), the media type
      # `application/x-www-form-urlencoded` (case-insensitive), and at most one
      # parameter, `charset=utf-8` (case-insensitive, optionally quoted).
      def form?(content_types)
        return false unless content_types.is_a?(Array) && content_types.size == 1 && content_types.first.is_a?(String)
        value = content_types.first
        return false unless value.b.match?(/\A[\t\x20-\x7E]*\z/n)
        media, *parameters = value.split(";", -1)
        kind, subtype = media.to_s.strip.split("/", 2)
        return false unless kind.to_s.casecmp?("application") && subtype.to_s.casecmp?("x-www-form-urlencoded")
        return true if parameters.empty?
        return false unless parameters.size == 1
        name, charset = parameters.first.strip.split("=", 2)
        return false unless name&.casecmp?("charset") && charset
        charset = charset[1...-1] if charset.length >= 2 && charset.start_with?('"') && charset.end_with?('"')
        charset.casecmp?("utf-8")
      end

      # A public client's form body, as the token and revocation endpoints
      # read it. Yields `one` (a parameter's single value, nil when absent),
      # `required` (one present and non-empty) and every pair, and answers
      # what the block does; a body that is not UTF-8, a repeated or missing
      # required parameter, or any client secret is the `OAuthError` instead.
      def public_client_form(body)
        text = body.to_s.dup.force_encoding(Encoding::UTF_8)
        return OAuthError.invalid_request unless text.valid_encoding?
        pairs = Form.pairs(text)
        one = ->(name) { (value = Form.single(pairs, name)) == :repeated ? throw(:refused, OAuthError.invalid_request) : value }
        required = ->(name) { one.(name).then { |value| (value.nil? || value.empty?) ? throw(:refused, OAuthError.invalid_request) : value } }
        catch(:refused) do
          unless one.("client_secret").nil?
            next OAuthError.new(status: 401, error: "invalid_client", description: "only public clients are supported")
          end
          yield one, required, pairs
        end
      end

      # The parsed request, or the `OAuthError` to answer.
      def parse(body)
        public_client_form(body) do |one, required, pairs|
          resources = pairs.filter_map { |key, value| value if key == "resource" }.freeze
          case required.("grant_type")
          when "authorization_code"
            AuthorizationCodeRequest.new(client_id: required.("client_id"), code: required.("code"),
              code_verifier: required.("code_verifier"), redirect_uri: one.("redirect_uri"), resources: resources)
          when "refresh_token"
            RefreshTokenRequest.new(client_id: required.("client_id"), refresh_token: required.("refresh_token"),
              scope: one.("scope"), resources: resources)
          else OAuthError.new(status: 400, error: "unsupported_grant_type")
          end
        end
      end

      # The 200 answer for fresh grant tokens, `expires_in` counted from `now`.
      def success(tokens, now = Time.now)
        Answer.json(200, {"access_token" => tokens.access_token.reveal, "token_type" => "Bearer",
                          "expires_in" => [tokens.access_expires_at.to_i - now.to_i, 0].max,
                          "refresh_token" => tokens.refresh_token.reveal, "scope" => tokens.scope})
      end

      # Strongroom's refusal as an OAuth token error. Busy and rate-limited
      # answers fail closed with 503 `temporarily_unavailable` and
      # `Retry-After`; anything a client cannot act on is 500 `server_error`.
      def error_for(error)
        case error
        when InvalidGrant then OAuthError.new(status: 400, error: "invalid_grant")
        when InvalidTarget then OAuthError.new(status: 400, error: "invalid_target")
        when InvalidScope then OAuthError.new(status: 400, error: "invalid_scope")
        when InvalidRequest then OAuthError.invalid_request
        when InvalidClient then OAuthError.new(status: 401, error: "invalid_client")
        when RateLimited then OAuthError.unavailable(error.retry_after)
        when Unavailable then OAuthError.unavailable
        else OAuthError.server_error
        end
      end

      # The whole endpoint: check the Content-Type, parse, ask Strongroom,
      # answer. Strongroom is asked at most once: a lost exchange or refresh is
      # never retried (a second one is a replay or a reuse).
      def call(client, content_types, body, now: -> { Time.now })
        return OAuthError.invalid_request(FORM_ONLY).answer unless form?(content_types)
        request = parse(body)
        return request.answer if request.is_a?(OAuthError)
        tokens = case request
        when AuthorizationCodeRequest
          client.exchange(client_id: request.client_id, code: request.code, code_verifier: request.code_verifier,
            redirect_uri: request.redirect_uri, resource: request.resources)
        else
          client.refresh(client_id: request.client_id, refresh_token: request.refresh_token, scope: request.scope,
            resource: request.resources)
        end
        success(tokens, now.call)
      rescue Strongroom::Error => error
        error_for(error).answer
      end
    end
  end
end
