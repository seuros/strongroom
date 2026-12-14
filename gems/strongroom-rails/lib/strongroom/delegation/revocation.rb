# frozen_string_literal: true

module Strongroom
  module Delegation
    # The revocation endpoint (RFC 7009). A client that is done with a
    # connection presents one of its tokens, access or refresh, and the grant
    # behind it ends: both tokens stop working. The answer is `200` whether or
    # not anything ended. An unknown token, another client's, a grant already
    # over: a client asking to forget a token has what it wanted in every
    # case, and the endpoint tells nobody whether a token exists.
    module Revocation
      # A parsed request. `inspect` never shows the token.
      Request = Data.define(:client_id, :token) do
        def inspect = "#<#{self.class.name} client_id=#{client_id} [FILTERED]>"
        alias_method :to_s, :inspect
      end

      module_function

      # The parsed request, or the `OAuthError` to answer: `invalid_request`
      # (a missing, empty or repeated parameter) or `invalid_client` (a client
      # secret: only public clients exist). `token_type_hint` is read and
      # ignored: the token says what it is.
      def parse(body)
        text = body.to_s.dup.force_encoding(Encoding::UTF_8)
        return OAuthError.invalid_request unless text.valid_encoding?
        pairs = Form.pairs(text)
        one = ->(name) { (value = Form.single(pairs, name)) == :repeated ? throw(:refused, OAuthError.invalid_request) : value }
        required = ->(name) { one.(name).then { |value| (value.nil? || value.empty?) ? throw(:refused, OAuthError.invalid_request) : value } }
        catch(:refused) do
          unless one.("client_secret").nil?
            next OAuthError.new(status: 401, error: "invalid_client", description: "only public clients are supported")
          end
          one.("token_type_hint")
          Request.new(client_id: required.("client_id"), token: required.("token"))
        end
      end

      # `200` with an empty body, never cached.
      def done = Answer.new(200, {"cache-control" => "no-store", "pragma" => "no-cache"}, "")

      # The whole endpoint: check the Content-Type, parse, ask Strongroom,
      # answer. Only a request Strongroom could not decide is an error: `503`
      # with `Retry-After`, so the client tries again instead of believing a
      # token is gone.
      def call(client, content_types, body)
        return OAuthError.invalid_request(TokenEndpoint::FORM_ONLY).answer unless TokenEndpoint.form?(content_types)
        request = parse(body)
        return request.answer if request.is_a?(OAuthError)
        client.revoke_token(client_id: request.client_id, token: request.token)
        done
      rescue InvalidRequest, InvalidClient
        # A malformed client_id or token is a token that does not exist.
        done
      rescue RateLimited => error
        OAuthError.unavailable(error.retry_after).answer
      rescue Unavailable
        OAuthError.unavailable.answer
      rescue Strongroom::Error
        OAuthError.server_error.answer
      end
    end
  end
end
