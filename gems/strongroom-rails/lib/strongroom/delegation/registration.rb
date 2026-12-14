# frozen_string_literal: true

require "json"
require "uri"

module Strongroom
  module Delegation
    # RFC 7591 dynamic client registration, under the profile: public clients
    # only, so `token_endpoint_auth_method` must be present and "none" (RFC
    # 7591 defaults an omitted one to `client_secret_basic`); `grant_types` a
    # subset of authorization_code and refresh_token; `response_types` of
    # code; one to five distinct redirect URIs under the shared rules.
    module Registration
      ClientMetadata = Data.define(:client_name, :redirect_uris)

      INVALID_METADATA = "invalid_client_metadata"
      INVALID_REDIRECT = "invalid_redirect_uri"
      GRANT_TYPES = %w[authorization_code refresh_token].freeze

      module_function

      # The validated metadata, or the `OAuthError` to answer.
      def validate(body)
        metadata = parse(body)
        return refuse(INVALID_METADATA, "the body must be a JSON object") unless metadata.is_a?(Hash)
        unless metadata["token_endpoint_auth_method"] == "none"
          return refuse(INVALID_METADATA, "token_endpoint_auth_method must be present and \"none\"")
        end
        unless subset?(metadata, "grant_types", GRANT_TYPES)
          return refuse(INVALID_METADATA, "grant_types must be a subset of authorization_code and refresh_token")
        end
        return refuse(INVALID_METADATA, "response_types must be a subset of code") unless subset?(metadata, "response_types", ["code"])
        uris = metadata["redirect_uris"]
        return refuse(INVALID_REDIRECT, "redirect_uris is required") unless uris.is_a?(Array)
        unless (1..5).cover?(uris.size) && uris.all?(String) && uris.uniq.size == uris.size &&
            uris.all? { RedirectURI.valid?(it) }
          return refuse(INVALID_REDIRECT, "redirect_uris must be 1 to 5 distinct https, loopback http, " \
            "http://localhost or reverse-domain private-use scheme:/path URIs without fragment, userinfo or " \
            "reserved query parameters")
        end
        name = if !metadata.key?("client_name") then default_name(uris.first)
        elsif name?(metadata["client_name"]) then metadata["client_name"]
        else return refuse(INVALID_METADATA, "client_name must be 1 to 80 characters without control characters")
        end
        ClientMetadata.new(client_name: name.dup.freeze, redirect_uris: uris.map { it.dup.freeze }.freeze)
      end

      # The RFC 7591 answer for a registered client.
      def response(registered, issued_at)
        {"client_id" => registered.client_id, "client_id_issued_at" => issued_at, "client_name" => registered.name,
         "redirect_uris" => registered.redirect_uris, "token_endpoint_auth_method" => "none",
         "grant_types" => GRANT_TYPES, "response_types" => ["code"]}
      end

      # The whole endpoint: validate, register with Strongroom (always a
      # dynamic client), answer 201 or an OAuth error.
      def register(client, body, now: Time.now)
        metadata = validate(body)
        return metadata.answer if metadata.is_a?(OAuthError)
        registered = client.register_client(name: metadata.client_name, redirect_uris: metadata.redirect_uris)
        Answer.json(201, response(registered, now.to_i))
      rescue Strongroom::Error => error
        error_for(error).answer
      end

      # Strongroom's refusal of a registration, as an OAuth error.
      def error_for(error)
        case error
        when InvalidRequest then OAuthError.new(status: 400, error: INVALID_METADATA,
          description: "the client metadata was refused")
        when RegistrationClosed then OAuthError.new(status: 403, error: "access_denied",
          description: "dynamic client registration is disabled")
        when RateLimited then OAuthError.unavailable(error.retry_after)
        when Unavailable then OAuthError.unavailable
        else OAuthError.server_error
        end
      end

      def parse(body)
        text = body.to_s.dup.force_encoding(Encoding::UTF_8)
        return unless text.valid_encoding?
        JSON.parse(text)
      rescue JSON::ParserError
        nil
      end

      def refuse(error, description) = OAuthError.new(status: 400, error: error, description: description)

      def subset?(metadata, field, allowed)
        return true unless metadata.key?(field)
        values = metadata[field]
        values.is_a?(Array) && values.all? { allowed.include?(it) }
      end

      def name?(name)
        name.is_a?(String) && (1..80).cover?(name.length) && !name.match?(/\p{Cc}/)
      end

      # A client without a name is labelled by its first redirect URI's host.
      def default_name(redirect_uri)
        host = RedirectURI.parts(redirect_uri)&.fetch(:host)&.downcase
        name?(host) ? host : "Unnamed client"
      end
    end
  end
end
