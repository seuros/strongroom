# frozen_string_literal: true

require "json"

module Strongroom
  class Client
    UUID = /\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/
    TIMESTAMP = /\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\z/
    MICROSECOND = Rational(1, 1_000_000)
    ISSUER = /\A[a-z][a-z0-9+.-]*:[!-~]{1,255}\z/
    attr_reader :endpoint, :issuer, :namespace, :org_id, :app_id, :cookie_name

    def initialize(endpoint:, issuer:, namespace:, org_id:, app_id:, cookie_base: "__Host-strongroom_session", transport: nil)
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
      unless serves_endpoint?(@transport)
        raise ConfigurationError, "transport endpoint does not match the client endpoint"
      end
      freeze
    end

    def inspect = "#<Strongroom::Client issuer=#{issuer} endpoint=#{endpoint} namespace=#{namespace}>"

    def login(identity:, password:, identity_kind: "email")
      unless [identity, password, identity_kind].all? { |value| value.is_a?(String) }
        raise InvalidRequest, "credentials must be strings"
      end
      body = JSON.generate(identity_kind: identity_kind, identity: identity, password: password)
      raise InvalidRequest, "login request too large" if body.bytesize > 16_384
      response = request(:post, "auth/login", body: body)
      issue(response) do |token|
        declared = object(response, %w[session_id user_id expires_at])
        current = session(token: token)
        raise ProtocolError, "inconsistent authentication response" unless same_login?(declared, current)
        current
      end
    rescue JSON::GeneratorError
      raise InvalidRequest, "invalid login payload", cause: nil
    end

    def session(token:)
      metadata(request(:get, "me", token: Token.coerce(token)))
    end

    def rotate(token:)
      response = request(:post, "auth/rotate", token: Token.coerce(token))
      issue(response) do |successor|
        declared = metadata(response)
        current = session(token: successor)
        raise ProtocolError, "inconsistent rotation response" unless same_session?(declared, current)
        current
      end
    end

    def logout(token:)
      request(:delete, "auth/logout", token: Token.coerce(token), status: 204)
      nil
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

    private

    def issue(response)
      token = issued_token(response)
      IssuedSession.new(session: yield(token), token: token)
    rescue Error => error
      discard(token: token) if token
      raise error
    end

    def same_login?(declared, current)
      declared["session_id"] == current.session_id && declared["user_id"] == current.user_id &&
        same_instant?(timestamp(declared["expires_at"]), current.expires_at)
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

    def serves_endpoint?(transport)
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
      value.is_a?(String) && value.match?(UUID) && value != "00000000-0000-0000-0000-000000000000"
    end

    def request(method, suffix, token: nil, body: nil, status: 200)
      headers = {"Accept" => "application/json", "Accept-Encoding" => "identity",
                 "Cache-Control" => "no-store", "X-Strongroom-Request" => "1"}
      headers["Content-Type"] = "application/json" if body
      headers["Authorization"] = "Bearer #{token.reveal}" if token
      response = @transport.call(method, "/accounts/#{namespace}/#{suffix}", headers: headers, body: body)
      unless response.is_a?(TransportResponse) && response.body.bytesize <= NetHTTPTransport::MAX_RESPONSE_BYTES
        raise ProtocolError, "invalid authentication response"
      end
      case response.status
      when 401 then raise Unauthorized, "authentication failed"
      when 403 then raise ProtocolError, "authentication request refused by service policy"
      when 429 then raise RateLimited.new(retry_after: retry_after(response))
      when 503 then raise Busy.new(retry_after: retry_after(response))
      when 500..599 then raise Unavailable, "authentication service unavailable"
      end
      cache = response.headers.fetch("cache-control", []).join(",").split(",").map(&:strip)
      unless response.status == status && cache.include?("no-store") &&
          response.headers.fetch("content-encoding", ["identity"]) == ["identity"]
        raise ProtocolError, "unexpected authentication response"
      end
      raise ProtocolError, "unexpected logout body" if status == 204 && !response.body.empty?
      response
    end

    def retry_after(response)
      values = response.headers.fetch("retry-after", [])
      return unless values.length == 1 && values[0].match?(/\A[0-9]{1,5}\z/)
      value = Integer(values[0], 10)
      value if (1..86_400).cover?(value)
    end

    def object(response, keys)
      types = response.headers.fetch("content-type", [])
      unless types.length == 1 && types[0].split(";").first.to_s.strip.casecmp?("application/json")
        raise ProtocolError, "invalid authentication response"
      end
      result = JSON.parse(response.body)
      unless result.is_a?(Hash) && result.keys.sort == keys.sort && result.values.all? { |value| value.is_a?(String) }
        raise ProtocolError, "invalid authentication response"
      end
      result
    rescue JSON::ParserError, EncodingError
      raise ProtocolError, "invalid authentication response", cause: nil
    end

    def metadata(response)
      values = object(response, %w[session_id user_id org_id app_id expires_at])
      unless %w[session_id user_id org_id app_id].all? { |key| canonical_uuid?(values[key]) } &&
          values["org_id"] == org_id && values["app_id"] == app_id
        raise ProtocolError, "unexpected session audience"
      end
      expiry = timestamp(values.fetch("expires_at"))
      raise Unauthorized, "session expired" unless expiry > Time.now
      Session.new(session_id: values["session_id"].freeze, user_id: values["user_id"].freeze,
                  org_id: org_id, app_id: app_id, expires_at: expiry)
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
