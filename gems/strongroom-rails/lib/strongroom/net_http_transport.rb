# frozen_string_literal: true

require "net/http"
require "openssl"
require "uri"
require "ipaddr"

module Strongroom
  TransportResponse = Data.define(:status, :headers, :body) do
    def initialize(status:, headers:, body:)
      code = if status.is_a?(Integer)
        status
      elsif status.is_a?(String) && status.match?(/\A[1-5][0-9]{2}\z/)
        Integer(status, 10)
      end
      raise ProtocolError, "invalid authentication response status" unless code && (100..599).cover?(code)
      normalized = headers.to_h do |key, values|
        [key.downcase.freeze, Array(values).map { |value| value.dup.freeze }.freeze]
      end
      super(status: code, headers: normalized.freeze, body: body.dup.freeze)
    end

    def inspect = "#<Strongroom::TransportResponse status=#{status} [FILTERED]>"
    alias to_s inspect
    def pretty_print(printer) = printer.text(inspect)
    def as_json(*) = {status: status}

    def to_h
      redacted = headers.to_h do |key, values|
        [key, %w[set-cookie cookie authorization].include?(key) ? ["[FILTERED]"] : values]
      end
      {status: status, headers: redacted, body: "[FILTERED]"}
    end

    def encode_with(coder)
      coder.map = to_h.transform_keys(&:to_s)
    end

    def init_with(_coder)
      raise TypeError, "transport responses must not be deserialized"
    end

    def marshal_dump
      raise TypeError, "transport responses must not be serialized"
    end
  end

  class NetHTTPTransport
    class Connection < Net::HTTP
      module DeadlineReads
        attr_accessor :connection

        private

        def rbuf_fill
          self.read_timeout = connection.budget(connection.read_timeout)
          super
        end
      end

      attr_accessor :expires

      def budget(limit)
        remaining = expires - Process.clock_gettime(Process::CLOCK_MONOTONIC)
        raise Net::ReadTimeout unless remaining.positive?
        [remaining, limit].min
      end

      private

      def on_connect
        @socket.extend(DeadlineReads)
        @socket.connection = self
      end
    end

    MAX_RESPONSE_BYTES = 65_536
    REQUESTS = {get: Net::HTTP::Get, post: Net::HTTP::Post, delete: Net::HTTP::Delete}.freeze
    FAILURES = [IOError, SystemCallError, Timeout::Error, SocketError, OpenSSL::SSL::SSLError,
                Net::HTTPBadResponse, Net::HTTPHeaderSyntaxError, Net::ProtocolError].freeze
    attr_reader :endpoint

    def self.endpoint(value)
      unless value.is_a?(String) && value.bytesize <= 2048 && !value.match?(/[[:space:]\\@]/)
        raise ConfigurationError, "invalid authentication endpoint"
      end
      uri = URI.parse(value)
      unless %w[https http].include?(uri.scheme) && uri.hostname && !uri.hostname.include?("*") &&
          (1..65_535).cover?(uri.port) && !uri.userinfo &&
          uri.query.nil? && uri.fragment.nil? && ["", "/"].include?(uri.path) &&
          (uri.scheme == "https" || loopback?(uri.hostname))
        raise ConfigurationError, "HTTPS required (HTTP is loopback-only)"
      end
      uri.normalize.to_s.delete_suffix("/").freeze
    rescue URI::InvalidURIError, ArgumentError, TypeError
      raise ConfigurationError, "invalid authentication endpoint", cause: nil
    end

    def self.loopback?(hostname)
      hostname == "localhost" || IPAddr.new(hostname).loopback?
    rescue IPAddr::Error
      false
    end

    def initialize(endpoint:, open_timeout: 2, read_timeout: 5, write_timeout: 5, deadline: 15,
      keep_alive: false, keep_alive_timeout: 2, max_idle: 4)
      @endpoint = self.class.endpoint(endpoint)
      @uri = URI(@endpoint)
      @open_timeout, @read_timeout, @write_timeout = [open_timeout, read_timeout, write_timeout].map { |value| seconds(value, 30) }
      @deadline = seconds(deadline, 60)
      raise ConfigurationError, "keep_alive must be true or false" unless [true, false].include?(keep_alive)
      raise ConfigurationError, "max_idle must be an integer from 1 to 64" unless max_idle.is_a?(Integer) && (1..64).cover?(max_idle)
      @keep_alive, @keep_alive_timeout, @max_idle = keep_alive, seconds(keep_alive_timeout, 30), max_idle
      @lock, @idle, @pid = Mutex.new, [], Process.pid
    end

    def keep_alive? = @keep_alive

    def call(method, path, headers:, body: nil)
      request = REQUESTS.fetch(method).new(path, headers)
      request.body = body if body
      connection = checkout(clock + @deadline)
      response = exchange(connection, request)
      checkin(connection)
      connection = nil
      response
    rescue *FAILURES
      raise Unavailable, "authentication service unavailable", cause: nil
    ensure
      discard(connection)
    end

    def close
      idle = @lock.synchronize { @pid == Process.pid ? @idle.slice!(0..) : [] }
      idle.each { |connection| discard(connection) }
      nil
    end

    private

    def checkout(expires)
      connection = reusable || build
      connection.expires = expires
      connection.open_timeout = connection.budget(@open_timeout)
      connection.started? ? connection : connection.start
    end

    def reusable
      return unless @keep_alive
      @lock.synchronize do
        @idle, @pid = [], Process.pid unless @pid == Process.pid
        @idle.pop
      end
    end

    def checkin(connection)
      kept = @keep_alive && @lock.synchronize do
        @pid == Process.pid && @idle.size < @max_idle && @idle.push(connection)
      end
      discard(connection) unless kept
    end

    def build
      http = Connection.new(@uri.hostname, @uri.port, nil)
      http.read_timeout, http.write_timeout = @read_timeout, @write_timeout
      http.keep_alive_timeout = @keep_alive_timeout
      http.max_retries = 0
      http.use_ssl = @uri.scheme == "https"
      if http.use_ssl?
        http.verify_mode = OpenSSL::SSL::VERIFY_PEER
        http.verify_hostname = true
        http.min_version = OpenSSL::SSL::TLS1_2_VERSION
      end
      http
    end

    def exchange(connection, request)
      connection.write_timeout = connection.budget(@write_timeout)
      result = nil
      connection.request(request) do |response|
        bytes = +""
        response.read_body do |chunk|
          raise ProtocolError, "authentication response too large" if bytes.bytesize + chunk.bytesize > MAX_RESPONSE_BYTES
          bytes << chunk
        end
        result = TransportResponse.new(status: response.code, headers: response.to_hash, body: bytes)
      end
      result
    end

    def discard(connection)
      connection.finish if connection&.started?
    rescue *FAILURES
      nil
    end

    def seconds(value, limit)
      number = Float(value)
      raise ArgumentError unless number.finite? && number.positive? && number <= limit
      number
    rescue ArgumentError, TypeError
      raise ConfigurationError, "timeouts must be positive and at most #{limit} seconds", cause: nil
    end

    def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end
