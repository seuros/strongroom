# frozen_string_literal: true

require "base64"

module Strongroom
  class Token
    def initialize(value)
      unless value.is_a?(String) && value.bytesize == 47 && value.match?(/\Asr1_[A-Za-z0-9_-]{43}\z/)
        raise Unauthorized, "invalid session credential", cause: nil
      end
      encoded = value.delete_prefix("sr1_")
      decoded = Base64.urlsafe_decode64(encoded)
      unless decoded.bytesize == 32 && Base64.urlsafe_encode64(decoded, padding: false) == encoded
        raise Unauthorized, "invalid session credential", cause: nil
      end
      @wire = value.dup.freeze
      freeze
    rescue ArgumentError
      raise Unauthorized, "invalid session credential", cause: nil
    end

    def reveal = @wire
    def inspect = "#<Strongroom::Token [FILTERED]>"
    alias to_s inspect
    def as_json(*) = "[FILTERED]"
    def pretty_print(printer) = printer.text(inspect)

    def encode_with(coder)
      coder.map = {"wire" => "[FILTERED]"}
    end

    def init_with(_coder)
      raise TypeError, "session tokens must not be deserialized"
    end

    def _dump(_depth)
      raise TypeError, "session tokens must not be serialized"
    end

    def self.coerce(value)
      value.is_a?(self) ? value : new(value)
    end

    def self.from_authorization(value)
      return nil unless value.is_a?(String) && value.bytesize <= 128
      match = /\A[ \t]*([A-Za-z]+) ([A-Za-z0-9_-]+)[ \t]*\z/.match(value)
      return nil unless match && match[1].casecmp?("bearer")
      new(match[2])
    rescue Unauthorized, ArgumentError
      nil
    end
  end
end
