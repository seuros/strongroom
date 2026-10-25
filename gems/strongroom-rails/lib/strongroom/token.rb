# frozen_string_literal: true

require "base64"

module Strongroom
  # A kernel secret: a fixed prefix and 32 random bytes in canonical unpadded
  # base64url. Redacted everywhere; never JSON, YAML or Marshal payloads.
  class Credential
    def self.prefix = raise(NotImplementedError, "#{self} has no wire prefix")
    def self.refusal = [Unauthorized, "invalid credential"]

    def initialize(value)
      prefix = self.class.prefix
      unless value.is_a?(String) && value.bytesize == prefix.bytesize + 43 && value.start_with?(prefix) &&
          value.byteslice(prefix.bytesize..).match?(/\A[A-Za-z0-9_-]{43}\z/)
        refuse
      end
      encoded = value.delete_prefix(prefix)
      decoded = Base64.urlsafe_decode64(encoded)
      refuse unless decoded.bytesize == 32 && Base64.urlsafe_encode64(decoded, padding: false) == encoded
      @wire = value.dup.freeze
      freeze
    rescue ArgumentError
      refuse
    end

    def reveal = @wire
    def inspect = "#<#{self.class.name} [FILTERED]>"
    alias to_s inspect
    def as_json(*) = "[FILTERED]"
    def pretty_print(printer) = printer.text(inspect)

    def encode_with(coder)
      coder.map = {"wire" => "[FILTERED]"}
    end

    def init_with(_coder)
      raise TypeError, "credentials must not be deserialized"
    end

    def _dump(_depth)
      raise TypeError, "credentials must not be serialized"
    end

    private

    def refuse
      error, message = self.class.refusal
      raise error, message, cause: nil
    end
  end

  # A session bearer token, `sr1_...`.
  class Token < Credential
    def self.prefix = "sr1_"
    def self.refusal = [Unauthorized, "invalid session credential"]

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

  # A verification link's secret, `srv1_...`: mail it, never log it.
  class VerificationToken < Credential
    def self.prefix = "srv1_"
    def self.refusal = [ProtocolError, "invalid verification token"]
  end

  # A recovery link's secret, `srr1_...`: mail it, never log it.
  class RecoveryToken < Credential
    def self.prefix = "srr1_"
    def self.refusal = [ProtocolError, "invalid recovery token"]
  end

  # A namespace's service key, `srk1_...`, sent only to the service listener.
  class ServiceKey < Credential
    def self.prefix = "srk1_"
    def self.refusal = [ConfigurationError, "service_key: must be srk1_ followed by 43 base64url characters"]

    def initialize(value)
      super
      # Every byte the same is a placeholder, as the kernel refuses too.
      refuse if Base64.urlsafe_decode64(@wire.delete_prefix("srk1_")).bytes.uniq.size == 1
    end
  end
end
