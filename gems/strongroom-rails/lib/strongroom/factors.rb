# frozen_string_literal: true

module Strongroom
  # Second-factor secrets the kernel shows exactly once. Each is redacted in
  # `inspect`, YAML and JSON, and refuses Marshal: render it to the member and
  # drop it; never log, cache or enqueue it.
  module OneTimeSecret
    def pretty_print(printer) = printer.text(inspect)
    def to_s = inspect

    def as_json(*)
      raise TypeError, "#{self.class.name} must not be serialized"
    end

    def to_json(*)
      raise TypeError, "#{self.class.name} must not be serialized"
    end

    def encode_with(coder) = (coder.scalar = "[FILTERED]")

    def init_with(_coder)
      raise TypeError, "#{self.class.name} must not be deserialized"
    end

    def marshal_dump
      raise TypeError, "#{self.class.name} must not be serialized"
    end
  end

  # A pending TOTP enrollment (`POST /auth/mfa/begin`): the base32 `secret`
  # and the `otpauth_uri` an authenticator app scans as a QR code. Nothing is
  # active until `confirm_mfa` proves a code from it; beginning again replaces it.
  class MfaEnrollment
    include OneTimeSecret
    attr_reader :secret, :otpauth_uri

    def initialize(secret:, otpauth_uri:)
      @secret, @otpauth_uri = secret.dup.freeze, otpauth_uri.dup.freeze
      freeze
    end

    def inspect = "#<Strongroom::MfaEnrollment secret=[FILTERED] otpauth_uri=[FILTERED]>"
  end

  # Recovery codes, returned once when the member's first second factor is
  # enrolled (empty when another factor already holds a set). Each works once
  # in place of a TOTP code.
  class RecoveryCodes
    # Enumerable first: OneTimeSecret must sit above it in the ancestors, or
    # ActiveSupport's Enumerable#as_json would serialize the codes.
    include Enumerable
    include OneTimeSecret

    def initialize(codes)
      @codes = codes.map { |code| code.dup.freeze }.freeze
      freeze
    end

    def each(&) = @codes.each(&)
    def to_a = @codes
    def size = @codes.size
    def empty? = @codes.empty?
    def inspect = "#<Strongroom::RecoveryCodes size=#{size} [FILTERED]>"
  end

  # A registered passkey: its `credential_id` (pass it to `remove_passkey`)
  # and the `recovery_codes` its registration issued, if it was the first
  # second factor.
  class PasskeyRegistration
    include OneTimeSecret
    attr_reader :credential_id, :recovery_codes

    def initialize(credential_id:, recovery_codes:)
      @credential_id, @recovery_codes = credential_id.dup.freeze, recovery_codes
      freeze
    end

    def inspect
      "#<Strongroom::PasskeyRegistration credential_id=#{credential_id} recovery_codes=#{recovery_codes.inspect}>"
    end
  end
end
