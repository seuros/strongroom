# frozen_string_literal: true

module Strongroom
  class Error < StandardError; end
  class ConfigurationError < Error; end
  class InvalidRequest < Error; end
  class Unauthorized < Error; end
  class ProtocolError < Error; end
  class Unavailable < Error; end
  class NotFound < Error; end

  # The service API refused a request that conflicts with stored state.
  class Conflict < Error; end
  class IdentityTaken < Conflict; end
  class BindingConflict < Conflict; end
  class AlreadyVerified < Conflict; end
  class IdentityDisabled < Conflict; end

  # A password change for an unverified identity: nobody has proven they own
  # the address, so knowing its password proves nothing. Nothing changed.
  class IdentityUnverified < Conflict; end

  # A password change from a session issued with a password the identity no
  # longer logs in with: sign in again, then change it. For an imported
  # password replacement: the kernel's credential no longer holds the expected
  # hash, so the kernel owns that password now. Nothing changed.
  class CredentialChanged < Conflict; end

  # A suspension or reinstatement of an account that is disabled, which is final.
  class AccountDisabled < Conflict; end

  # An imported password replacement for an account without an active password.
  class NoActiveCredential < Conflict; end

  # The feed cursor names a point the kernel's database has not reached (it was
  # restored, failed over or copied): drop the cursor and read from the start.
  class CursorAhead < Conflict; end

  # A new password the kernel's policy refuses; `reason` is `too_short`,
  # `too_long` or `invalid`. The password itself is never kept.
  class InvalidPassword < InvalidRequest
    REASONS = %w[too_short too_long invalid].freeze
    attr_reader :reason

    def initialize(reason:)
      @reason = reason
      super("password refused: #{reason}")
    end
  end

  class RateLimited < Error
    attr_reader :retry_after

    def initialize(retry_after: nil)
      @retry_after = retry_after
      super("authentication rate limited")
    end
  end

  class Busy < RateLimited; end
end
