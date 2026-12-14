# frozen_string_literal: true

module Strongroom
  class Error < StandardError; end
  class ConfigurationError < Error; end

  # A request the kernel (or this client) refused as malformed. `reason`,
  # when the kernel gave one, is its fixed code (`missing_resource`, ...).
  class InvalidRequest < Error
    REASON = /\A[a-z][a-z0-9_ ]{0,63}\z/
    attr_reader :reason

    def initialize(message = nil, reason: nil)
      @reason = reason if reason.is_a?(String) && reason.match?(REASON)
      super(message)
    end
  end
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

  # A TOTP enrollment for a member who already has an active one: remove it
  # (with a step-up proof) first. Nothing changed.
  class MfaEnrolled < Conflict; end

  # A suspension or reinstatement of an account that is disabled, which is final.
  class AccountDisabled < Conflict; end

  # A username change for an account that is not active (suspended or closed).
  class AccountInactive < Conflict; end

  # A username change for a member who has no username (an email-only member).
  class NoUsername < Conflict; end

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

  # Delegated grants (`/service/delegation`). Each names the kernel's
  # documented code; none carries a token, a secret or account state.

  # `invalid_grant`: an unknown, used, expired, foreign or denied code or
  # refresh token, or a failed proof.
  class InvalidGrant < Error; end

  # `invalid_target`: another resource, several, or one the namespace does not
  # list. `reason` as the kernel gave it.
  class InvalidTarget < Error
    attr_reader :reason

    def initialize(message = nil, reason: nil)
      @reason = reason if reason.is_a?(String) && reason.match?(InvalidRequest::REASON)
      super(message)
    end
  end

  # `invalid_scope`: wider than approved.
  class InvalidScope < Error; end

  # `invalid_client`: a malformed, unknown or retired client, or a redirect
  # URI it did not register.
  class InvalidClient < Error; end

  # `invalid_session`: the member's session token is not live in the namespace.
  class InvalidSession < Unauthorized; end

  # `registration_closed`: the namespace has `dynamic_registration = false`.
  class RegistrationClosed < Error; end

  # `operation_conflict`: the disconnect's operation ID was already recorded
  # for another member or client.
  class OperationConflict < Conflict; end

  # `personal_token_limit`: the member holds `max_personal_tokens` already.
  class PersonalTokenLimit < Conflict; end

  # `429 client_quota_exceeded`: the provisional or total client budget is full.
  class ClientQuotaExceeded < RateLimited; end

  # `429 refresh_too_soon`: a refresh inside the grant's minimum interval.
  class RefreshTooSoon < RateLimited; end
end
