# frozen_string_literal: true

require "time"

module Strongroom
  # `device_id` is the device the sign-in was linked to, nil unless the login
  # declared one.
  Session = Data.define(:session_id, :user_id, :org_id, :app_id, :expires_at, :identity_verified, :device_id) do
    def initialize(device_id: nil, **rest) = super
  end
  Subject = Data.define(:issuer, :namespace, :org_id, :app_id, :user_id)

  # A registration's receipt. `created` is false for an exact replay, which
  # changed nothing; `identity_state` is the identity's current state.
  Registration = Data.define(:user_id, :identity_id, :identity_state, :created)

  # What a suspension or reinstatement did: the account's `state` now
  # ("Suspended" or "Active"), whether this call `changed` it, and how many
  # sessions a suspension ended (0 for a reinstatement or a repeat).
  AccountChange = Data.define(:state, :changed, :revoked_sessions)

  # What a username change did: the identity that carries the name (the same
  # before and after) and whether it `changed` (false when it was the
  # member's name already).
  UsernameChange = Data.define(:identity_id, :changed)

  # What closing an account did: whether this call `changed` it (false when it
  # was closed already) and how many live sessions ended.
  AccountClosure = Data.define(:changed, :revoked_sessions)

  # One live session of a member: a sign-in, as its current row describes it.
  # `session_id` is the current row (what `session` names for the one that
  # presents it), `family_id` the sign-in, constant across rotations and what
  # `revoke_session` takes. `rotated_at` is nil until the first rotation;
  # `amr` is how it authenticated ("pwd", then "otp" or "recovery").
  # `device_id` is the device the sign-in was linked to, or nil.
  LiveSession = Data.define(:session_id, :family_id, :signed_in_at, :rotated_at, :expires_at, :amr, :device_id) do
    def initialize(device_id: nil, **rest) = super
  end

  # One active device of a member: where they sign in, as a login declared it
  # (`device: {id:, label:, kind:}`). `external_id` is the `id` your
  # application gave it; `sessions` and `grants` count what is live on it.
  # Strongroom does not authenticate a device: it is a label for listing and
  # revocation, never a reason to trust a sign-in.
  Device = Data.define(:device_id, :external_id, :label, :kind, :created_at, :last_seen_at, :sessions, :grants)

  # One active passkey or security key of a member: a credential, not a
  # device, since a hardware key roams between them. `second_factor_only`
  # keys answer the second factor and step-up but never sign in alone.
  # `backup_eligible` says the authenticator may sync the credential,
  # `backed_up` that it is synced now. `aaguid` is the authenticator model
  # its attestation proved, in a namespace that asks for one, and `model`
  # that model's configured name; both are nil otherwise.
  Passkey = Data.define(:credential_id, :label, :created_at, :last_used_at, :second_factor_only, :backup_eligible,
    :backed_up, :aaguid, :model)

  # What revoking a device ended. `revoked` is false for a device that is not
  # the member's or was revoked already.
  DeviceRevocation = Data.define(:revoked, :revoked_sessions, :revoked_grants)

  # An import's receipt. `created` is false for an exact replay, which changed
  # nothing.
  Import = Data.define(:user_id, :identity_id, :credential_id, :created)

  # A replaced imported password. `status` is "replaced" (the credential
  # `revoked_credential_id` was revoked for `credential_id`) or "unchanged"
  # (the active credential held that hash already; `revoked_credential_id` nil).
  PasswordReplacement = Data.define(:status, :user_id, :identity_id, :credential_id, :revoked_credential_id)

  # One account event from the namespace's feed. `meta` is a frozen Hash of
  # non-secret IDs (session, credential, token).
  Event = Data.define(:id, :type, :user_id, :identity_id, :at, :meta)

  # A page of the feed. `next` is the cursor after its last event, or nil when
  # the page is empty: keep the previous cursor and ask again later.
  # `oldest_at` is when the oldest event the feed still holds happened (nil if
  # none): retention prunes from there, so a consumer whose last event is older
  # has lost the events in between.
  EventPage = Data.define(:events, :next, :oldest_at)

  class IssuedSession
    attr_reader :session, :token

    def initialize(session:, token:)
      @session, @token = session, token
      freeze
    end

    def inspect = "#<Strongroom::IssuedSession session_id=#{session.session_id} token=[FILTERED]>"
    def pretty_print(printer) = printer.text(inspect)

    def as_json(*)
      raise TypeError, "issued credentials must not be serialized"
    end
  end

  class AudienceToken
    attr_reader :audience, :expires_at

    def initialize(value:, audience:, expires_at:)
      @value, @audience, @expires_at = value.dup.freeze, audience.dup.freeze, expires_at
      freeze
    end

    def reveal = @value
    def inspect = "#<Strongroom::AudienceToken audience=#{audience} expires_at=#{expires_at.iso8601} token=[FILTERED]>"
    alias to_s inspect
    def pretty_print(printer) = printer.text(inspect)

    def as_json(*)
      raise TypeError, "audience tokens must not be serialized"
    end

    def marshal_dump
      raise TypeError, "audience tokens must not be serialized"
    end

    def encode_with(coder)
      coder.map = {"audience" => audience, "token" => "[FILTERED]"}
    end
  end

  # A link's secret and its expiry. Put the token in the URL fragment of a link
  # to your own page, which posts it to the kernel; nothing here is safe to log
  # or serialize.
  class Link
    attr_reader :token, :expires_at

    def initialize(token:, expires_at:)
      @token, @expires_at = token, expires_at
      freeze
    end

    def inspect = "#<#{self.class.name} expires_at=#{expires_at.iso8601} token=[FILTERED]>"
    alias to_s inspect
    def pretty_print(printer) = printer.text(inspect)

    def as_json(*)
      raise TypeError, "links must not be serialized"
    end

    def marshal_dump
      raise TypeError, "links must not be serialized"
    end
  end

  # A verification link: its page's button confirms the address.
  class Verification < Link; end

  # A recovery link for `user_id`: its page asks for a new password and posts
  # both to the kernel.
  class Recovery < Link
    attr_reader :user_id

    def initialize(token:, expires_at:, user_id:)
      @user_id = user_id
      super(token: token, expires_at: expires_at)
    end

    def inspect = "#<Strongroom::Recovery user_id=#{user_id} expires_at=#{expires_at.iso8601} token=[FILTERED]>"
    alias to_s inspect
  end
end
