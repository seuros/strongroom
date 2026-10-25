# frozen_string_literal: true

require "time"

module Strongroom
  Session = Data.define(:session_id, :user_id, :org_id, :app_id, :expires_at, :identity_verified)
  Subject = Data.define(:issuer, :namespace, :org_id, :app_id, :user_id)

  # A registration's receipt. `created` is false for an exact replay, which
  # changed nothing; `identity_state` is the identity's current state.
  Registration = Data.define(:user_id, :identity_id, :identity_state, :created)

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

  # A verification link's secret. Put it in the URL fragment of a link to your
  # own page, whose button posts it to the kernel; nothing here is safe to log
  # or serialize.
  class Verification
    attr_reader :token, :expires_at

    def initialize(token:, expires_at:)
      @token, @expires_at = token, expires_at
      freeze
    end

    def inspect = "#<Strongroom::Verification expires_at=#{expires_at.iso8601} token=[FILTERED]>"
    alias to_s inspect
    def pretty_print(printer) = printer.text(inspect)

    def as_json(*)
      raise TypeError, "verification links must not be serialized"
    end

    def marshal_dump
      raise TypeError, "verification links must not be serialized"
    end
  end
end
