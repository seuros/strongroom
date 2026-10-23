# frozen_string_literal: true

require "time"

module Strongroom
  Session = Data.define(:session_id, :user_id, :org_id, :app_id, :expires_at)
  Subject = Data.define(:issuer, :namespace, :org_id, :app_id, :user_id)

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
end
