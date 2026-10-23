# frozen_string_literal: true

module Strongroom
  class Error < StandardError; end
  class ConfigurationError < Error; end
  class InvalidRequest < Error; end
  class Unauthorized < Error; end
  class ProtocolError < Error; end
  class Unavailable < Error; end

  class RateLimited < Error
    attr_reader :retry_after

    def initialize(retry_after: nil)
      @retry_after = retry_after
      super("authentication rate limited")
    end
  end

  class Busy < RateLimited; end
end
