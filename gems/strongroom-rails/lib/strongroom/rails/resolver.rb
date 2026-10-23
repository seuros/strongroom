# frozen_string_literal: true

require "action_dispatch"
require "action_dispatch/middleware/cookies"

module Strongroom
  module Rails
    class Resolver
      MEMO = "strongroom.rails.resolved"
      attr_reader :request

      def initialize(request, registry: nil)
        @request = case request
        when ActionDispatch::Request then request
        when Hash then ActionDispatch::Request.new(request)
        else ActionDispatch::Request.new(request.env)
        end
        @registry = registry
      end

      def account(namespace)
        remember(:account, namespace) do
          current = session(namespace)
          current && registry.fetch(namespace).resolve(current)
        rescue Unauthorized
          nil
        end
      end

      def subject(namespace)
        current = session(namespace) or return nil
        registry.fetch(namespace).client.subject(current)
      rescue Unauthorized
        nil
      end

      def session(namespace)
        remember(:session, namespace) do
          token = credential(namespace)
          token && registry.fetch(namespace).client.session(token: token)
        rescue Unauthorized
          nil
        end
      end

      def forget(namespace)
        name = namespace.to_s
        memo.delete_if { |(_, key), _| key == name }
        nil
      end

      def credential(namespace)
        authorization = request.get_header("HTTP_AUTHORIZATION")
        return Token.from_authorization(authorization) unless authorization.nil?
        cookie_credential(namespace)
      end

      def cookie_credential(namespace)
        value = request.cookie_jar.encrypted[registry.fetch(namespace).cookie_name]
        Token.new(value) unless value.nil?
      rescue Unauthorized
        nil
      end

      private

      def registry = @registry ||= Registry.current
      def memo = request.get_header(MEMO) || request.set_header(MEMO, {})

      def remember(kind, namespace)
        key = [kind, registry.fetch(namespace).client.namespace]
        cache = memo
        return cache[key] if cache.key?(key)
        cache[key] = yield
      end
    end
  end
end
