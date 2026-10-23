# frozen_string_literal: true

require "warden"

module Strongroom
  module Rails
    class WardenStrategy < ::Warden::Strategies::Base
      def valid?
        !resolver.credential(namespace).nil?
      end

      def authenticate!
        record = resolver.account(namespace)
        record ? success!(record) : fail!("authentication failed")
      end

      def store? = false

      private

      def namespace = @namespace ||= Registry.current.for_scope(scope).client.namespace
      def resolver = @resolver ||= Resolver.new(env)
    end
  end
end

::Warden::Strategies.add(:strongroom, Strongroom::Rails::WardenStrategy) unless ::Warden::Strategies[:strongroom]
