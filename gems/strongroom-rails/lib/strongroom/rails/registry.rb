# frozen_string_literal: true

module Strongroom
  module Rails
    class Registry
      def self.current(app = ::Rails.application)
        raise ConfigurationError, "no Rails application is defined" unless app
        registry = app.config.x.strongroom_accounts
        return registry if registry.is_a?(self)
        if registry.nil? || (registry.is_a?(ActiveSupport::OrderedOptions) && registry.empty?)
          raise ConfigurationError, "config.x.strongroom_accounts is not set: assign a Strongroom::Rails::Registry in a to_prepare block"
        end
        raise ConfigurationError, "config.x.strongroom_accounts must be a Strongroom::Rails::Registry, not #{registry.class}"
      end

      def initialize(*accounts, warden_scopes: {})
        raise ConfigurationError, "configure one to sixteen accounts, got #{accounts.size}" unless (1..16).cover?(accounts.size)
        unless accounts.all?(Account)
          stray = accounts.find { |account| !account.is_a?(Account) }
          raise ConfigurationError, "registry entries must be Strongroom::Rails::Account, not #{stray.class}"
        end
        @accounts = {}
        accounts.each do |account|
          client = account.client
          raise ConfigurationError, "namespace #{client.namespace} is configured twice" if @accounts.key?(client.namespace)
          @accounts.each_value do |other|
            if other.table == account.table
              raise ConfigurationError, "namespaces #{other.client.namespace} and #{client.namespace} share table #{account.table}"
            end
            if (other.client.issuer == client.issuer || other.client.endpoint == client.endpoint) &&
                (other.client.org_id == client.org_id || other.client.app_id == client.app_id)
              raise ConfigurationError,
                "namespaces #{other.client.namespace} and #{client.namespace} share an org or app on the same issuer or endpoint"
            end
          end
          @accounts[client.namespace] = account
        end
        @accounts.freeze
        @scopes = scopes(warden_scopes)
        freeze
      end

      def fetch(namespace)
        @accounts.fetch(namespace.to_s) { raise ConfigurationError, "unknown account namespace" }
      end

      def namespaces = @accounts.keys

      def for_scope(scope)
        @scopes.fetch(scope.to_s) { fetch(scope) }
      end

      private

      def scopes(mapping)
        raise ConfigurationError, "warden_scopes must map Warden scopes to namespaces" unless mapping.is_a?(Hash)
        mapping.to_h do |scope, namespace|
          unless (scope.is_a?(Symbol) || scope.is_a?(String)) && @accounts.key?(namespace.to_s)
            raise ConfigurationError, "Warden scope #{scope.inspect} must map to a configured namespace"
          end
          [scope.to_s.freeze, @accounts.fetch(namespace.to_s)]
        end.freeze
      end
    end
  end
end
