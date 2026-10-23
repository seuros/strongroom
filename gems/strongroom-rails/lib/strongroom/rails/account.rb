# frozen_string_literal: true

module Strongroom
  module Rails
    class Account
      attr_reader :client, :table, :model, :register, :cookie_name

      def initialize(client:, table:, model:, resolve:, eligible:, register: false)
        raise ConfigurationError, "client must be a Strongroom::Client" unless client.is_a?(Client)
        unless table.is_a?(String) && table.match?(/\A[a-z_][a-z0-9_]{0,62}\z/)
          raise ConfigurationError, "table must be a lowercase SQL identifier of at most 63 characters"
        end
        raise ConfigurationError, "table #{table} is a PostgreSQL system name (pg_*)" if table.start_with?("pg_")
        unless model.is_a?(Class) && model.respond_to?(:table_name)
          raise ConfigurationError, "model must be a class responding to table_name, not #{model.inspect}"
        end
        unless model.table_name == table
          raise ConfigurationError, "#{model}.table_name is #{model.table_name.inspect}, not #{table.inspect}"
        end
        raise ConfigurationError, "resolve must be callable (subject -> record or nil)" unless resolve.respond_to?(:call)
        raise ConfigurationError, "eligible must be callable (record -> true)" unless eligible.respond_to?(:call)
        raise ConfigurationError, "register must be true or false" unless [true, false].include?(register)
        @client, @model, @table = client, model, table.dup.freeze
        @resolver, @eligible, @register = resolve, eligible, register
        @cookie_name = "strongroom_#{client.namespace}".freeze
        freeze
      end

      def resolve(session)
        subject = client.subject(session)
        record = @resolver.call(subject)
        unless record.is_a?(model) && record.class.table_name == table && @eligible.call(record).equal?(true)
          raise Unauthorized, "authentication failed"
        end
        record
      rescue Error
        raise
      rescue StandardError
        raise Unavailable, "local principal lookup unavailable", cause: nil
      end
    end
  end
end
