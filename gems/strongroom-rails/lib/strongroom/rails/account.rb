# frozen_string_literal: true

module Strongroom
  module Rails
    class Account
      attr_reader :client, :table, :register, :cookie_name

      def self.checked_model(model, table)
        unless model.is_a?(Class) && model.respond_to?(:table_name)
          raise ConfigurationError, "model must be a class responding to table_name, not #{model.inspect}"
        end
        unless model.table_name == table
          raise ConfigurationError, "#{model}.table_name is #{model.table_name.inspect}, not #{table.inspect}"
        end
        model
      end

      def initialize(client:, table:, model:, resolve:, eligible:, register: false)
        raise ConfigurationError, "client must be a Strongroom::Client" unless client.is_a?(Client)
        unless table.is_a?(String) && table.match?(/\A[a-z_][a-z0-9_]{0,62}\z/)
          raise ConfigurationError, "table must be a lowercase SQL identifier of at most 63 characters"
        end
        raise ConfigurationError, "table #{table} is a PostgreSQL system name (pg_*)" if table.start_with?("pg_")
        if model.is_a?(Module) || !model.respond_to?(:call)
          self.class.checked_model(model, table)
        elsif !model.respond_to?(:arity) || model.arity.positive?
          raise ConfigurationError, "model callable must take no arguments and return the model class"
        end
        raise ConfigurationError, "resolve must be callable (subject -> record or nil)" unless resolve.respond_to?(:call)
        raise ConfigurationError, "eligible must be callable (record -> true)" unless eligible.respond_to?(:call)
        raise ConfigurationError, "register must be true or false" unless [true, false].include?(register)
        if register && !client.service?
          raise ConfigurationError, "register: true needs a client with service_endpoint: and service_key:"
        end
        @client, @model, @table = client, model, table.dup.freeze
        @resolver, @eligible, @register = resolve, eligible, register
        @cookie_name = "strongroom_#{client.namespace}".freeze
        freeze
      end

      # Self-service registration through the kernel's service API. Only a
      # namespace configured with `register: true` (here and in the kernel) may.
      # Email registrations may omit `password:`; usernames require one.
      def register_account(external_id:, identity:, **options)
        registering!
        client.register(external_id: external_id, identity: identity, **options)
      end

      # Withdraws a registration whose address was never verified.
      def cancel_registration(external_id:)
        registering!
        client.cancel_registration(external_id: external_id)
      end

      # A fresh verification link for a registered user's email identity.
      def issue_verification(user_id:)
        registering!
        client.issue_verification(user_id: user_id)
      end

      # A recovery link for the account holding `identity`; needs only the
      # service key, so imported and registered accounts alike can recover.
      def issue_recovery(identity:)
        client.issue_recovery(identity: identity)
      end

      # Changes the password of `token`'s session and returns it rotated onto
      # the new one; prefer the controller helper, which also replaces the cookie.
      def change_password(token:, current_password:, new_password:)
        client.change_password(token: token, current_password: current_password, new_password: new_password)
      end

      # The namespace's event feed; needs only the service key.
      def events(after: nil, limit: 100)
        client.events(after: after, limit: limit)
      end

      # Suspends the user's account in the namespace's org, ending its sessions
      # and links; needs only the service key.
      def suspend(user_id:)
        client.suspend(user_id: user_id)
      end

      def reinstate(user_id:)
        client.reinstate(user_id: user_id)
      end

      # Ends every live session of the user in the namespace's org.
      def revoke_sessions(user_id:)
        client.revoke_sessions(user_id: user_id)
      end

      # The user's live sessions in the namespace, newest sign-in first.
      def sessions(user_id:)
        client.sessions(user_id: user_id)
      end

      # Ends one sign-in, by the `family_id` `sessions` listed.
      def revoke_session(user_id:, family_id:)
        client.revoke_session(user_id: user_id, family_id: family_id)
      end

      # The user's active devices in the namespace, most recently seen first.
      def devices(user_id:)
        client.devices(user_id: user_id)
      end

      # The user's active passkeys and security keys, oldest first.
      def passkeys(user_id:)
        client.passkeys(user_id: user_id)
      end

      def rename_device(user_id:, device_id:, label:)
        client.rename_device(user_id: user_id, device_id: device_id, label: label)
      end

      # Ends a device with its sessions and the grants issued to it.
      def revoke_device(user_id:, device_id:)
        client.revoke_device(user_id: user_id, device_id: device_id)
      end

      # Gives the user another username; the old one stays reserved for them.
      def change_username(user_id:, username:)
        client.change_username(user_id: user_id, username: username)
      end

      # Closes the user's account, for good.
      def close_account(user_id:)
        client.close_account(user_id: user_id)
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

      def model = @model.is_a?(Module) ? @model : self.class.checked_model(@model.call, table)

      private

      def registering!
        raise ConfigurationError, "registration is not enabled for #{client.namespace} (register: false)" unless register
      end
    end
  end
end
