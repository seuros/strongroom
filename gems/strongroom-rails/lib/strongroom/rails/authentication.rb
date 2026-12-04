# frozen_string_literal: true

require "active_support/concern"
require "action_controller/metal/request_forgery_protection"

module Strongroom
  module Rails
    module Authentication
      extend ActiveSupport::Concern

      INTENT_HEADER = "HTTP_X_STRONGROOM_REQUEST"
      # The Rails-session key of the browser nonce pending OAuth consents are
      # bound to (Strongroom::Delegation::Rails::Authorization). Login and
      # logout drop it, so a consent page left open across a member switch is
      # dead; rotation and password change keep it (the same member).
      DELEGATION_BINDING_KEY = "strongroom.delegation.browser"
      # Rails main deprecates InvalidAuthenticityToken (no longer defined, only proxied) for InvalidCrossOriginRequest.
      MUTATION_REFUSED = if ::ActionController.const_defined?(:InvalidAuthenticityToken, false)
        ::ActionController::InvalidAuthenticityToken
      else
        ::ActionController::InvalidCrossOriginRequest
      end

      def self.origin(value)
        NetHTTPTransport.endpoint(value)
      rescue ConfigurationError
        raise ConfigurationError, "trusted origins must be canonical HTTPS origins (HTTP only on loopback)", cause: nil
      end

      included do
        prepend_before_action :strongroom_no_store!
        helper_method :strongroom_current_account if respond_to?(:helper_method)
        class_attribute :strongroom_trusted_origins, instance_accessor: false, default: [].freeze
      end

      class_methods do
        def strongroom_trust_origins(*origins)
          self.strongroom_trusted_origins = origins.flatten.map { |origin| Authentication.origin(origin) }.uniq.freeze
        end
      end

      def strongroom_login(namespace:, identity:, password:, identity_kind: "email")
        strongroom_verify_mutation!(:post)
        strongroom_forget_delegation_binding
        account = strongroom_registry.fetch(namespace)
        issued = account.client.login(identity: identity, password: password, identity_kind: identity_kind)
        return issued if issued.is_a?(Client::MfaRequired)
        strongroom_publish(account, issued)
      ensure
        strongroom_resolver.forget(namespace)
      end

      def strongroom_submit_mfa(namespace:, challenge:, code:)
        strongroom_verify_mutation!(:post)
        strongroom_forget_delegation_binding
        account = strongroom_registry.fetch(namespace)
        strongroom_publish(account, account.client.submit_mfa(challenge: challenge, code: code))
      ensure
        strongroom_resolver.forget(namespace)
      end

      def strongroom_federated_login(namespace:, provider:, id_token:, nonce:)
        strongroom_verify_mutation!(:post)
        strongroom_forget_delegation_binding
        account = strongroom_registry.fetch(namespace)
        issued = account.client.federated_login(provider: provider, id_token: id_token, nonce: nonce)
        return issued if issued.is_a?(Client::MfaRequired)
        strongroom_publish(account, issued)
      ensure
        strongroom_resolver.forget(namespace)
      end

      def strongroom_current_account(namespace:)
        strongroom_resolver.account(namespace)
      end

      def strongroom_rotate(namespace:)
        strongroom_verify_mutation!(:post)
        account = strongroom_registry.fetch(namespace)
        token = strongroom_resolver.credential(namespace) or raise Unauthorized, "authentication failed"
        strongroom_publish(account, account.client.rotate(token: token))
      ensure
        strongroom_resolver.forget(namespace)
      end

      # Changes the password of the request's session and replaces the cookie
      # with the session rotated onto the new password. Every other session of
      # the user in the org ends; a wrong current password raises
      # `Unauthorized`, an unverified identity `IdentityUnverified`, and
      # neither changes anything.
      def strongroom_change_password(namespace:, current_password:, new_password:)
        strongroom_verify_mutation!(:post)
        account = strongroom_registry.fetch(namespace)
        token = strongroom_resolver.credential(namespace) or raise Unauthorized, "authentication failed"
        changed = account.change_password(token: token, current_password: current_password,
          new_password: new_password)
        strongroom_publish(account, changed)
      ensure
        strongroom_resolver.forget(namespace)
      end

      def strongroom_logout(namespace:)
        strongroom_verify_mutation!(:delete)
        strongroom_forget_delegation_binding
        account = strongroom_registry.fetch(namespace)
        resolver = strongroom_resolver
        presented, cookie = resolver.credential(namespace), resolver.cookie_credential(namespace)
        if presented.nil? && cookie.nil? && !request.get_header("HTTP_AUTHORIZATION").nil?
          raise Unauthorized, "no revocable session credential"
        end
        [presented, cookie].compact.uniq(&:reveal).each { |token| account.client.logout(token: token) }
        request.cookie_jar.delete(account.cookie_name, path: "/", secure: true, httponly: true, same_site: :lax)
        nil
      ensure
        strongroom_resolver.forget(namespace)
      end

      private

      def strongroom_no_store!
        response.set_header("Cache-Control", "no-store")
        response.set_header("Vary", [response.get_header("Vary"), "Cookie", "Authorization"].compact.join(", "))
      end

      def strongroom_registry = Registry.current

      def strongroom_forget_delegation_binding
        session = request.session
        session.delete(DELEGATION_BINDING_KEY) if session.respond_to?(:delete)
      end
      def strongroom_resolver = Resolver.new(request)

      def strongroom_verify_mutation!(verb)
        unless request.request_method == verb.to_s.upcase && strongroom_mutation_intended?
          raise MUTATION_REFUSED, "verified mutation intent required"
        end
      end

      def strongroom_mutation_intended?
        if respond_to?(:verified_request?, true)
          protect_against_forgery? && verified_request?
        else
          strongroom_declared_intent?
        end
      end

      def strongroom_declared_intent?
        return false unless request.get_header(INTENT_HEADER) == "1"
        origin = request.get_header("HTTP_ORIGIN")
        return request.get_header("HTTP_SEC_FETCH_SITE").nil? if origin.nil?
        origin == request.base_url || self.class.strongroom_trusted_origins.include?(origin)
      end

      def strongroom_publish(account, issued)
        begin
          record = account.resolve(issued.session)
        rescue Error => error
          account.client.discard(token: issued.token)
          raise error, cause: nil
        end
        request.cookie_jar.encrypted[account.cookie_name] = {
          value: issued.token.reveal, expires: issued.session.expires_at,
          secure: true, httponly: true, same_site: :lax, path: "/"
        }
        record
      end
    end
  end
end
