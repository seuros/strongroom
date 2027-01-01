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

      # `device:` on the sign-in helpers declares where the member signs in
      # (`{id:, label:, kind:}`, see `Strongroom::Client#login`); the session
      # then carries its `device_id`.
      def strongroom_login(namespace:, identity:, password:, identity_kind: "email", device: nil)
        strongroom_sign_in(namespace) do |client|
          client.login(identity: identity, password: password, identity_kind: identity_kind, device: device)
        end
      end

      def strongroom_submit_mfa(namespace:, challenge:, code:, device: nil)
        strongroom_sign_in(namespace) { |client| client.submit_mfa(challenge: challenge, code: code, device: device) }
      end

      def strongroom_begin_oidc_login(namespace:, provider:)
        strongroom_verify_mutation!(:post)
        result = strongroom_registry.fetch(namespace).client.begin_oidc_login(provider: provider)
        session["strongroom.oidc.#{namespace}.#{provider}"] = result.fetch("transaction")
        result.fetch("authorization_url")
      end

      # Only the verified POST above can establish the browser binding. SR
      # checks it against the provider's state before returning a session.
      def strongroom_complete_oidc_login(namespace:, provider:, device: nil)
        raise MUTATION_REFUSED, "expected GET callback" unless request.get?
        transaction = session.delete("strongroom.oidc.#{namespace}.#{provider}")
        raise MUTATION_REFUSED, "missing login transaction" unless transaction
        query = request.query_parameters
        strongroom_finish_sign_in(namespace) do |client|
          client.complete_oidc_login(provider: provider, transaction: transaction,
            state: query["state"], code: query["code"], error: query["error"], device: device)
        end
      end

      def strongroom_federated_login(namespace:, provider:, id_token:, nonce:, device: nil)
        strongroom_sign_in(namespace) do |client|
          client.federated_login(provider: provider, id_token: id_token, nonce: nonce, device: device)
        end
      end

      # Passkey ceremonies return `{"ceremony" =>, "options" =>}`: render both
      # to the browser, which runs `options` through WebAuthn and posts the
      # credential JSON back with the ceremony handle.

      def strongroom_begin_passkey_login(namespace:)
        strongroom_verify_mutation!(:post)
        strongroom_registry.fetch(namespace).client.begin_passkey_login
      end

      # Publishes the session a passkey login opened, as `strongroom_login`.
      def strongroom_finish_passkey_login(namespace:, ceremony:, assertion:, device: nil)
        strongroom_sign_in(namespace) do |client|
          client.finish_passkey_login(ceremony: ceremony, assertion: strongroom_ceremony_json(assertion),
            device: device)
        end
      end

      # A passkey answering the `MfaRequired` of `strongroom_login` or
      # `strongroom_federated_login`.
      def strongroom_begin_passkey_factor(namespace:, challenge:)
        strongroom_verify_mutation!(:post)
        strongroom_registry.fetch(namespace).client.begin_passkey_factor(challenge: challenge)
      end

      def strongroom_finish_passkey_factor(namespace:, challenge:, ceremony:, assertion:, device: nil)
        strongroom_sign_in(namespace) do |client|
          client.finish_passkey_factor(challenge: challenge, ceremony: ceremony,
            assertion: strongroom_ceremony_json(assertion), device: device)
        end
      end

      # Member self-service: each acts on the request's session. Guarded
      # changes take a step-up proof: `password:` when the member has one,
      # plus `code:` or a passkey `ceremony:` and `assertion:` (from
      # `strongroom_begin_passkey_step_up`) when a second factor is active.

      def strongroom_begin_mfa(namespace:)
        strongroom_member(namespace) { |client, token| client.begin_mfa(token: token) }
      end

      def strongroom_confirm_mfa(namespace:, code:)
        strongroom_member(namespace) { |client, token| client.confirm_mfa(token: token, code: code) }
      end

      def strongroom_remove_mfa(namespace:, password: nil, code: nil, ceremony: nil, assertion: nil)
        proof = strongroom_step_up(password, code, ceremony, assertion)
        strongroom_member(namespace) { |client, token| client.remove_mfa(token: token, **proof) }
      end

      def strongroom_begin_passkey_step_up(namespace:)
        strongroom_member(namespace) { |client, token| client.begin_passkey_step_up(token: token) }
      end

      def strongroom_link_oidc(namespace:, provider:, id_token:, nonce:, password: nil, code: nil, ceremony: nil,
        assertion: nil)
        proof = strongroom_step_up(password, code, ceremony, assertion)
        strongroom_member(namespace) do |client, token|
          client.link_oidc(token: token, provider: provider, id_token: id_token, nonce: nonce, **proof)
        end
      end

      def strongroom_unlink_oidc(namespace:, identity_id:, password: nil, code: nil, ceremony: nil, assertion: nil)
        proof = strongroom_step_up(password, code, ceremony, assertion)
        strongroom_member(namespace) { |client, token| client.unlink_oidc(token: token, identity_id: identity_id, **proof) }
      end

      def strongroom_begin_passkey_registration(namespace:, display_name: nil, password: nil, code: nil, ceremony: nil,
        assertion: nil, second_factor_only: false)
        proof = strongroom_step_up(password, code, ceremony, assertion)
        strongroom_member(namespace) do |client, token|
          client.begin_passkey_registration(token: token, display_name: display_name,
            second_factor_only: second_factor_only, **proof)
        end
      end

      def strongroom_finish_passkey_registration(namespace:, ceremony:, attestation:, label:)
        attestation = strongroom_ceremony_json(attestation)
        strongroom_member(namespace) do |client, token|
          client.finish_passkey_registration(token: token, ceremony: ceremony, attestation: attestation, label: label)
        end
      end

      def strongroom_remove_passkey(namespace:, credential_id:, password: nil, code: nil, ceremony: nil, assertion: nil)
        proof = strongroom_step_up(password, code, ceremony, assertion)
        strongroom_member(namespace) do |client, token|
          client.remove_passkey(token: token, credential_id: credential_id, **proof)
        end
      end

      def strongroom_current_account(namespace:)
        strongroom_resolver.account(namespace)
      end

      def strongroom_rotate(namespace:)
        strongroom_member(namespace) { |client, token, account| strongroom_publish(account, client.rotate(token: token)) }
      end

      # Changes the password of the request's session and replaces the cookie
      # with the session rotated onto the new password. Every other session of
      # the user in the org ends; a wrong current password raises
      # `Unauthorized`, an unverified identity `IdentityUnverified`, and
      # neither changes anything.
      def strongroom_change_password(namespace:, current_password:, new_password:)
        strongroom_member(namespace) do |_client, token, account|
          strongroom_publish(account, account.change_password(token: token, current_password: current_password,
            new_password: new_password))
        end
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

      # Verifies a login's intent, drops the delegation binding (a new member
      # may be signing in) and publishes the session the account's client,
      # yielded, issues. An `MfaRequired` is returned unpublished.
      def strongroom_sign_in(namespace, &block)
        strongroom_verify_mutation!(:post)
        strongroom_finish_sign_in(namespace, &block)
      end

      def strongroom_finish_sign_in(namespace)
        strongroom_forget_delegation_binding
        account = strongroom_registry.fetch(namespace)
        issued = yield account.client
        return issued if issued.is_a?(Client::MfaRequired)
        strongroom_publish(account, issued)
      ensure
        strongroom_resolver.forget(namespace)
      end

      # Verifies mutation intent and yields the account's client with the
      # request's session credential (Authorization or cookie), then the
      # account itself.
      def strongroom_member(namespace)
        strongroom_verify_mutation!(:post)
        account = strongroom_registry.fetch(namespace)
        token = strongroom_resolver.credential(namespace) or raise Unauthorized, "authentication failed"
        yield account.client, token, account
      ensure
        strongroom_resolver.forget(namespace)
      end

      def strongroom_step_up(password, code, ceremony, assertion)
        {password: password, code: code, ceremony: ceremony, assertion: strongroom_ceremony_json(assertion)}
      end

      # The browser's credential JSON as a plain Hash. It is opaque data the
      # kernel verifies, never assigned to a model, so `params` need no permit.
      def strongroom_ceremony_json(value)
        value.respond_to?(:to_unsafe_h) ? value.to_unsafe_h.to_hash : value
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
