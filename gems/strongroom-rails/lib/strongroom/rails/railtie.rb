# frozen_string_literal: true

module Strongroom
  module Rails
    class Railtie < ::Rails::Railtie
      config.strongroom = ActiveSupport::OrderedOptions.new
      config.strongroom.verify_on_boot = true

      config.action_dispatch.rescue_responses.merge!(
        "Strongroom::InvalidRequest" => :bad_request,
        "Strongroom::InvalidPassword" => :unprocessable_entity,
        "Strongroom::Unauthorized" => :unauthorized,
        "Strongroom::NotFound" => :not_found,
        "Strongroom::Conflict" => :conflict,
        "Strongroom::IdentityTaken" => :conflict,
        "Strongroom::BindingConflict" => :conflict,
        "Strongroom::AlreadyVerified" => :conflict,
        "Strongroom::IdentityDisabled" => :conflict,
        "Strongroom::CursorAhead" => :conflict,
        "Strongroom::IdentityUnverified" => :conflict,
        "Strongroom::CredentialChanged" => :conflict,
        "Strongroom::MfaEnrolled" => :conflict,
        "Strongroom::InvalidGrant" => :bad_request,
        "Strongroom::InvalidTarget" => :bad_request,
        "Strongroom::InvalidScope" => :bad_request,
        "Strongroom::InvalidClient" => :unauthorized,
        "Strongroom::InvalidSession" => :unauthorized,
        "Strongroom::RegistrationClosed" => :forbidden,
        "Strongroom::OperationConflict" => :conflict,
        "Strongroom::PersonalTokenLimit" => :conflict,
        "Strongroom::ClientQuotaExceeded" => :too_many_requests,
        "Strongroom::RefreshTooSoon" => :too_many_requests,
        "Strongroom::RateLimited" => :too_many_requests,
        "Strongroom::Busy" => :service_unavailable,
        "Strongroom::ProtocolError" => :service_unavailable,
        "Strongroom::Unavailable" => :service_unavailable
      )

      initializer "strongroom.filter_credentials" do |app|
        app.config.filter_parameters |= %i[password password_confirmation identity authorization cookie strongroom_token
          service_key verification_token recovery_token session_token access_token refresh_token code_verifier
          client_secret id_token challenge]
        # An authorization code arrives as `code`: filter exactly that name,
        # not every parameter containing it (postcode, country_code).
        app.config.filter_parameters |= [/\Acode\z/]
      end

      config.after_initialize do |app|
        require_relative "warden_strategy" if defined?(::Warden::Strategies)
        if app.config.strongroom.verify_on_boot
          Railtie.verify!(app)
          app.reloader.to_prepare { Railtie.verify!(app) }
        end
      end

      def self.verify!(app)
        Registry.current(app)
        unless app.config.middleware.include?(ActionDispatch::Cookies)
          raise ConfigurationError, "ActionDispatch::Cookies middleware is required for Strongroom session cookies"
        end
        nil
      end
    end
  end
end
