# frozen_string_literal: true

ENV["RAILS_ENV"] = "test"
require "strongroom/rails"
require "action_controller/railtie"
require "rack/test"
require "logger"
require "warden"

class SyntheticPrincipal
  attr_reader :id
  attr_accessor :active, :confirmed, :mfa

  def initialize(id)
    @id, @active, @confirmed, @mfa = id, true, true, false
  end
end

class SyntheticUser < SyntheticPrincipal
  def self.table_name = "users"
end

class SyntheticAdmin < SyntheticPrincipal
  def self.table_name = "admin_users"
end

class SyntheticStaff < SyntheticPrincipal
  def self.table_name = "staff"
end

class AdapterTestApp < Rails::Application
  config.eager_load = false
  config.enable_reloading = false
  config.secret_key_base = "synthetic-test-key-" * 8
  config.logger = Logger.new(IO::NULL)
  config.cache_store = :memory_store
  config.hosts = ["www.example.com"]
  config.action_controller.allow_forgery_protection = true
  config.action_dispatch.show_exceptions = :rescuable
  config.session_store :cookie_store, key: "_strongroom_test_session", secure: true
  config.to_prepare do
    client = Strongroom::Client.new(endpoint: Fixtures::ENDPOINT, issuer: Fixtures::ISSUER, namespace: "users",
      org_id: "00000000-0000-7000-8000-000000000001", app_id: "00000000-0000-7000-8000-000000000002",
      transport: QueueTransport.new)
    Rails.application.config.x.strongroom_accounts = Strongroom::Rails::Registry.new(
      Strongroom::Rails::Account.new(client: client, table: "users", model: SyntheticUser,
        resolve: ->(_) {}, eligible: ->(_) { false })
    )
  end
  config.middleware.use Strongroom::Delegation::BearerAuth, resource: "https://www.example.com/mcp", scope: "mcp",
    path: "/mcp"
  config.middleware.use Warden::Manager do |manager|
    manager.default_scope = :user
    manager.failure_app = ->(_env) { [401, {"content-type" => "application/json"}, ['{"error":"authentication failed"}']] }
  end
end

# MOCKED: stands in for a legacy (JWT) Warden strategy that accepts every request.
class MockLegacyStrategy < Warden::Strategies::Base
  def valid? = true
  def authenticate! = success!(SyntheticUser.new(99))
  def store? = false
end
Warden::Strategies.add(:mock_legacy, MockLegacyStrategy)

class AdapterTestController < ActionController::Base
  include Strongroom::Rails::Authentication
  protect_from_forgery with: :exception

  rescue_from Strongroom::Unauthorized do
    render json: {error: "authentication failed"}, status: :unauthorized
  end
  rescue_from Strongroom::Unavailable do
    render json: {error: "authentication unavailable"}, status: :service_unavailable
  end
  rescue_from Strongroom::RateLimited do |error|
    response.set_header("Retry-After", error.retry_after.to_s) if error.retry_after
    render json: {error: "authentication busy"},
           status: error.is_a?(Strongroom::Busy) ? :service_unavailable : :too_many_requests
  end
  rescue_from Strongroom::Rails::Authentication::MUTATION_REFUSED do
    render json: {error: "csrf required"}, status: :unprocessable_entity
  end

  def csrf
    render json: {token: form_authenticity_token}
  end

  def login
    record = strongroom_login(namespace: :users, identity: params.fetch(:identity), password: params.fetch(:password))
    render json: {id: record.id}
  end

  def admin_login
    record = strongroom_login(namespace: :admin, identity: params.fetch(:identity), password: params.fetch(:password))
    render json: {id: record.id}
  end

  def me
    record = strongroom_current_account(namespace: :users)
    record ? render(json: {id: record.id}) : head(:unauthorized)
  end

  def admin_me
    record = strongroom_current_account(namespace: :admin)
    record ? render(json: {id: record.id}) : head(:unauthorized)
  end

  def logout
    strongroom_logout(namespace: :users)
    head :no_content
  end

  def rotate
    record = strongroom_rotate(namespace: :users)
    render json: {id: record.id}
  end

  def change_password
    record = strongroom_change_password(namespace: :users, current_password: params.fetch(:current_password),
      new_password: params.fetch(:new_password))
    render json: {id: record.id}
  end

  rescue_from Strongroom::InvalidRequest do
    render json: {error: "invalid request"}, status: :bad_request
  end

  def passkey_login_begin = render(json: strongroom_begin_passkey_login(namespace: :users))

  def passkey_login
    record = strongroom_finish_passkey_login(namespace: :users, ceremony: params.fetch(:ceremony),
      assertion: params.fetch(:assertion))
    render json: {id: record.id}
  end

  def passkey_factor_begin
    render json: strongroom_begin_passkey_factor(namespace: :users, challenge: params.fetch(:challenge))
  end

  def passkey_factor
    record = strongroom_finish_passkey_factor(namespace: :users, challenge: params.fetch(:challenge),
      ceremony: params.fetch(:ceremony), assertion: params.fetch(:assertion))
    render json: {id: record.id}
  end

  def mfa_begin = render(json: {uri: strongroom_begin_mfa(namespace: :users).otpauth_uri})
  def mfa_confirm = render(json: {codes: strongroom_confirm_mfa(namespace: :users, code: params.fetch(:code)).to_a})

  def mfa_remove
    strongroom_remove_mfa(namespace: :users, **step_up)
    head :no_content
  end

  def step_up_begin = render(json: strongroom_begin_passkey_step_up(namespace: :users))

  def passkey_register_begin
    render json: strongroom_begin_passkey_registration(namespace: :users, display_name: params[:display_name], **step_up)
  end

  def passkey_register
    registered = strongroom_finish_passkey_registration(namespace: :users, ceremony: params.fetch(:ceremony),
      attestation: params.fetch(:attestation), label: params.fetch(:label))
    render json: {credential_id: registered.credential_id, recovery_codes: registered.recovery_codes.to_a},
      status: :created
  end

  def passkey_remove
    strongroom_remove_passkey(namespace: :users, credential_id: params.fetch(:credential_id), **step_up)
    head :no_content
  end

  def oidc_link
    identity = strongroom_link_oidc(namespace: :users, provider: params.fetch(:provider),
      id_token: params.fetch(:id_token), nonce: session.fetch("oidc_nonce", "kept-server-side"), **step_up)
    render json: {identity_id: identity}, status: :created
  end

  def oidc_unlink
    strongroom_unlink_oidc(namespace: :users, identity_id: params.fetch(:identity_id), **step_up)
    head :no_content
  end

  private

  def step_up = {password: params[:password], code: params[:code], ceremony: params[:ceremony],
                 assertion: params[:assertion]}
end

class AdapterApiController < ActionController::API
  include Strongroom::Rails::Authentication
  strongroom_trust_origins "https://app.example.com"
  rate_limit to: 3, within: 1.minute, by: -> { request.remote_ip }, only: :limited_login,
    store: ActiveSupport::Cache::MemoryStore.new

  def login
    record = strongroom_login(namespace: :users, identity: params.fetch(:identity), password: params.fetch(:password))
    render json: {id: record.id}
  end

  alias_method :limited_login, :login

  def me
    record = strongroom_current_account(namespace: :users)
    record ? render(json: {id: record.id}) : head(:unauthorized)
  end

  def logout
    strongroom_logout(namespace: :users)
    head :no_content
  end

  def rotate
    record = strongroom_rotate(namespace: :users)
    render json: {id: record.id}
  end

  def repeated
    warden = request.env.fetch("warden").authenticate(:strongroom, scope: :user)
    records = [warden, strongroom_current_account(namespace: :users), strongroom_current_account(namespace: :users)]
    render json: {ids: records.map { |record| record&.id }, same: records.compact.map(&:object_id).uniq.size <= 1}
  end

  def login_between_lookups
    before = strongroom_current_account(namespace: :users)
    strongroom_login(namespace: :users, identity: params.fetch(:identity), password: params.fetch(:password))
    render json: {before: before&.id, after: strongroom_current_account(namespace: :users)&.id}
  end

  def logout_between_lookups
    before = strongroom_current_account(namespace: :users)
    strongroom_logout(namespace: :users)
    render json: {before: before&.id, after: strongroom_current_account(namespace: :users)&.id}
  end

  def warden_user = warden_render(:strongroom, scope: :user)
  def warden_admin = warden_render(:strongroom, scope: :admin)
  def warden_fallback = warden_render(:strongroom, :mock_legacy, scope: :user)

  private

  def warden_render(*strategies, scope:)
    record = request.env.fetch("warden").authenticate(*strategies, scope: scope)
    record ? render(json: {id: record.id}) : head(:unauthorized)
  end
end

# The /oauth/authorize controller of a delegating application.
class OauthAuthorizationsController < ActionController::Base
  include Strongroom::Delegation::Rails::Authorization
  protect_from_forgery with: :exception

  def new = strongroom_authorize
  def create = strongroom_decide

  private

  def strongroom_consent(transaction)
    request = transaction.request
    render json: {transaction: transaction.id, client_name: request.client_name, host: request.redirect_host,
                  verified: request.preregistered?, scope: request.scope, resource: request.resource}
  end

  def strongroom_authorization_error(code)
    render json: {error: code}, status: (code == "temporarily_unavailable") ? 503 : 400
  end
end

class DelegationSettingsController < ActionController::Base
  include Strongroom::Delegation::Rails::Settings
  protect_from_forgery with: :exception

  rescue_from Strongroom::Unauthorized do
    render json: {error: "authentication failed"}, status: :unauthorized
  end

  def apps
    page = strongroom_connected_apps(limit: params[:limit]&.to_i, cursor: params[:cursor])
    render json: {apps: page.grants.map { {client_id: it.client_id, name: it.client_name} }, next: page.next_cursor}
  end

  def disconnect = render(json: {revoked: strongroom_disconnect_app(client_id: params.fetch(:client_id))})

  def revoke_grant = render(json: {revoked: strongroom_revoke_grant(grant_id: params.fetch(:grant_id))})

  def tokens
    render json: {tokens: strongroom_personal_tokens.personal_tokens.map { {id: it.token_id, name: it.name} }}
  end

  def create_token
    issued = strongroom_create_personal_token(name: params.fetch(:name), scope: params.fetch(:scope, ""))
    render json: {id: issued.token_id, token: issued.token.reveal}
  end

  def renew_token = render(json: {expires_at: strongroom_renew_personal_token(token_id: params.fetch(:id)).iso8601})
  def rotate_token = render(json: {id: strongroom_rotate_personal_token(token_id: params.fetch(:id)).token_id})

  def revoke_token
    strongroom_revoke_personal_token(token_id: params.fetch(:id))
    head :no_content
  end
end

# The protected resource behind Strongroom::Delegation::BearerAuth.
class McpController < ActionController::API
  include Strongroom::Delegation::Rails::Protected
  strongroom_protect resource: "https://www.example.com/mcp", scope: "mcp"

  class << self
    attr_accessor :served
  end
  self.served = 0

  def show
    self.class.served += 1
    principal = strongroom_principal
    render json: {kind: principal.kind, user_id: principal.user_id, scope: principal.scope}
  end

  def write
    return unless strongroom_require_scope!("mcp:write")
    head :no_content
  end
end

# An action configured for another adapter (another namespace) that shares
# the resource URI, under the path BearerAuth guards with the default adapter.
class McpPartnerController < ActionController::API
  include Strongroom::Delegation::Rails::Protected
  strongroom_protect resource: "https://www.example.com/mcp", scope: "mcp",
    adapter: -> { Rails.application.config.x.strongroom_partner_delegation }

  def show = render(json: {user_id: strongroom_principal.user_id})
end

AdapterTestApp.initialize!
AdapterTestApp.routes.draw do
  strongroom_delegation controller: "oauth_authorizations"
  get "/settings/apps", to: "delegation_settings#apps"
  post "/settings/apps/disconnect", to: "delegation_settings#disconnect"
  post "/settings/apps/grants/revoke", to: "delegation_settings#revoke_grant"
  get "/settings/tokens", to: "delegation_settings#tokens"
  post "/settings/tokens", to: "delegation_settings#create_token"
  post "/settings/tokens/:id/renew", to: "delegation_settings#renew_token"
  post "/settings/tokens/:id/rotate", to: "delegation_settings#rotate_token"
  delete "/settings/tokens/:id", to: "delegation_settings#revoke_token"
  get "/mcp", to: "mcp#show"
  get "/tools", to: "mcp#show"
  get "/mcp/partner", to: "mcp_partner#show"   # the same action on a path BearerAuth does not cover
  post "/mcp/write", to: "mcp#write"
  get "/csrf", to: "adapter_test#csrf"
  post "/login", to: "adapter_test#login"
  post "/admin/login", to: "adapter_test#admin_login"
  get "/me", to: "adapter_test#me"
  get "/admin/me", to: "adapter_test#admin_me"
  delete "/logout", to: "adapter_test#logout"
  post "/rotate", to: "adapter_test#rotate"
  post "/password", to: "adapter_test#change_password"
  post "/passkey/login/begin", to: "adapter_test#passkey_login_begin"
  post "/passkey/login", to: "adapter_test#passkey_login"
  post "/passkey/factor/begin", to: "adapter_test#passkey_factor_begin"
  post "/passkey/factor", to: "adapter_test#passkey_factor"
  post "/mfa/begin", to: "adapter_test#mfa_begin"
  post "/mfa/confirm", to: "adapter_test#mfa_confirm"
  post "/mfa/remove", to: "adapter_test#mfa_remove"
  post "/step_up", to: "adapter_test#step_up_begin"
  post "/passkeys/begin", to: "adapter_test#passkey_register_begin"
  post "/passkeys", to: "adapter_test#passkey_register"
  post "/passkeys/remove", to: "adapter_test#passkey_remove"
  post "/oidc/link", to: "adapter_test#oidc_link"
  post "/oidc/unlink", to: "adapter_test#oidc_unlink"
  post "/api/login", to: "adapter_api#login"
  post "/api/limited_login", to: "adapter_api#limited_login"
  get "/api/me", to: "adapter_api#me"
  delete "/api/logout", to: "adapter_api#logout"
  post "/api/rotate", to: "adapter_api#rotate"
  get "/api/warden/user", to: "adapter_api#warden_user"
  get "/api/warden/admin", to: "adapter_api#warden_admin"
  get "/api/warden/fallback", to: "adapter_api#warden_fallback"
  get "/api/repeated", to: "adapter_api#repeated"
  post "/api/login_between_lookups", to: "adapter_api#login_between_lookups"
  delete "/api/logout_between_lookups", to: "adapter_api#logout_between_lookups"
end

module AdapterCase
  include Fixtures

  def setup
    @user, @admin = SyntheticUser.new(42), SyntheticAdmin.new(7)
    @resolved_subjects = []
    @users_transport = StatefulTransport.new(namespace: "users", metadata: fixture("session"), password: "user-password")
    @admin_metadata = fixture("session").merge(
      "org_id" => "00000000-0000-7000-8000-000000000011",
      "app_id" => "00000000-0000-7000-8000-000000000012",
      "user_id" => "00000000-0000-7000-8000-000000000014"
    )
    @admin_transport = StatefulTransport.new(namespace: "admin", metadata: @admin_metadata, password: "admin-password")
    @service_transport = service_transport
    @users_client = client(@users_transport, service: @service_transport)
    @admin_client = client(@admin_transport, namespace: "admin", org_id: @admin_metadata["org_id"],
      app_id: @admin_metadata["app_id"])
    user_account = account(@users_client, SyntheticUser, register: true) { |subject|
      @resolved_subjects << subject
      @user if subject.user_id == fixture("session")["user_id"]
    }
    admin_account = account(@admin_client, SyntheticAdmin, lazy: true) { |subject|
      @admin if subject.user_id == @admin_metadata["user_id"]
    }
    Rails.application.config.x.strongroom_accounts = Strongroom::Rails::Registry.new(user_account, admin_account,
      warden_scopes: {user: :users, admin: :admin})
    @browser = Rack::Test::Session.new(Rack::MockSession.new(AdapterTestApp, "www.example.com"))
    @browser.get("https://www.example.com/csrf")
    assert_equal 200, @browser.last_response.status
    @csrf = JSON.parse(@browser.last_response.body).fetch("token")
  end

  def account(c, model, register: false, lazy: false, &resolver)
    Strongroom::Rails::Account.new(client: c, table: model.table_name, model: lazy ? -> { model } : model, register: register,
      resolve: resolver, eligible: ->(record) { record.active && record.confirmed && !record.mfa })
  end

  def login(path = "/login", password: "user-password", csrf: @csrf, headers: {})
    @browser.post("https://www.example.com#{path}",
      JSON.generate(identity: "same@example.test", password: password),
      {"CONTENT_TYPE" => "application/json", "HTTP_X_CSRF_TOKEN" => csrf}.merge(headers))
    @browser.last_response
  end
end
