# frozen_string_literal: true

require "active_support/concern"
require "digest"
require "securerandom"
require "action_dispatch"

module Strongroom
  module Delegation
    # Rails glue for delegated grants. The adapter itself lives in
    # `config.x.strongroom_delegation` (a `Strongroom::Delegation::Adapter`).
    module Rails
      # `strongroom_delegation` in `config/routes.rb`: discovery,
      # `/oauth/register`, `/oauth/token` and `/oauth/revoke` as Rack
      # endpoints, each also answering a browser's preflight (`OPTIONS`), and,
      # given `controller:`, `GET /oauth/authorize` to its `new` and `POST
      # /oauth/authorize` to its `create`.
      module Routes
        def strongroom_delegation(controller: nil, adapter: nil)
          server = Endpoints::AuthorizationServerMetadata.new(adapter: adapter)
          resource = Endpoints::ProtectedResourceMetadata.new(adapter: adapter)
          match AUTHORIZATION_SERVER_METADATA_PATH, to: server, via: %i[get options], format: false, as: nil
          match PROTECTED_RESOURCE_METADATA_PATH, to: resource, via: %i[get options], format: false, as: nil
          match "#{PROTECTED_RESOURCE_METADATA_PATH}/*resource_path", to: resource, via: %i[get options],
            format: false, as: nil
          match REGISTER_PATH, to: Endpoints::Register.new(adapter: adapter), via: %i[post options], as: nil
          match TOKEN_PATH, to: Endpoints::Token.new(adapter: adapter), via: %i[post options], as: nil
          match REVOKE_PATH, to: Endpoints::Revoke.new(adapter: adapter), via: %i[post options], as: nil
          return unless controller
          get AUTHORIZE_PATH, to: "#{controller}#new", as: nil
          post AUTHORIZE_PATH, to: "#{controller}#create", as: nil
        end
      end

      # The `/oauth/authorize` controller. The consent view stays yours:
      #
      #   class OauthAuthorizationsController < ApplicationController
      #     include Strongroom::Delegation::Rails::Authorization
      #
      #     def new = strongroom_authorize
      #     def create = strongroom_decide
      #
      #     private
      #
      #     # Render the consent page for transaction.request; the form posts
      #     # only `transaction` (transaction.id), `decision` (approve or deny)
      #     # and the CSRF token.
      #     def strongroom_consent(transaction) = render(:consent, locals: {transaction: transaction})
      #
      #     # A valid request but nobody logged in: log in, then come back.
      #     def strongroom_login_required = redirect_to(login_path(return_to: request.fullpath))
      #   end
      #
      # The validated request is kept server-side (the adapter's store, never
      # the cookie session); the Rails session holds only an opaque browser
      # nonce. The transaction is bound to that nonce and to the logged-in
      # member's Strongroom user ID; `strongroom_login` and `strongroom_logout`
      # drop the nonce, so a consent page left open across a member switch can
      # never issue a code for the new member. Token rotation keeps it.
      module Authorization
        extend ActiveSupport::Concern

        BROWSER_KEY = Strongroom::Rails::Authentication::DELEGATION_BINDING_KEY
        BROWSER = /\A[A-Za-z0-9_-]{43}\z/
        MAX_FORM_BYTES = 16_384

        included do
          prepend_before_action :strongroom_delegation_no_store!
        end

        # `GET /oauth/authorize`: the consent page (`strongroom_consent`), a
        # local error page (`strongroom_authorization_error`), a redirect back
        # to a URI Strongroom validated, or, for a valid request without a
        # logged-in member, `strongroom_login_required`.
        def strongroom_authorize
          case (decision = strongroom_delegation.authorize(request.query_string))
          when Delegation::Authorization::Consent
            member = strongroom_delegation_member or return strongroom_login_required
            binding = strongroom_delegation_binding(member, create: true)
            strongroom_consent(strongroom_delegation.start(decision.request, binding, member: member))
          when Delegation::Authorization::Redirect then strongroom_delegation_redirect(decision.location)
          else strongroom_authorization_error(decision.error)
          end
        rescue StoreError
          strongroom_authorization_error("temporarily_unavailable")
        end

        # `POST /oauth/authorize`: the member's decision on the transaction the
        # form names, applied to that transaction's own fields, for the
        # member's `device` when the form names one. The
        # transaction is bound to this browser and to the member who saw the
        # consent page: after a login switch, or once login or logout dropped
        # the browser nonce, it cannot be consumed.
        def strongroom_decide
          return strongroom_authorization_error("no_browser_session") unless strongroom_delegation_nonce
          id, decision, device = strongroom_delegation_form
          unless request.post? && %w[approve deny].include?(decision) && device != :invalid &&
              strongroom_delegation_csrf_verified?
            return strongroom_authorization_error("transaction_invalid")
          end
          member = strongroom_delegation_member or return strongroom_authorization_error("login_required")
          binding = strongroom_delegation_binding(member, create: false)
          transaction = begin
            strongroom_delegation.consume(id, binding)
          rescue StoreError
            return strongroom_authorization_error("temporarily_unavailable")
          end
          unless transaction && transaction.member == member
            return strongroom_authorization_error("transaction_invalid")
          end
          return strongroom_delegation_redirect(strongroom_delegation.deny(transaction).location) if decision == "deny"
          session_token = strongroom_delegation_session_token
          return strongroom_authorization_error("login_required") unless session_token
          outcome = strongroom_delegation.approve(transaction, session_token, client_device_id: device)
          return strongroom_delegation_redirect(outcome.location) if outcome.is_a?(Delegation::Authorization::Redirect)
          strongroom_authorization_error(outcome.error)
        end

        private

        # Renders the consent page for `transaction`. Show
        # `transaction.request.client_name` as an unverified label (escaped)
        # beside `redirect_host` unless `preregistered?`.
        def strongroom_consent(_transaction)
          raise NotImplementedError, "define strongroom_consent(transaction) to render your consent page"
        end

        # An error page: never a redirect to the client. Override to render
        # your own; `code` is one of `Authorization::LOCAL_ERRORS`.
        def strongroom_authorization_error(code)
          status = (code == "temporarily_unavailable") ? :service_unavailable : :bad_request
          render plain: "Authorization failed (#{code}).", status: status
        end

        def strongroom_delegation = Adapter.current

        # A valid request but no logged-in member: override to send them to
        # your login page and back to this URL (`request.fullpath`).
        def strongroom_login_required = strongroom_authorization_error("login_required")

        def strongroom_delegation_resolver = Strongroom::Rails::Resolver.new(request)

        # The logged-in member's Strongroom user ID (from the account the
        # adapter's namespace is registered as); nil when nobody is.
        def strongroom_delegation_member
          strongroom_delegation_resolver.session(strongroom_delegation.namespace)&.user_id
        end

        # The member's own Strongroom session token, the one their user ID
        # was read from.
        def strongroom_delegation_session_token
          strongroom_delegation_resolver.credential(strongroom_delegation.namespace)
        end

        # The opaque browser nonce in the Rails session (nothing else of the
        # transaction is kept there).
        def strongroom_delegation_nonce(create: false)
          value = session[BROWSER_KEY]
          return value if value.is_a?(String) && value.match?(BROWSER)
          session[BROWSER_KEY] = SecureRandom.urlsafe_base64(32) if create
        end

        # The store binding: a digest of the browser nonce and the member.
        def strongroom_delegation_binding(member, create:)
          nonce = strongroom_delegation_nonce(create: create) or return
          Digest::SHA256.hexdigest("strongroom:delegation-browser:v2:#{nonce}\0#{member}")
        end

        # `transaction` and `decision`, each exactly once, from a form body,
        # then `device`: nil when absent or empty, `:invalid` unless one canonical UUID.
        def strongroom_delegation_form
          return [] unless request.media_type == "application/x-www-form-urlencoded"
          body = request.raw_post.to_s
          return [] if body.bytesize > MAX_FORM_BYTES
          pairs = Form.pairs(body)
          device = Form.single(pairs, "device").presence
          device = :invalid unless device.nil? || (device.match?(Client::UUID) && device != Client::NIL_UUID)
          %w[transaction decision].map { (value = Form.single(pairs, it)).is_a?(String) ? value : nil } << device
        end

        # The application's CSRF proof, which must be on: a consent cannot be
        # approved with forgery protection turned off.
        def strongroom_delegation_csrf_verified?
          respond_to?(:verified_request?, true) && protect_against_forgery? && verified_request?
        end

        # A 302 without Rails' redirect logging (the `Location` carries a code).
        def strongroom_delegation_redirect(location)
          response.headers["Location"] = location
          head :found
        end

        def strongroom_delegation_no_store!
          response.set_header("Cache-Control", "no-store")
          response.set_header("Referrer-Policy", "no-referrer")
        end
      end

      # Connected apps and personal access tokens for the member's settings
      # pages. The member is always the request's own Strongroom session (never
      # a user ID from params); mutations need the same verified intent as
      # `Strongroom::Rails::Authentication` (Rails CSRF on
      # `ActionController::Base`, the intent header and Origin policy on
      # `ActionController::API`) and a POST, PATCH or DELETE.
      module Settings
        extend ActiveSupport::Concern
        include Strongroom::Rails::Authentication

        MUTATIONS = %w[POST PATCH DELETE].freeze
        RETRIES = 2

        # One page of the member's connected apps (live grants), oldest first.
        def strongroom_connected_apps(limit: nil, cursor: nil)
          strongroom_delegation.client.grants(user_id: strongroom_delegation_member.user_id, limit: limit, cursor: cursor)
        end

        # Disconnects `client_id` for the member: every grant of theirs for it
        # ends. One operation ID per call (per member click); a lost or busy
        # answer is retried with the same ID, which never revokes a
        # connection made in between. How many grants ended.
        def strongroom_disconnect_app(client_id:, operation_id: Delegation.operation_id)
          strongroom_delegation_mutation!
          user_id = strongroom_delegation_member.user_id
          attempts = 0
          begin
            strongroom_delegation.client.disconnect(user_id: user_id, client_id: client_id, operation_id: operation_id)
          rescue Unavailable, Busy
            raise if (attempts += 1) > RETRIES
            retry
          end
        end

        # Ends one grant of the member's ("sign out this device"), by the
        # `grant_id` `strongroom_connected_apps` listed, leaving the client's
        # other grants. Whether a live grant ended; a retry is harmless.
        def strongroom_revoke_grant(grant_id:)
          strongroom_delegation_mutation!
          strongroom_delegation.client.revoke_grant(user_id: strongroom_delegation_member.user_id, grant_id: grant_id)
        end

        def strongroom_personal_tokens(limit: nil, cursor: nil)
          strongroom_delegation.client.personal_tokens(user_id: strongroom_delegation_member.user_id, limit: limit,
            cursor: cursor)
        end

        # A new personal token for `resource` (default: the first configured)
        # and `scope`, within the resource's allowed scopes; an empty scope gets
        # its default. Show `token.reveal` once.
        def strongroom_create_personal_token(name:, scope: "", resource: nil)
          strongroom_delegation_mutation!
          config = strongroom_delegation.config
          resource ||= config.default_resource
          allowed = config.allowed_scopes(resource) or raise InvalidTarget.new("invalid_target", reason: "unlisted_resource")
          scope = config.default_scopes(resource) if scope.is_a?(String) && scope.empty?
          unless scope.is_a?(String) && Scope.valid?(scope) && !scope.empty? && (Scope.tokens(scope) - allowed).empty?
            raise InvalidScope, "invalid_scope"
          end
          strongroom_delegation.client.create_personal_token(session_token: strongroom_delegation_token, name: name,
            resource: resource, scope: scope)
        end

        def strongroom_renew_personal_token(token_id:)
          strongroom_delegation_mutation!
          strongroom_delegation.client.renew_personal_token(session_token: strongroom_delegation_token, token_id: token_id)
        end

        def strongroom_rotate_personal_token(token_id:)
          strongroom_delegation_mutation!
          strongroom_delegation.client.rotate_personal_token(session_token: strongroom_delegation_token, token_id: token_id)
        end

        def strongroom_revoke_personal_token(token_id:)
          strongroom_delegation_mutation!
          strongroom_delegation.client.revoke_personal_token(session_token: strongroom_delegation_token, token_id: token_id)
        end

        private

        def strongroom_delegation = Adapter.current

        def strongroom_delegation_member
          strongroom_resolver.session(strongroom_delegation.namespace) or raise Unauthorized, "authentication failed"
        end

        def strongroom_delegation_token
          strongroom_resolver.credential(strongroom_delegation.namespace) or raise Unauthorized, "authentication failed"
        end

        def strongroom_delegation_mutation!
          unless MUTATIONS.include?(request.request_method) && strongroom_mutation_intended?
            raise Strongroom::Rails::Authentication::MUTATION_REFUSED, "verified mutation intent required"
          end
        end
      end

      # The protected resource's boundary, bound to the routed action: the
      # matched action itself requires a live bearer token for `resource`
      # (from your configuration), whatever spelling of the path reached it.
      # A `Principal` that `BearerAuth` already established for the same
      # resource is reused; otherwise the guard introspects. Answers 401 with
      # the challenge, 403 `insufficient_scope`, or 503 (fail closed).
      #
      #   class McpController < ActionController::API
      #     include Strongroom::Delegation::Rails::Protected
      #     strongroom_protect resource: "https://app.example/mcp", scope: "mcp"
      #
      #     def call_tool
      #       return unless strongroom_require_scope!("mcp:write")
      #       member = strongroom_principal.user_id
      #     end
      #   end
      module Protected
        extend ActiveSupport::Concern

        class_methods do
          # Installs the guard as a `before_action` (`only:`, `except:` pass
          # through).
          def strongroom_protect(resource:, scope: nil, adapter: nil, **options)
            resource, scope = Bearer.configured(resource, scope)
            before_action(**options) { strongroom_bearer_required!(resource: resource, scope: scope, adapter: adapter) }
          end
        end

        def strongroom_principal = request.get_header(BearerAuth::ENV_KEY)

        # Requires a live bearer token for `resource` (and `scope`) from this
        # action's own adapter; renders the refusal and returns false
        # otherwise. A principal already in the env is reused only when it was
        # established by this very adapter instance, for this resource, from
        # this request's token; anything else is introspected again.
        def strongroom_bearer_required!(resource:, scope: nil, adapter: nil)
          adapter = Adapter.resolve(adapter)
          authorization = request.has_header?("HTTP_AUTHORIZATION") ? [request.get_header("HTTP_AUTHORIZATION")] : []
          token = Bearer.token(authorization)
          principal, established = strongroom_principal, request.get_header(BearerAuth::VERDICT_KEY)
          verdict = if principal.is_a?(Principal) && established.is_a?(BearerAuth::Verdict) &&
              established.for?(adapter, resource, token)
            (scope && !principal.allows?(scope)) ? Bearer.insufficient_scope(resource, scope) : principal
          else
            adapter.protect(authorization, resource: resource, scope: scope)
          end
          if verdict.is_a?(Principal)
            BearerAuth.record(request.env, verdict, adapter, resource, token)
            return true
          end
          request.delete_header(BearerAuth::ENV_KEY)
          request.delete_header(BearerAuth::VERDICT_KEY)
          strongroom_render_answer(verdict)
          false
        end

        # True when the principal carries every token of `scope`; otherwise
        # answers 403 `insufficient_scope` and returns false.
        def strongroom_require_scope!(scope)
          principal = strongroom_principal or raise Unauthorized, "authentication failed"
          return true if principal.allows?(scope)
          strongroom_render_answer(Bearer.insufficient_scope(request.get_header(BearerAuth::RESOURCE_KEY), scope))
          false
        end

        private

        def strongroom_render_answer(answer)
          BearerAuth.keep_challenge(request.env, answer)
          answer.headers.each { |name, value| response.set_header(name, value) unless name == "content-type" }
          render body: answer.body, status: answer.status, content_type: "application/json"
        end
      end
    end
  end
end

ActionDispatch::Routing::Mapper.include(Strongroom::Delegation::Rails::Routes)
