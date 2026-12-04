# frozen_string_literal: true

module Strongroom
  module Delegation
    # The authorization endpoint, up to the consent page: `parse` reads the
    # query (refusing repeated parameters), Strongroom's
    # `/authorizations/check` judges it, and `decide` turns both into one of
    # three outcomes: show consent, show a **local** error page (never a
    # redirect), or redirect back with an OAuth error, carrying `iss` and the
    # client's `state`.
    module Authorization
      # Error pages the application shows itself; the request cannot be trusted
      # to redirect anywhere.
      LOCAL_ERRORS = %w[missing_client missing_redirect_uri unknown_client redirect_mismatch temporarily_unavailable
        no_browser_session transaction_invalid login_required invalid_request].freeze

      # A parsed authorization request. The shapes Strongroom checks stay raw.
      # `problem` is a refusal found here, sent back only once Strongroom has
      # vouched for the client and its redirect URI.
      Params = Data.define(:client_id, :redirect_uri, :response_type, :code_challenge, :code_challenge_method,
        :resources, :scope, :state, :problem) do
        # The resources to ask about: those given, or the configured default.
        def resources_or_default(config) = resources.empty? ? [config.default_resource] : resources

        def inspect = "#<Strongroom::Delegation::Authorization::Params client_id=#{client_id} problem=#{problem.inspect}>"
      end

      # A request Strongroom approved: the whole validated request, to keep in
      # a server-side transaction until the member decides. Show `client_name`
      # as an unverified label (escaped) beside the redirect host unless
      # `client_origin` is "preregistered".
      ValidatedRequest = Data.define(:client_id, :redirect_uri, :resource, :code_challenge, :scope, :state,
        :client_name, :client_origin) do
        def preregistered? = client_origin == "preregistered"
        def redirect_host = RedirectURI.parts(redirect_uri)&.fetch(:host)

        def inspect
          "#<Strongroom::Delegation::Authorization::ValidatedRequest client_id=#{client_id} " \
            "redirect_uri=#{redirect_uri} resource=#{resource} scope=#{scope} client_origin=#{client_origin}>"
        end
      end

      # Show the consent page; keep `request` in a transaction.
      Consent = Data.define(:request)
      # Show an error page with `error` (one of LOCAL_ERRORS); never redirect.
      LocalError = Data.define(:error)
      # Send the browser back with an OAuth error. `inspect` hides `location`.
      Redirect = Data.define(:location) do
        def inspect = "#<Strongroom::Delegation::Authorization::Redirect [FILTERED]>"
        alias_method :to_s, :inspect
      end

      module_function

      # The query of `GET /oauth/authorize`, raw, as the browser sent it.
      def parse(query)
        pairs = Form.pairs(query)
        client_id = Form.single(pairs, "client_id")
        return LocalError.new(error: "missing_client") unless client_id.is_a?(String)
        redirect_uri = Form.single(pairs, "redirect_uri")
        return LocalError.new(error: "missing_redirect_uri") unless redirect_uri.is_a?(String)
        problem = nil
        refuse = ->(code) { problem ||= code }
        field = lambda do |name|
          value = Form.single(pairs, name)
          refuse.("invalid_request") if value == :repeated
          value.is_a?(String) ? value : ""
        end
        response_type, code_challenge = field.("response_type"), field.("code_challenge")
        code_challenge_method, scope = field.("code_challenge_method"), field.("scope")
        state = Form.single(pairs, "state")
        refuse.("invalid_request") if state == :repeated
        state = nil unless state.is_a?(String)
        resources = pairs.filter_map { |key, value| value if key == "resource" }
        if [response_type, code_challenge, code_challenge_method].any?(&:empty?)
          refuse.("invalid_request")
        elsif response_type != "code"
          refuse.("unsupported_response_type")
        elsif code_challenge_method != PKCE::S256 || !PKCE.challenge?(code_challenge)
          refuse.("invalid_request")
        elsif resources.size > 1
          refuse.("invalid_target")
        elsif !Scope.valid?(scope)
          refuse.("invalid_scope")
        end
        Params.new(client_id: client_id, redirect_uri: redirect_uri, response_type: response_type,
          code_challenge: code_challenge, code_challenge_method: code_challenge_method, resources: resources.freeze,
          scope: scope, state: state, problem: problem)
      end

      # Asks Strongroom whether the request may proceed: an `Approval`, a
      # `CheckRefusal`, or the `Strongroom::Error` it raised.
      def check(client, config, params)
        client.check_authorization(client_id: params.client_id, response_type: params.response_type,
          redirect_uri: params.redirect_uri, resource: params.resources_or_default(config),
          code_challenge: params.code_challenge, code_challenge_method: params.code_challenge_method,
          scope: params.scope)
      rescue Strongroom::Error => error
        error
      end

      # The outcome of a parsed request and Strongroom's verdict on it. A
      # redirect only ever goes to a URI Strongroom returned after matching it
      # against the client's registration: the approval's, or a refusal's
      # `redirect_uri`. A refusal without one is a local error page, whatever
      # its reason, and so is anything found wrong before Strongroom vouched
      # for the client and its redirect URI.
      def decide(config, params, verdict)
        back = ->(uri, error) { Redirect.new(location: redirect_back(uri, [["error", error]], params.state, config.issuer)) }
        case verdict
        when Approval then nil
        when CheckRefusal
          unless verdict.redirect_uri
            return LocalError.new(error: {"unknown_client" => "unknown_client", "redirect_mismatch" => "redirect_mismatch"}
              .fetch(verdict.reason, "invalid_request"))
          end
          return back.(verdict.redirect_uri, params.problem || oauth_error(verdict))
        else return LocalError.new(error: "temporarily_unavailable")
        end
        return back.(verdict.redirect_uri, params.problem) if params.problem
        resources = params.resources_or_default(config)
        return back.(verdict.redirect_uri, "invalid_target") unless resources.size == 1
        resource = resources.first
        allowed = config.allowed_scopes(resource) or return back.(verdict.redirect_uri, "invalid_target")
        # The allowlist is a ceiling: an omitted or empty scope gets the
        # resource's default, and without one the request is refused.
        scope = params.scope.empty? ? config.default_scopes(resource) : params.scope
        return back.(verdict.redirect_uri, "invalid_scope") if scope.nil? || !(Scope.tokens(scope) - allowed).empty?
        Consent.new(request: ValidatedRequest.new(client_id: params.client_id, redirect_uri: verdict.redirect_uri,
          resource: resource, code_challenge: params.code_challenge, scope: scope, state: params.state,
          client_name: verdict.client_name, client_origin: verdict.client_origin))
      end

      # The whole endpoint up to the consent page.
      def authorize(client, config, query)
        params = parse(query)
        return params if params.is_a?(LocalError)
        decide(config, params, check(client, config, params))
      end

      # The OAuth error a refusal is sent back as.
      def oauth_error(refusal)
        return "invalid_target" if refusal.error == "invalid_target"
        case refusal.reason
        when "unsupported_response_type" then "unsupported_response_type"
        when "invalid_scope" then "invalid_scope"
        else "invalid_request"
        end
      end

      # `redirect_uri` with `params`, then `state` when the client sent one,
      # then `iss` (RFC 9207), after whatever query it already has.
      def redirect_back(redirect_uri, params, state, issuer)
        pairs = params.dup
        pairs << ["state", state] if state
        pairs << ["iss", issuer]
        "#{redirect_uri}#{redirect_uri.include?("?") ? "&" : "?"}#{Form.encode(pairs)}"
      end
    end
  end
end
