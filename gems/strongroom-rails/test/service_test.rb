# frozen_string_literal: true

require_relative "test_helper"
require "pp"

class ServiceClientTest < Minitest::Test
  include Fixtures

  USER = "00000000-0000-7000-8000-000000000004"
  IDENTITY = "00000000-0000-7000-8000-000000000005"
  LINK = "srv1_#{Base64.urlsafe_encode64("\x02" * 32, padding: false)}"
  CURSOR = "AQAAAAAAAAAB_____________________w"

  def receipt(state = "Unverified") = {"user_id" => USER, "identity_id" => IDENTITY, "identity_state" => state}

  def registering(*responses)
    service = service_transport(*responses)
    [client(QueueTransport.new, service: service), service]
  end

  def test_registration_posts_to_the_service_listener_with_the_key_and_no_browser_headers
    c, service = registering(response(status: 201, data: receipt), response(status: 200, data: receipt("Verified")))
    created = c.register(external_id: "app-7", identity: "new@example.test", password: "correct horse battery")
    assert_equal Strongroom::Registration.new(user_id: USER, identity_id: IDENTITY, identity_state: "Unverified",
      created: true), created
    replay = c.register(external_id: "app-7", identity: "new@example.test", password: "correct horse battery")
    refute replay.created
    assert_equal "Verified", replay.identity_state
    request = service.requests.first
    assert_equal [:post, "/accounts/users/service/registrations"], [request[:method], request[:path]]
    assert_equal SERVICE_KEY, request[:headers]["X-Strongroom-Service-Key"]
    assert_equal "application/json", request[:headers]["Content-Type"]
    %w[Authorization Origin X-Strongroom-Request Cookie].each { refute request[:headers].key?(it), it }
    assert_equal({"external_id" => "app-7", "identity_kind" => "email", "identity" => "new@example.test",
                  "password" => "correct horse battery"}, JSON.parse(request[:body]))
  end

  def test_kernel_refusals_become_typed_errors
    cases = {
      response(status: 409, data: {"error" => "identity_taken"}) => Strongroom::IdentityTaken,
      response(status: 409, data: {"error" => "binding_conflict"}) => Strongroom::BindingConflict,
      response(status: 409, data: {"error" => "something_else"}) => Strongroom::ProtocolError,
      response(status: 400, data: {"error" => "invalid registration request"}) => Strongroom::InvalidRequest,
      response(status: 401, data: {"error" => "invalid service key"}) => Strongroom::ProtocolError,
      response(status: 403, data: {"error" => "request not allowed"}) => Strongroom::ProtocolError,
      response(status: 404) => Strongroom::NotFound,
      response(status: 429, headers: {"retry-after" => "4"}) => Strongroom::RateLimited,
      response(status: 503, headers: {"retry-after" => "1"}) => Strongroom::Busy,
      response(status: 500) => Strongroom::Unavailable,
      response(status: 201, data: receipt.merge("identity_state" => "Bogus")) => Strongroom::ProtocolError,
      response(status: 201, data: receipt.merge("extra" => "x")) => Strongroom::ProtocolError,
      response(status: 201, data: receipt, headers: {"cache-control" => "public"}) => Strongroom::ProtocolError
    }
    cases.each do |reply, type|
      c, = registering(reply)
      error = assert_raises(type) { c.register(external_id: "x", identity: "x@example.test", password: "y" * 12) }
      assert_equal 4, error.retry_after if reply.status == 429
      refute_includes error.message, "y" * 12
    end
    %w[too_short too_long invalid].each do |reason|
      c, = registering(response(status: 422, data: {"error" => "invalid_password", "reason" => reason}))
      error = assert_raises(Strongroom::InvalidPassword) { c.register(external_id: "x", identity: "x@example.test", password: "p") }
      assert_equal reason, error.reason
      assert_kind_of Strongroom::InvalidRequest, error
    end
    c, = registering(response(status: 422, data: {"error" => "invalid_password", "reason" => "made_up"}))
    assert_raises(Strongroom::ProtocolError) { c.register(external_id: "x", identity: "x@example.test", password: "p") }
  end

  def test_verification_tokens_are_redacted_and_never_session_credentials
    c, service = registering(response(status: 201, data: {"token" => LINK, "expires_at" => "2099-01-01T00:00:00.123456Z"}))
    link = c.issue_verification(user_id: USER)
    assert_equal LINK, link.token.reveal
    assert_kind_of Strongroom::VerificationToken, link.token
    refute link.respond_to?(:path), "the application links to its own page, never the kernel"
    assert_equal Time.iso8601("2099-01-01T00:00:00.123456Z"), link.expires_at
    [link.inspect, link.to_s, link.token.inspect, YAML.dump(link.token), JSON.generate(link.token)].each do |text|
      refute_includes text, LINK
    end
    refute_includes YAML.dump(link), LINK
    assert_raises(TypeError) { Marshal.dump(link) }
    assert_raises(TypeError) { link.as_json }
    request = service.requests.first
    assert_equal [:post, "/accounts/users/service/verifications"], [request[:method], request[:path]]
    assert_equal({"user_id" => USER}, JSON.parse(request[:body]))
    refute link.token.is_a?(Strongroom::Token), "a link is never a session bearer"
    assert_raises(Strongroom::Unauthorized) { client(QueueTransport.new).session(token: LINK) }

    { response(status: 404) => Strongroom::NotFound,
      response(status: 409, data: {"error" => "already_verified"}) => Strongroom::AlreadyVerified,
      response(status: 429) => Strongroom::RateLimited,
      response(status: 201, data: {"token" => "sr1_#{"A" * 43}", "expires_at" => "2099-01-01T00:00:00Z"}) =>
        Strongroom::ProtocolError }.each do |reply, type|
      c, = registering(reply)
      assert_raises(type) { c.issue_verification(user_id: USER) }
    end
    assert_raises(Strongroom::InvalidRequest) { registering.first.issue_verification(user_id: "not-a-uuid") }
  end

  def test_recovery_links_are_requested_by_address_redacted_and_never_session_credentials
    recovery = "srr1_#{Base64.urlsafe_encode64("\x03" * 32, padding: false)}"
    issued = {"token" => recovery, "expires_at" => "2099-01-01T00:00:00.123456Z", "user_id" => USER}
    c, service = registering(response(status: 201, data: issued))
    link = c.issue_recovery(identity: " Who@Example.test ")
    assert_kind_of Strongroom::RecoveryToken, link.token
    assert_equal [recovery, USER, Time.iso8601(issued["expires_at"])], [link.token.reveal, link.user_id, link.expires_at]
    [link.inspect, link.to_s, link.token.inspect, YAML.dump(link), YAML.dump(link.token), JSON.generate(link.token)].each do |text|
      refute_includes text, recovery
    end
    assert_includes link.inspect, USER
    assert_raises(TypeError) { Marshal.dump(link) }
    assert_raises(TypeError) { link.as_json }
    request = service.requests.first
    assert_equal [:post, "/accounts/users/service/recoveries"], [request[:method], request[:path]]
    assert_equal({"identity_kind" => "email", "identity" => " Who@Example.test "}, JSON.parse(request[:body]))
    assert_equal SERVICE_KEY, request[:headers]["X-Strongroom-Service-Key"]
    assert_raises(Strongroom::Unauthorized) { client(QueueTransport.new).session(token: recovery) }
    { response(status: 404, data: {"error" => "not found"}) => Strongroom::NotFound,
      response(status: 400, data: {"error" => "invalid recovery request"}) => Strongroom::InvalidRequest,
      response(status: 429, headers: {"retry-after" => "3"}) => Strongroom::RateLimited,
      response(status: 201, data: issued.merge("token" => LINK)) => Strongroom::ProtocolError,
      response(status: 201, data: issued.except("user_id")) => Strongroom::ProtocolError,
      response(status: 201, data: issued.merge("user_id" => "x")) => Strongroom::ProtocolError }.each do |reply, type|
      c, = registering(reply)
      assert_raises(type) { c.issue_recovery(identity: "who@example.test") }
    end
    [nil, 7, "\xFF".b].each do |identity|
      assert_raises(Strongroom::InvalidRequest, identity.inspect) { registering.first.issue_recovery(identity: identity) }
    end
  end

  def test_the_event_feed_pages_with_opaque_cursors
    event = {"id" => "00000000-0000-7000-8000-0000000000aa", "type" => "RecoveryComplete", "user_id" => USER,
             "identity_id" => IDENTITY, "at" => "2099-01-01T00:00:00Z", "meta" => {"token_id" => USER}}
    c, service = registering(response(data: {"events" => [event], "next" => CURSOR, "oldest_at" => event["at"]}),
      response(data: {"events" => [], "next" => nil, "oldest_at" => nil}))
    page = c.events
    assert_equal CURSOR, page.next
    assert_equal Time.iso8601(event["at"]), page.oldest_at
    assert_equal ["RecoveryComplete", USER, {"token_id" => USER}], [page.events[0].type, page.events[0].user_id,
      page.events[0].meta]
    assert page.events.frozen? && page.events[0].meta.frozen?
    assert_equal Strongroom::EventPage.new(events: [], next: nil, oldest_at: nil), c.events(after: page.next, limit: 500)
    assert_equal ["/accounts/users/service/events?limit=100", "/accounts/users/service/events?after=#{CURSOR}&limit=500"],
      service.requests.map { it[:path] }
    [{after: "short"}, {after: "#{CURSOR}&limit=1"}, {limit: 0}, {limit: 501}, {limit: "10"}].each do |arguments|
      assert_raises(Strongroom::InvalidRequest, arguments.inspect) { registering.first.events(**arguments) }
    end
    [{"events" => [event.merge("type" => "Issue")], "next" => nil}, {"events" => [event.merge("meta" => nil)], "next" => nil},
     {"events" => [], "next" => "bad"}, {"events" => {}, "next" => nil}, {"events" => []},
     {"events" => [], "next" => nil, "oldest_at" => "yesterday"}].each do |data|
      data = {"oldest_at" => nil}.merge(data) unless data.size == 1
      c, = registering(response(data: data))
      assert_raises(Strongroom::ProtocolError, data.inspect) { c.events }
    end
    c, = registering(response(status: 409, data: {"error" => "cursor_ahead"}))
    error = assert_raises(Strongroom::CursorAhead) { c.events(after: CURSOR) }
    assert_kind_of Strongroom::Conflict, error
  end

  def test_cancelling_a_registration_is_a_typed_service_call
    c, service = registering(response(data: {"status" => "cancelled"}))
    assert_nil c.cancel_registration(external_id: "app-7")
    request = service.requests.first
    assert_equal [:post, "/accounts/users/service/registrations/cancel"], [request[:method], request[:path]]
    assert_equal({"external_id" => "app-7"}, JSON.parse(request[:body]))
    assert_equal SERVICE_KEY, request[:headers]["X-Strongroom-Service-Key"]
    { response(status: 404) => Strongroom::NotFound,
      response(status: 409, data: {"error" => "already_verified"}) => Strongroom::AlreadyVerified,
      response(status: 409, data: {"error" => "identity_disabled"}) => Strongroom::IdentityDisabled,
      response(status: 503, headers: {"retry-after" => "1"}) => Strongroom::Busy,
      response(data: {"status" => "kept"}) => Strongroom::ProtocolError }.each do |reply, type|
      c, = registering(reply)
      assert_raises(type) { c.cancel_registration(external_id: "app-7") }
    end
    [nil, 7, "\xFF".b].each do |external_id|
      assert_raises(Strongroom::InvalidRequest, external_id.inspect) {
        registering.first.cancel_registration(external_id: external_id)
      }
    end
  end

  def test_service_configuration_is_explicit_and_the_key_never_shows
    plain = client(QueueTransport.new)
    refute plain.service?
    error = assert_raises(Strongroom::ConfigurationError) { plain.register(external_id: "x", identity: "x", password: "x") }
    assert_match(/no service_endpoint/, error.message)
    keyed = client(QueueTransport.new, service: service_transport)
    assert keyed.service?
    printed = +""
    PP.pp(keyed, printed)
    [keyed.inspect, printed, YAML.dump(keyed)].each { refute_includes it, SERVICE_KEY[5..] }
    assert_includes keyed.inspect, SERVICE_ENDPOINT
    assert_raises(TypeError) { Marshal.dump(keyed) }
    defaults = {endpoint: ENDPOINT, issuer: ISSUER, namespace: "users", org_id: fixture("session")["org_id"],
                app_id: fixture("session")["app_id"], transport: QueueTransport.new}
    uniform = "srk1_#{"A" * 43}"
    [{service_endpoint: SERVICE_ENDPOINT}, {service_key: SERVICE_KEY},
     {service_endpoint: SERVICE_ENDPOINT, service_key: uniform},
     {service_endpoint: SERVICE_ENDPOINT, service_key: SERVICE_KEY.chop},
     {service_endpoint: "http://service.example.test", service_key: SERVICE_KEY},
     {service_endpoint: SERVICE_ENDPOINT, service_key: SERVICE_KEY, service_transport: QueueTransport.new}].each do |options|
      error = assert_raises(Strongroom::ConfigurationError, options.inspect) { Strongroom::Client.new(**defaults, **options) }
      refute_includes error.message, SERVICE_KEY[5..]
    end
  end

  def test_sessions_report_whether_their_identity_is_verified
    issued = {"set-cookie" => "__Host-strongroom_session_users=#{wire}; Path=/; Secure; HttpOnly"}
    unverified = {"identity_verified" => false}
    transport = QueueTransport.new(response(data: fixture("login").merge(unverified), headers: issued),
      response(data: fixture("session").merge(unverified)))
    session = client(transport).login(identity: "x", password: "x").session
    assert_equal false, session.identity_verified
    # Login and /me must agree on it, as on every other field.
    transport = QueueTransport.new(response(data: fixture("login").merge(unverified), headers: issued),
      response(data: fixture("session")), response(status: 204))
    assert_raises(Strongroom::ProtocolError) { client(transport).login(identity: "x", password: "x") }
    ["true", nil, 1].each do |value|
      transport = QueueTransport.new(response(data: fixture("session").merge("identity_verified" => value)))
      assert_raises(Strongroom::ProtocolError, value.inspect) { client(transport).session(token: wire) }
    end
    transport = QueueTransport.new(response(data: fixture("session").except("identity_verified")))
    assert_raises(Strongroom::ProtocolError) { client(transport).session(token: wire) }
  end
end
