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

  def test_username_registration_requires_a_password_and_sends_the_kind
    c, service = registering(response(status: 201, data: receipt("Verified")))
    fields = {external_id: "app-7", identity_kind: "username", identity: "alice"}
    assert_raises(Strongroom::InvalidRequest) { c.register(**fields) }
    assert_empty service.requests
    assert_equal "Verified", c.register(**fields, password: "correct horse battery").identity_state
    assert_equal "username", JSON.parse(service.requests.first[:body])["identity_kind"]
  end

  def test_a_registration_without_a_password_leaves_the_field_out
    c, service = registering(response(status: 201, data: receipt), response(status: 201, data: receipt))
    assert c.register(external_id: "app-7", identity: "new@example.test").created
    assert_equal({"external_id" => "app-7", "identity_kind" => "email", "identity" => "new@example.test"},
      JSON.parse(service.requests.first[:body]))
    c.register(external_id: "app-8", identity: "x@example.test", password: "")
    assert_equal "", JSON.parse(service.requests.last[:body])["password"]
    # An explicit nil is a missing field, not a choice: refused before any request.
    [nil, 1234, :symbol, ["x"]].each do |password|
      assert_raises(Strongroom::InvalidRequest) { c.register(external_id: "x", identity: "x@example.test", password: password) }
    end
    assert_equal 2, service.requests.size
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
    [{"events" => [event.merge("type" => "Issue")], "next" => nil},
     {"events" => [event.merge("type" => "not-a-type")], "next" => nil}, {"events" => [event.merge("meta" => nil)], "next" => nil},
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

  def test_unverified_addresses_get_no_recovery_link
    c, = registering(response(status: 409, data: {"error" => "identity_unverified"}))
    error = assert_raises(Strongroom::IdentityUnverified) { c.issue_recovery(identity: "squatted@example.test") }
    assert_kind_of Strongroom::Conflict, error
  end

  def test_suspension_reinstatement_and_revocation_are_typed_service_calls
    c, service = registering(response(data: {"state" => "Suspended", "changed" => true, "revoked_sessions" => 2}),
      response(data: {"state" => "Suspended", "changed" => false, "revoked_sessions" => 0}),
      response(data: {"state" => "Active", "changed" => true}),
      response(data: {"revoked_sessions" => 3}))
    assert_equal Strongroom::AccountChange.new(state: "Suspended", changed: true, revoked_sessions: 2), c.suspend(user_id: USER)
    refute c.suspend(user_id: USER).changed
    assert_equal Strongroom::AccountChange.new(state: "Active", changed: true, revoked_sessions: 0), c.reinstate(user_id: USER)
    assert_equal 3, c.revoke_sessions(user_id: USER)
    assert_equal %w[suspensions suspensions reinstatements revocations].map { "/accounts/users/service/#{it}" },
      service.requests.map { it[:path] }
    service.requests.each do |request|
      assert_equal [:post, {"user_id" => USER}], [request[:method], JSON.parse(request[:body])]
      assert_equal SERVICE_KEY, request[:headers]["X-Strongroom-Service-Key"]
    end
    { response(status: 404, data: {"error" => "not found"}) => Strongroom::NotFound,
      response(status: 409, data: {"error" => "account_disabled"}) => Strongroom::AccountDisabled,
      response(status: 503, headers: {"retry-after" => "1"}) => Strongroom::Busy,
      response(data: {"state" => "Active", "changed" => true, "revoked_sessions" => 0}) => Strongroom::ProtocolError,
      response(data: {"state" => "Suspended", "changed" => true, "revoked_sessions" => -1}) => Strongroom::ProtocolError,
      response(data: {"state" => "Suspended", "changed" => "yes", "revoked_sessions" => 0}) => Strongroom::ProtocolError,
      response(data: {"state" => "Suspended", "changed" => true}) => Strongroom::ProtocolError }.each do |reply, type|
      c, = registering(reply)
      assert_raises(type, reply.body) { c.suspend(user_id: USER) }
    end
    c, = registering(response(data: {"state" => "Suspended", "changed" => true}))
    assert_raises(Strongroom::ProtocolError) { c.reinstate(user_id: USER) }
    c, = registering(response(data: {"revoked_sessions" => 1.5}))
    assert_raises(Strongroom::ProtocolError) { c.revoke_sessions(user_id: USER) }
    %i[suspend reinstate revoke_sessions].each do |action|
      assert_raises(Strongroom::InvalidRequest, action.to_s) { registering.first.public_send(action, user_id: "not-a-uuid") }
    end
  end

  FAMILY = "00000000-0000-7000-8000-000000000007"

  DEVICE = "00000000-0000-7000-8000-0000000000d1"

  def test_devices_are_listed_labelled_and_revoked_through_the_service_listener
    listed = {"device_id" => DEVICE, "external_id" => "phone-1", "label" => "Pixel 9", "kind" => "native",
              "created_at" => "2026-12-01T00:00:00Z", "last_seen_at" => "2026-12-02T00:00:00Z",
              "sessions" => 2, "grants" => 1}
    live = {"session_id" => IDENTITY, "family_id" => FAMILY, "signed_in_at" => "2026-12-01T00:00:00Z",
            "rotated_at" => nil, "expires_at" => "2099-01-01T00:00:00Z", "amr" => %w[pwd], "device_id" => DEVICE}
    c, service = registering(response(data: {"devices" => [listed]}), response(data: {"changed" => true}),
      response(data: {"revoked" => true, "revoked_sessions" => 2, "revoked_grants" => 1}),
      response(data: {"sessions" => [live, live.except("device_id")]}))
    device, = c.devices(user_id: USER)
    assert_equal [DEVICE, "phone-1", "Pixel 9", "native", Time.utc(2026, 12, 2), 2, 1],
      [device.device_id, device.external_id, device.label, device.kind, device.last_seen_at, device.sessions,
        device.grants]
    assert c.rename_device(user_id: USER, device_id: DEVICE, label: "Old phone")
    assert_equal Strongroom::DeviceRevocation.new(revoked: true, revoked_sessions: 2, revoked_grants: 1),
      c.revoke_device(user_id: USER, device_id: DEVICE)
    assert_equal [DEVICE, nil], c.sessions(user_id: USER).map(&:device_id)
    assert_equal [[:get, "devices?user_id=#{USER}"], [:post, "devices/labels"], [:post, "devices/revocations"],
                  [:get, "sessions?user_id=#{USER}"]].map { |method, suffix| [method, "/accounts/users/service/#{suffix}"] },
      service.requests.map { [it[:method], it[:path]] }
    assert_equal({"user_id" => USER, "device_id" => DEVICE, "label" => "Old phone"},
      JSON.parse(service.requests[1][:body]))
    { response(data: {"devices" => [listed.except("kind")]}) => :devices,
      response(data: {"devices" => [listed.merge("sessions" => -1)]}) => :devices,
      response(data: {"devices" => [listed], "next" => nil}) => :devices,
      response(data: {"sessions" => [live.merge("device_id" => "nope")]}) => :sessions }.each do |reply, action|
      c, = registering(reply)
      assert_raises(Strongroom::ProtocolError, reply.body) { c.public_send(action, user_id: USER) }
    end
    c, = registering(response(status: 400, data: {"error" => "invalid_label"}))
    refused = assert_raises(Strongroom::InvalidRequest) { c.rename_device(user_id: USER, device_id: DEVICE, label: "") }
    assert_equal "invalid_label", refused.reason
    assert_raises(Strongroom::InvalidRequest) { registering.first.revoke_device(user_id: USER, device_id: "x") }
  end

  def test_passkeys_are_listed_with_what_each_key_can_do
    key = {"credential_id" => DEVICE, "label" => "YubiKey", "created_at" => "2026-12-01T00:00:00Z",
           "last_used_at" => nil, "second_factor_only" => true, "backup_eligible" => false, "backed_up" => false,
           "aaguid" => nil, "model" => nil}
    used = key.merge("last_used_at" => "2026-12-02T00:00:00Z", "second_factor_only" => false, "aaguid" => USER,
      "model" => "YubiKey 5 NFC")
    c, service = registering(response(data: {"passkeys" => [key.except("aaguid", "model"), used]}))
    first, second = c.passkeys(user_id: USER)
    assert_equal [DEVICE, "YubiKey", Time.utc(2026, 12, 1), nil, true, false, false, nil, nil], first.to_h.values
    assert_equal [Time.utc(2026, 12, 2), false, USER, "YubiKey 5 NFC"],
      [second.last_used_at, second.second_factor_only, second.aaguid, second.model]
    assert_equal [:get, "/accounts/users/service/passkeys?user_id=#{USER}"],
      service.requests.first.values_at(:method, :path)
    [key.except("backed_up"), key.merge("second_factor_only" => nil), key.merge("last_used_at" => 1),
      key.merge("aaguid" => "nope")].each do |bad|
      c, = registering(response(data: {"passkeys" => [bad]}))
      assert_raises(Strongroom::ProtocolError, bad.inspect) { c.passkeys(user_id: USER) }
    end
  end

  def test_usernames_closures_and_single_sessions_are_typed_service_calls
    live = {"session_id" => IDENTITY, "family_id" => FAMILY, "signed_in_at" => "2026-12-01T00:00:00Z",
            "rotated_at" => nil, "expires_at" => "2099-01-01T00:00:00Z", "amr" => %w[pwd otp]}
    c, service = registering(response(data: {"identity_id" => IDENTITY, "changed" => true}),
      response(data: {"state" => "Disabled", "changed" => true, "revoked_sessions" => 2}),
      response(data: {"sessions" => [live, live.merge("rotated_at" => "2026-12-02T00:00:00Z")]}),
      response(data: {"revoked" => true}))
    assert_equal Strongroom::UsernameChange.new(identity_id: IDENTITY, changed: true),
      c.change_username(user_id: USER, username: "alice")
    assert_equal Strongroom::AccountClosure.new(changed: true, revoked_sessions: 2), c.close_account(user_id: USER)
    first, second = c.sessions(user_id: USER)
    assert_equal [IDENTITY, FAMILY, nil, %w[pwd otp]], [first.session_id, first.family_id, first.rotated_at, first.amr]
    assert_equal [Time.utc(2026, 12, 1), Time.utc(2026, 12, 2)], [first.signed_in_at, second.rotated_at]
    assert c.revoke_session(user_id: USER, family_id: FAMILY)
    assert_equal [[:post, "usernames"], [:post, "closures"], [:get, "sessions?user_id=#{USER}"],
                  [:post, "sessions/revocations"]].map { |method, suffix| [method, "/accounts/users/service/#{suffix}"] },
      service.requests.map { [it[:method], it[:path]] }
    assert_equal({"user_id" => USER, "username" => "alice"}, JSON.parse(service.requests[0][:body]))
    assert_equal({"user_id" => USER, "family_id" => FAMILY}, JSON.parse(service.requests[3][:body]))
    { response(status: 409, data: {"error" => "identity_taken"}) => Strongroom::IdentityTaken,
      response(status: 409, data: {"error" => "no_username"}) => Strongroom::NoUsername,
      response(status: 409, data: {"error" => "account_inactive"}) => Strongroom::AccountInactive,
      response(status: 404, data: {"error" => "not found"}) => Strongroom::NotFound,
      response(data: {"identity_id" => "x", "changed" => true}) => Strongroom::ProtocolError }.each do |reply, type|
      c, = registering(reply)
      assert_raises(type, reply.body) { c.change_username(user_id: USER, username: "alice") }
    end
    c, = registering(response(status: 400, data: {"error" => "invalid_username"}))
    refused = assert_raises(Strongroom::InvalidRequest) { c.change_username(user_id: USER, username: "A!") }
    assert_equal "invalid_username", refused.reason
    { response(data: {"state" => "Active", "changed" => true, "revoked_sessions" => 0}) => :close_account,
      response(data: {"sessions" => [live.merge("amr" => "pwd")]}) => :sessions,
      response(data: {"sessions" => [live.except("family_id")]}) => :sessions,
      response(data: {"sessions" => [live], "next" => nil}) => :sessions }.each do |reply, action|
      c, = registering(reply)
      assert_raises(Strongroom::ProtocolError, reply.body) { c.public_send(action, user_id: USER) }
    end
    c, = registering(response(data: {"revoked" => 1}))
    assert_raises(Strongroom::ProtocolError) { c.revoke_session(user_id: USER, family_id: FAMILY) }
    c, service = registering
    assert_raises(Strongroom::InvalidRequest) { c.change_username(user_id: USER, username: nil) }
    assert_raises(Strongroom::InvalidRequest) { c.revoke_session(user_id: USER, family_id: "x") }
    %i[close_account sessions].each { |action| assert_raises(Strongroom::InvalidRequest) { c.public_send(action, user_id: "x") } }
    assert_empty service.requests
  end

  LEGACY_HASH = "$2a$04$jM0YqAwAWqfbqYRKh4gvG.jwpNuYHxS6OeC/BTT7FGjhk1NxjzfW6"
  CREDENTIAL = "00000000-0000-7000-8000-000000000006"

  def import(c, **overrides)
    c.import_account(source: "legacy", external_id: "user-42", identity: "imported@example.test",
      password_hash: LEGACY_HASH, account_state: "Active", grant_state: "Granted", identity_state: "Verified",
      credential_state: "Active", mfa_required: false, **overrides)
  end

  def test_imports_send_every_state_explicitly_and_report_replays
    receipt = {"user_id" => USER, "identity_id" => IDENTITY, "credential_id" => CREDENTIAL}
    c, service = registering(response(status: 201, data: receipt), response(status: 200, data: receipt))
    assert_equal Strongroom::Import.new(user_id: USER, identity_id: IDENTITY, credential_id: CREDENTIAL, created: true),
      import(c)
    refute import(c).created
    request = service.requests.first
    assert_equal [:post, "/accounts/users/service/imports"], [request[:method], request[:path]]
    assert_equal({"source" => "legacy", "external_id" => "user-42", "identity_kind" => "email",
                  "identity" => "imported@example.test", "account_state" => "Active", "grant_state" => "Granted",
                  "identity_state" => "Verified", "credential_state" => "Active", "password_hash" => LEGACY_HASH,
                  "mfa_required" => false}, JSON.parse(request[:body]))
    { response(status: 409, data: {"error" => "binding_conflict"}) => Strongroom::BindingConflict,
      response(status: 409, data: {"error" => "identity_taken"}) => Strongroom::IdentityTaken,
      response(status: 400, data: {"error" => "unsupported import policy"}) => Strongroom::InvalidRequest,
      response(status: 404) => Strongroom::NotFound,
      response(status: 201, data: receipt.except("credential_id")) => Strongroom::ProtocolError }.each do |reply, type|
      c, = registering(reply)
      error = assert_raises(type) { import(c) }
      refute_includes error.message, LEGACY_HASH
    end
    [{mfa_required: "false"}, {identity: nil}, {password_hash: 7}, {source: "\xFF".b}].each do |bad|
      assert_raises(Strongroom::InvalidRequest, bad.inspect) { import(registering.first, **bad) }
    end
    assert_raises(ArgumentError, "every state is explicit") do
      registering.first.import_account(source: "legacy", external_id: "user-42", identity: "x@example.test",
        password_hash: LEGACY_HASH)
    end
  end

  def test_imported_password_replacements_are_conditional_and_typed
    replaced = {"status" => "replaced", "user_id" => USER, "identity_id" => IDENTITY, "credential_id" => CREDENTIAL,
                "revoked_credential_id" => IDENTITY}
    unchanged = replaced.merge("status" => "unchanged", "revoked_credential_id" => nil)
    c, service = registering(response(data: replaced), response(data: unchanged))
    replace = ->(client) {
      client.replace_imported_password(source: "legacy", external_id: "user-42",
        expected_password_hash: LEGACY_HASH, password_hash: "$2a$04$other")
    }
    assert_equal Strongroom::PasswordReplacement.new(status: "replaced", user_id: USER, identity_id: IDENTITY,
      credential_id: CREDENTIAL, revoked_credential_id: IDENTITY), replace.(c)
    assert_nil replace.(c).revoked_credential_id
    request = service.requests.first
    assert_equal [:post, "/accounts/users/service/imports/password"], [request[:method], request[:path]]
    assert_equal({"source" => "legacy", "external_id" => "user-42", "expected_password_hash" => LEGACY_HASH,
                  "password_hash" => "$2a$04$other"}, JSON.parse(request[:body]))
    { response(status: 409, data: {"error" => "credential_changed"}) => Strongroom::CredentialChanged,
      response(status: 409, data: {"error" => "no_active_credential"}) => Strongroom::NoActiveCredential,
      response(status: 404, data: {"error" => "not found"}) => Strongroom::NotFound,
      response(data: replaced.merge("revoked_credential_id" => nil)) => Strongroom::ProtocolError,
      response(data: unchanged.merge("revoked_credential_id" => IDENTITY)) => Strongroom::ProtocolError,
      response(data: replaced.merge("status" => "overwritten")) => Strongroom::ProtocolError }.each do |reply, type|
      c, = registering(reply)
      error = assert_raises(type, reply.body) { replace.(c) }
      refute_includes error.message, LEGACY_HASH
    end
    assert_raises(Strongroom::InvalidRequest) do
      registering.first.replace_imported_password(source: "legacy", external_id: "user-42",
        expected_password_hash: nil, password_hash: LEGACY_HASH)
    end
  end

  def test_the_feed_carries_any_kernel_event_type
    events = %w[AccountSuspend AccountReinstate DelegationGrant PersonalTokenRevoke SomeFutureEvent].map do |type|
      {"id" => "00000000-0000-7000-8000-0000000000aa", "type" => type, "user_id" => USER, "identity_id" => nil,
       "at" => "2099-01-01T00:00:00Z", "meta" => {}}
    end
    c, = registering(response(data: {"events" => events, "next" => CURSOR, "oldest_at" => nil}))
    assert_equal %w[AccountSuspend AccountReinstate DelegationGrant PersonalTokenRevoke SomeFutureEvent],
      c.events.events.map(&:type)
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
