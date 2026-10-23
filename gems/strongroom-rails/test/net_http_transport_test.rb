# frozen_string_literal: true

require_relative "test_helper"
require_relative "support/local_server"

class NetHTTPTransportTest < Minitest::Test
  include Fixtures

  PROXY_VARIABLES = %w[http_proxy HTTP_PROXY https_proxy HTTPS_PROXY no_proxy NO_PROXY].freeze

  def teardown
    @servers&.each(&:close)
  end

  def serve(**options, &handler)
    (@servers ||= []) << LocalServer.new(**options, &handler)
    @servers.last
  end

  def transport(server, **options)
    Strongroom::NetHTTPTransport.new(endpoint: server.endpoint, **options)
  end

  def fetch(transport, method = :get)
    transport.call(method, "/accounts/users/me", headers: {"Accept" => "application/json"})
  end

  def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

  def test_oversized_responses_are_protocol_errors_however_they_are_framed
    chunk = "x" * 40_000
    ["HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n#{"x" * 65_537}",
     "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n#{"x" * 65_537}",
     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" \
       "#{chunk.bytesize.to_s(16)}\r\n#{chunk}\r\n#{chunk.bytesize.to_s(16)}\r\n#{chunk}\r\n0\r\n\r\n"]
      .each do |payload|
      server = serve { |socket, _| socket.write(payload) && false }
      error = assert_raises(Strongroom::ProtocolError) { fetch(transport(server)) }
      assert_nil error.cause
    end
    exact = serve { |socket, _| socket.write(LocalServer.reply(body: "x" * 65_536)) && false }
    assert_equal 65_536, fetch(transport(exact)).body.bytesize
  end

  def test_refused_timed_out_and_untrusted_tls_connections_are_unavailable
    refused = Strongroom::NetHTTPTransport.new(endpoint: "http://127.0.0.1:#{LocalServer.closed_port}")
    assert_nil assert_raises(Strongroom::Unavailable) { fetch(refused) }.cause

    silent = serve { |_, _| sleep 10 }
    started = clock
    assert_raises(Strongroom::Unavailable) { fetch(transport(silent, read_timeout: 0.2)) }
    assert_operator clock - started, :<, 2

    tls = serve(tls: LocalServer.self_signed) { |socket, _| socket.write(LocalServer.reply(body: "{}")) && false }
    [tls.endpoint("https"), "https://localhost:#{tls.port}"].each do |endpoint|
      error = assert_raises(Strongroom::Unavailable) { fetch(Strongroom::NetHTTPTransport.new(endpoint: endpoint)) }
      assert_nil error.cause
    end
    assert_empty tls.requests
  end

  def test_environment_proxies_are_never_used
    saved = ENV.to_h.slice(*PROXY_VARIABLES)
    proxy = serve { |socket, _| socket.write("HTTP/1.1 200 Connection established\r\n\r\n") && false }
    PROXY_VARIABLES.each { |name| ENV.delete(name) }
    %w[http_proxy HTTP_PROXY https_proxy HTTPS_PROXY].each { |name| ENV[name] = proxy.endpoint }
    remote = Strongroom::NetHTTPTransport.new(endpoint: "https://auth.example.invalid", open_timeout: 1)
    assert_raises(Strongroom::Unavailable) { fetch(remote) }
    sleep 0.1
    assert_equal 0, proxy.connections
  ensure
    PROXY_VARIABLES.each { |name| ENV.delete(name) }
    saved&.each { |name, value| ENV[name] = value }
  end

  def test_redirects_are_returned_to_the_client_and_never_followed
    target = serve { |socket, _| socket.write(LocalServer.reply(body: "{}")) && false }
    redirect = serve do |socket, _|
      socket.write(LocalServer.reply(status: "302 Found", headers: {"Location" => "#{target.endpoint}/accounts/users/me"}))
      false
    end
    assert_equal 302, fetch(transport(redirect)).status
    client = Strongroom::Client.new(endpoint: redirect.endpoint, issuer: Fixtures::ISSUER, namespace: "users",
      org_id: fixture("session")["org_id"], app_id: fixture("session")["app_id"])
    assert_raises(Strongroom::ProtocolError) { client.session(token: wire) }
    assert_equal 2, redirect.requests.size
    assert_equal 0, target.connections
  end

  def test_a_trickled_response_cannot_outlive_the_overall_deadline
    body = serve do |socket, _|
      socket.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n")
      loop { socket.write("x") && sleep(0.05) }
    end
    head = serve do |socket, _|
      socket.write("HTTP/1.1 200 OK\r\n")
      loop { socket.write("X-Slow: y\r\n") && sleep(0.2) }
    end
    status = serve { |socket, _| loop { socket.write("H") && sleep(0.2) } }
    [body, head, status].each do |server|
      started = clock
      error = assert_raises(Strongroom::Unavailable) { fetch(transport(server, read_timeout: 1, deadline: 0.6)) }
      assert_nil error.cause
      assert_operator clock - started, :<, 2.5
    end
    [0, -1, 61, Float::INFINITY, "soon", nil].each do |deadline|
      assert_raises(Strongroom::ConfigurationError) { transport(body, deadline: deadline) }
    end
  end

  def test_status_lines_are_parsed_as_strict_decimal_codes
    assert_equal 200, Strongroom::TransportResponse.new(status: "200", headers: {}, body: "").status
    ["0x1F4", "010", " 200", "2_00", "600", "99", nil, :"200", 200.0].each do |status|
      assert_raises(Strongroom::ProtocolError) { Strongroom::TransportResponse.new(status: status, headers: {}, body: "") }
    end
  end

  def test_keep_alive_reuses_idle_connections_and_gives_each_concurrent_caller_its_own
    server = serve { |socket, _| sleep(0.2) && socket.write(LocalServer.reply(body: "{}")) }
    pooled = transport(server, keep_alive: true)
    assert pooled.keep_alive?
    2.times { assert_equal 200, fetch(pooled).status }
    assert_equal 1, server.connections
    Array.new(3) { Thread.new { fetch(pooled).status } }.map(&:value).each { |status| assert_equal 200, status }
    assert_equal 3, server.connections
    3.times { assert_equal 200, fetch(pooled).status }
    assert_equal 3, server.connections
    assert_equal 8, server.requests.size
    pooled.close
    fetch(pooled)
    assert_equal 4, server.connections
    plain = transport(server)
    refute plain.keep_alive?
    2.times { fetch(plain) }
    assert_equal 6, server.connections
  end

  def test_keep_alive_reconnects_stale_connections_but_never_retries_a_sent_request
    closing = serve { |socket, _| socket.write(LocalServer.reply(body: "{}", headers: {"Connection" => "close"})) && false }
    pooled = transport(closing, keep_alive: true)
    2.times { assert_equal 200, fetch(pooled).status }
    assert_equal 2, closing.connections
    idle = serve { |socket, _| socket.write(LocalServer.reply(body: "{}")) }
    pooled = transport(idle, keep_alive: true, keep_alive_timeout: 0.1)
    fetch(pooled)
    sleep 0.3
    fetch(pooled)
    assert_equal 2, idle.connections
    answered = 0
    dropping = serve { |socket, _| (answered += 1) == 1 && socket.write(LocalServer.reply(body: "{}")) }
    pooled = transport(dropping, keep_alive: true)
    assert_equal 200, fetch(pooled).status
    assert_raises(Strongroom::Unavailable) { fetch(pooled) }
    sleep 0.2
    assert_equal 2, dropping.requests.size
    assert_equal 1, dropping.connections
    [0, 65, 1.5, nil].each do |max_idle|
      assert_raises(Strongroom::ConfigurationError) { transport(idle, keep_alive: true, max_idle: max_idle) }
    end
    assert_raises(Strongroom::ConfigurationError) { transport(idle, keep_alive: "yes") }
  end

  def test_pooled_connections_are_never_shared_with_a_forked_child
    server = serve { |socket, _| socket.write(LocalServer.reply(body: "{}")) }
    pooled = transport(server, keep_alive: true)
    fetch(pooled)
    child = Process.fork { exit!(fetch(pooled).status == 200 ? 0 : 1) }
    Process.wait(child)
    assert_predicate $?, :success?
    assert_equal 2, server.connections
    fetch(pooled)
    assert_equal 2, server.connections
  end

  def test_failed_exchanges_are_never_retried
    server = serve { |_, _| false }
    [:get, :post, :delete].each do |method|
      assert_raises(Strongroom::Unavailable) { fetch(transport(server), method) }
    end
    sleep 0.2
    assert_equal 3, server.requests.size
    assert_equal 3, server.connections
  end
end
