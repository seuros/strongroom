# frozen_string_literal: true

require_relative "test_helper"
require "active_support"
require "active_support/cache"
require "rack/mock"
require "tmpdir"
require "delegate"

# The shared wire cases every Strongroom OAuth adapter must pass identically
# (crates/strongroom/conformance; the Rust SDK runs the same files). Each case
# scripts Strongroom's answer where the adapter calls the service API.
module Conformance
  DIRECTORY = ENV.fetch("STRONGROOM_CONFORMANCE_DIR") { File.expand_path("../../../crates/strongroom/conformance", __dir__) }
  VERSION = 1

  def self.load(name, directory: DIRECTORY)
    path = File.join(directory, "#{name}.json")
    raise "conformance vectors missing at #{path}" unless File.file?(path)
    document = JSON.parse(File.read(path))
    unless document.is_a?(Hash) && document["version"] == VERSION
      raise ArgumentError, "#{name}.json: unsupported conformance version #{document["version"].inspect}"
    end
    document
  end
end

class ConformanceTest < Minitest::Test
  include Fixtures
  D = Strongroom::Delegation

  def delegation_client(*answers)
    service = service_transport(*answers)
    [client(QueueTransport.new, service: service), service]
  end

  def scripted(answer)
    headers = answer["retry_after"] ? {"retry-after" => answer["retry_after"].to_s} : {}
    response(status: answer.fetch("status"), data: answer.fetch("body"), headers: headers)
  end

  def test_a_runner_refuses_any_other_version
    Dir.mktmpdir do |directory|
      [2, 0, "1", nil].each do |version|
        File.write(File.join(directory, "registration.json"), JSON.generate(version: version, cases: []))
        error = assert_raises(ArgumentError) { Conformance.load("registration", directory: directory) }
        assert_includes error.message, "unsupported conformance version"
      end
      File.write(File.join(directory, "registration.json"), JSON.generate(version: 1, cases: []))
      assert_equal 1, Conformance.load("registration", directory: directory)["version"]
    end
  end

  def test_redirect_uri_registration_and_matching
    vectors = Conformance.load("redirect_uris")
    refute_empty vectors["registration"]
    vectors["registration"].each do |entry|
      assert_equal entry["valid"], D::RedirectURI.valid?(entry["uri"]), "registration of #{entry["uri"].inspect}"
    end
    refute_empty vectors["matching"]
    vectors["matching"].each do |entry|
      assert_equal entry["matches"], D::RedirectURI.matches?(entry["registered"], entry["requested"]),
        "#{entry["registered"]} vs #{entry["requested"]}"
    end
  end

  def test_url_form_client_identifiers
    vectors = Conformance.load("metadata_documents")
    refute_empty vectors["client_ids"]
    vectors["client_ids"].each do |entry|
      assert_equal entry["valid"], D::ClientID.url?(entry["client_id"]), "client_id #{entry["client_id"].inspect}"
    end
    # `documents` is for whoever judges a fetched document: Strongroom, through
    # the Rust SDK's rules. This adapter never sees one.
    refute_empty vectors["documents"]
  end

  def test_registration_request_validation
    cases = Conformance.load("registration")["cases"]
    refute_empty cases
    cases.each do |entry|
      outcome = D::Registration.validate(JSON.generate(entry["body"]))
      if (error = entry.dig("expect", "error"))
        assert_kind_of D::OAuthError, outcome, entry["name"]
        assert_equal [400, error], [outcome.status, outcome.error], entry["name"]
      else
        assert_kind_of D::Registration::ClientMetadata, outcome, entry["name"]
        assert_equal entry["expect"], {"client_name" => outcome.client_name, "redirect_uris" => outcome.redirect_uris},
          entry["name"]
        # Accepted metadata reaches Strongroom as exactly that name and those URIs.
        registered = {"client_id" => "0193a0b0-0000-7000-8000-000000000001", "name" => outcome.client_name,
                      "redirect_uris" => outcome.redirect_uris}
        c, service = delegation_client(response(status: 201, data: registered))
        answer = D::Registration.register(c, JSON.generate(entry["body"]), now: Time.at(1_764_856_800))
        assert_equal 201, answer.status
        assert_equal({"name" => outcome.client_name, "redirect_uris" => outcome.redirect_uris},
          JSON.parse(service.requests.first[:body]))
        assert_equal "none", JSON.parse(answer.body)["token_endpoint_auth_method"]
      end
    end
  end

  def test_authorization_parsing_check_and_decision
    vectors = Conformance.load("authorization")
    settings = vectors["config"]
    config = D::Config.new(issuer: settings["issuer"], resources: settings["resources"],
      scopes_supported: settings["scopes_supported"], resource_scopes: settings.fetch("resource_scopes", {}),
      resource_default_scopes: settings.fetch("resource_default_scopes", {}))
    refute_empty vectors["cases"]
    vectors["cases"].each do |entry|
      name = entry["name"]
      c, service = entry["check"] ? delegation_client(scripted(entry["check"])) : delegation_client
      decision = D::Authorization.authorize(c, config, entry["query"])
      if entry["check"].nil?
        assert_empty service.requests, "#{name}: Strongroom must not be asked"
      else
        assert_equal 1, service.requests.size, name
        request = service.requests.first
        assert_equal [:post, "/accounts/users/service/delegation/authorizations/check"],
          [request[:method], request[:path]], name
        assert_equal entry["check_request"], JSON.parse(request[:body]), name if entry["check_request"]
      end
      expect = entry["expect"]
      if expect.key?("consent")
        assert_kind_of D::Authorization::Consent, decision, name
        assert_equal expect["consent"], decision.request.to_h.transform_keys(&:to_s), name
      elsif expect.key?("local_error")
        assert_kind_of D::Authorization::LocalError, decision, name
        assert_equal expect["local_error"], decision.error, name
        assert_includes D::Authorization::LOCAL_ERRORS, decision.error
      else
        assert_kind_of D::Authorization::Redirect, decision, name
        to = expect.dig("redirect", "to")
        prefix = if expect.dig("redirect", "mode") == "fragment" then "#{to}#"
        else "#{to}#{to.include?("?") ? "&" : "?"}"
        end
        assert decision.location.start_with?(prefix), "#{name}: redirect goes to #{to}"
        pairs = D::Form.pairs(decision.location.delete_prefix(prefix))
        assert_equal pairs.size, pairs.map(&:first).uniq.size, "#{name}: each parameter once"
        assert_equal expect.dig("redirect", "params"), pairs.to_h, name
        refute_includes decision.inspect, to, "a redirect's Location is never inspected"
      end
    end
  end

  def test_token_request_parsing
    cases = Conformance.load("token")["parse"]
    refute_empty cases
    cases.each do |entry|
      parsed = D::TokenEndpoint.parse(entry["form"])
      if (error = entry.dig("expect", "error"))
        assert_kind_of D::OAuthError, parsed, entry["name"]
        assert_equal [error["status"], error["error"]], [parsed.status, parsed.error], entry["name"]
        next
      end
      expected = entry["expect"]
      assert_equal expected["grant_type"], parsed.grant_type, entry["name"]
      actual = parsed.to_h.transform_keys(&:to_s).merge("grant_type" => parsed.grant_type)
      assert_equal expected, actual, entry["name"]
      secret = parsed.respond_to?(:code) ? parsed.code : parsed.refresh_token
      refute_includes parsed.inspect, secret if secret.start_with?("sra1_", "srf1_")
    end
  end

  def test_token_error_mapping
    cases = Conformance.load("token")["mapping"]
    refute_empty cases
    form = "grant_type=authorization_code&client_id=0193a0b0-0000-7000-8000-000000000001&code=sra1_C&code_verifier=V"
    cases.each do |entry|
      c, service = delegation_client(scripted(entry["strongroom"]))
      answer = D::TokenEndpoint.call(c, ["application/x-www-form-urlencoded"], form)
      assert_equal 1, service.requests.size, "#{entry["name"]}: asked once, never retried"
      expected = entry["oauth"]
      assert_equal expected["status"], answer.status, entry["name"]
      assert_equal expected["body"], JSON.parse(answer.body), entry["name"]
      assert_equal "no-store", answer.headers["cache-control"], entry["name"]
      if expected["retry_after"]
        assert_equal expected["retry_after"].to_s, answer.headers["retry-after"], entry["name"]
      else
        assert_nil answer.headers["retry-after"], entry["name"]
      end
    end
  end

  def test_token_success
    success = Conformance.load("token")["success"]
    c, service = delegation_client(scripted(success["strongroom"]))
    form = "grant_type=refresh_token&client_id=0193a0b0-0000-7000-8000-000000000001&refresh_token=srf1_R"
    answer = D::TokenEndpoint.call(c, ["application/x-www-form-urlencoded; charset=UTF-8"], form,
      now: -> { Time.iso8601(success["now"]) })
    assert_equal "/accounts/users/service/delegation/refreshes", service.requests.first[:path]
    expected = success["oauth"]
    assert_equal expected["status"], answer.status
    expected["headers"].each { |header, value| assert_equal value, answer.headers[header], header }
    assert_equal expected["body"], JSON.parse(answer.body)
    refute_includes answer.inspect, "srd1_A"
  end

  def introspection_config(resource)
    D::Config.new(issuer: "https://rog.usaid.com", resources: [resource], scopes_supported: %w[mcp mcp:write])
  end

  def test_introspection_outcomes
    vectors = Conformance.load("introspection")
    resource = vectors["resource"]
    refute_empty vectors["cases"]
    vectors["cases"].each do |entry|
      # The core, with the request's header values as given...
      answers = entry["strongroom"] ? [scripted(entry["strongroom"])] : []
      c, service = delegation_client(*answers)
      verdict = D::Bearer.protect(c, resource, entry["authorization"], entry["required_scope"])
      assert_introspection(entry, verdict.is_a?(D::Principal) ? [200, {}, verdict] : [verdict.status, verdict.headers, nil])
      assert_introspected(entry, service, resource)
      # ...and the Rack middleware, where a server joins repeated headers.
      c, service = delegation_client(*answers.map(&:dup))
      adapter = D::Adapter.new(config: introspection_config(resource), client: c, store: D::MemoryStore.new)
      seen = nil
      inner = ->(env) { seen = env[D::BearerAuth::ENV_KEY]; [200, {}, ["ok"]] }
      app = D::BearerAuth.new(inner, resource: resource, scope: entry["required_scope"], adapter: adapter)
      env = entry["authorization"].empty? ? {} : {"HTTP_AUTHORIZATION" => entry["authorization"].join(", ")}
      status, headers, = app.call(Rack::MockRequest.env_for("https://rog.usaid.com/mcp", env))
      assert_introspection(entry, [status, headers, seen])
      assert_introspected(entry, service, resource)
    end
  end

  def assert_introspection(entry, (status, headers, principal))
    expect = entry["expect"]
    assert_equal expect["status"], status, entry["name"]
    if expect["principal"]
      assert_equal expect["principal"], {"kind" => principal.kind.to_s, "user_id" => principal.user_id,
                                         "scope" => principal.scope}, entry["name"]
    else
      assert_nil principal, entry["name"]
      assert_equal expect["www_authenticate"], headers["www-authenticate"], entry["name"] if expect["www_authenticate"]
      assert_equal "1", headers["retry-after"], entry["name"] if status == 503
    end
  end

  def assert_introspected(entry, service, resource)
    if entry["strongroom"].nil?
      assert_empty service.requests, "#{entry["name"]}: Strongroom must not be asked"
    else
      assert_equal 1, service.requests.size
      body = JSON.parse(service.requests.first[:body])
      assert_equal resource, body["resource"], "the configured resource, never the request's"
      assert_equal entry["authorization"].first.split(" ", 2).last, body["access_token"]
    end
  end

  # MOCKED: Redis with its real semantics for the commands RedisStore uses
  # (SET with EX and NX answering true or false, GET, GETDEL), atomic per command.
  class SemanticRedis
    def initialize
      @data, @lock = {}, Mutex.new
    end

    def set(key, value, ex:, nx: false)
      @lock.synchronize do
        expire(key)
        next false if nx && @data.key?(key)
        @data[key] = [value, Process.clock_gettime(Process::CLOCK_MONOTONIC) + ex]
        true
      end
    end

    def get(key) = @lock.synchronize { expire(key) || @data[key]&.first }

    def getdel(key)
      @lock.synchronize do
        expire(key)
        @data.delete(key)&.first
      end
    end

    private

    def expire(key)
      @data.delete(key) if @data.key?(key) && @data[key].last <= Process.clock_gettime(Process::CLOCK_MONOTONIC)
      nil
    end
  end

  # MOCKED: a ConnectionPool's surface (with, checkout) over one client.
  SemanticPool = Struct.new(:client) do
    def with = yield(client)
    def checkout = client
  end

  def stores
    directory = Dir.mktmpdir("strongroom-transactions-")
    file_cache = -> { ActiveSupport::Cache::FileStore.new(File.join(directory, SecureRandom.hex(4))) }
    explicit = ActiveSupport::Cache::MemoryStore.new
    {"memory" => -> { D::MemoryStore.new },
     "cache (memory)" => -> { D::CacheStore.new(ActiveSupport::Cache::MemoryStore.new) },
     "cache (file)" => -> { D::CacheStore.new(file_cache.call) },
     "cache (explicit atomic_delete)" => -> { D::CacheStore.new(explicit, atomic_delete: ->(name) { explicit.delete(name) }) },
     "redis (GETDEL semantics)" => -> { D::RedisStore.new(SemanticRedis.new) },
     "redis pool (GETDEL semantics)" => -> { D::RedisStore.new(SemanticPool.new(SemanticRedis.new)) }}
  end

  def test_transaction_store_scenarios
    vectors = Conformance.load("transactions")
    refute_empty vectors["scenarios"]
    stores.each do |label, build|
      assert_equal [], D::StoreCheck.run(vectors, &build), label
    end
  end

  def test_the_store_check_catches_a_delete_that_always_claims_the_win
    vectors = Conformance.load("transactions")
    cache = ActiveSupport::Cache::MemoryStore.new
    slow = Class.new(SimpleDelegator) { def read(*) = super.tap { sleep 0.005 } }.new(cache)
    lying = -> { D::CacheStore.new(slow, atomic_delete: ->(name) { cache.delete(name) || true }) }
    failures = D::StoreCheck.run(vectors, &lying)
    refute_empty failures
    assert_match(/at most one wins|winners/, failures.join)
    assert_raises(ArgumentError) { D::StoreCheck.run(vectors.merge("version" => 2)) { D::MemoryStore.new } }
  end

  # Opt-in, against a real server: STRONGROOM_TEST_REDIS_URL=redis://127.0.0.1:6379/15
  # with the redis gem available (e.g. `gem install redis`, run outside the bundle).
  def test_transaction_store_scenarios_on_a_real_redis
    url = ENV["STRONGROOM_TEST_REDIS_URL"]
    skip "set STRONGROOM_TEST_REDIS_URL to run against a real Redis" unless url
    require "redis"
    require "active_support/cache/redis_cache_store"
    vectors = Conformance.load("transactions")
    assert_equal [], D::StoreCheck.run(vectors) { D::RedisStore.new(Redis.new(url: url)) }
    assert_equal [], D::StoreCheck.run(vectors) { D::CacheStore.new(ActiveSupport::Cache::RedisCacheStore.new(url: url)) }
  end
end
