# frozen_string_literal: true

require "digest"
require "json"
require "securerandom"

module Strongroom
  module Delegation
    # The store could not keep a transaction.
    class StoreError < Error; end

    # One pending authorization: the validated request, kept server-side
    # between the consent page and the member's decision, bound to the browser
    # and the member that saw it. `browser_session` is the store's binding key
    # (the Rails glue derives it from both the browser nonce and the member's
    # Strongroom user ID); `member` is that user ID, checked again after
    # consume. `id` is an unguessable reference (32 random bytes, base64url)
    # the consent form posts back; it is no bearer secret on its own.
    Transaction = Data.define(:id, :browser_session, :member, :request, :expires_at)

    class Transaction
      ID = /\A[A-Za-z0-9_-]{43}\z/

      # How long a member has to decide, by default (seconds).
      DEFAULT_TTL = 600

      def self.start(request, browser_session, member:, ttl: DEFAULT_TTL, now: Time.now)
        unless request.is_a?(Authorization::ValidatedRequest) && browser_session.is_a?(String) &&
            !browser_session.empty? && member.is_a?(String) && !member.empty?
          raise ArgumentError, "a validated request, a browser binding and the member are required"
        end
        new(id: SecureRandom.urlsafe_base64(32), browser_session: browser_session.dup.freeze, member: member.dup.freeze,
          request: request, expires_at: now + ttl)
      end

      # Back from `to_store`.
      def self.from_store(hash)
        request = Authorization::ValidatedRequest.new(**hash.fetch("request").transform_keys(&:to_sym))
        new(id: hash.fetch("id"), browser_session: hash.fetch("browser_session"), member: hash.fetch("member"),
          request: request, expires_at: Time.at(Rational(hash.fetch("expires_at"))))
      end

      def expired?(now = Time.now) = expires_at <= now

      # Plain strings, for stores that serialize.
      def to_store
        {"id" => id, "browser_session" => browser_session, "member" => member, "expires_at" => expires_at.to_r.to_s,
         "request" => request.to_h.transform_keys(&:to_s)}
      end

      def inspect
        "#<Strongroom::Delegation::Transaction id=#{id[0, 6]}… request=#{request.inspect} " \
          "expires_at=#{expires_at.getutc.iso8601}>"
      end
      alias_method :to_s, :inspect
    end

    # The store contract. Where transactions wait for the member's decision,
    # a store implements:
    #
    # - `put(transaction)`: keeps it until consumed or expired; raises
    #   `StoreError` when it cannot.
    # - `consume(id, browser_session)`: removes and returns the transaction if
    #   it exists, is unexpired and belongs to `browser_session`; nil otherwise.
    #   **Atomic**: of any number of concurrent callers, at most one gets it,
    #   in every process sharing the store. A caller with another binding gets
    #   nothing and leaves it in place.
    # - `atomic_consume?`: returns `true`, the store's declaration that its
    #   `consume` is atomic. `Adapter` refuses a store without it.
    #
    # `StoreCheck.run` replays the shared conformance scenarios against any
    # store, a real backend included.

    # In-process store: one process only, lost on restart. For tests and
    # single-process deployments.
    class MemoryStore
      def initialize(capacity: 10_000)
        @pending, @capacity, @lock = {}, capacity, Mutex.new
      end

      def atomic_consume? = true

      def put(transaction)
        @lock.synchronize do
          now = Time.now
          @pending.delete_if { |_, waiting| waiting.expired?(now) }
          raise StoreError, "the authorization transaction store is full" if @pending.size >= @capacity
          @pending[transaction.id] = transaction
        end
        nil
      end

      def consume(id, browser_session)
        taken = @lock.synchronize do
          waiting = @pending[id]
          @pending.delete(id) if waiting && waiting.browser_session == browser_session
        end
        taken unless taken.nil? || taken.expired?
      end

      def inspect = "#<Strongroom::Delegation::MemoryStore>"
    end

    # Whether a delete reported that this caller removed the entry: exactly
    # `true` or the Integer 1, never Ruby truthiness (a wrapper answering 0, a
    # count of 2 or "OK" did not win).
    def self.won_delete?(result) = result.equal?(true) || (result.is_a?(Integer) && result == 1)

    # A database transaction was open where a transaction store must not
    # join one: refused before anything was deleted.
    class TransactionOpen < StoreError; end

    # A store over an `ActiveSupport::Cache::Store` such as `Rails.cache`,
    # never the cookie session. Keys are digests of the transaction ID.
    # `consume` reads the entry, checks its binding (another browser or member
    # leaves it in place), then deletes it; only the caller whose delete
    # removed the entry wins. That is atomic only where `delete` tells this
    # caller's removal apart **and** the removal is final when it answers, so
    # the backend must be one verified for both (VERIFIED_BACKENDS, matched by
    # exact class, not subclass), or the application passes
    # `atomic_delete: ->(name) { ... }` answering `true` or 1 only for the
    # caller that durably removed the entry `name`.
    #
    # Not on the list:
    # - Solid Cache: it runs on ActiveRecord and joins any database
    #   transaction open around the request. Its delete answers true, a code
    #   is issued, the surrounding transaction rolls back, and the consent
    #   comes back to be consumed again. Prefer RedisStore; with Solid Cache,
    #   pass `atomic_delete: CacheStore.outside_transactions(->(name) { cache.delete(name) })`,
    #   which refuses while any ActiveRecord transaction is open on the thread.
    # - Memcached (MemCacheStore): its answer is Dalli's `delete`, whose
    #   semantics are not verified here; pass `atomic_delete:` if you have.
    # - FileStore: on macOS (APFS), concurrent `unlink` calls on the same path
    #   can each succeed.
    class CacheStore
      # Read from each backend's source (activesupport 8.1.4).
      VERIFIED_BACKENDS = {
        "ActiveSupport::Cache::MemoryStore" => "MemoryStore#delete_entry: Hash#delete under the store's monitor, !!payload",
        "ActiveSupport::Cache::RedisCacheStore" => "RedisCacheStore#delete_entry: c.unlink(key) == 1, autocommitted"
      }.freeze

      # Wraps `delete` so it runs only outside every database transaction:
      # raises `TransactionOpen` (deleting nothing) while any ActiveRecord
      # connection this thread holds has one open. For ActiveRecord-backed
      # caches such as Solid Cache, whose delete would otherwise join it.
      def self.outside_transactions(delete, connection_handler: nil)
        raise ConfigurationError, "outside_transactions needs a callable delete" unless delete.respond_to?(:call)
        lambda do |name|
          handler = connection_handler || ::ActiveRecord::Base.connection_handler
          # ActiveRecord 8.1: active_connection? answers the connection this
          # thread leased (never leasing one), or nil.
          open = handler.connection_pool_list.any? do |pool|
            connection = pool.active_connection?
            connection.respond_to?(:transaction_open?) && connection.transaction_open?
          end
          raise TransactionOpen, "a database transaction is open: the transaction store will not consume inside it" if open
          delete.call(name)
        end
      end

      def initialize(cache, namespace: "strongroom:delegation:transaction", atomic_delete: nil)
        unless %i[read write].all? { cache.respond_to?(it) }
          raise ConfigurationError, "the transaction cache must respond to read and write"
        end
        if atomic_delete
          raise ConfigurationError, "atomic_delete: must be callable" unless atomic_delete.respond_to?(:call)
          @delete = atomic_delete
        elsif VERIFIED_BACKENDS.key?(cache.class.name)
          @delete = ->(name) { cache.delete(name) }
        else
          raise ConfigurationError, "#{cache.class} is not a cache whose delete is verified atomic and final " \
            "(#{VERIFIED_BACKENDS.keys.join(", ")}): use RedisStore, or pass atomic_delete: answering true or 1 only " \
            "for the caller that durably removed the entry (for Solid Cache, " \
            "CacheStore.outside_transactions(->(name) { cache.delete(name) }))"
        end
        @cache, @namespace = cache, namespace
      end

      def atomic_consume? = true

      def put(transaction)
        ttl = [(transaction.expires_at - Time.now).ceil, 1].max
        written = @cache.write(key(transaction.id), transaction.to_store, expires_in: ttl)
        raise StoreError, "the authorization transaction cache refused the write" unless written
        nil
      rescue StoreError
        raise
      rescue StandardError
        raise StoreError, "the authorization transaction cache is unavailable", cause: nil
      end

      def consume(id, browser_session)
        return unless id.is_a?(String) && id.match?(Transaction::ID)
        entry = @cache.read(key(id))
        return unless entry.is_a?(Hash) && entry["id"] == id && entry["browser_session"] == browser_session
        return unless Delegation.won_delete?(@delete.call(key(id)))
        transaction = Transaction.from_store(entry)
        transaction unless transaction.expired?
      rescue StoreError
        raise
      rescue StandardError
        nil
      end

      def inspect = "#<Strongroom::Delegation::CacheStore namespace=#{@namespace}>"

      private

      def key(id) = "#{@namespace}:#{Digest::SHA256.hexdigest(id)}"
    end

    # A store on a Redis client of its own (redis-rb, or a ConnectionPool of
    # them): `SET key value EX ttl NX` to keep, `GET` to check the binding,
    # then `GETDEL`, which hands the entry to exactly one caller. Needs Redis
    # 6.2+ (or Valkey). JSON values, digest keys.
    class RedisStore
      COMMANDS = %i[set get getdel].freeze

      def initialize(redis, namespace: "strongroom:delegation:transaction")
        # A client answers the commands itself; a ConnectionPool checks one
        # out (`with` alone proves nothing: ActiveSupport defines Object#with).
        @pooled = !COMMANDS.all? { redis.respond_to?(it) } && %i[with checkout].all? { redis.respond_to?(it) }
        unless @pooled || COMMANDS.all? { redis.respond_to?(it) }
          raise ConfigurationError, "redis must respond to set, get and getdel, or be a ConnectionPool of such clients"
        end
        @redis, @namespace = redis, namespace
      end

      def atomic_consume? = true

      def put(transaction)
        ttl = [(transaction.expires_at - Time.now).ceil, 1].max
        stored = redis { it.set(key(transaction.id), JSON.generate(transaction.to_store), ex: ttl, nx: true) }
        raise StoreError, "the authorization transaction was not stored" unless stored.equal?(true) || stored == "OK"
        nil
      rescue StoreError
        raise
      rescue StandardError
        raise StoreError, "the authorization transaction store is unavailable", cause: nil
      end

      def consume(id, browser_session)
        return unless id.is_a?(String) && id.match?(Transaction::ID)
        seen = redis { it.get(key(id)) }
        return unless seen.is_a?(String)
        entry = JSON.parse(seen)
        return unless entry.is_a?(Hash) && entry["id"] == id && entry["browser_session"] == browser_session
        taken = redis { it.getdel(key(id)) }
        # Only the caller GETDEL answered with this very entry won it.
        return unless taken.is_a?(String) && taken == seen
        transaction = Transaction.from_store(entry)
        transaction unless transaction.expired?
      rescue StandardError
        nil
      end

      def inspect = "#<Strongroom::Delegation::RedisStore namespace=#{@namespace}>"

      private

      def redis(&) = @pooled ? @redis.with(&) : yield(@redis)
      def key(id) = "#{@namespace}:#{Digest::SHA256.hexdigest(id)}"
    end

    # Replays the shared transaction-store scenarios
    # (crates/strongroom/conformance/transactions.json) against stores from
    # `build` (called once per scenario), so a deployment can check its real
    # backend:
    #
    #   vectors = JSON.parse(File.read("transactions.json"))
    #   Strongroom::Delegation::StoreCheck.run(vectors) { Strongroom::Delegation::CacheStore.new(Rails.cache) }
    #   # => [] when every scenario held
    #
    # Each step starts its consumers at once on real threads. Answers the
    # failures, as strings.
    module StoreCheck
      SAMPLE = Authorization::ValidatedRequest.new(client_id: "0193a0b0-0000-7000-8000-000000000001",
        redirect_uri: "https://client.example/cb", resource: "https://app.example/mcp",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", scope: "mcp", state: nil,
        client_name: "Store check", client_origin: "dynamic")

      module_function

      def run(vectors, &build)
        unless vectors.is_a?(Hash) && vectors["version"] == 1
          raise ArgumentError, "unsupported conformance version #{vectors.is_a?(Hash) ? vectors["version"].inspect : "?"}"
        end
        run_id = SecureRandom.hex(8)
        vectors.fetch("scenarios").flat_map do |scenario|
          store = build.call
          ids = Hash.new { |known, name| known[name] = id_for(run_id, name) }
          scenario.fetch("put").each do |put|
            store.put(Transaction.new(id: ids[put.fetch("id")], browser_session: put.fetch("browser_session"),
              member: "store-check", request: SAMPLE, expires_at: Time.now + put.fetch("ttl_seconds")))
          end
          scenario.fetch("steps").each_with_index.filter_map do |step, index|
            gate = Queue.new
            consumers = Array.new(step.fetch("concurrent")) do
              Thread.new do
                gate.pop
                store.consume(ids[step.dig("consume", "id")], step.dig("consume", "browser_session"))
              end
            end
            consumers.size.times { gate << true }
            winners = consumers.map(&:value).compact
            good = winners.size == step.fetch("expect_winners") && winners.all? { it.request == SAMPLE }
            "#{scenario["name"]}, step #{index}: #{winners.size} winners, #{step["expect_winners"]} expected" unless good
          end
        end
      end

      # A transaction ID per run and scenario name, so a shared backend never
      # sees the same key twice.
      def id_for(run_id, name) = [Digest::SHA256.digest("#{run_id}:#{name}")].pack("m0").tr("+/", "-_").delete("=")
    end

    # The member's decision on a consumed transaction.
    module Decision
      module_function

      # The member approved: the `Location` carrying their code, asked of
      # Strongroom with the transaction's own fields and the member's own
      # session token. `client_device_id:` is the member's device the grant
      # is for, which Strongroom checks. A refusal attributable to the
      # request is sent back as an OAuth error; otherwise a `LocalError`
      # (`login_required`, `invalid_device` or `temporarily_unavailable`).
      def approve(client, config, transaction, session_token, client_device_id: nil)
        request = transaction.request
        issued = client.issue_code(session_token: session_token, client_id: request.client_id,
          redirect_uri: request.redirect_uri, resource: request.resource, code_challenge: request.code_challenge,
          approved_scope: request.scope, client_device_id: client_device_id)
        location(config, request, [["code", issued.code.reveal]])
      rescue Unauthorized
        Authorization::LocalError.new(error: "login_required")
      rescue InvalidTarget
        location(config, request, [["error", "invalid_target"]])
      rescue InvalidRequest => refused
        # A device that is not the member's is the consent page's mistake.
        return Authorization::LocalError.new(error: "invalid_device") if refused.reason == "invalid_device"
        location(config, request, [["error", "invalid_request"]])
      rescue InvalidClient
        location(config, request, [["error", "invalid_request"]])
      rescue Strongroom::Error
        Authorization::LocalError.new(error: "temporarily_unavailable")
      end

      # The member declined: the `Location` carrying `access_denied`.
      def deny(config, transaction)
        location(config, transaction.request, [["error", "access_denied"]])
      end

      def location(config, request, params)
        Authorization::Redirect.new(location: Authorization.redirect_back(request.redirect_uri, params, request.state,
          config.issuer, mode: request.response_mode))
      end
    end
  end
end
