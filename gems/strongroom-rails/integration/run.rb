# frozen_string_literal: true

require "bundler"
require "fileutils"
require "json"
require "net/http"
require "rbconfig"
require "rubygems/package"
require "rubygems/installer"
require "securerandom"
require "socket"
require "tmpdir"
require_relative "support/process"

class RealBackendValidation
  ROOT = File.expand_path("..", __dir__)
  FIXTURES = File.join(__dir__, "fixtures")
  LIMITS = %w[identity_burst identity_period_seconds].freeze

  def initialize(package_only: false)
    @package_only, @secrets = package_only, []
    return if @package_only
    gem "pg", "~> 1.7", ">= 1.7.1"
    require "pg"
    @url = ENV.fetch("STRONGROOM_TEST_DATABASE_URL", "")
    raise IntegrationFailure, "an explicit disposable PostgreSQL URL is required" unless @url.match?(/\Apostgres(?:ql)?:\/\//)
    options = PG::Connection.conninfo_parse(@url).to_h { |entry| [entry.fetch(:keyword), entry[:val]] }
    unless %w[user dbname].all? { |name| options[name] && !options[name].empty? } &&
        %w[host hostaddr].any? { |name| options[name] && !options[name].empty? }
      raise IntegrationFailure, "the disposable URL must explicitly name its host, database and user"
    end
    @secrets = [@url, options["password"]].compact.reject(&:empty?).sort_by { -it.length }
    @bin = File.expand_path(ENV.fetch("STRONGROOM_TEST_BIN_DIR", File.expand_path("../../target/release", ROOT)))
    %w[strongroomd strongroom-admin].each do |name|
      raise IntegrationFailure, "build both release daemon binaries first" unless File.executable?(File.join(@bin, name))
    end
    @schema = "strongroom_rails_#{SecureRandom.hex(12)}"
    # The namespace's service key, minted per run: only its digest stays in the daemon.
    @service_key = "srk1_#{SecureRandom.urlsafe_base64(32, false)}"
    @secrets = [*@secrets, @service_key].sort_by { -it.length }
  end

  def run
    Dir.mktmpdir("strongroom-rails-e2e-") do |work|
      @work = work
      if @package_only
        run_packaged_tests({})
        return
      end
      begin
        @db = PG.connect(@url, connect_timeout: 3,
          options: "-csearch_path=#{@schema} -cstatement_timeout=5000 -clock_timeout=3000")
        @db.set_notice_processor { |_notice| }
        raise IntegrationFailure, "PostgreSQL 18+ required" unless sql("SHOW server_version_num").to_i >= 180_000
        unless sql("SELECT to_regnamespace('#{@schema}') IS NULL") == "t"
          raise IntegrationFailure, "refusing to reuse an existing schema"
        end
        @owns_schema = true
        write_config
        report_binaries
        migrated = admin("schema migration", "migrate")
        raise IntegrationFailure, "unexpected migration outcome: #{migrated}" unless migrated.start_with?("applied:")
        sql(File.read(File.join(FIXTURES, "scopes.sql")))
        start_server
        accounts = JSON.parse(File.read(File.join(FIXTURES, "accounts.json")))
        accounts.each do |name, account|
          document = private_file("#{name}.toml", File.read(File.join(FIXTURES, "#{name}.toml")))
          receipt = admin("synthetic import", "provision", document, "--apply")
          ids = receipt.scan(/\b(user_id|identity_id|credential_id)=([0-9a-f-]{36})\b/).to_h
          raise IntegrationFailure, "invalid synthetic import receipt" unless ids.keys.sort == %w[credential_id identity_id user_id]
          account["user_id"] = ids.fetch("user_id")
        end
        run_packaged_tests(accounts)
        require_server("during the packaged tests")
        verify_database
        verify_metrics
      ensure
        begin
          @server&.stop
        ensure
          begin
            if @owns_schema
              sql("DROP SCHEMA IF EXISTS #{@schema} CASCADE")
              puts "Owned backend stopped; disposable schema dropped."
            end
          ensure
            @db&.finish
          end
        end
      end
    end
  end

  private

  def private_file(name, contents)
    path = File.join(@work, name)
    File.write(path, contents, perm: 0o600)
    path
  end

  def capture(label, env, *argv)
    output = private_file("output-#{SecureRandom.hex(6)}", "")
    errors = private_file("errors-#{SecureRandom.hex(6)}", "")
    status = Bundler.with_unbundled_env do
      IntegrationProcess.run(env, *argv, timeout: 15, output: output, errors: errors)
    end
    raise IntegrationFailure, "#{label} failed (#{status}):\n#{diagnostics(errors)}" unless status.success?
    text = File.binread(output, 65_537)
    raise IntegrationFailure, "#{label} output exceeded its bound" if text.bytesize > 65_536
    text.strip
  end

  def admin(label, *argv)
    capture(label, {"STRONGROOM_CONFIG" => @config, "RUST_LOG" => "warn", "NO_COLOR" => "1"},
      File.join(@bin, "strongroom-admin"), *argv)
  end

  def report_binaries
    versions = %w[strongroomd strongroom-admin].map do |name|
      capture("#{name} --version", {}, File.join(@bin, name), "--version")
    end
    puts "Backend: #{versions.join(", ")} from #{@bin}"
  end

  def diagnostics(path)
    text = File.binread(path, 65_536).force_encoding(Encoding::UTF_8).scrub
    text = @secrets.reduce(text) { |redacted, secret| redacted.gsub(secret, "[redacted]") }
    tail = text.lines.last(40).join.strip
    tail.empty? ? "(no stderr output)" : tail
  rescue SystemCallError
    "(stderr unavailable)"
  end

  def sql(statement)
    @db.exec(statement) { |result| result.ntuples.positive? ? result.getvalue(0, 0) : "" }
  rescue PG::Error
    raise IntegrationFailure, "disposable SQL failed; database diagnostics suppressed", cause: nil
  end

  def write_config
    port, @admin_port, service_port = free_ports(3)
    text = File.read(File.join(FIXTURES, "server.toml"))
      .sub("__LISTEN__", "127.0.0.1:#{port}")
      .sub("__SERVICE_LISTEN__", "127.0.0.1:#{service_port}")
      .sub('"__DATABASE_URL__"', JSON.generate(@url))
      .sub("__SCHEMA__", @schema)
    @limits = LIMITS.to_h do |key|
      value = text[/^#{key} = (\d+)$/, 1] or raise IntegrationFailure, "server.toml must set login_limits.#{key}"
      [key, Integer(value, 10)]
    end
    @config = private_file("server.toml", text)
    @endpoint = "http://127.0.0.1:#{port}"
    @service_endpoint = "http://127.0.0.1:#{service_port}"
  end

  def free_ports(count)
    sockets = Array.new(count) { TCPServer.new("127.0.0.1", 0) }
    sockets.map { |socket| socket.addr[1] }
  ensure
    sockets&.each(&:close)
  end

  def start_server
    @server_log = private_file("strongroomd.log", "")
    env = {"STRONGROOM_CONFIG" => @config, "STRONGROOM_ADMIN_LISTEN" => "127.0.0.1:#{@admin_port}",
           "STRONGROOM_RAILS_USERS_SERVICE_KEY" => @service_key, "RUST_LOG" => "info", "NO_COLOR" => "1"}
    @server = Bundler.with_unbundled_env do
      IntegrationProcess.new(env, File.join(@bin, "strongroomd"), errors: @server_log)
    end
    deadline = IntegrationProcess.now + 15
    loop do
      require_server("before readiness")
      break if admin_get("/admin/ready")&.code == "200"
      if IntegrationProcess.now >= deadline
        raise IntegrationFailure, "owned Rust daemon readiness deadline exceeded:\n#{diagnostics(@server_log)}"
      end
      sleep 0.05
    end
  end

  def require_server(moment)
    return if @server.running?
    raise IntegrationFailure, "owned Rust daemon exited #{moment} (#{@server.status}):\n#{diagnostics(@server_log)}"
  end

  def admin_get(path)
    Net::HTTP.start("127.0.0.1", @admin_port, open_timeout: 0.5, read_timeout: 2) { |http| http.get(path) }
  rescue SystemCallError, IOError, Net::OpenTimeout, Net::ReadTimeout
    nil
  end

  def run_packaged_tests(accounts)
    archive = File.join(@work, "strongroom-rails.gem")
    spec = Gem::Specification.load(File.join(ROOT, "strongroom-rails.gemspec"))
    raise IntegrationFailure, "missing gemspec" unless spec
    Dir.chdir(ROOT) { Gem::Package.build(spec, false, false, archive) }
    package = Gem::Package.new(archive)
    package.verify
    unless package.spec.extensions.empty? && package.contents.include?("lib/strongroom/rails.rb") &&
        package.contents.none? { |path| path.start_with?("test/", "integration/", "tmp/", "pkg/", "vendor/") }
      raise IntegrationFailure, "unexpected package contents"
    end
    home = File.join(@work, "gems")
    available_paths = Gem.path.dup
    installed = Gem::Installer.at(archive, install_dir: home, ignore_dependencies: true,
      wrappers: false, document: []).install
    context = private_file("context.json", JSON.generate(
      endpoint: @endpoint, service_endpoint: @service_endpoint, service_key: @service_key,
      accounts: accounts, login_limits: @limits, gem_root: installed.full_gem_path))
    gemfile = private_file("Gemfile", File.read(File.join(FIXTURES, "Gemfile")))
    env = {"STRONGROOM_TEST_CONTEXT" => context, "STRONGROOM_TEST_DATABASE_URL" => nil,
           "STRONGROOM_TEST_GEM_VERSION" => package.spec.version.to_s,
           "GEM_HOME" => home, "GEM_PATH" => [home, *available_paths].uniq.join(File::PATH_SEPARATOR),
           "BUNDLE_GEMFILE" => gemfile}
    runner = Gem.bin_path("padded_cell", "padded_cell")
    tests = [File.join(__dir__, "package_test.rb")]
    tests.concat(@package_only ? Dir[File.join(ROOT, "test/*_test.rb")].sort :
      [File.join(__dir__, "real_backend_test.rb")])
    Bundler.with_unbundled_env do
      capture("local consumer bundle resolution", env, RbConfig.ruby,
        Gem.bin_path("bundler", "bundle"), "lock", "--local")
      status = IntegrationProcess.run(env, RbConfig.ruby, "-rbundler/setup", "-I#{ROOT}/test", runner,
        "-j", "1", "--timeout", "30", *tests,
        timeout: 90, output: $stdout, errors: $stderr, directory: @work)
      raise IntegrationFailure, "packaged gem tests failed" unless status.success?
    end
  end

  def verify_database
    snapshot = JSON.parse(sql(File.read(File.join(FIXTURES, "verification.sql"))))
    # Imports: users, admin and the recovered one by the CLI, and one through
    # the service API. Registrations kept: rails-7 and the three the change,
    # recovery and suspension tests verify by link. Argon2id rows: four imports
    # upgraded or recovered, rails-7, the suspended registration, and an old
    # plus a new credential for each changed or recovered registration.
    # Rotations: two explicit, one by the password change.
    expected = {"principals" => 8, "receipts" => 4, "registrations" => 4, "verified_registrations" => 4,
                "upgraded_credentials" => 11, "upgrade_events" => 4, "rotations" => 3, "live_sessions" => 0}
    raise IntegrationFailure, "post-test database invariants failed: #{snapshot}" unless snapshot == expected
    puts "Database verified: four imports and four verified registrations, four bcrypt upgrades, " \
      "a password change and two recoveries, three rotations, zero live sessions."
  end

  def verify_metrics
    reply = admin_get("/admin/metrics")
    raise IntegrationFailure, "admin metrics unavailable" unless reply&.code == "200"
    logins = reply.body.scan(/^strongroom_login_total\{outcome="([a-z_]+)"\} (\d+)$/)
      .to_h { |outcome, count| [outcome, Integer(count, 10)] }
    others = reply.body.scan(/^(strongroom_[a-z_]+_total) (\d+)$/).to_h { |name, count| [name, Integer(count, 10)] }
    # Two wrong passwords, the identity budget's burst, an unverified login, a
    # suspended one and four old passwords after a change or recovery. Three
    # of the successes are the device test's.
    refusals = 7 + @limits.fetch("identity_burst")
    expected = {"success" => 22, "refused" => refusals, "invalid" => 0, "forbidden" => 1,
                "throttled_client" => 0, "throttled_global" => 0, "throttled_identity" => 1,
                "busy" => 0, "unavailable" => 0, "error" => 0}
    unless logins == expected && !others.empty? && others.values.all?(&:zero?)
      raise IntegrationFailure, "daemon metrics #{logins} #{others} differ from the expected #{expected}"
    end
    families = "registration|registration_cancel|verification_issue|verify|recovery_issue|recovery|password_change|" \
      "account_control|import"
    service = reply.body.scan(/^(strongroom_(?:#{families})_total)\{outcome="([a-z_]+)"\} (\d+)$/)
      .to_h { |name, outcome, count| ["#{name}:#{outcome}", Integer(count, 10)] }.select { |_, count| count.positive? }
    expected_service = {"strongroom_registration_total:created" => 7, "strongroom_registration_total:replayed" => 1,
                        "strongroom_registration_total:refused" => 3, "strongroom_registration_cancel_total:cancelled" => 3,
                        "strongroom_registration_cancel_total:refused" => 2,
                        "strongroom_verification_issue_total:issued" => 4,
                        "strongroom_verification_issue_total:refused" => 2, "strongroom_verify_total:verified" => 4,
                        "strongroom_verify_total:already_verified" => 1, "strongroom_verify_total:invalid" => 1,
                        "strongroom_verify_total:forbidden" => 1,
                        "strongroom_recovery_issue_total:issued" => 2, "strongroom_recovery_issue_total:refused" => 3,
                        "strongroom_recovery_total:recovered" => 2, "strongroom_recovery_total:invalid" => 1,
                        "strongroom_recovery_total:invalid_password" => 1,
                        "strongroom_password_change_total:changed" => 1,
                        "strongroom_password_change_total:refused" => 1,
                        "strongroom_password_change_total:invalid_password" => 1,
                        "strongroom_account_control_total:suspended" => 1,
                        "strongroom_account_control_total:unchanged" => 1,
                        "strongroom_account_control_total:reinstated" => 1,
                        "strongroom_account_control_total:revoked" => 2,
                        "strongroom_account_control_total:renamed" => 1,
                        "strongroom_account_control_total:refused" => 1,
                        "strongroom_import_total:created" => 1, "strongroom_import_total:replayed" => 1,
                        "strongroom_import_total:replaced" => 1, "strongroom_import_total:refused" => 1}
    unless service == expected_service
      raise IntegrationFailure, "service metrics #{service} differ from the expected #{expected_service}"
    end
    puts "Metrics verified: 22 logins, #{refusals} refusals, 1 forbidden, 1 identity throttle, " \
      "no client/global throttles, busy answers, timeouts or errors; registration, link, recovery and " \
      "password change outcomes exact."
  end
end

Signal.trap("TERM") { raise Interrupt, "integration interrupted" }

begin
  unless ARGV.empty? || ARGV == ["--package-only"]
    raise IntegrationFailure, "usage: integration/run.rb [--package-only]"
  end
  Dir.chdir(RealBackendValidation::ROOT) {
    RealBackendValidation.new(package_only: ARGV == ["--package-only"]).run
  }
rescue Interrupt
  warn "real-backend validation interrupted"
  exit 130
rescue IntegrationFailure => error
  warn error.message
  exit 1
rescue StandardError => error
  warn "integration harness failed (#{error.class}); command details suppressed"
  exit 1
end
