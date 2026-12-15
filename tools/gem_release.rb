# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "net/http"
require "rubygems/package"
require "tmpdir"

# Pulls one gem's GitHub release (CI attaches the built gems to it), verifies it
# and publishes it to RubyGems. Publication stays a deliberate local act.
class GemRelease
  REPOSITORY = "seuros/strongroom"
  HOST = "https://rubygems.org"
  Artifact = Data.define(:path, :platform, :sha256)
  class Error < StandardError; end

  attr_reader :gem, :root, :tag_prefix

  # The block checks one extracted platform gem; without it only the source gem is accepted.
  def initialize(gem:, version:, tag_prefix:, root:, &platform_check)
    @gem, @default_version, @tag_prefix, @root, @platform_check = gem, version, tag_prefix, root, platform_check
  end

  # Builds a gemspec outside Bundler, so the archive is RubyGems' own work on the staged files.
  def self.build(gemspec, output, directory:, env: {})
    FileUtils.mkdir_p(File.dirname(output))
    built = unbundled(env, Gem.ruby, "-S", "gem", "build", gemspec, "--output", output, chdir: directory)
    raise Error, "gem build failed: #{File.basename(output)}" unless built

    output
  end

  # `system` outside any Bundler environment, so `gem` acts as RubyGems alone would.
  def self.unbundled(*command, **options)
    defined?(Bundler) ? Bundler.with_unbundled_env { system(*command, **options) } : system(*command, **options)
  end

  def version(requested = nil)
    value = requested ? requested.delete_prefix(tag_prefix) : @default_version
    unless Gem::Version.correct?(value) && Gem::Version.new(value).to_s == value
      raise Error, "use a canonical gem version or a #{tag_prefix}-prefixed release tag"
    end

    value
  end

  def tag(release_version) = "#{tag_prefix}#{release_version}"

  # rake gems:fetch, gems:push_all and gems:push, as in hailer.
  def define_tasks
    release = self
    Object.new.extend(Rake::DSL).instance_exec do
      namespace :gems do
        desc "Fetch and checksum-verify the GitHub release's #{release.gem} gems into pkg/ (default: current version)"
        task(:fetch, [:tag]) { |_task, args| release.fetch(args[:tag]) }

        desc "Fetch verified release gems and push every platform to RubyGems (resumable)"
        task(:push_all, [:tag]) { |_task, args| release.push_all(args[:tag]) }

        desc "Alias for gems:push_all"
        task(:push, [:tag]) { |_task, args| release.push_all(args[:tag]) }
      end
    end
  end

  def verify(directory, release_version)
    checksums = {}
    File.foreach(File.join(directory, "SHA256SUMS")) do |line|
      match = /\A([a-f0-9]{64})[ \t]+\*?(#{Regexp.escape(gem)}-[^\/\\\s]+\.gem)\n?\z/.match(line)
      raise Error, "invalid release checksum entry" unless match
      raise Error, "duplicate release checksum entry" if checksums.key?(match[2])

      checksums[match[2]] = match[1]
    end
    files = Dir.children(directory).grep(/\.gem\z/).sort
    raise Error, "release gems and checksum entries differ" if files.empty? || files != checksums.keys.sort

    artifacts = files.map do |name|
      path = File.join(directory, name)
      raise Error, "checksum mismatch: #{name}" unless Digest::SHA256.file(path).hexdigest == checksums.fetch(name)

      package = Gem::Package.new(path)
      package.verify
      spec = package.spec
      unless spec.name == gem && spec.version.to_s == release_version && spec.file_name == name
        raise Error, "unexpected release gem: #{name}"
      end
      check_platform(package, spec.platform.to_s) unless spec.platform.to_s == "ruby"
      Artifact.new(path: path, platform: spec.platform.to_s, sha256: checksums.fetch(name))
    end
    raise Error, "release has no source-platform gem" unless artifacts.any? { it.platform == "ruby" }

    artifacts.sort_by { [(it.platform == "ruby") ? 0 : 1, it.platform] }
  rescue SystemCallError, Gem::Package::Error => error
    raise Error, error.message
  end

  def check_platform(package, platform)
    raise Error, "#{gem} has no platform gems: #{platform}" unless @platform_check

    Dir.mktmpdir("#{gem}-release-gem") do |directory|
      package.extract_files(directory)
      @platform_check.call(directory, platform)
    end
  end

  def fetch(requested = nil)
    release_version = version(requested)
    destination = File.join(root, "pkg")
    FileUtils.mkdir_p(destination)
    Dir.mktmpdir("#{gem}-release") do |directory|
      downloaded = system("gh", "release", "download", tag(release_version), "--repo", REPOSITORY,
        "--pattern", "#{gem}-#{release_version}*.gem", "--pattern", "SHA256SUMS", "--dir", directory)
      raise Error, "GitHub release download failed" unless downloaded

      artifacts = verify(directory, release_version)
      copied = artifacts.map do |artifact|
        path = File.join(destination, File.basename(artifact.path))
        FileUtils.cp(artifact.path, path)
        artifact.with(path: path)
      end
      FileUtils.cp(File.join(directory, "SHA256SUMS"), destination)
      puts "Verified #{copied.size} #{gem} gems for #{tag(release_version)} in #{destination}"
      copied
    end
  end

  def published_versions
    uri = URI("#{HOST}/api/v1/versions/#{gem}.json")
    response = Net::HTTP.start(uri.hostname, uri.port, use_ssl: true, open_timeout: 5, read_timeout: 15) do |http|
      http.get(uri.request_uri)
    end
    return [] if response.code == "404"
    raise Error, "RubyGems version lookup returned HTTP #{response.code}" unless response.code == "200"

    document = JSON.parse(response.body)
    raise Error, "invalid RubyGems version response" unless document.is_a?(Array) && document.all?(Hash)

    document
  end

  # A partial publication can be resumed, but never replace an existing
  # version/platform with different bytes.
  def pending(artifacts, versions, release_version)
    artifacts.reject do |artifact|
      existing = versions.find { it["number"] == release_version && it["platform"] == artifact.platform }
      next false unless existing
      raise Error, "RubyGems already has different bytes for #{artifact.platform}" unless existing["sha"] == artifact.sha256

      puts "Already published: #{File.basename(artifact.path)}"
      true
    end
  end

  def push_all(requested = nil) = publish(fetch(requested), version(requested))

  # Pushes fetched, verified artifacts; versions RubyGems already has with the same bytes are skipped.
  def publish(artifacts, release_version = version)
    pending(artifacts, published_versions, release_version).each do |artifact|
      pushed = self.class.unbundled(Gem.ruby, "-S", "gem", "push", artifact.path, "--host", HOST)
      raise Error, "not pushed: #{File.basename(artifact.path)}; rerun gems:push_all to resume" unless pushed
    end
    puts "All #{gem} gems published for #{tag(release_version)}"
  end
end
