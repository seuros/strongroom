# frozen_string_literal: true

require "digest"
require "json"
require "open3"

require_relative "version"

module Strongroomd
  class Error < StandardError; end
  class BinaryError < Error; end

  # Locates the executables bundled in this platform gem. Never downloads a binary
  # or selects an unrelated one from PATH.
  module Binary
    ROOT = File.expand_path("../..", __dir__)
    OVERRIDES = {"strongroomd" => "STRONGROOM_BINARY", "strongroom-admin" => "STRONGROOM_ADMIN_BINARY"}.freeze
    NAMES = OVERRIDES.keys.freeze

    module_function

    def platform(local = Gem::Platform.local)
      case local.os
      when "darwin"
        cpu = %w[arm64 aarch64].include?(local.cpu) ? "arm64" : local.cpu
        "#{cpu}-darwin"
      when "linux"
        cpu = %w[arm64 aarch64].include?(local.cpu) ? "aarch64" : local.cpu
        "#{cpu}-linux-#{(local.version == "musl") ? "musl" : "gnu"}"
      else
        raise BinaryError, "unsupported Strongroom platform: #{local}"
      end
    end

    # The executable to run: the explicit override when its variable is set,
    # otherwise the bundled one.
    def path(name = "strongroomd", env: ENV, root: ROOT)
      variable = OVERRIDES.fetch(name) { raise BinaryError, "unknown Strongroom executable: #{name}" }
      return override(name, variable, env.fetch(variable)) if env.key?(variable)

      bundled(name, root: root)
    end

    # Accepts an override only when it reports exactly this gem's version.
    def override(name, variable, value)
      candidate = File.expand_path(value)
      executable!(candidate, variable)
      output, status = Open3.capture2e(candidate, "--version")
      expected = "#{name} #{Strongroomd::VERSION}"
      raise BinaryError, "#{variable} must be #{expected}" unless status.success? && output.strip == expected

      candidate
    rescue SystemCallError
      raise BinaryError, "#{variable} must be #{name} #{Strongroomd::VERSION}"
    end

    # The vendored executable, after checking it against the gem's release manifest.
    def bundled(name, root: ROOT, platform: self.platform)
      directory = File.join(root, "vendor", platform)
      candidate = File.join(directory, "bin", name)
      executable!(candidate, OVERRIDES.fetch(name))
      manifest = JSON.parse(File.read(File.join(directory, "manifest.json")))
      digests = manifest["sha256"]
      unless manifest["version"] == Strongroomd::VERSION && manifest["platform"] == platform &&
          digests.is_a?(Hash) && digests[name] == Digest::SHA256.file(candidate).hexdigest
        raise BinaryError, "bundled #{name} does not match its release manifest"
      end
      candidate
    rescue SystemCallError, JSON::ParserError
      raise BinaryError, "missing or invalid Strongroom binary manifest; reinstall the platform gem"
    end

    # Replaces this process with the executable `name`, as its launcher in exe/
    # does; when none can be run, says why and exits 1.
    def launch(name, argv = ARGV)
      exec([path(name), name], *argv)
    rescue BinaryError, SystemCallError => error
      warn error.message
      exit 1
    end

    def executable!(candidate, variable)
      return if File.file?(candidate) && File.executable?(candidate)

      raise BinaryError, "no executable at #{candidate}; install the platform gem or set #{variable}"
    end
  end
end
