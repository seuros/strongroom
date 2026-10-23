# frozen_string_literal: true

class IntegrationFailure < StandardError; end

class IntegrationProcess
  attr_reader :status

  def self.run(env, *argv, timeout:, **options)
    process = new(env, *argv, **options)
    process.wait(timeout: timeout)
  ensure
    process&.stop
  end

  def initialize(env, *argv, output: File::NULL, errors: File::NULL, directory: Dir.pwd)
    @pid = Process.spawn(env, *argv, in: File::NULL, out: output, err: errors,
      chdir: directory, pgroup: true)
  end

  def running?
    @status ||= Process.waitpid2(@pid, Process::WNOHANG)&.last
    @status.nil?
  end

  def wait(timeout:)
    deadline = self.class.now + timeout
    while running?
      raise IntegrationFailure, "integration subprocess exceeded its deadline" if self.class.now >= deadline
      sleep 0.02
    end
    @status
  end

  def stop
    Process.kill("KILL", -@pid)
  rescue Errno::ESRCH
    nil
  ensure
    unless @status
      _, @status = Process.waitpid2(@pid)
    end
  end

  def self.now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
end
