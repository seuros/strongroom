# frozen_string_literal: true

require "openssl"
require "socket"

class LocalServer
  attr_reader :port

  def self.closed_port
    server = TCPServer.new("127.0.0.1", 0)
    server.addr[1]
  ensure
    server&.close
  end

  def self.reply(status: "200 OK", headers: {}, body: "")
    defaults = {"Content-Type" => "application/json", "Cache-Control" => "no-store", "Content-Length" => body.bytesize}
    head = defaults.merge(headers).compact.map { |name, value| "#{name}: #{value}\r\n" }.join
    "HTTP/1.1 #{status}\r\n#{head}\r\n#{body}"
  end

  def self.self_signed
    key = OpenSSL::PKey::EC.generate("prime256v1")
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = OpenSSL::BN.rand(64)
    cert.subject = cert.issuer = OpenSSL::X509::Name.parse("/CN=127.0.0.1")
    cert.public_key = key
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    extensions = OpenSSL::X509::ExtensionFactory.new(cert, cert)
    cert.add_extension(extensions.create_extension("subjectAltName", "IP:127.0.0.1,DNS:localhost"))
    cert.add_extension(extensions.create_extension("basicConstraints", "CA:FALSE", true))
    cert.sign(key, "SHA256")
    context = OpenSSL::SSL::SSLContext.new
    context.cert, context.key = cert, key
    context
  end

  def initialize(tls: nil, &handler)
    @tcp = TCPServer.new("127.0.0.1", 0)
    @port = @tcp.addr[1]
    @listener = tls ? OpenSSL::SSL::SSLServer.new(@tcp, tls) : @tcp
    @handler = handler
    @lock = Mutex.new
    @connections, @handshake_failures, @requests, @workers = 0, 0, [], []
    @acceptor = Thread.new { accept_loop }
  end

  def endpoint(scheme = "http") = "#{scheme}://127.0.0.1:#{port}"
  def connections = @lock.synchronize { @connections }
  def handshake_failures = @lock.synchronize { @handshake_failures }
  def requests = @lock.synchronize { @requests.dup }

  def close
    [@acceptor, *@lock.synchronize { @workers.dup }].each(&:kill)
    @listener.close
  rescue IOError
    nil
  end

  private

  def accept_loop
    loop do
      begin
        socket = @listener.accept
      rescue OpenSSL::SSL::SSLError, SystemCallError
        @lock.synchronize { @handshake_failures += 1 }
        next
      end
      @lock.synchronize do
        @connections += 1
        @workers << Thread.new(socket) { |client| serve(client) }
      end
    end
  rescue IOError
    nil
  end

  def serve(client)
    while (request = read_request(client))
      @lock.synchronize { @requests << request }
      break unless @handler.call(client, request)
    end
  rescue IOError, SystemCallError, OpenSSL::SSL::SSLError
    nil
  ensure
    begin
      client.close
    rescue IOError, SystemCallError, OpenSSL::SSL::SSLError
      nil
    end
  end

  def read_request(client)
    head = client.gets("\r\n\r\n") or return nil
    line, *fields = head.split("\r\n")
    headers = fields.to_h do |field|
      name, value = field.split(":", 2)
      [name.downcase, value.to_s.strip]
    end
    length = headers["content-length"].to_i
    {line: line, headers: headers, body: length.positive? ? client.read(length) : ""}
  end
end
