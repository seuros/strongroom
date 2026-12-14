# frozen_string_literal: true

require "digest"
require "ipaddr"
require "openssl"

module Strongroom
  module Delegation
    # Every byte a visible ASCII character: no space, control or non-ASCII byte.
    VISIBLE_ASCII = /\A[\x21-\x7E]*\z/n

    def self.visible_ascii?(value) = value.is_a?(String) && value.b.match?(VISIBLE_ASCII)

    # `application/x-www-form-urlencoded`, read as the WHATWG URL standard
    # (and the Rust SDK) reads it: `&`-separated, empty pieces skipped, the
    # first `=` splits, `+` is a space, valid `%XX` escapes are decoded and
    # anything else is kept; the result is UTF-8 with invalid bytes replaced.
    module Form
      ESCAPE = /%([0-9A-Fa-f]{2})/n

      module_function

      def pairs(input)
        input.to_s.b.split("&").filter_map do |piece|
          next if piece.empty?
          name, value = piece.split("=", 2)
          [decode(name), decode(value || "")]
        end
      end

      # The single value of `name`: nil when absent, :repeated when repeated.
      def single(pairs, name)
        values = pairs.filter_map { |key, value| value if key == name }
        values.length > 1 ? :repeated : values.first
      end

      def decode(text)
        text.tr("+", " ").gsub(ESCAPE) { Regexp.last_match(1).hex.chr }
          .force_encoding(Encoding::UTF_8).scrub("�")
      end

      # application/x-www-form-urlencoded serialization, as the WHATWG byte
      # serializer writes it (`*-._` and alphanumerics kept, space as `+`).
      def encode(pairs)
        pairs.map { |name, value| "#{component(name)}=#{component(value)}" }.join("&")
      end

      def component(value)
        value.to_s.b.gsub(/[^*\-.0-9A-Z_a-z ]/n) { |byte| format("%%%02X", byte.ord) }.tr(" ", "+")
      end
    end

    # Redirect URI registration and matching for public OAuth clients: `https`
    # with a host; `http` on the loopback IP literals `127.0.0.1` and `[::1]`
    # (RFC 8252 §7.3); `http://localhost` (current MCP clients use it); a native
    # app's private-use scheme (RFC 8252 §7.1), a lower-case reverse domain name
    # then `:/path`, never `://`. No fragment, no userinfo, at most 512 bytes,
    # visible ASCII only, and no query parameter named like one the
    # authorization response carries, however it is percent-encoded. Matching
    # is exact, except that a registered loopback IP literal, or a `localhost`
    # URI registered without a port, matches the same URI on any port.
    module RedirectURI
      MAX_BYTES = 512
      RESERVED = %w[code state iss error error_description error_uri].freeze
      LOOPBACK_LITERALS = %w[127.0.0.1 [::1]].freeze
      HOST = /\A[A-Za-z0-9\-._~!$&'()*+,;=]+\z/
      SCHEME_LABEL = /\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z/

      module_function

      # :https, :loopback_ip, :localhost or :private_use, or nil when it cannot
      # be registered.
      def kind(uri)
        return unless uri.is_a?(String) && (1..MAX_BYTES).cover?(uri.bytesize) && Delegation.visible_ascii?(uri)
        return if uri.include?("#")
        raw = parts(uri)
        unless raw
          _, path = private_use(uri)
          return unless path
          return :private_use unless reserved?(uri.split("?", 2)[1])
          return
        end
        return if raw[:authority].include?("@") || raw[:host].empty?
        return unless raw[:port].nil? || valid_port?(raw[:port])
        return unless host?(raw[:host])
        kind = if raw[:https] then :https
        elsif LOOPBACK_LITERALS.include?(raw[:host]) then :loopback_ip
        elsif raw[:host] == "localhost" then :localhost
        end
        return unless kind
        _, query = raw[:rest].split("?", 2)
        kind unless reserved?(query)
      end

      def reserved?(query) = Form.pairs(query).any? { |name, _| RESERVED.any? { name.casecmp?(it) } }

      def valid?(uri) = !kind(uri).nil?

      # Whether `requested` (itself registrable) matches the registered URI.
      def matches?(registered, requested)
        requested_kind = kind(requested) or return false
        return true if registered == requested
        return false unless %i[loopback_ip localhost].include?(requested_kind) && kind(registered) == requested_kind
        left, right = parts(registered), parts(requested)
        any_port = requested_kind == :loopback_ip || left[:port].nil?
        any_port && left[:host] == right[:host] && left[:rest] == right[:rest]
      end

      # The scheme of a registrable private-use URI ("com.example.app:/cb"
      # gives "com.example.app"), or nil.
      def private_use_scheme(uri) = (private_use(uri)&.first if kind(uri) == :private_use)

      # The domain a private-use scheme names, labels reversed
      # ("com.example.app:/cb" gives "app.example.com"), to compare with the
      # host of the client's own URI; nil for any other URI.
      def private_use_domain(uri) = private_use_scheme(uri)&.split(".")&.reverse&.join(".")

      # [scheme, whether `:/path` without an authority follows] when the
      # scheme is a lower-case reverse domain name: at least two labels of
      # `a-z`, `0-9` and `-`, none starting or ending with `-`, the first
      # starting with a letter.
      def private_use(uri)
        scheme, separator, rest = uri.partition(":")
        return if separator.empty? || scheme.bytesize > 253 || !scheme.match?(/\A[a-z]/)
        labels = scheme.split(".", -1)
        return unless labels.size >= 2 && labels.all? { it.match?(SCHEME_LABEL) }
        [scheme, rest.start_with?("/") && !rest.start_with?("//")]
      end

      # The raw pieces of an `http(s)://authority/rest` string, unnormalized.
      def parts(uri)
        https = uri.start_with?("https://")
        return unless https || uri.start_with?("http://")
        after = uri.delete_prefix(https ? "https://" : "http://")
        stop = after.index(%r{[/?]}) || after.length
        authority, rest = after[0...stop], after[stop..]
        if authority.start_with?("[")
          close = authority.index("]") or return
          host, tail = authority[0..close], authority[(close + 1)..]
          return unless tail.empty? || tail.start_with?(":")
          port = tail.empty? ? nil : tail[1..]
        else
          host, port = authority.split(":", 2)
        end
        {https: https, authority: authority, host: host.to_s, port: port, rest: rest}
      end

      def valid_port?(port)
        port.match?(/\A[0-9]{1,5}\z/) && (1..65_535).cover?(Integer(port, 10))
      end

      def host?(host)
        return host.match?(HOST) unless host.start_with?("[")
        host.end_with?("]") && IPAddr.new(host[1...-1]).ipv6?
      rescue IPAddr::Error
        false
      end
    end

    # Client identifiers in their URL form: OAuth Client ID Metadata Documents
    # (draft-ietf-oauth-client-id-metadata-document). A registered client has
    # a UUID; a client that publishes a metadata document is identified by
    # that document's URL. Strongroom fetches and judges the document: an
    # adapter only tells the two forms apart, under the same rules.
    module ClientID
      MAX_BYTES = 512
      LABEL = /[a-z0-9](?:[a-z0-9-]*[a-z0-9])?/
      HOST = /\A(?:#{LABEL}(?:\.#{LABEL})*|\[[0-9a-f:.]+\])\z/
      # What a URL parser would percent-encode or rewrite in a path.
      UNWRITTEN = /["<>`{}^\\|]/

      module_function

      # Whether `value` is a URL-form client identifier: `https` with a host
      # and a path; no userinfo, query or fragment; no `.` or `..` segment,
      # however it is percent-encoded; and already in normal form, because it
      # is compared as a string.
      def url?(value)
        return false unless value.is_a?(String) && (1..MAX_BYTES).cover?(value.bytesize) &&
          Delegation.visible_ascii?(value) && value.start_with?("https://")
        rest = value.delete_prefix("https://")
        return false if rest.match?(/[#?]/)
        authority, slash, path = rest.partition("/")
        return false if slash.empty? || authority.include?("@") || path.match?(UNWRITTEN)
        host, port = authority.match(/\A(.*?)(?::(\d*))?\z/).captures
        return false unless host.match?(HOST) && port?(port) && !numeric?(host)
        path.split("/", -1).none? { %w[. ..].include?(it.gsub(/%2e/i, ".")) }
      end

      # No port, or one a parser would keep as written.
      def port?(port) = port.nil? || (port.match?(/\A[1-9]\d{0,4}\z/) && port != "443" && port.to_i <= 65_535)

      # A host a parser would read as an IPv4 address and rewrite, unless it
      # is already the dotted quad it would write.
      def numeric?(host)
        last = host.split(".").last.to_s
        return false unless last.match?(/\A(?:\d+|0x\h*)\z/i)
        quad = host.split(".")
        !(quad.size == 4 && quad.all? { it.match?(/\A(?:0|[1-9]\d{0,2})\z/) && it.to_i <= 255 })
      end
    end

    # Resource indicators (RFC 8707) in their one canonical spelling: absolute
    # `https` with a host, no userinfo, query or fragment, lower-case host, no
    # default port, no trailing slash after the host, no dot segments.
    module Resource
      MAX_BYTES = 512
      SHAPE = %r{\Ahttps://([^/?#@]+)(/[^?#@]*)?\z}
      LABEL = /\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z/
      PATH = %r{\A(?:/(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-F]{2})*)+\z}

      module_function

      def canonical?(resource)
        return false unless resource.is_a?(String) && (1..MAX_BYTES).cover?(resource.bytesize) &&
          Delegation.visible_ascii?(resource)
        match = SHAPE.match(resource) or return false
        authority, path = match[1], match[2]
        host, port = authority.split(":", 2)
        return false unless host?(host.to_s)
        return false unless port.nil? || (RedirectURI.valid_port?(port) && !port.start_with?("0") && port != "443")
        return true if path.nil?
        path != "/" && path.match?(PATH) && path.split("/", -1).none? { %w[. ..].include?(it) }
      end

      def host?(host)
        labels = host.split(".", -1)
        return false unless labels.all? { it.match?(LABEL) }
        # A numeric last label makes the parser read an IPv4 address: only its
        # dotted-quad spelling is canonical.
        return true unless labels.last.match?(/\A(?:[0-9]+|0x[0-9a-f]*)\z/)
        labels.length == 4 && IPAddr.new(host).ipv4? && IPAddr.new(host).to_s == host
      rescue IPAddr::Error
        false
      end
    end

    # OAuth scope syntax (RFC 6749 §3.3): single-space-separated tokens of
    # NQCHAR, each once. The empty string is the empty set.
    module Scope
      MAX_BYTES = 1024
      TOKEN = /\A[\x21\x23-\x5B\x5D-\x7E]+\z/

      module_function

      def valid?(scope)
        return false unless scope.is_a?(String) && scope.bytesize <= MAX_BYTES
        return true if scope.empty?
        tokens = scope.split(/ /, -1)
        tokens.all? { it.match?(TOKEN) } && tokens.uniq.length == tokens.length
      end

      def tokens(scope) = scope.to_s.split(/ /).reject(&:empty?)

      # Whether every token of `requested` is in `approved`; malformed is never.
      def subset?(requested, approved)
        valid?(requested) && valid?(approved) && (tokens(requested) - tokens(approved)).empty?
      end
    end

    # PKCE (RFC 7636), S256 only.
    module PKCE
      S256 = "S256"
      CHALLENGE = /\A[A-Za-z0-9_-]{43}\z/
      VERIFIER = /\A[A-Za-z0-9\-._~]{43,128}\z/

      module_function

      def challenge?(value) = value.is_a?(String) && value.match?(CHALLENGE)
      def verifier?(value) = value.is_a?(String) && value.match?(VERIFIER)

      def s256_challenge(verifier)
        [Digest::SHA256.digest(verifier)].pack("m0").tr("+/", "-_").delete("=") if verifier?(verifier)
      end

      def verifier_matches?(verifier, challenge)
        derived = s256_challenge(verifier)
        !derived.nil? && challenge?(challenge) && OpenSSL.fixed_length_secure_compare(derived, challenge)
      end
    end
  end
end
