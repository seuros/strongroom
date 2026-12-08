# frozen_string_literal: true

# MOCKED: upstream protocol fixtures only. These do not exercise the Rust server.
class QueueTransport
  attr_reader :requests, :endpoint

  def initialize(*responses, endpoint: Fixtures::ENDPOINT)
    @responses, @requests, @endpoint = responses, [], endpoint
  end

  def call(method, path, headers:, body: nil)
    @requests << {method: method, path: path, headers: headers, body: body}
    @responses.shift or raise "unexpected mock request"
  end

  # Scripts the next answers.
  def push(*responses)
    @responses.concat(responses)
    self
  end
end

class StatefulTransport
  include Fixtures
  attr_accessor :available, :revocable
  attr_reader :requests, :token, :bodies

  def initialize(namespace:, metadata:, password:)
    @namespace, @metadata, @password = namespace, metadata, password
    @available, @revocable, @requests, @token = true, true, [], nil
    @bodies, @scripted = [], {}
  end

  # Answers `method suffix` with the block: `authorized:` (the bearer is the
  # live token) and the parsed `body:`. The block may `issue(login: true)`.
  def on(method, suffix, &reply)
    @scripted[[method, suffix]] = reply
    self
  end

  def endpoint = Fixtures::ENDPOINT

  def call(method, path, headers:, body: nil)
    @requests << [method, path]
    return response(status: 503) unless available
    return response(status: 404) unless path.start_with?("/accounts/#{@namespace}/")
    suffix = path.delete_prefix("/accounts/#{@namespace}/")
    authorized = @token && headers["Authorization"] == "Bearer #{@token}"
    @bodies << body
    scripted = @scripted[[method, suffix]]
    return scripted.call(authorized: authorized, body: body && JSON.parse(body)) if scripted
    case [method, suffix]
    when [:post, "auth/login"]
      return response(status: 401) unless JSON.parse(body)["password"] == @password
      issue(login: true)
    when [:get, "me"]
      authorized ? response(data: @metadata) : response(status: 401)
    when [:post, "auth/rotate"]
      authorized ? issue(login: false) : response(status: 401)
    when [:post, "auth/password"]
      passwords = JSON.parse(body)
      return response(status: 401) unless authorized && passwords["current_password"] == @password
      @password = passwords["new_password"]
      issue(login: false)
    when [:delete, "auth/logout"]
      return response(status: 500) unless revocable
      @token = nil if authorized
      response(status: 204)
    else
      response(status: 404)
    end
  end

  def issue(login:)
    @token = "sr1_#{SecureRandom.urlsafe_base64(32, false)}"
    @metadata = @metadata.merge("session_id" => SecureRandom.uuid)
    data = login ? @metadata.slice("session_id", "user_id", "expires_at", "identity_verified") : @metadata
    response(data: data, headers: {"set-cookie" => "__Host-strongroom_session_#{@namespace}=#{@token}; Path=/; Secure; HttpOnly; SameSite=Lax"})
  end
end
