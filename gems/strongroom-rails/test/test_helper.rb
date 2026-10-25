# frozen_string_literal: true

gem "minitest", "~> 6.0"
require "minitest/autorun"
require "securerandom"
require "yaml"
require "strongroom"

module Fixtures
  def fixture(name)
    JSON.parse(File.read(File.join(__dir__, "fixtures", "#{name}.json")))
  end

  def wire = "sr1_#{Base64.urlsafe_encode64("\x01" * 32, padding: false)}"

  ENDPOINT = "https://auth.example.test"
  SERVICE_ENDPOINT = "http://127.0.0.1:8082"
  SERVICE_KEY = "srk1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
  ISSUER = "urn:strongroom:synthetic-test"

  def client(transport, namespace: "users", org_id: fixture("session")["org_id"], app_id: fixture("session")["app_id"],
    service: nil)
    options = service ? {service_endpoint: SERVICE_ENDPOINT, service_key: SERVICE_KEY, service_transport: service} : {}
    Strongroom::Client.new(endpoint: ENDPOINT, issuer: ISSUER, namespace: namespace,
                      org_id: org_id, app_id: app_id, transport: transport, **options)
  end

  # MOCKED: the kernel's service listener, answering from a queue.
  def service_transport(*responses) = QueueTransport.new(*responses, endpoint: SERVICE_ENDPOINT)

  def response(status: 200, data: nil, headers: {})
    defaults = {"cache-control" => "no-store", "content-type" => "application/json"}
    Strongroom::TransportResponse.new(status: status, headers: defaults.merge(headers),
                                  body: data.nil? ? "" : JSON.generate(data))
  end
end

require_relative "support/transport"
