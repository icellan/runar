# frozen_string_literal: true

require 'spec_helper'
require 'json'
require 'socket'
require 'runar/sdk'

# F-0073 / X-0001: RPCProvider spoke plaintext HTTP only and sent the node's
# user and password as HTTP Basic, which is not encrypted, to any host. There
# was no way to reach a node over https.
#
# Proves: the URL vectors every tier replays (conformance/sdk-rpc/url-vectors.json)
# that a host and a port can express: a refused host never opens a connection, an
# allowed one does; use_ssl: true opens the connection with TLS and certificate
# verification, and puts no credentials on the wire before the handshake.
# Does not prove a full handshake with a real node, or anything about a DNS or
# hosts-file override of `localhost`.
RSpec.describe 'F-0073: RPCProvider and plaintext credentials' do
  path = File.expand_path('../../../../conformance/sdk-rpc/url-vectors.json', __dir__)
  vectors = JSON.parse(File.read(path)).fetch('vectors').filter_map do |v|
    m = %r{\A(https?)://([^/]*?)(?::(\d+))?(?:/.*)?\z}i.match(v['url'])
    next if m.nil? || !%w[allowed plaintext].include?(v['verdict'])

    { tls: m[1].casecmp?('https'), host: m[2], port: (m[3] || 80).to_i,
      creds: v['credentials'], verdict: v['verdict'], url: v['url'] }
  end

  it 'replays most of the shared vectors' do
    expect(vectors.count { |v| v[:verdict] == 'plaintext' }).to be >= 10
    expect(vectors.count { |v| v[:verdict] == 'allowed' }).to be >= 10
  end

  vectors.each do |v|
    it "#{v[:url]} (credentials: #{v[:creds]}): #{v[:verdict]}" do
      user, pass = v[:creds] ? %w[user s3cret] : ['', '']
      provider = Runar::SDK::RPCProvider.new(
        host: v[:host], port: v[:port], username: user, password: pass, use_ssl: v[:tls]
      )
      if v[:verdict] == 'allowed'
        expect(Net::HTTP).to receive(:start) do |host, port, opts|
          expect(host).to eq(v[:host].delete('[]'))
          expect(port).to eq(v[:port])
          expect(opts[:use_ssl]).to be v[:tls]
          expect(opts[:verify_mode]).to eq(OpenSSL::SSL::VERIFY_PEER)
          double(body: '{"result":"00","error":null}', code: '200')
        end
        expect(provider.get_raw_transaction('00')).to eq('00')
      else
        expect(Net::HTTP).not_to receive(:start)
        expect { provider.get_raw_transaction('00') }
          .to raise_error(ArgumentError, /refusing to send RPC credentials over plaintext http to non-loopback host/)
      end
    end
  end

  it 'opens a TLS connection with use_ssl: true' do
    server = TCPServer.new('127.0.0.1', 0)
    seen = nil
    thread = Thread.new do
      client = server.accept
      seen = client.readpartial(4096)
      client.close
    end
    provider = Runar::SDK::RPCProvider.new(host: '127.0.0.1', port: server.addr[1], password: 's3cret', use_ssl: true)
    expect { provider.get_raw_transaction('00') }.to raise_error(StandardError)
    thread.join
    expect(seen.getbyte(0)).to eq(0x16) # TLS handshake record
    expect(seen).not_to include('Authorization')
  ensure
    server&.close
  end

  it 'regtest passes use_ssl through' do
    provider = Runar::SDK::RPCProvider.regtest(host: 'node.example', use_ssl: true)
    expect(Net::HTTP).to receive(:start).with('node.example', 18_332, hash_including(use_ssl: true))
                                        .and_return(double(body: '{"result":"00","error":null}', code: '200'))
    expect(provider.get_raw_transaction('00')).to eq('00')
  end
end
