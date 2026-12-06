# frozen_string_literal: true

# F-0155 (AG-BUG-071): WhatsOnChainProvider#get_contract_utxo decided
# "no UTXO" with e.message.include?('404'). The api_get error message carries
# the HTTP status and the response body, so a genuine HTTP 500 whose body
# mentions 404 (for example an upstream error echoing a script hash that
# contains the digits 404) was reported as "no contract UTXO" instead of an
# error.
#
# Proves, with a stubbed Net::HTTP: get_contract_utxo returns nil only for a
# real HTTP 404 status; a 500 whose body contains "404" raises; a 500 for a
# script hash containing "404" raises; a network error (no HTTP status) for
# such a hash propagates; an empty 200 listing is still nil.
# Does NOT prove: anything about the live WoC API's status codes, or about
# other providers.

require 'spec_helper'
require 'runar/sdk'

RSpec.describe Runar::SDK::WhatsOnChainProvider do
  hash404 = "ab404cd0#{'0' * 56}"
  hash_plain = "ab#{'0' * 62}"

  def stub_status(klass, code, body)
    fake = Object.new
    fake.define_singleton_method(:use_ssl=) { |_v| nil }
    fake.define_singleton_method(:request) do |_req|
      resp = klass.new('1.1', code, 'msg')
      resp.instance_variable_set(:@read, true)
      resp.instance_variable_set(:@body, body)
      resp
    end
    allow(Net::HTTP).to receive(:new).and_return(fake)
  end

  it 'raises on HTTP 500 whose body contains 404' do
    stub_status(Net::HTTPInternalServerError, '500', "upstream error for #{hash404}: 404 not found")
    expect { described_class.new.get_contract_utxo(hash_plain) }.to raise_error(RuntimeError, /\(500\)/)
  end

  it 'raises on HTTP 500 for a script hash containing 404' do
    stub_status(Net::HTTPInternalServerError, '500', 'Internal Server Error')
    expect { described_class.new.get_contract_utxo(hash404) }.to raise_error(RuntimeError, /\(500\)/)
  end

  it 'returns nil on a genuine HTTP 404' do
    stub_status(Net::HTTPNotFound, '404', 'Not Found')
    expect(described_class.new.get_contract_utxo(hash404)).to be_nil
  end

  it 'returns nil for an empty 200 listing' do
    stub_status(Net::HTTPOK, '200', '[]')
    expect(described_class.new.get_contract_utxo(hash404)).to be_nil
  end

  it 'propagates a network error for a script hash containing 404' do
    fake = Object.new
    fake.define_singleton_method(:use_ssl=) { |_v| nil }
    fake.define_singleton_method(:request) { |_req| raise Errno::ECONNREFUSED, 'connect 404' }
    allow(Net::HTTP).to receive(:new).and_return(fake)
    expect { described_class.new.get_contract_utxo(hash404) }.to raise_error(Errno::ECONNREFUSED)
  end
end
