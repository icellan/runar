# frozen_string_literal: true

require_relative '../spec_helper'
require_relative 'PackUnpack.runar'

RSpec.describe PackUnpack do
  let(:c) { PackUnpack.new('aa') }

  it 'packs to the minimal encoding and unpacks any width' do
    expect do
      c.check_pack(5, '05aa')
      c.check_pack(0, 'aa')
      c.check_pack(-128, '8080aa')
      c.check_unpack('0500', 5)
    end.not_to raise_error
  end

  it 'rejects the padded encoding' do
    expect { c.check_pack(5, '0500aa') }.to raise_error(RuntimeError, /assertion failed/)
  end
end
