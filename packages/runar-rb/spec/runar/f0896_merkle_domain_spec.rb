# frozen_string_literal: true

require 'spec_helper'

# F-0896: the Merkle root mocks took any depth, index and proof length. The
# compiler refuses a depth outside 1..64, and the script aborts on an index
# outside [0, 2^depth) and on a proof that is not 32 * depth bytes (executed in
# packages/runar-testing/src/__tests__/r120-merkle-index-domain.test.ts).
RSpec.describe 'F-0896: Merkle root domain' do
  include Runar::Builtins

  %i[merkle_root_sha256 merkle_root_hash256].each do |name|
    it "#{name} refuses what the script refuses" do
      leaf = '11' * 32
      proof = '22' * 64
      expect(send(name, leaf, proof, 3, 2).length).to eq(64) # the last leaf is in the domain
      [4, -1, 1 << 40].each do |index|
        expect { send(name, leaf, proof, index, 2) }.to raise_error(ArgumentError, /is outside \[0, 2\^2\)/)
      end
      [32, 63, 65].each do |len|
        expect { send(name, leaf, '22' * len, 0, 2) }
          .to raise_error(ArgumentError, /expected exactly 64 \(32 \* depth\)/)
      end
      [0, -1, 65].each do |depth|
        expect { send(name, leaf, '', 0, depth) }
          .to raise_error(ArgumentError, /depth must be between 1 and 64/)
      end
      expect(send(name, leaf, '00' * (64 * 32), 2**63 - 1, 64).length).to eq(64) # depth 64 is allowed
    end
  end
end
