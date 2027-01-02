# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# #244: the SDK keeps stateFields[].invariant. Only a literal true sets it; an
# absent flag (an older artifact, or a field that may change) reads as false,
# and so does a malformed one.
RSpec.describe Runar::SDK::RunarArtifact do
  it 'loads the invariant flag of a state field' do
    base = { 'type' => 'bigint', 'index' => 0, 'ctorParamIndex' => 0 }
    artifact = described_class.from_hash(
      'contractName' => 'C',
      'stateFields' => [
        base.merge('name' => 'keep', 'invariant' => true),
        base.merge('name' => 'n'),
        base.merge('name' => 'bad', 'invariant' => 'true')
      ]
    )
    expect(artifact.state_fields.map(&:invariant)).to eq([true, false, false])
  end
end
