require 'runar'

# PackUnpack: pack is the minimal script-number encoding, unpack its inverse.
# See the `.runar.ts` port for the rationale.
class PackUnpack < Runar::SmartContract
  prop :suffix, ByteString, readonly: true

  def initialize(suffix)
    super(suffix)
    @suffix = suffix
  end

  runar_public n: Bigint, expected: ByteString
  def check_pack(n, expected)
    assert cat(pack(n), @suffix) == expected
  end

  runar_public data: ByteString, expected: Bigint
  def check_unpack(data, expected)
    assert unpack(data) == expected
  end
end
