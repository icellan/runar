require 'runar'

# ByteStringIndex -- data[i] on a ByteString is the unsigned value of the byte
# at index i, and fails when there is no such byte (F-1420). See
# ByteStringIndex.runar.ts.
class ByteStringIndex < Runar::StatefulSmartContract
  prop :last, Bigint

  def initialize(last)
    super(last)
    @last = last
  end

  params data: ByteString, i: Bigint
  def byte_at(data, i)
    return data[i]
  end

  runar_public data: ByteString, i: Bigint
  def store(data, i)
    @last = data[i]
  end

  runar_public data: ByteString, i: Bigint, first: Bigint, value: Bigint
  def check(data, i, first, value)
    assert data[0] == first
    assert byte_at(data, i) == value
  end

  runar_public data: ByteString, total: Bigint
  def sum_first(data, total)
    sum = 0
    for i in 0...3
      sum = sum + data[i]
    end
    assert sum == total
  end
end
