require 'runar'

# HelperLoopIterShadow -- a private helper whose loop iterator is named like a
# local of the public method that calls it (F-0165). See
# HelperLoopIterShadow.runar.ts.
class HelperLoopIterShadow < Runar::SmartContract
  def initialize
    super()
  end

  params n: Bigint
  def sum_is(n)
    s = 0
    for i in 0...1
      s = s + i
    end
    return s == n
  end

  runar_public a: Bigint, b: Bigint, ex: Bigint
  def live_local(a, b, ex)
    i = a
    i = i + 1
    assert sum_is(b)
    assert i == ex
  end

  runar_public a: Bigint, b: Bigint, ex: Bigint
  def dead_local(a, b, ex)
    i = a
    assert i == ex
    assert sum_is(b)
  end
end
