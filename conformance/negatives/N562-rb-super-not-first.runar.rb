# F-0776: super() is not the first statement of the constructor.
require 'runar'

class C < Runar::SmartContract
  prop :y, Bigint

  def initialize(y)
    @y = y
    super(y)
  end

  runar_public x: Bigint
  def unlock(x)
    assert x == @y
  end
end
