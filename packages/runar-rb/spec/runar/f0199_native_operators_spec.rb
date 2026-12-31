# frozen_string_literal: true

# F-0199: native operators in a contract method follow Script, not Ruby.
#
# The table packages/runar-zig/src/fixtures/f0199-native-operators-onchain.json
# was derived on @bsv/sdk Spend and cross-checked on go-sdk.
#
# Proves: for every row, chained ones included, a contract method that spells
# the operators natively gets the script's value or raises where the script
# fails; the same holds for literal operands, operator assignment and byte
# strings; a contract whose source cannot be read is refused when it uses them.
# Does not prove: operands outside the table, or operators in code that is not a
# method of a Runar contract class (test code keeps Ruby's operators).

require 'json'
require 'spec_helper'

F0199_ROWS = JSON.parse(
  File.read(File.expand_path('../../../runar-zig/src/fixtures/f0199-native-operators-onchain.json', __dir__))
)['rows'].freeze

class F0199Ops < Runar::SmartContract
  runar_public a: Bigint, b: Bigint
  def op_shl(a, b)
    a << b
  end

  params a: Bigint, b: Bigint
  def op_shr(a, b)
    a >> b
  end

  def op_and(a, b) = a & b
  def op_or(a, b) = a | b
  def op_xor(a, b) = a ^ b
  def op_not(a) = ~a
  def op_neg(a) = -a
  def op_add(a, b) = a + b
  def op_sub(a, b) = a - b
  def op_mul(a, b) = a * b
  def op_div(a, b) = a / b
  def op_mod(a, b) = a % b
  def op_eq(a, b) = a == b
  def op_ne(a, b) = a != b
  def op_lt(a, b) = a < b
  def op_le(a, b) = a <= b
  def op_gt(a, b) = a > b
  def op_ge(a, b) = a >= b
  def op_abs(a) = abs(a)
  def op_safediv(a, b) = safediv(a, b)
  def op_safemod(a, b) = safemod(a, b)
  def op_divmod(a, b) = divmod(a, b)
  def op_num2bin(a, b) = num2bin(a, b)
  def op_pack(a) = pack(a)

  def power(a, b) = a**b
  def literals = 5 & 256

  def assigned(a, b)
    a <<= b
    a >>= b
    a >>= b
    a |= 256
    a
  end

  def calls_helper(a) = helper(a)

  private

  def helper(a)
    a % 2
  end
end

class F0199Counter < Runar::StatefulSmartContract
  prop :count, Bigint
  prop :cells, [Bigint, 2]

  def initialize(count)
    super(count)
    @count = count
    @cells = [count, count]
  end

  runar_public
  def halve
    @count >>= 1
  end

  runar_public
  def restore
    @count = @count | 5
  end

  runar_public
  def or_zero
    @count = @count | 0
  end

  runar_public
  def both
    @count = (@count >> 1) | 5
  end

  runar_public
  def halve_cell
    @cells[0] = @cells[0] >> 1
  end

  runar_public
  def emit
    add_output(1 >> 1, @count >> 1)
  end

  runar_public
  def outer
    halve # an inlined call, not a spend of its own
    @count = @count | 5
  end
end

module F0199Outer
  SIBLING = 1

  module Inner
    NEAR = 2

    class Nested < Runar::SmartContract
      OWN = 4

      def shifts(a) = [a >> SIBLING, a >> NEAR, a >> OWN]

      def frozen_literal(a)
        ['literal'.frozen?, a >> 1]
      end

      def continued(a) = a.abs
        .then { |x| x >> 1 }

      def continued_operator(a) = (a >> 1)
        .then { |x| x + 1 }

      def after_comment(a) = a.abs
        # a comment does not end the method
        .then { |x| ~x }
    end
  end
end

RSpec.describe 'F-0199 native operators' do
  def abort_or
    yield
  rescue RuntimeError, ArgumentError, ZeroDivisionError
    'abort'
  end

  def run_row(rpn)
    c = F0199Ops.new
    stack = []
    rpn.each do |t|
      if t.match?(/\A-?\d+\z/)
        stack.push(t.to_i)
      else
        stack.push(c.send("op_#{t}", *stack.pop(%w[not neg abs pack].include?(t) ? 1 : 2)))
      end
    end
    stack.pop
  end

  F0199_ROWS.each do |row|
    it row['rpn'].join(' ') do
      got = abort_or { run_row(row['rpn']) }
      if row['bytes'] == 'abort' || !row.key?('num')
        expect(got).to eq(row['bytes'])
      else
        got = { true => 1, false => 0 }.fetch(got) if [true, false].any? { |b| b.equal?(got) }
        # A value the script cannot read as a number must not compare or
        # convert here either.
        num = abort_or { (got + 0).to_s }
        expect(num).to eq(row['num'])
        if num == 'abort'
          expect(got.script_bytes.pack('C*').unpack1('H*')).to eq(row['bytes'])
          [-> { got == 0 }, -> { got != 0 }, -> { got < 1 }, -> { 0 == got }, -> { 1 > got },
           -> { 5 - got }, -> { [1, 2][got] }, -> { got.to_i }].each do |read|
            expect(&read).to raise_error(RuntimeError, /non-minimally encoded/)
          end
        end
      end
    end
  end

  it 'covers literals, power, operator assignment and private helpers' do
    c = F0199Ops.new
    expect { c.literals }.to raise_error(RuntimeError, /OP_AND/)
    expect(c.power(2, 10)).to eq(1024)
    expect { c.power(1, 33) }.to raise_error(ArgumentError, /pow/)
    # ff00 -> fe00 -> 7f00 -> 3f80; 3f80 | 0001 = 3f81.
    expect(c.assigned(255, 1)).to eq(-0x13f)
    expect(c.calls_helper(-7)).to eq(-1)
    expect { c.helper(1) }.to raise_error(NoMethodError)
    expect(F0199Ops.runar_methods[:op_shl][:visibility]).to eq(:public)
    expect(F0199Ops.runar_methods[:op_shr][:visibility]).to eq(:private)
  end

  it 'applies OP_AND / OP_OR / OP_XOR / OP_INVERT to byte strings' do
    c = F0199Ops.new
    expect([c.op_and('0f01', '3c00'), c.op_or('0f01', '3c00'), c.op_xor('0f01', '3c00'), c.op_not('0f01')])
      .to eq(%w[0c00 3f01 3301 f0fe])
    expect { c.op_and('0f', '3c00') }.to raise_error(RuntimeError, /same length/)
  end

  # packages/runar-sdk/src/__tests__/f0199-state-boundary-two-spends.test.ts
  # proves the same verdicts with two chained transactions.
  it 'reads the state as a minimal number in the next spend' do
    c = F0199Counter.new(1)
    c.halve
    expect(c.count).to eq(0)
    expect { c.restore }.to raise_error(RuntimeError, /OP_OR/)
    c = F0199Counter.new(1)
    c.halve
    c.or_zero
    expect(c.count).to eq(0)
  end

  it 'keeps the raw bytes until the outermost method ends' do
    c = F0199Counter.new(1)
    c.both
    expect(c.count).to eq(5)
    c = F0199Counter.new(1)
    c.outer
    expect(c.count).to eq(5)
  end

  it 'normalises every value written to state' do
    c = F0199Counter.new(1)
    c.halve_cell
    expect(c.cells).to eq([0, 1])
    c.emit
    expect(c.outputs).to eq([{ satoshis: 0, values: [0] }])
  end

  it "keeps the method's constants, frozen literals and full text" do
    c = F0199Outer::Inner::Nested.new
    expect(c.shifts(32)).to eq([16, 8, 2])
    expect(c.frozen_literal(4)).to eq([true, 2])
    # On chain 1 >> 1 is a byte no numeric opcode reads.
    expect { c.continued(1) + 0 }.to raise_error(RuntimeError, /non-minimally/)
    expect(c.continued_operator(4)).to eq(3)
    expect(c.after_comment(5)).to eq(-122)
  end

  it "keeps Ruby's operators outside contract methods" do
    expect([255 << 1, 5 & 256, -7 / 2, -7 % 2, ~5]).to eq([510, 0, -4, 1, -6])
  end

  it 'refuses a contract whose source it cannot read' do
    body = "class F0199Hidden%s < Runar::SmartContract\n  def f(a)\n    a %s 1\n  end\nend\n"
    eval(format(body, 'A', '+'), TOPLEVEL_BINDING, '(no such file)') # rubocop:disable Security/Eval
    expect { eval(format(body, 'B', '>>'), TOPLEVEL_BINDING, '(no such file)') } # rubocop:disable Security/Eval
      .to raise_error(RuntimeError, /source/)
  end
end
