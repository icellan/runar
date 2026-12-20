# frozen_string_literal: true

require 'spec_helper'
require 'runar/sdk'

# F-0161 (CL-BUG-007): the Ruby SDK ANF interpreter returned a VALUE for every
# construct it does not model -- nil for an unknown ANF kind (raw_script
# included), nil for an unknown builtin, 0 for an unknown numeric bin_op, the
# operand unchanged for an unknown unary op, nil for an unresolved
# method_call, and 0 for a non-numeric string read as a number. RunarContract#call
# derives the continuation's state with this interpreter, so a state field fed
# by any of those was silently wrong. The TS reference (F-145) refuses all of
# them; this spec pins the same refusals here.
#
# Proves: each construct above now raises, naming what is not modelled, when
# it is reached through compute_new_state; raw_script with out_arity 0 is still
# accepted (TS carve-out); bbFieldMul and merkleRootSha256 -- which TS models
# and StateCovenant.advanceState needs -- compute the values TS computes (the
# merkle vector was checked against the compiled script in @bsv/sdk's Spend);
# the modelled constructs used as controls are unchanged.
# Does not prove: script execution in Ruby (Ruby ships no ScriptVM), or that
# every ANF construct the compiler can emit is modelled -- only that an
# unmodelled one can no longer pass silently.
# rubocop:disable RSpec/DescribeClass
RSpec.describe 'F-0161: the SDK ANF interpreter refuses what it does not model' do
  # rubocop:enable RSpec/DescribeClass
  let(:mod) { Runar::SDK::ANFInterpreter }

  def anf_with(body, props = [{ 'name' => 'p', 'type' => 'bigint', 'readonly' => false }])
    {
      'contractName' => 'Probe',
      'properties' => props,
      'methods' => [{ 'name' => 'm', 'isPublic' => true, 'params' => [], 'body' => body }]
    }
  end

  def b(name, value)
    { 'name' => name, 'value' => value }
  end

  def const(name, v)
    b(name, { 'kind' => 'load_const', 'value' => v })
  end

  def update(ref)
    b('u', { 'kind' => 'update_prop', 'name' => 'p', 'value' => ref })
  end

  def run(body, state = { 'p' => 7 })
    mod.compute_new_state(anf_with(body), 'm', state, {})
  end

  it 'refuses `r = call ecAdd(a, b); update_prop p = r` (was: p silently nil)' do
    body = [const('a', '00' * 64), const('b2', '00' * 64),
            b('r', { 'kind' => 'call', 'func' => 'ecAdd', 'args' => %w[a b2] }), update('r')]
    expect { run(body) }.to raise_error(/does not model the builtin 'ecAdd'/)
  end

  # verifyWOTS is not listed: F-0712 gave every interpreter an arm for it, pinned
  # by the wots-verdict-probe and wots-verdict-abort cross-interpreter vectors.
  %w[blake3Hash blake3Compress verifySLHDSA_SHA2_128s
     p256Add p384Mul verifyECDSA_P256 merkleRootHash256 ecMulGen].each do |func|
    it "refuses the unmodelled builtin #{func}" do
      body = [const('a', '01'), b('r', { 'kind' => 'call', 'func' => func, 'args' => %w[a] }), update('r')]
      expect { run(body) }.to raise_error(/does not model the builtin '#{func}'/)
    end
  end

  it 'refuses a raw_script binding with out_arity 1 (was: nil)' do
    body = [b('r', { 'kind' => 'raw_script', 'bytes' => '76', 'in_arity' => 0, 'out_arity' => 1 }), update('r')]
    expect { run(body) }.to raise_error(/does not model the ANF binding kind 'raw_script'.*out_arity 1/)
  end

  it 'CONTROL: accepts a raw_script binding with out_arity 0 (TS carve-out)' do
    body = [b('r', { 'kind' => 'raw_script', 'bytes' => '75', 'in_arity' => 1, 'out_arity' => 0 }),
            const('c', 9), update('c')]
    expect(run(body)['p']).to eq(9)
  end

  it 'refuses an unknown ANF binding kind (was: nil)' do
    body = [b('r', { 'kind' => 'totally_bogus_kind' }), update('r')]
    expect { run(body) }.to raise_error(/does not model the ANF binding kind 'totally_bogus_kind'/)
  end

  it 'refuses a binding with no kind (was: nil)' do
    body = [b('r', {}), update('r')]
    expect { run(body) }.to raise_error(/does not model the ANF binding kind ''/)
  end

  it 'refuses an unknown numeric bin_op (was: 0)' do
    body = [const('a', 2), const('c', 3),
            b('r', { 'kind' => 'bin_op', 'op' => '**', 'left' => 'a', 'right' => 'c' }), update('r')]
    expect { run(body) }.to raise_error(/does not model the binary operator '\*\*' on numeric operands/)
  end

  it 'refuses an unknown ByteString bin_op (already closed by D12; regression pin)' do
    body = [const('a', 'ff'), const('c', '0f'),
            b('r', { 'kind' => 'bin_op', 'op' => '<<', 'left' => 'a', 'right' => 'c', 'result_type' => 'bytes' }),
            update('r')]
    expect { run(body) }.to raise_error(/does not model the binary operator '<<' on ByteString operands/)
  end

  it 'CONTROL: a ByteString & over equal lengths is still computed exactly' do
    body = [const('a', 'ff'), const('c', '0f'),
            b('r', { 'kind' => 'bin_op', 'op' => '&', 'left' => 'a', 'right' => 'c', 'result_type' => 'bytes' }),
            update('r')]
    expect(run(body)['p']).to eq('0f')
  end

  it 'refuses an unknown numeric unary op (was: the operand unchanged)' do
    body = [const('a', 5), b('r', { 'kind' => 'unary_op', 'op' => 'abs', 'operand' => 'a' }), update('r')]
    expect { run(body) }.to raise_error(/does not model the unary operator 'abs' on numeric operands/)
  end

  it 'refuses an unknown ByteString unary op (was: the operand unchanged)' do
    body = [const('a', 'ff'),
            b('r', { 'kind' => 'unary_op', 'op' => '-', 'operand' => 'a', 'result_type' => 'bytes' }), update('r')]
    expect { run(body) }.to raise_error(/does not model the unary operator '-' on ByteString operands/)
  end

  it 'refuses a method_call naming no private method (was: nil)' do
    body = [b('r', { 'kind' => 'method_call', 'object' => 'this', 'method' => 'nope', 'args' => [] }), update('r')]
    expect { run(body) }.to raise_error(/cannot resolve method_call 'nope'/)
  end

  it 'refuses a non-numeric string read as a number (was: 0)' do
    body = [const('a', 'zz'), const('c', 1),
            b('r', { 'kind' => 'bin_op', 'op' => '+', 'left' => 'a', 'right' => 'c' }), update('r')]
    expect { run(body) }.to raise_error(/not a number/)
  end

  it 'CONTROL: bbFieldMul computes the Baby Bear product (TS parity)' do
    body = [const('a', 2_013_265_920), const('c', 2_013_265_919),
            b('r', { 'kind' => 'call', 'func' => 'bbFieldMul', 'args' => %w[a c] }), update('r')]
    expect(run(body)['p']).to eq(2)
  end

  it 'CONTROL: merkleRootSha256 computes the root the compiled script computes (TS parity)' do
    body = [const('l', '11' * 32), const('pr', ('aa' * 32) + ('bb' * 32) + ('cc' * 32) + ('dd' * 32)),
            const('i', 5), const('d', 4),
            b('r', { 'kind' => 'call', 'func' => 'merkleRootSha256', 'args' => %w[l pr i d] }), update('r')]
    expect(run(body)['p']).to eq('17a34bb7bca6ae6c844340326be8a73283e1112c6604e7a7eeaefdbcc1fc0a3d')
  end

  it 'CONTROL: compiler scaffolding calls and extractSigHashType still evaluate' do
    body = %w[computeStateOutput buildChangeOutput super].each_with_index.map do |f, i|
      b("s#{i}", { 'kind' => 'call', 'func' => f, 'args' => [] })
    end
    body += [const('pre', '00'),
             b('h', { 'kind' => 'call', 'func' => 'extractSigHashType', 'args' => %w[pre] }), update('h')]
    expect(run(body)['p']).to eq(0x41)
  end
end
