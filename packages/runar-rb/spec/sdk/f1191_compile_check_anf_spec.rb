# frozen_string_literal: true

require 'spec_helper'

# F-1191: ANF lowering refuses contracts that parse, validate and typecheck.
# compile_check stopped before it, so it passed a contract that does not compile.
RSpec.describe 'F-1191: Runar.compile_check runs ANF lowering' do
  let(:loop_source) { <<~'TS' }
    import { SmartContract, assert } from "runar-lang";
    export class L extends SmartContract {
      readonly n: bigint;
      constructor(n: bigint) { super(n); this.n = n; }
      public m(x: bigint) {
        let s: bigint = 0n;
        for (let i: bigint = 0n; i > 5n; i++) { s = s + i; }
        assert(s + x === this.n);
      }
    }
  TS

  it 'refuses what lowering refuses' do
    expect { Runar.compile_check(loop_source, 'L.runar.ts') }.to raise_error(/For loop counting up/)
    expect(Runar.compile_check(loop_source.sub('i > 5n', 'i < 5n'), 'L.runar.ts')).to be true
  end
end
