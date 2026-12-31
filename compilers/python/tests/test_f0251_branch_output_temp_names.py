"""F-0251: An arm that emits three outputs joins them with two cat bindings, named
after the counter was already synced back to the method. The temporaries after
the `if` then reused one of those names (t33 in both), and the IR rule that
the injected scaffolding is bound exactly once refused the program. Only some
source routes run that rule, so the routes disagreed about this contract.

Proves: this tier's own ANF for the contract compiles through ``--ir`` to the
script the source route emits. Does not prove: the other tiers (their own
F-0251 tests and the f0251 test in conformance/negatives).
"""

import json

from runar_compiler.__main__ import _anf_to_camel_dict
from runar_compiler.compiler import (
    compile_from_ir_bytes,
    compile_from_source,
    compile_source_to_ir,
)

MIX = """import { StatefulSmartContract, ByteString } from 'runar-lang';
export class Mix extends StatefulSmartContract {
  n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public go(c: boolean, d: ByteString) {
    if (c) {
      this.addOutput(1000n, this.n + 2n);
      this.addDataOutput(0n, d);
    } else {
      this.addOutput(2000n, this.n + 5n);
      this.addOutput(3000n, this.n + 6n);
      this.addDataOutput(1n, d);
    }
  }
}
"""


def test_ir_route_compiles_the_source_route_script(tmp_path):
    src = tmp_path / "Mix.runar.ts"
    src.write_text(MIX)
    want = compile_from_source(str(src), disable_constant_folding=True).script
    ir = json.dumps(_anf_to_camel_dict(compile_source_to_ir(str(src), disable_constant_folding=True)))
    assert compile_from_ir_bytes(ir.encode()).script == want
