"""F-1191: ANF lowering refuses contracts that parse, validate and typecheck.
``compile_check`` stopped before it, so it passed a contract that does not compile."""

import pytest

from runar import compile_check

LOOP = """import { SmartContract, assert } from "runar-lang";
export class L extends SmartContract {
  readonly n: bigint;
  constructor(n: bigint) { super(n); this.n = n; }
  public m(x: bigint) {
    let s: bigint = 0n;
    for (let i: bigint = 0n; i > 5n; i++) { s = s + i; }
    assert(s + x === this.n);
  }
}
"""


def test_compile_check_refuses_what_lowering_refuses():
    with pytest.raises(RuntimeError, match="For loop counting up"):
        compile_check(LOOP, "L.runar.ts")
    compile_check(LOOP.replace("i > 5n", "i < 5n"), "L.runar.ts")
