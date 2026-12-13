"""Issue #260: a ByteString local rebound after an older binding of the same
name, then merged out of an ``if``, read the DEAD older value after OP_ENDIF.

Mirrors the fixed TypeScript compiler (05-stack-lower.ts, declared-results
reconcile in lowerIf). ``let s = '30'; ...; s = num2bin(...)`` leaves the dead
``'30'`` slot in the parent stack under the same name. The #149 sink after
OP_ENDIF rolled every crossed slot above the merged result -- including that
dead same-named slot, which then shadowed the result, so
``assert(s === expected)`` compared against '30'. Silent miscompile.

Fix: the #149 sink is gone; after OP_ENDIF, always
restore the parent's pre-``if`` layout with each stale slot replaced in place by
its result. Fail closed if a result is not the shallowest slot of its name. The
hexes are the fixed TS compiler's output (fold on and off agree).
"""

from __future__ import annotations

import pytest

from runar_compiler.compiler import compile_from_source_str_with_result

ONE_IF = """import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

class I260_oneIf extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, expected: ByteString) {
    let s: ByteString = '30';
    let m: bigint = n / 10n;
    s = num2bin(48n + (n % 10n), 1n);
    if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
    assert(s === expected);
  }
}"""

M_FIRST = """import { SmartContract, assert, ByteString, num2bin, cat } from 'runar-lang';

class I260_mFirst extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, expected: ByteString) {
    let m: bigint = n / 10n;
    let s: ByteString = '30';
    s = num2bin(48n + (n % 10n), 1n);
    if (m > 0n) { s = cat(num2bin(48n + (m % 10n), 1n), s); m = m / 10n; }
    assert(s === expected);
  }
}"""

ONE_IF_HEX = "013052795a960130547a5a979351800052797ca06301305a53797c97935180787e5a53797c966e7b757b756776527968537a757b757c537a877777"
M_FIRST_HEX = "785a9601300130547a5a979351800053797ca06301305a54797c97935180787e5a54797c966e7b757b756776537968547a757b757b7b537a877777"


@pytest.mark.parametrize(
    "label,source,file_name,disable,want",
    [
        ("oneIf/fold-on", ONE_IF, "I260_oneIf.runar.ts", False, ONE_IF_HEX),
        ("oneIf/fold-off", ONE_IF, "I260_oneIf.runar.ts", True, ONE_IF_HEX),
        ("mFirst/fold-on", M_FIRST, "I260_mFirst.runar.ts", False, M_FIRST_HEX),
        ("mFirst/fold-off", M_FIRST, "I260_mFirst.runar.ts", True, M_FIRST_HEX),
    ],
    ids=["oneIf/fold-on", "oneIf/fold-off", "mFirst/fold-on", "mFirst/fold-off"],
)
def test_i260_shadowed_merged_local_matches_ts_script(label, source, file_name, disable, want):
    result = compile_from_source_str_with_result(
        source, file_name, disable_constant_folding=disable
    )
    if not result.success:
        msgs = "; ".join(d.message for d in result.diagnostics)
        pytest.fail(f"{label}: compilation failed: {msgs}")
    assert result.script_hex == want, f"{label}: script hex diverged from the fixed TS compiler"


# #260 follow-up (#280/#281): a local rebound only inside a NESTED ``if`` arm or
# loop body of an outer ``if`` arm is merged out of the outer ``if`` too, and the
# post-ENDIF in-place restore of the pre-``if`` layout runs unconditionally (the
# #149 sink_below repair is gone). Hexes are the fixed TS compiler's output.

P1 = """import { SmartContract, assert } from 'runar-lang';

class I260_p1 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint) {
    let v0: bigint = 4n; let v1: bigint = 1n;
    if (n > 7n) {
      if (n > 8n) { v0 = 1n; v0 = 2n; }
      if (n > 9n) { } else { v1 = 1n; v0 = 1n; }
    } else { v1 = 5n; }
    assert(v0 === e0); assert(v1 === e1);
  }
}"""

I280 = """import { SmartContract, assert } from 'runar-lang';

class I260_i280 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint) {
    let v0: bigint = 3n; let v1: bigint = 4n;
    if (v0 > 4n) { } else { for (let i = 0n; i < 1n; i++) { v0 = 2n; } }
    assert(v0 === e0); assert(v1 === e1);
  }
}"""

I281 = """import { SmartContract, assert } from 'runar-lang';

class I260_i281 extends SmartContract {
  readonly k: bigint;
  constructor(k: bigint) { super(k); this.k = k; }
  public v(n: bigint, e0: bigint, e1: bigint) {
    let v0: bigint = 3n; let v1: bigint = 4n;
    if (n > 0n) { } else { if (v1 > 1n) { v0 = 1n; v0 = v0 + v1; } }
    assert(v0 === e0); assert(v1 === e1);
  }
}"""

P1_HEX = "5451547957a063547958a063515267787668537a75557a59a0635279786751516e7b757b75687b75537a757c7b7b527978547a537a537a537a7b756755765379577a757b7568537a757b757c537a7b7c9d7c9c"

_NESTED_CASES = [
    ("p1/fold-on", P1, "I260_p1.runar.ts", False, P1_HEX),
    ("p1/fold-off", P1, "I260_p1.runar.ts", True, P1_HEX),
    ("i280/fold-on", I280, "I260_i280.runar.ts", False,
     "5354006378670052777677687b757c537a7b7c9d7c9c77"),
    ("i280/fold-off", I280, "I260_i280.runar.ts", True,
     "53545452797ca06378670052777677687b757c537a7b7c9d7c9c77"),
    ("i281/fold-on", I281, "I260_i281.runar.ts", False,
     "5354547a00a06378675163515567787668537a7576537a7b7b77687b757c537a7b7c9d7c9c"),
    ("i281/fold-off", I281, "I260_i281.runar.ts", True,
     "5354547a00a063786751787ca063517652799367787668537a7576537a7b7b77687b757c537a7b7c9d7c9c"),
]


@pytest.mark.parametrize(
    "label,source,file_name,disable,want",
    _NESTED_CASES,
    ids=[c[0] for c in _NESTED_CASES],
)
def test_i260_nested_rebind_merged_matches_ts_script(label, source, file_name, disable, want):
    test_i260_shadowed_merged_local_matches_ts_script(label, source, file_name, disable, want)
