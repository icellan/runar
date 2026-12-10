"""Issue #260: a ByteString local rebound after an older binding of the same
name, then merged out of an ``if``, read the DEAD older value after OP_ENDIF.

Mirrors the fixed TypeScript compiler (05-stack-lower.ts, declared-results
reconcile in lowerIf). ``let s = '30'; ...; s = num2bin(...)`` leaves the dead
``'30'`` slot in the parent stack under the same name. The #149 sink after
OP_ENDIF rolled every crossed slot above the merged result -- including that
dead same-named slot, which then shadowed the result, so
``assert(s === expected)`` compared against '30'. Silent miscompile.

Fix: when a result's name occurs >= 2 times in the parent, skip the sink and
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
