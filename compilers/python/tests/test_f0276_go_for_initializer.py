"""F-0276 (CX-BUG-048) -- a .runar.go for-loop initializer that is not a
declaration was dropped by this tier (the loop kept no init, the same as an
omitted clause), so ``for j = 0; j < 3; j++`` reached the loop validator as a
loop over an unnamed variable and was refused there with a misleading message.

What this proves: the initializer is now reported at the initializer with the
shared sentence. What it does NOT prove: other tiers (see
conformance/negatives/f0276-go-for-header-parity.test.ts).
"""
from __future__ import annotations

from runar_compiler.frontend.parser_dispatch import parse_source

SRC = (
    'package contract\n\nimport runar "github.com/icellan/runar/packages/runar-go"\n\n'
    "type L struct {\n\trunar.SmartContract\n\tK runar.Bigint `runar:\"readonly\"`\n}\n\n"
    "func (c *L) Unlock(a runar.Bigint) {\n\ts := runar.Bigint(0)\n\tfor i := 0; i < 2; i++ {\n"
    "\t\tj := 5\n\t\tfor j = 0; j < 3; j++ {\n\t\t\ts = s + j\n\t\t}\n\t}\n\trunar.Assert(s == c.K)\n}\n"
)

WANT = (
    "for-loop initializer must declare the loop variable with := "
    "(an assignment or other statement there is not supported)"
)


def test_assignment_initializer_is_reported_at_the_initializer() -> None:
    errs = parse_source(SRC, "L.runar.go").errors
    hits = [e for e in errs if e.message == WANT]
    assert hits, [e.message for e in errs]
    assert hits[0].loc is not None and hits[0].loc.line == 14
