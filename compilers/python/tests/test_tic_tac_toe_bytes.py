"""Cross-compiler byte-count locks for TicTacToe.

These tests lock in the fix for the missing ``liftBranchUpdateProps`` pass in
the Python ANF lowering stage, which caused the Python compiler to diverge
from TS/Go/Rust on contracts with position-dispatch patterns (nested
``if (pos == 0) { this.c0 = ... } else if (pos == 1) { this.c1 = ... }``).

All 6 Rúnar compilers must produce byte-identical Bitcoin Script for the
same canonical TypeScript source. For the canonical TicTacToe contracts
(both v1 hand-rolled and v2 FixedArray), the expected locking script size
is **7804 bytes** (15608 hex chars). Independent changes moved this
number and all of them are recorded, because a merged count that only
mentions one of them is how a pin stops meaning anything.

W1's unsigned 32-bit BIP-143 extractors (pad `<0x00> OP_CAT` before
`OP_BIN2NUM` on extractVersion/extractSequence/extractLocktime/extractSigHashType)
took it 7778 -> 7796 (six pad sites × 3 bytes). Before that, the Any-S
OP_PUSH_TX construction took it 9616 -> 7624, and R-010's
`_codePart` authentication (plus hoisting OP_CODESEPARATOR to a single
script-level separator) took it 7624 -> 7778. TicTacToe is
stateful with six covenant methods, and each carries one preimage-binding
blob, so 6 x (760 - 428) = 1992 bytes come off. The blob is a fixed, opaque
constant pinned byte-identically across all seven tiers; see
``compilers/go/codegen/oppushtx.go`` and the security note on the PR.

Before that, the count grew 122 bytes from 9494 with
NEW-014 (``&&`` / ``||`` now SHORT-CIRCUIT on-chain). ``checkWinAfterMove``
is eight ``v_a == player && v_b == player && v_c == player`` chains, and
``&&`` is left-associative, so each one stops being a pair of OP_BOOLANDs and
becomes nested OP_IF / OP_ELSE branching. That growth is the FIX, not a
regression: OP_BOOLAND is a binary stack op, so both operands had to be
evaluated, and an operand the source meant to skip can abort the script
(``OP_DIV`` by zero, out-of-range ``OP_SPLIT``, undersized ``OP_NUM2BIN``).
The new bytes were EXECUTED before this number was changed, not merely agreed
on by seven tiers — see
``audits/v1-review/claude/repro/NEW-014-tictactoe-spends-at-9616.mts``, which
deploys and plays a full game on the real @bsv/sdk ``Spend`` engine: a winning
line pays out, and ``moveAndWin`` on a board with no line is REJECTED with
"OP_VERIFY requires the top stack value to be truthy" (the authorization case
— had the chains miscompiled to always-true, either player could steal the
pot). Before that it was 9494; the count grew 18 bytes to 9494
with the C17 fix (peephole ``not-not-elim`` guard): the rule was an unguarded
2-op window that composed with ``PUSH 0; OP_NUMEQUAL -> OP_NOT`` to delete
``x !== 0n`` outright, so TicTacToe's 9 × ``if (this.cN != 0n)`` comparisons
each regain their ``OP_NOT OP_NOT`` pair (first divergence at byte offset 5996).
Before that it was 9476: the count grew 27 bytes to 9476
with the C20 fix (anf-lower ``liftBranchUpdateProps``): TicTacToe's position
dispatch ends in ``assert(false)`` for out-of-range moves, and C20 re-emits that
dropped abort as ``assert(cond0 || ... || cond8)`` per method — restoring the
funds-safety guard, byte-identical to the TS/Go/Rust reference. Before that it
was 9449 bytes: the byte count grew to 9449 with the
#116 change-output gate: each change-emitting public method now carries an
additional 24 bytes (up from 9425 under the GAP-302 stateful-covenant
hardening, where each public method carries a fixed 760-byte, sighash-pinned
checkPreimage blob with OP_CHECKSIG inside the blob). (Historically the size
was 5087 bytes, up from 4951
when the state-continuation varint emitter learned all four Bitcoin
varint shapes (1/3/5/9 byte) — see integration/go/contracts/RollupBug.runar.go.)
"""

from __future__ import annotations

from pathlib import Path

from conftest import must_compile_source


# The canonical TicTacToe sources live in the top-level examples/ts/ tree
# because all compilers share the same canonical TypeScript inputs.
REPO_ROOT = Path(__file__).resolve().parent.parent.parent.parent
TS_V1 = REPO_ROOT / "examples" / "ts" / "tic-tac-toe" / "TicTacToe.runar.ts"
TS_V2 = REPO_ROOT / "examples" / "ts" / "tic-tac-toe" / "TicTacToe.v2.runar.ts"
PY_DSL = REPO_ROOT / "examples" / "python" / "tic-tac-toe" / "TicTacToe.runar.py"

# F-024 took it 7796 -> 7832: the injected _newAmount >= extractAmount(txPreimage) check in its two default-continuation methods (the check-stripped ANF re-emits the 7796-byte script exactly). N-027 took it 7832 -> 7849: join's own continuationAmount() == extractAmount(txPreimage) + betAmount rule (+17; the betAmount reference is a 1-byte constructor slot).
# N-045 took it 7849 -> 7857: the mutable PubKey playerO is width-checked (OP_SIZE 33 OP_NUMEQUALVERIFY, +4) before each of its two continuation commits.
# N-216 took it 7857 -> 7855: two branch-reconcile `OP_2 OP_ROLL` pairs now fold to OP_ROT.
# N-397 took it 7801 -> 7798: the folder sees through `count = @ref:t`, so countOccupied's first `count + 1n` folds to 1 (OP_OVER OP_SWAP OP_ADD gone).
# #180 / #213 took it 7762 -> 7804: six 7-byte public-method entry width gates (<d> OP_PICK OP_SIZE <w> OP_NUMEQUALVERIFY OP_DROP); equals the TS reference for the same sources.
# D25 took it 7804 -> 7715: every continuation method is mutate-only, so they commit under SIGHASH_SINGLE (no change segment, no _changePKH gate); equals the TS reference.
# F-0097 took it 7715 -> 7729: join also asserts extractAmount(txPreimage) == betAmount (+14); equals the TS reference.
# F-0169 took it 7729 -> 7988: the lift no longer flattens an if/else-if property-update chain inside a private helper, so placeMove's position dispatch takes the declared-results path (+259); equals the TS reference.
# AG-BUG-055 took it 7988 -> 8106: move asserts countOccupied() < 8, so the ninth mark goes through moveAndWin or moveAndTie (+118); equals the TS reference.
# A SIGHASH_SINGLE contract carries _spentOutpointHash, which took it 8106 -> 8225 (+119); equals the TS reference.
# An inlined private call no longer leaves the caller's later locals twice on the stack, which took it 8225 -> 8010 (-215); equals the TS reference.
EXPECTED_BYTES = 8010  # caller locals after a call: -215; outpoint field: +119; AG-BUG-055: +118; F-0169: +259; F-0097: +14; D25: -89; #180/#213: +42; Ports #170: -36 (six C=1 binding blobs, -6 each); W1: +18 bytes, six 32-bit-extractor zero-pad sites; F-024: +36; N-027: +17; N-045: +8; N-216: -2; N-376: -54 (18 ROT^3 runs); N-397: -3


def _byte_len(hex_str: str) -> int:
    return len(hex_str) // 2


class TestTicTacToeCrossCompilerBytes:
    def test_canonical_ts_v1_locks_to_expected_bytes(self):
        assert TS_V1.exists(), f"missing canonical source: {TS_V1}"
        artifact = must_compile_source(str(TS_V1))
        assert _byte_len(artifact.script) == EXPECTED_BYTES, (
            f"canonical TS v1 TicTacToe must compile to {EXPECTED_BYTES} bytes "
            f"to match the TS/Go/Rust reference; got {_byte_len(artifact.script)}."
        )

    def test_canonical_ts_v2_locks_to_expected_bytes(self):
        assert TS_V2.exists(), f"missing canonical source: {TS_V2}"
        artifact = must_compile_source(str(TS_V2))
        assert _byte_len(artifact.script) == EXPECTED_BYTES, (
            f"canonical TS v2 (FixedArray) TicTacToe must compile to "
            f"{EXPECTED_BYTES} bytes; got {_byte_len(artifact.script)}."
        )

    def test_v1_and_v2_produce_byte_identical_output(self):
        assert TS_V1.exists() and TS_V2.exists()
        a1 = must_compile_source(str(TS_V1))
        a2 = must_compile_source(str(TS_V2))
        assert a1.script == a2.script, (
            "TicTacToe v1 (hand-rolled 9 scalar fields) and v2 "
            "(FixedArray<bigint, 9>) must desugar to byte-identical "
            "Bitcoin Script."
        )

    def test_python_dsl_source_locks_to_expected_bytes(self):
        # The Python DSL TicTacToe is a snake_case port of the TS source.
        # It was reported as 4684 bytes before the liftBranchUpdateProps
        # port, confirming the same bug affected Python-DSL parsing as well.
        assert PY_DSL.exists(), f"missing Python DSL source: {PY_DSL}"
        artifact = must_compile_source(str(PY_DSL))
        assert _byte_len(artifact.script) == EXPECTED_BYTES, (
            f"Python DSL TicTacToe must compile to {EXPECTED_BYTES} bytes "
            f"(same as the canonical TS source); got "
            f"{_byte_len(artifact.script)}."
        )
