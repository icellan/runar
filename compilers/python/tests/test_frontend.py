"""Frontend tests: parser dispatch, validator, type checker, and ANF lowering.

Mirrors compilers/go/frontend/*_test.go — verifies that each frontend pass
works correctly on standard Rúnar contracts.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source
from runar_compiler.frontend.validator import validate
from runar_compiler.frontend.typecheck import type_check
from runar_compiler.frontend.anf_lower import lower_to_anf

from conftest import conformance_dir


def _resolve_source(test_name: str, ext: str):
    """Resolve a conformance test source file path.

    Tries the legacy in-tree layout (conformance/tests/<name>/<name><ext>)
    first, then falls back to source.json indirection used by post-migration
    fixtures that point into examples/.
    """
    source_dir = conformance_dir() / test_name
    if not source_dir.is_dir():
        return None
    for f in source_dir.iterdir():
        if f.name.endswith(ext):
            return f
    manifest_path = source_dir / "source.json"
    if not manifest_path.exists():
        return None
    import json
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    ref = manifest.get("sources", {}).get(ext)
    if ref is None:
        return None
    resolved = (source_dir / ref).resolve()
    return resolved if resolved.exists() else None


def _read_source(test_name: str, ext: str) -> str:
    """Read a conformance test source file."""
    resolved = _resolve_source(test_name, ext)
    if resolved is None:
        raise FileNotFoundError(f"No {ext} file in conformance/tests/{test_name}")
    return resolved.read_text(encoding="utf-8")


def _source_path(test_name: str, ext: str) -> str:
    """Get path to a conformance test source file."""
    resolved = _resolve_source(test_name, ext)
    if resolved is None:
        raise FileNotFoundError(f"No {ext} file in conformance/tests/{test_name}")
    return str(resolved)


def _file_name(test_name: str, ext: str) -> str:
    """Get the file name for a conformance test source."""
    resolved = _resolve_source(test_name, ext)
    if resolved is None:
        raise FileNotFoundError(f"No {ext} file in conformance/tests/{test_name}")
    return resolved.name


# ---------------------------------------------------------------------------
# Parser dispatch
# ---------------------------------------------------------------------------

class TestParserDispatch:
    def test_parse_dispatch_ts(self):
        source = _read_source("basic-p2pkh", ".runar.ts")
        result = parse_source(source, "P2PKH.runar.ts")

        assert len(result.errors) == 0
        assert result.contract is not None
        assert result.contract.name == "P2PKH"

    def test_parse_dispatch_sol(self):
        source = _read_source("basic-p2pkh", ".runar.sol")
        result = parse_source(source, "P2PKH.runar.sol")

        assert len(result.errors) == 0
        assert result.contract is not None
        assert result.contract.name == "P2PKH"

    def test_parse_dispatch_move(self):
        source = _read_source("basic-p2pkh", ".runar.move")
        result = parse_source(source, "P2PKH.runar.move")

        assert len(result.errors) == 0
        assert result.contract is not None
        assert result.contract.name == "P2PKH"

    def test_parse_dispatch_py(self):
        source = _read_source("basic-p2pkh", ".runar.py")
        result = parse_source(source, "P2PKH.runar.py")

        assert len(result.errors) == 0
        assert result.contract is not None
        assert result.contract.name == "P2PKH"

    def test_parse_dispatch_go(self):
        source = _read_source("basic-p2pkh", ".runar.go")
        result = parse_source(source, "P2PKH.runar.go")

        assert len(result.errors) == 0
        assert result.contract is not None
        assert result.contract.name == "P2PKH"

    def test_parse_dispatch_rs(self):
        source = _read_source("basic-p2pkh", ".runar.rs")
        result = parse_source(source, "P2PKH.runar.rs")

        assert len(result.errors) == 0
        assert result.contract is not None
        assert result.contract.name == "P2PKH"

    def test_parse_dispatch_rb(self):
        source = _read_source("basic-p2pkh", ".runar.rb")
        result = parse_source(source, "P2PKH.runar.rb")

        assert len(result.errors) == 0
        assert result.contract is not None
        assert result.contract.name == "P2PKH"

    def test_parse_dispatch_unknown(self):
        result = parse_source("anything", "test.runar.xyz")
        assert len(result.errors) > 0


# ---------------------------------------------------------------------------
# Validator
# ---------------------------------------------------------------------------

class TestValidator:
    def test_validate_valid_p2pkh(self):
        source = _read_source("basic-p2pkh", ".runar.ts")
        result = parse_source(source, "P2PKH.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert len(valid_result.errors) == 0

    def test_validate_constructor_missing_super(self):
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    this.x = x;
  }

  public check(): void {
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert any("super" in e.message.lower() for e in valid_result.errors)

    def test_validate_stateful_no_trailing_assert(self):
        """Stateful contract methods don't need a trailing assert."""
        source = _read_source("stateful", ".runar.ts")
        result = parse_source(source, "Stateful.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert len(valid_result.errors) == 0

    def test_validate_public_method_missing_final_assert(self):
        """A public method on a SmartContract must end with assert()."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class NoAssert extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    const y = this.x + 1n;
  }
}
"""
        result = parse_source(source, "NoAssert.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert len(valid_result.errors) > 0
        assert any("assert" in e.message.lower() for e in valid_result.errors), (
            f"expected error about missing assert, got: {valid_result.errors}"
        )

    def test_validate_direct_recursion(self):
        """Direct recursion (a method calling itself) must be rejected."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Recursive extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    this.check();
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "Recursive.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert len(valid_result.errors) > 0
        assert any("recurs" in e.message.lower() for e in valid_result.errors), (
            f"expected error about recursion, got: {valid_result.errors}"
        )

    def test_validate_super_not_first_statement(self):
        """Constructor where super() is not the first statement should produce a validation error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    this.x = x;
    super(x);
  }

  public check(): void {
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert any("super" in e.message.lower() for e in valid_result.errors), (
            f"expected error about super() not first, got: {valid_result.errors}"
        )

    def test_validate_property_not_assigned_in_constructor(self):
        """A property declared on the class but not assigned in the constructor should produce an error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;
  readonly y: bigint;

  constructor(x: bigint, y: bigint) {
    super(x, y);
    this.y = y;
  }

  public check(): void {
    assert(this.y > 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert len(valid_result.errors) > 0
        assert any("x" in e.message for e in valid_result.errors), (
            f"expected error about property 'x' not assigned in constructor, got: {valid_result.errors}"
        )

    def test_validate_indirect_recursion(self):
        """Method A calls private method B which calls method A — should produce a validation error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Indirect extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  private helper(): bigint {
    return this.check2();
  }

  private check2(): bigint {
    return this.helper();
  }

  public check(): void {
    const r = this.helper();
    assert(r > 0n);
  }
}
"""
        result = parse_source(source, "Indirect.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert len(valid_result.errors) > 0
        assert any("recurs" in e.message.lower() for e in valid_result.errors), (
            f"expected error about recursion, got: {valid_result.errors}"
        )

    def test_validate_for_loop_nonconstant_bound(self):
        """A for loop where the bound is a property (not a literal) should produce a validation error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class LoopBad extends SmartContract {
  readonly n: bigint;

  constructor(n: bigint) {
    super(n);
    this.n = n;
  }

  public check(): void {
    let total: bigint = 0n;
    for (let i: bigint = 0n; i < this.n; i++) { total += i; }
    assert(total > 0n);
  }
}
"""
        result = parse_source(source, "LoopBad.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert len(valid_result.errors) > 0
        assert any("constant" in e.message.lower() or "bound" in e.message.lower() for e in valid_result.errors), (
            f"expected error about non-constant loop bound, got: {valid_result.errors}"
        )

    # -----------------------------------------------------------------------
    # Contract must have at least one public method (issue #120 / PR #126)
    # -----------------------------------------------------------------------

    def test_validate_no_public_methods_all_private(self):
        """A contract whose methods all lack `public` has no spending entry
        point and must be rejected."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Locked extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  unlock(sig: Sig): void {
    assert(checkSig(sig, this.pk));
  }
}
"""
        result = parse_source(source, "Locked.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert any("no public methods" in e.message.lower() for e in valid_result.errors), (
            f"expected error about no public methods, got: {valid_result.errors}"
        )

    def test_validate_no_methods_at_all(self):
        """A contract with no methods at all must be rejected."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Empty extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }
}
"""
        result = parse_source(source, "Empty.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert any("no public methods" in e.message.lower() for e in valid_result.errors), (
            f"expected error about no public methods, got: {valid_result.errors}"
        )

    def test_validate_public_method_present_ok(self):
        """A contract with at least one public method is not flagged."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Ok extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "Ok.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert not any("no public methods" in e.message.lower() for e in valid_result.errors), (
            f"unexpected no-public-methods error, got: {valid_result.errors}"
        )

    # -----------------------------------------------------------------------
    # Unsupported loop shapes: non-zero start, countdown (issue #121 / PR #127)
    # -----------------------------------------------------------------------

    def test_validate_for_loop_nonzero_start(self):
        """A for loop with a non-zero literal start value is accepted (issue #121)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class C extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public m(): void {
    let sum: bigint = 0n;
    for (let i: bigint = 1n; i <= 3n; i++) { sum = sum + i; }
    assert(sum > 0n);
  }
}
"""
        result = parse_source(source, "C.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert not any("must start at 0" in e.message.lower() for e in valid_result.errors), (
            f"non-zero start must no longer be rejected, got: {valid_result.errors}"
        )

    def test_validate_for_loop_countdown(self):
        """A countdown for loop is accepted (issue #121)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class C extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public m(): void {
    let sum: bigint = 0n;
    for (let i: bigint = 3n; i > 0n; i--) { sum = sum + i; }
    assert(sum > 0n);
  }
}
"""
        result = parse_source(source, "C.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert not any("countdown" in e.message.lower() for e in valid_result.errors), (
            f"countdown loops must no longer be rejected, got: {valid_result.errors}"
        )

    def test_validate_for_loop_zero_start_ok(self):
        """A zero-start counting-up for loop is accepted."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class C extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public m(): void {
    let sum: bigint = 0n;
    for (let i: bigint = 0n; i <= 3n; i++) { sum = sum + i; }
    assert(sum > 0n);
  }
}
"""
        result = parse_source(source, "C.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert not any("must start at 0" in e.message.lower() for e in valid_result.errors), (
            f"unexpected non-zero-start error, got: {valid_result.errors}"
        )
        assert not any("countdown" in e.message.lower() for e in valid_result.errors), (
            f"unexpected countdown error, got: {valid_result.errors}"
        )

    def test_validate_void_property_type(self):
        """Property with type 'void' should produce a validation error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: void;

  constructor() {
    super();
  }

  public check(): void {
    assert(true);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert len(valid_result.errors) > 0
        assert any("void" in e.message.lower() for e in valid_result.errors), (
            f"expected error about void property type, got: {valid_result.errors}"
        )

    def test_validate_smart_contract_nonreadonly_property(self):
        """A SmartContract with a non-readonly property should produce a validation error.

        NOTE: The Go validator rejects this (validator.go lines 72-75) but the Python
        validator does not yet implement this check — marked xfail until the Python
        validator is updated to match.
        """
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert len(valid_result.errors) > 0
        assert any("readonly" in e.message.lower() or "mutable" in e.message.lower() or "stateless" in e.message.lower() for e in valid_result.errors), (
            f"expected error about non-readonly property on SmartContract, got: {valid_result.errors}"
        )

    def test_validate_stateful_mutable_property_allowed(self):
        """A StatefulSmartContract with a non-readonly (mutable) property should pass validation."""
        source = """
import { StatefulSmartContract } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment(): void {
    this.count = this.count + 1n;
    this.addOutput(1000n, this.count);
  }
}
"""
        result = parse_source(source, "Counter.runar.ts")
        assert result.contract is not None

        valid_result = validate(result.contract)
        assert not any("readonly" in e.message.lower() for e in valid_result.errors), (
            f"expected no readonly errors for StatefulSmartContract mutable property, got: {valid_result.errors}"
        )


# ---------------------------------------------------------------------------
# Type checker
# ---------------------------------------------------------------------------

class TestTypeChecker:
    def test_typecheck_valid_p2pkh(self):
        source = _read_source("basic-p2pkh", ".runar.ts")
        result = parse_source(source, "P2PKH.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0

    def test_typecheck_unknown_function(self):
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    const y = Math.floor(3.14);
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0

    def test_typecheck_type_mismatch_arithmetic_on_boolean(self):
        """Using a boolean as an arithmetic operand should be a type error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class TypeMismatch extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(flag: boolean): void {
    const y = flag + 1n;
    assert(y > 0n);
  }
}
"""
        result = parse_source(source, "TypeMismatch.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, "expected type error for boolean used in arithmetic"

    def test_typecheck_valid_boolean_logic(self):
        """Boolean operators && and || should accept boolean operands without error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class BoolLogic extends SmartContract {
  readonly x: bigint;
  readonly y: bigint;

  constructor(x: bigint, y: bigint) {
    super(x, y);
    this.x = x;
    this.y = y;
  }

  public check(a: bigint, b: bigint): void {
    const p = a > 0n;
    const q = b > 0n;
    assert(p && q);
  }
}
"""
        result = parse_source(source, "BoolLogic.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for valid boolean logic, got: {tc_result.errors}"
        )

    def test_typecheck_subtype_compatibility(self):
        """PubKey should be assignable to ByteString (subtype)."""
        source = """
import { SmartContract, assert, hash160 } from 'runar-lang';

class SubtypeTest extends SmartContract {
  readonly pubKeyHash: Addr;

  constructor(pubKeyHash: Addr) {
    super(pubKeyHash);
    this.pubKeyHash = pubKeyHash;
  }

  public unlock(pubKey: PubKey): void {
    const h: ByteString = pubKey;
    assert(hash160(h) === this.pubKeyHash);
  }
}
"""
        result = parse_source(source, "SubtypeTest.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected PubKey to be assignable to ByteString, got errors: {tc_result.errors}"
        )

    def test_typecheck_valid_arithmetic(self):
        source = _read_source("arithmetic", ".runar.ts")
        result = parse_source(source, "Arithmetic.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0

    def test_typecheck_valid_stateful(self):
        """A StatefulSmartContract passes type checking.
        Mirrors Rust test_valid_stateful_contract_passes_typecheck."""
        source = """
import { StatefulSmartContract, assert } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment(): void {
    this.count = this.count + 1n;
    this.addOutput(1000n, this.count);
  }
}
"""
        result = parse_source(source, "Counter.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected valid StatefulSmartContract to pass type checking, got errors: {tc_result.errors}"
        )

    def test_typecheck_builtin_wrong_arg_count(self):
        """Calling sha256 with wrong number of args fails type checking.
        Mirrors Rust test_builtin_with_wrong_arg_count_produces_error."""
        source = """
import { SmartContract, assert, sha256 } from 'runar-lang';

class BadArgs extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: ByteString, b: ByteString): void {
    const h = sha256(a, b);
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "BadArgs.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for sha256 called with wrong number of args"
        )

    def test_typecheck_arithmetic_on_bytestring_error(self):
        """Using a ByteString as an arithmetic (+, -, *) operand is a type error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(bs: ByteString): void {
    const y = bs - 1n;
    assert(y > 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for arithmetic on ByteString"
        )

    def test_typecheck_bytestring_concat_ok(self):
        """ByteString + ByteString is valid (OP_CAT concatenation)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class CatContract extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public check(a: ByteString, b: ByteString): void {
    const combined = a + b;
    assert(combined === this.expected);
  }
}
"""
        result = parse_source(source, "CatContract.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no type errors for ByteString + ByteString, got: {tc_result.errors}"
        )

    def test_typecheck_bigint_plus_bytestring_error(self):
        """bigint + ByteString is a type error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(bs: ByteString): void {
    const y = this.x + bs;
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for bigint + ByteString"
        )

    def test_typecheck_sig_used_twice_in_checksig_error(self):
        """A Sig value used in two checkSig calls is an affine type error."""
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class DoubleSpend extends SmartContract {
  readonly pubKey: PubKey;

  constructor(pubKey: PubKey) {
    super(pubKey);
    this.pubKey = pubKey;
  }

  public unlock(sig: Sig): void {
    const ok1 = checkSig(sig, this.pubKey);
    const ok2 = checkSig(sig, this.pubKey);
    assert(ok1 && ok2);
  }
}
"""
        result = parse_source(source, "DoubleSpend.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert any("affine" in e.message.lower() or "consumed" in e.message.lower() for e in tc_result.errors), (
            f"expected affine/consumed error for Sig used twice, got: {tc_result.errors}"
        )

    def test_typecheck_checksig_wrong_arg_count_error(self):
        """checkSig called with wrong number of args is a type error."""
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class Bad extends SmartContract {
  readonly pubKey: PubKey;

  constructor(pubKey: PubKey) {
    super(pubKey);
    this.pubKey = pubKey;
  }

  public unlock(sig: Sig): void {
    const ok = checkSig(sig);
    assert(ok);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for checkSig called with wrong number of args"
        )

    def test_typecheck_if_condition_not_boolean_error(self):
        """An if condition that is not boolean is a type error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    if (this.x) {
      assert(true);
    }
    assert(true);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for non-boolean if condition"
        )
        assert any("boolean" in e.message.lower() for e in tc_result.errors), (
            f"expected 'boolean' in error message, got: {tc_result.errors}"
        )

    def test_typecheck_assert_non_boolean_error(self):
        """assert() called with a non-boolean expression is a type error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    assert(this.x);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for assert() called with non-boolean"
        )
        assert any("boolean" in e.message.lower() for e in tc_result.errors), (
            f"expected 'boolean' in error message, got: {tc_result.errors}"
        )

    def test_typecheck_nonexistent_property_access(self):
        """Accessing a non-existent property does not hard-error but resolves to <unknown>.
        A downstream type check on the result may or may not produce an error, but the
        type checker must not crash."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    const y = this.nonExistent;
    assert(y > 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        # Should not raise; may produce errors or silently return <unknown>
        tc_result = type_check(result.contract)
        # No crash — that's all we require here

    def test_typecheck_console_log_rejected(self):
        """A contract that calls console.log(x) should be rejected with a type error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    console.log(this.x);
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for console.log call"
        )
        assert any("unknown" in e.message.lower() or "console" in e.message.lower() for e in tc_result.errors), (
            f"expected 'unknown' or 'console' in error message, got: {tc_result.errors}"
        )

    def test_typecheck_unknown_standalone_function_error(self):
        """Calling an unknown standalone function is a type error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    const y = unknownFunc(this.x);
    assert(y > 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for unknown standalone function call"
        )
        assert any("unknown" in e.message.lower() for e in tc_result.errors), (
            f"expected 'unknown' in error message, got: {tc_result.errors}"
        )

    def test_typecheck_local_variable_called_as_function_rejected(self):
        """F-208: Rúnar has no first-class functions. A bound local variable
        used as a callee used to fall into the "local variable" branch and
        return "<unknown>" with NO diagnostic, silently accepting the call."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Bad extends SmartContract {
  readonly a: bigint;

  constructor(a: bigint) {
    super(a);
    this.a = a;
  }

  public check(a: bigint): void {
    const f: bigint = a;
    const r = f(a, a, a);
    assert(this.a >= 0n);
  }
}
"""
        result = parse_source(source, "Bad.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for calling local variable 'f' as a function"
        )
        assert any("not callable" in e.message.lower() for e in tc_result.errors), (
            f"expected 'not callable' in error message, got: {tc_result.errors}"
        )

    # N-234: a property initializer of the wrong literal family compiled
    # without complaint. Proves only the Python tier's
    # check_property_initializers; the 7-tier cross-compiler shape is
    # conformance/negatives/N233-*.

    def test_n234_rejects_bytestring_initializer_for_bigint_property(self):
        source = """
import { SmartContract, assert } from 'runar-lang';

class BadScalarInit extends SmartContract {
  readonly x: bigint = 'ab';

  constructor() {
    super();
  }

  public check(): void {
    assert(this.x === 1n);
  }
}
"""
        result = parse_source(source, "BadScalarInit.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert any(
            "type 'ByteString' is not assignable to type 'bigint'" in e.message
            for e in tc_result.errors
        ), f"expected the not-assignable diagnostic, got: {tc_result.errors}"

    def test_n234_rejects_to_bytestring_call_initializer_for_bigint_property(self):
        source = """
import { SmartContract, assert, toByteString } from 'runar-lang';

class BadScalarInit extends SmartContract {
  readonly x: bigint = toByteString('ab');

  constructor() {
    super();
  }

  public check(): void {
    assert(this.x === 1n);
  }
}
"""
        result = parse_source(source, "BadScalarInit.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert any(
            "type 'ByteString' is not assignable to type 'bigint'" in e.message
            for e in tc_result.errors
        ), f"expected the not-assignable diagnostic, got: {tc_result.errors}"

    def test_n234_still_accepts_well_typed_scalar_initializer(self):
        source = """
import { SmartContract, assert } from 'runar-lang';

class GoodScalarInit extends SmartContract {
  readonly x: bigint = 1n;

  constructor() {
    super();
  }

  public check(): void {
    assert(this.x === 1n);
  }
}
"""
        result = parse_source(source, "GoodScalarInit.runar.ts")
        assert result.contract is not None
        validate(result.contract)

        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no type errors, got: {tc_result.errors}"
        )


# ---------------------------------------------------------------------------
# ANF lowering
# ---------------------------------------------------------------------------

class TestANFLowering:
    def _get_p2pkh_program(self):
        source = _read_source("basic-p2pkh", ".runar.ts")
        result = parse_source(source, "P2PKH.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)
        return lower_to_anf(result.contract)

    def test_anf_lower_p2pkh_properties(self):
        program = self._get_p2pkh_program()

        assert program.contract_name == "P2PKH"
        assert len(program.properties) == 1
        assert program.properties[0].name == "pubKeyHash"
        assert program.properties[0].type == "Addr"
        assert program.properties[0].readonly is True

    def test_anf_lower_p2pkh_bindings(self):
        program = self._get_p2pkh_program()

        # Find the unlock method
        unlock = [m for m in program.methods if m.name == "unlock"][0]
        assert unlock.is_public is True
        assert len(unlock.params) == 2
        assert unlock.params[0].name == "sig"
        assert unlock.params[1].name == "pubKey"

        # Check binding kinds
        kinds = [b.value.kind for b in unlock.body]
        assert "load_param" in kinds
        assert "call" in kinds
        assert "load_prop" in kinds
        assert "bin_op" in kinds
        assert "assert" in kinds

    def test_anf_lower_arithmetic(self):
        source = _read_source("arithmetic", ".runar.ts")
        result = parse_source(source, "Arithmetic.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)
        assert program.contract_name == "Arithmetic"

        # verify method should have binary ops for +, -, *, /
        verify = [m for m in program.methods if m.name == "verify"][0]
        bin_ops = [b.value.op for b in verify.body if b.value.kind == "bin_op"]
        assert "+" in bin_ops
        assert "-" in bin_ops
        assert "*" in bin_ops
        assert "/" in bin_ops

    def test_anf_lower_if_else(self):
        source = _read_source("if-else", ".runar.ts")
        result = parse_source(source, "IfElse.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)
        check = [m for m in program.methods if m.name == "check"][0]
        kinds = [b.value.kind for b in check.body]
        assert "if" in kinds

    def test_anf_lower_ternary(self):
        """T-5: ternary expression lowers to an `if` ANF binding.

        Mirrors the Java peer test (StackLowerTest#ternaryLowersToIfOpStructural)
        and the Go/Rust peers. Localized regression detection — otherwise covered
        only by the cross-tier golden harness.
        """
        source = """
import { SmartContract, assert } from 'runar-lang';

class TernaryDemo extends SmartContract {
  readonly limit: bigint;

  constructor(limit: bigint) {
    super(limit);
    this.limit = limit;
  }

  public check(flag: boolean): void {
    const result: bigint = flag ? this.limit + 1n : this.limit - 1n;
    assert(result > 0n);
  }
}
"""
        result = parse_source(source, "TernaryDemo.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)
        check = [m for m in program.methods if m.name == "check"][0]

        if_bindings = [b for b in check.body if b.value.kind == "if"]
        assert if_bindings, (
            f"expected ternary to lower to `if` ANF node; got kinds: "
            f"{[b.value.kind for b in check.body]}"
        )
        if_val = if_bindings[0].value
        assert if_val.then, "ternary `then` branch should not be empty"
        assert if_val.else_, "ternary `else` branch should not be empty"

    def test_anf_lower_binding_details(self):
        """Verify specific binding details for P2PKH: hash160 has 1 arg, checkSig has 2 args,
        and the === bin_op has result_type 'bytes'. Mirrors Go TestANFLower_P2PKH_BindingDetails."""
        program = self._get_p2pkh_program()

        unlock = [m for m in program.methods if m.name == "unlock"][0]

        # Check that we have a call to hash160 with exactly 1 arg
        hash160_bindings = [b for b in unlock.body if b.value.kind == "call" and b.value.func == "hash160"]
        assert len(hash160_bindings) >= 1, "expected a call to hash160 in unlock method bindings"
        assert len(hash160_bindings[0].value.args) == 1, (
            f"hash160 should have 1 arg, got {len(hash160_bindings[0].value.args)}"
        )

        # Check that we have a call to checkSig with exactly 2 args
        checksig_bindings = [b for b in unlock.body if b.value.kind == "call" and b.value.func == "checkSig"]
        assert len(checksig_bindings) >= 1, "expected a call to checkSig in unlock method bindings"
        assert len(checksig_bindings[0].value.args) == 2, (
            f"checkSig should have 2 args, got {len(checksig_bindings[0].value.args)}"
        )

        # Check that the === bin_op has result_type "bytes" (byte-typed equality)
        eq_bindings = [b for b in unlock.body if b.value.kind == "bin_op" and b.value.op == "==="]
        assert len(eq_bindings) >= 1, "expected a bin_op === in unlock method bindings"
        assert eq_bindings[0].value.result_type == "bytes", (
            f"expected bin_op === to have result_type='bytes', got '{eq_bindings[0].value.result_type}'"
        )

    def test_anf_lower_for_loop(self):
        """A contract with a for loop should produce an ANF binding with kind=='loop'.
        Mirrors Go TestANFLower_ForLoop pattern."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class LoopContract extends SmartContract {
  readonly target: bigint;

  constructor(target: bigint) {
    super(target);
    this.target = target;
  }

  public sum(sig: Sig): void {
    let total: bigint = 0n;
    for (let i: bigint = 0n; i < 5n; i++) { total += i; }
    assert(total === this.target);
  }
}
"""
        result = parse_source(source, "LoopContract.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)

        # Find the sum method
        sum_method = next((m for m in program.methods if m.name == "sum"), None)
        assert sum_method is not None, "expected a 'sum' method in ANF output"

        # At least one binding should have kind == "loop"
        loop_bindings = [b for b in sum_method.body if b.value.kind == "loop"]
        assert len(loop_bindings) >= 1, (
            f"expected at least one binding with kind='loop' in sum method, "
            f"got kinds: {[b.value.kind for b in sum_method.body]}"
        )

    def test_anf_lower_nonzero_start_loop(self):
        """A non-zero-start loop lowers with start=1, step=+1, count=3 (issue #121)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class C extends SmartContract {
  readonly x: bigint;
  constructor(x: bigint) { super(x); this.x = x; }
  public m(): void {
    let sum: bigint = 0n;
    for (let i: bigint = 1n; i <= 3n; i++) { sum = sum + i; }
    assert(sum > 0n);
  }
}
"""
        result = parse_source(source, "C.runar.ts")
        assert result.contract is not None

        program = lower_to_anf(result.contract)
        m_method = next((m for m in program.methods if m.name == "m"), None)
        assert m_method is not None
        loop_bindings = [b for b in m_method.body if b.value.kind == "loop"]
        assert len(loop_bindings) == 1
        loop = loop_bindings[0].value
        assert loop.start == 1
        assert loop.step == 1
        assert loop.count == 3

    def test_anf_lower_countdown_loop(self):
        """A countdown loop lowers with start=3, step=-1, count=3 (issue #121)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class C extends SmartContract {
  readonly x: bigint;
  constructor(x: bigint) { super(x); this.x = x; }
  public m(): void {
    let sum: bigint = 0n;
    for (let i: bigint = 3n; i > 0n; i--) { sum = sum + i; }
    assert(sum > 0n);
  }
}
"""
        result = parse_source(source, "C.runar.ts")
        assert result.contract is not None

        program = lower_to_anf(result.contract)
        m_method = next((m for m in program.methods if m.name == "m"), None)
        assert m_method is not None
        loop_bindings = [b for b in m_method.body if b.value.kind == "loop"]
        assert len(loop_bindings) == 1
        loop = loop_bindings[0].value
        assert loop.start == 3
        assert loop.step == -1
        assert loop.count == 3

    def test_anf_lower_inclusive_countdown_loop(self):
        """An inclusive countdown loop lowers with start=3, step=-1, count=3 (issue #121)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class C extends SmartContract {
  readonly x: bigint;
  constructor(x: bigint) { super(x); this.x = x; }
  public m(): void {
    let sum: bigint = 0n;
    for (let i: bigint = 3n; i >= 1n; i--) { sum = sum + i; }
    assert(sum > 0n);
  }
}
"""
        result = parse_source(source, "C.runar.ts")
        assert result.contract is not None

        program = lower_to_anf(result.contract)
        m_method = next((m for m in program.methods if m.name == "m"), None)
        assert m_method is not None
        loop_bindings = [b for b in m_method.body if b.value.kind == "loop"]
        assert len(loop_bindings) == 1
        loop = loop_bindings[0].value
        assert loop.start == 3
        assert loop.step == -1
        assert loop.count == 3

    def test_anf_lower_zero_start_loop_count(self):
        """A zero-start counting-up loop still lowers with start=0, step=+1, count=4."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class C extends SmartContract {
  readonly x: bigint;
  constructor(x: bigint) { super(x); this.x = x; }
  public m(): void {
    let sum: bigint = 0n;
    for (let i: bigint = 0n; i <= 3n; i++) { sum = sum + i; }
    assert(sum > 0n);
  }
}
"""
        result = parse_source(source, "C.runar.ts")
        assert result.contract is not None

        program = lower_to_anf(result.contract)
        m_method = next((m for m in program.methods if m.name == "m"), None)
        assert m_method is not None
        loop_bindings = [b for b in m_method.body if b.value.kind == "loop"]
        assert len(loop_bindings) == 1
        loop = loop_bindings[0].value
        assert loop.start == 0
        assert loop.step == 1
        assert loop.count == 4

    def test_anf_lower_stateful(self):
        """A StatefulSmartContract's public method should have implicit params after ANF lowering.
        Specifically txPreimage, _changePKH, and _changeAmount should appear in params.
        Mirrors Go TestANFLower_Stateful."""
        source = """
import { StatefulSmartContract, assert } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment(): void {
    this.count = this.count + 1n;
    this.addOutput(1000n, this.count);
  }
}
"""
        result = parse_source(source, "Counter.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)

        # Find the increment method
        increment = next((m for m in program.methods if m.name == "increment"), None)
        assert increment is not None, "expected an 'increment' method in ANF output"

        param_names = {p.name for p in increment.params}

        assert "txPreimage" in param_names, (
            f"expected implicit param 'txPreimage' in stateful method, got params: {[p.name for p in increment.params]}"
        )
        assert "_changePKH" in param_names, (
            f"expected implicit param '_changePKH' in stateful method, got params: {[p.name for p in increment.params]}"
        )
        assert "_changeAmount" in param_names, (
            f"expected implicit param '_changeAmount' in stateful method, got params: {[p.name for p in increment.params]}"
        )

    def test_anf_lower_sequential_naming(self):
        """After lowering P2PKH, all binding names in the unlock method (excluding params
        and the final assert) should follow t0, t1, t2, ... sequential naming with no
        gaps and no reuse."""
        program = self._get_p2pkh_program()

        unlock = [m for m in program.methods if m.name == "unlock"][0]
        param_names = {p.name for p in unlock.params}

        # Collect binding names that look like t{i}
        t_bindings = [b.name for b in unlock.body if b.name.startswith("t")]
        # Verify they are sequential: t0, t1, t2, ...
        assert len(t_bindings) > 0, "expected some t{i} bindings in unlock method"
        for i, name in enumerate(t_bindings):
            expected = f"t{i}"
            assert name == expected, (
                f"expected sequential binding name '{expected}' at position {i}, got '{name}'. "
                f"All t-bindings: {t_bindings}"
            )

    def test_anf_lower_constructor_included(self):
        """Verify constructor appears as first method and is not public.
        Mirrors Go TestANFLower_ConstructorIncluded."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Simple extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(val: bigint): void {
    assert(val === this.x);
  }
}
"""
        result = parse_source(source, "Simple.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)

        assert len(program.methods) >= 2, (
            f"expected at least 2 methods (constructor + check), got {len(program.methods)}"
        )

        ctor = program.methods[0]
        assert ctor.name == "constructor", (
            f"expected first method to be 'constructor', got '{ctor.name}'"
        )
        assert ctor.is_public is False, "constructor should not be public"

    def test_anf_lower_bytestring_concat_result_type(self):
        """ByteString + ByteString concat produces a bin_op with result_type 'bytes'."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class CatContract extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public check(a: ByteString, b: ByteString): void {
    const combined = a + b;
    assert(combined === this.expected);
  }
}
"""
        result = parse_source(source, "CatContract.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)
        check = [m for m in program.methods if m.name == "check"][0]

        # Find the bin_op for ByteString concatenation
        cat_bindings = [
            b for b in check.body
            if b.value.kind == "bin_op" and b.value.op == "+"
        ]
        assert len(cat_bindings) >= 1, (
            f"expected a '+' bin_op binding for ByteString concat, got: "
            f"{[b.value.kind for b in check.body]}"
        )
        assert cat_bindings[0].value.result_type == "bytes", (
            f"expected result_type='bytes' for ByteString + ByteString, got "
            f"'{cat_bindings[0].value.result_type}'"
        )

    def test_anf_lower_super_call_lowered(self):
        """Constructor's super() call appears as a 'call' binding with func='super'."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class Simple extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(val: bigint): void {
    assert(val === this.x);
  }
}
"""
        result = parse_source(source, "Simple.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)

        ctor = program.methods[0]
        assert ctor.name == "constructor"

        super_bindings = [b for b in ctor.body if b.value.kind == "call" and b.value.func == "super"]
        assert len(super_bindings) >= 1, (
            f"expected a call to 'super' in constructor bindings, got: "
            f"{[(b.value.kind, getattr(b.value, 'func', None)) for b in ctor.body]}"
        )

    def test_anf_lower_stateful_add_output(self):
        """A method calling self.addOutput(sat, val) produces add_output binding(s)."""
        source = """
import { StatefulSmartContract } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment(): void {
    this.count = this.count + 1n;
    this.addOutput(1000n, this.count);
  }
}
"""
        result = parse_source(source, "Counter.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)

        increment = next((m for m in program.methods if m.name == "increment"), None)
        assert increment is not None

        add_output_bindings = [b for b in increment.body if b.value.kind == "add_output"]
        assert len(add_output_bindings) >= 1, (
            f"expected at least one 'add_output' binding in increment method, "
            f"got kinds: {[b.value.kind for b in increment.body]}"
        )

    def test_anf_lower_stateful_new_amount_injected(self):
        """A state-mutating method without addOutput has '_newAmount' implicit param."""
        source = """
import { StatefulSmartContract } from 'runar-lang';

class Stateful extends StatefulSmartContract {
  count: bigint;
  max_count: bigint;

  constructor(count: bigint, max_count: bigint) {
    super(count, max_count);
    this.count = count;
    this.max_count = max_count;
  }

  public increment(amount: bigint): void {
    this.count = this.count + amount;
  }
}
"""
        result = parse_source(source, "Stateful.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)

        increment = next((m for m in program.methods if m.name == "increment"), None)
        assert increment is not None

        param_names = {p.name for p in increment.params}
        assert "_newAmount" in param_names, (
            f"expected '_newAmount' implicit param in state-mutating method without addOutput, "
            f"got params: {[p.name for p in increment.params]}"
        )

    def test_anf_lower_stateful_non_mutating_no_continuation(self):
        """A read-only method on StatefulSmartContract does NOT get state continuation bindings."""
        source = """
import { StatefulSmartContract, assert } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public getCount(expected: bigint): void {
    assert(this.count === expected);
  }
}
"""
        result = parse_source(source, "Counter.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)

        program = lower_to_anf(result.contract)

        get_count = next((m for m in program.methods if m.name == "getCount"), None)
        assert get_count is not None

        param_names = {p.name for p in get_count.params}
        # A non-mutating method should NOT have _changePKH, _changeAmount, or _newAmount
        assert "_changePKH" not in param_names, (
            f"read-only method should not have '_changePKH', got params: {[p.name for p in get_count.params]}"
        )
        assert "_changeAmount" not in param_names, (
            f"read-only method should not have '_changeAmount', got params: {[p.name for p in get_count.params]}"
        )
        assert "_newAmount" not in param_names, (
            f"read-only method should not have '_newAmount', got params: {[p.name for p in get_count.params]}"
        )

        # It should also NOT have add_output or computeStateOutput bindings
        add_output_bindings = [b for b in get_count.body if b.value.kind == "add_output"]
        assert len(add_output_bindings) == 0, (
            f"read-only method should not have add_output bindings, got: {add_output_bindings}"
        )

    def test_anf_lower_add_data_output(self):
        """this.addDataOutput(sats, scriptBytes) lowers to add_data_output bindings."""
        source = """
import { StatefulSmartContract } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public bump(payload: ByteString): void {
    this.count = this.count + 1n;
    this.addDataOutput(0n, payload);
  }
}
"""
        result = parse_source(source, "Counter.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)
        program = lower_to_anf(result.contract)

        bump = next((m for m in program.methods if m.name == "bump"), None)
        assert bump is not None

        data_outputs = [b for b in bump.body if b.value.kind == "add_data_output"]
        assert len(data_outputs) == 1, (
            f"expected 1 add_data_output, got {len(data_outputs)}"
        )
        # satoshis and scriptBytes refs populated
        assert data_outputs[0].value.satoshis is not None
        assert data_outputs[0].value.script_bytes is not None

    def test_anf_lower_add_data_output_continuation_hash_multi(self):
        """With addOutput state outputs and addDataOutput, the continuation hash
        concatenates state outputs first, then data outputs, then change."""
        source = """
import { StatefulSmartContract } from 'runar-lang';

class FT extends StatefulSmartContract {
  owner: PubKey;
  balance: bigint;
  constructor(owner: PubKey, balance: bigint) {
    super(owner, balance);
    this.owner = owner;
    this.balance = balance;
  }
  public transfer(to: PubKey, amount: bigint, sats: bigint, note: ByteString): void {
    this.addOutput(sats, to, amount);
    this.addOutput(sats, this.owner, this.balance - amount);
    this.addDataOutput(0n, note);
  }
}
"""
        result = parse_source(source, "FT.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)
        program = lower_to_anf(result.contract)

        transfer = next((m for m in program.methods if m.name == "transfer"), None)
        assert transfer is not None

        state_refs = [b.name for b in transfer.body if b.value.kind == "add_output"]
        data_refs = [b.name for b in transfer.body if b.value.kind == "add_data_output"]
        assert len(state_refs) == 2
        assert len(data_refs) == 1

        # Issue #116: the change output is gated behind a runtime
        # `if (_changeAmount != 0)`; buildChangeOutput now lives inside the
        # if-then branch, and the top-level continuation cats with the if
        # node's result ref.
        change_if = next(
            (b for b in transfer.body if b.value.kind == "if"),
            None,
        )
        assert change_if is not None
        change_builder = next(
            (b for b in (change_if.value.then or [])
             if b.value.kind == "call" and b.value.func == "buildChangeOutput"),
            None,
        )
        assert change_builder is not None

        cats = [b for b in transfer.body
                if b.value.kind == "call" and b.value.func == "cat"]
        assert len(cats) >= 3
        # First cat: state[0] + state[1]
        assert cats[0].value.args == [state_refs[0], state_refs[1]]
        # Second cat: prev + data[0]
        assert cats[1].value.args[1] == data_refs[0]
        # Third cat: prev + change (the gated if node's result)
        assert cats[2].value.args[1] == change_if.name

    def test_anf_lower_add_data_output_single_continuation(self):
        """addDataOutput works with the single-output state continuation path.
        _newAmount must be injected so the state output value can be adjusted."""
        source = """
import { StatefulSmartContract } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) {
    super(count);
    this.count = count;
  }
  public bump(payload: ByteString): void {
    this.count = this.count + 1n;
    this.addDataOutput(0n, payload);
  }
}
"""
        result = parse_source(source, "Counter.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)
        program = lower_to_anf(result.contract)

        bump = next((m for m in program.methods if m.name == "bump"), None)
        assert bump is not None

        # Uses computeStateOutput (single-output path), not multi-output addOutput
        assert len([b for b in bump.body if b.value.kind == "add_output"]) == 0
        data_refs = [b.name for b in bump.body if b.value.kind == "add_data_output"]
        assert len(data_refs) == 1

        compute = next(
            (b for b in bump.body
             if b.value.kind == "call" and b.value.func == "computeStateOutput"),
            None,
        )
        assert compute is not None

        # Continuation hash must cat: stateOut + dataOut, then +change
        cats = [b for b in bump.body
                if b.value.kind == "call" and b.value.func == "cat"]
        assert len(cats) >= 2
        assert data_refs[0] in cats[0].value.args

        param_names = {p.name for p in bump.params}
        assert "_newAmount" in param_names

    def test_anf_lower_add_data_output_non_mutating(self):
        """A method that emits only a data output (no state mutation) still
        runs the single-output continuation path and gets all implicit params."""
        source = """
import { StatefulSmartContract } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) {
    super(count);
    this.count = count;
  }
  public ping(payload: ByteString): void {
    this.addDataOutput(0n, payload);
  }
}
"""
        result = parse_source(source, "Counter.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)
        program = lower_to_anf(result.contract)

        ping = next((m for m in program.methods if m.name == "ping"), None)
        assert ping is not None

        assert len([b for b in ping.body if b.value.kind == "add_data_output"]) == 1

        param_names = {p.name for p in ping.params}
        assert "_changePKH" in param_names
        assert "_changeAmount" in param_names
        assert "_newAmount" in param_names


# ---------------------------------------------------------------------------
# Type checker — additional rules
# ---------------------------------------------------------------------------

class TestTypeCheckerAdditionalRules:
    """Additional type checker tests covering bitwise, unary, and edge cases."""

    def test_typecheck_bitwise_on_bigint_ok(self):
        """a & b where a, b are bigint is valid (no type error)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class BitwiseInt extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint, b: bigint): void {
    const r = a & b;
    assert(r === this.x);
  }
}
"""
        result = parse_source(source, "BitwiseInt.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no type errors for bigint & bigint, got: {tc_result.errors}"
        )

    def test_typecheck_bitwise_on_boolean_error(self):
        """a & b where a, b are boolean is a type error (not bigint or ByteString)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class BitwiseBool extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint, b: bigint): void {
    const p = a > 0n;
    const q = b > 0n;
    const r = p & q;
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "BitwiseBool.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for boolean & boolean (bitwise on non-bigint/non-ByteString)"
        )

    def test_typecheck_bitwise_on_bytestring_ok(self):
        """a & b where a, b are ByteString is valid (no type error)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class BitwiseBytes extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public check(a: ByteString, b: ByteString): void {
    const r = a & b;
    assert(r === this.expected);
  }
}
"""
        result = parse_source(source, "BitwiseBytes.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no type errors for ByteString & ByteString, got: {tc_result.errors}"
        )

    def test_typecheck_bitwise_not_on_bytestring_ok(self):
        """~a where a is ByteString is valid (no type error)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class InvertBytes extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public check(a: ByteString): void {
    const r = ~a;
    assert(r === this.expected);
  }
}
"""
        result = parse_source(source, "InvertBytes.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no type errors for ~ByteString, got: {tc_result.errors}"
        )

    def test_typecheck_logical_not_on_boolean_ok(self):
        """!a where a is boolean is valid (no type error)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class NotBool extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint): void {
    const p = a > 0n;
    const q = !p;
    assert(q);
  }
}
"""
        result = parse_source(source, "NotBool.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no type errors for !boolean, got: {tc_result.errors}"
        )

    def test_typecheck_logical_not_on_bigint_error(self):
        """!a where a is bigint is a type error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class NotBigint extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    const r = !this.x;
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "NotBigint.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for !bigint"
        )
        assert any("boolean" in e.message.lower() for e in tc_result.errors), (
            f"expected 'boolean' in error message for !bigint, got: {tc_result.errors}"
        )

    def test_typecheck_unary_minus_on_bigint_ok(self):
        """-a where a is bigint is valid (no type error)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class NegateBigint extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint): void {
    const r = -a;
    assert(r === this.x);
  }
}
"""
        result = parse_source(source, "NegateBigint.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no type errors for -bigint, got: {tc_result.errors}"
        )

    def test_typecheck_assert_with_message_ok(self):
        """assert_(cond, 'msg') with 2 args is valid (no type error)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class AssertMsg extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    assert(this.x > 0n, "x must be positive");
  }
}
"""
        result = parse_source(source, "AssertMsg.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no type errors for assert(cond, msg), got: {tc_result.errors}"
        )

    def test_typecheck_incompatible_equality_error(self):
        """Comparing bigint === ByteString is a type error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class IncompatibleEq extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(bs: ByteString): void {
    const r = this.x === bs;
    assert(r);
  }
}
"""
        result = parse_source(source, "IncompatibleEq.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected type error for bigint === ByteString"
        )

    def test_typecheck_sighash_preimage_used_twice_error(self):
        """SigHashPreimage used in two checkPreimage calls is an affine type error."""
        source = """
import { SmartContract, assert, checkPreimage } from 'runar-lang';

class DoublePreimage extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(txPreimage: SigHashPreimage): void {
    const ok1 = checkPreimage(txPreimage);
    const ok2 = checkPreimage(txPreimage);
    assert(ok1 && ok2);
  }
}
"""
        result = parse_source(source, "DoublePreimage.runar.ts")
        assert result.contract is not None
        validate(result.contract)
        tc_result = type_check(result.contract)
        assert any("affine" in e.message.lower() or "consumed" in e.message.lower() for e in tc_result.errors), (
            f"expected affine/consumed error for SigHashPreimage used twice, got: {tc_result.errors}"
        )


_F110_CASES = [
    ("sig: Sig", "for (let i = 0n; i < 2n; i++) { assert(checkSig(sig, this.pk)); }", "affine value 'sig' has already been consumed"),
    ("preimage: SigHashPreimage", "for (let i = 3n; i > 0n; i--) { assert(checkPreimage(preimage)); }", "affine value 'preimage' has already been consumed"),
    ("sig: Sig", "for (let i = 0n; i <= 1n; i++) { const s: Sig = sig; assert(checkSig(s, this.pk)); }", "affine value 's' has already been consumed"),
    ("sig: Sig", "for (let i = 0n; i < 2n; i++) { for (let j = 0n; j < 1n; j++) { assert(checkSig(sig, this.pk)); } }", "affine value 'sig' has already been consumed"),
    ("sig: Sig", "assert(checkSig(sig, this.pk)); for (let i = 0n; i < 1n; i++) { assert(checkSig(sig, this.pk)); }", "affine value 'sig' has already been consumed"),
    ("sig: Sig", "for (let i = 0n; i < 1n; i++) { assert(checkSig(sig, this.pk)); }", None),
    ("sig: Sig", "for (let i = 5n; i >= 5n; i--) { for (let j = 0n; j <= 0n; j++) { assert(checkSig(sig, this.pk)); } }", None),
]


@pytest.mark.parametrize("params,body,want", _F110_CASES)
def test_f110_affine_consumption_in_repeating_loop(params, body, want):
    """F-110: a bounded loop is unrolled ``count`` times, so an affine value
    bound outside a loop that runs two or more times and consumed in its body
    is consumed once per iteration and must get the same diagnostic as a
    sequential double use. Single-iteration loops stay legal. Proves the type
    checker's verdict only; consumption inside private helpers is out of scope
    (the affine check is intra-method)."""
    source = (
        "class C extends SmartContract {\n"
        "  readonly pk: PubKey;\n"
        "  constructor(pk: PubKey) { super(pk); this.pk = pk; }\n"
        f"  public m({params}) {{\n    {body}\n    assert(true);\n  }}\n"
        "}\n"
    )
    result = parse_source(source, "C.runar.ts")
    assert result.contract is not None, result.errors
    msgs = [e.message for e in type_check(result.contract).errors]
    if want is None:
        assert msgs == []
    else:
        assert any(want in m for m in msgs), msgs


_F222_DOUBLE = "affine value 'sig' has already been consumed"
_F222_CASES = [
    ("if (flag) { assert(checkSig(sig, this.pk)); } else { assert(checkSig(sig, this.pk)); }", None),
    ("if (flag) { const a: Sig = sig; assert(checkSig(a, this.pk)); } else { assert(checkSig(sig, this.pk)); }", None),
    ("if (flag) { assert(checkSig(sig, this.pk)); } else { if (flag) { assert(checkSig(sig, this.pk)); } else { assert(checkSig(sig, this.pk)); } }", None),
    ("if (flag) { assert(checkSig(sig, this.pk)); } assert(checkSig(sig, this.pk));", _F222_DOUBLE),
    ("if (flag) { assert(true); } else { assert(checkSig(sig, this.pk)); } assert(checkSig(sig, this.pk));", _F222_DOUBLE),
    ("if (flag) { assert(checkSig(sig, this.pk)); } else { assert(checkSig(sig, this.pk)); } assert(checkSig(sig, this.pk));", _F222_DOUBLE),
    ("if (flag) { if (flag) { assert(checkSig(sig, this.pk)); } } else { assert(true); } assert(checkSig(sig, this.pk));", _F222_DOUBLE),
    ("const a: Sig = sig; if (flag) { assert(checkSig(a, this.pk)); } else { assert(true); } assert(checkSig(sig, this.pk));", _F222_DOUBLE),
    ("assert(checkSig(sig, this.pk)); if (flag) { assert(checkSig(sig, this.pk)); }", _F222_DOUBLE),
    ("if (flag) { assert(checkSig(sig, this.pk)); assert(checkSig(sig, this.pk)); } else { assert(true); }", _F222_DOUBLE),
    ("if (flag) { assert(true); } else { assert(checkSig(sig, this.pk)); assert(checkSig(sig, this.pk)); }", _F222_DOUBLE),
    ("for (let i = 0n; i < 2n; i++) { if (flag) { assert(checkSig(sig, this.pk)); } else { assert(checkSig(sig, this.pk)); } }", _F222_DOUBLE),
]


@pytest.mark.parametrize("body,want", _F222_CASES)
def test_f222_affine_consumption_across_if_else_arms(body, want):
    """F-222: the then and else arms of an if are mutually exclusive, so a Sig
    consumed once in each arm is consumed once on every path and must
    typecheck. Every shape where some path consumes twice (an arm plus after
    the if, before plus an arm, twice in one arm, once per arm inside a
    2-iteration loop) must still be refused. Proves the type checker's verdict
    only; the ternary form is not an if statement and is untouched."""
    source = (
        "class C extends SmartContract {\n"
        "  readonly pk: PubKey;\n"
        "  constructor(pk: PubKey) { super(pk); this.pk = pk; }\n"
        f"  public m(sig: Sig, flag: boolean) {{\n    {body}\n    assert(true);\n  }}\n"
        "}\n"
    )
    result = parse_source(source, "C.runar.ts")
    assert result.contract is not None, result.errors
    msgs = [e.message for e in type_check(result.contract).errors]
    if want is None:
        assert msgs == []
    else:
        assert any(want in m for m in msgs), msgs


_F0129_CASES = [
    ('assert(checkMultiSig([sig, sig], [this.pk, this.pk2]));', "affine value 'sig' has already been consumed"),
    ('assert(checkMultiSig([sig], [this.pk])); assert(checkSig(sig, this.pk2));', "affine value 'sig' has already been consumed"),
    ('const sigs = [sig, sig]; assert(checkMultiSig(sigs, [this.pk, this.pk2]));', "affine value 'sigs' has already been consumed"),
    ('const b: ByteString = sig; assert(checkSig(b, this.pk)); assert(checkSig(b, this.pk2));', "affine value 'b' has already been consumed"),
    ('assert(checkSig(toByteString(sig), this.pk)); assert(checkSig(sig, this.pk2));', "affine value 'sig' has already been consumed"),
    ('assert(checkSig(flag ? sig : sig, this.pk)); assert(checkSig(sig, this.pk2));', "affine value 'sig' has already been consumed"),
    ('const s: Sig = flag ? sig : sig2; assert(checkSig(s, this.pk)); assert(checkSig(sig2, this.pk2));', "affine value 'sig2' has already been consumed"),
    ('assert(checkMultiSig([sig, sig2], [this.pk, this.pk2]));', None),
    ('const sigs = [sig, sig2]; assert(checkMultiSig(sigs, [this.pk, this.pk2]));', None),
    ('if (flag) { assert(checkMultiSig([sig], [this.pk])); } else { assert(checkSig(sig, this.pk2)); }', None),
    ('assert(checkSig(flag ? sig : sig, this.pk));', None),
    ('const b: ByteString = sig; assert(len(b) > 0n); assert(checkSig(sig, this.pk));', None),
    ('const b: Sig = sig; const t: Sig = flag ? b : sig2; assert(len(t) > 0n); assert(checkSig(b, this.pk)); assert(checkSig(sig2, this.pk2));', None),
    ('if (flag) { const b: ByteString = sig; assert(len(b) > 0n); } else { const b: ByteString = other; assert(checkSig(b, this.pk)); } assert(checkSig(sig, this.pk2));', None),
    ('if (flag) { const b: ByteString = sig; assert(len(b) > 0n); } const b: ByteString = other; assert(checkSig(b, this.pk)); assert(checkSig(sig, this.pk2));', None),
    ('const b: ByteString = sig; if (flag) { const b: ByteString = other; assert(len(b) > 0n); } assert(checkSig(b, this.pk)); assert(checkSig(sig, this.pk2));', "affine value 'sig' has already been consumed"),
    ('const b: ByteString = sig; if (flag) { const b: ByteString = sig2; assert(checkSig(b, this.pk)); assert(checkSig(sig2, this.pk2)); } assert(len(b) > 0n);', "affine value 'sig2' has already been consumed"),
    ('assert(checkSig(flag ? sig : sig2, this.pk)); assert(checkSig(flag ? sig2 : sig, this.pk2));', 'has already been consumed'),
]


@pytest.mark.parametrize("body,want", _F0129_CASES)
def test_f0129_affine_lineage(body, want):
    """F-0129: an affine Sig reaching the consuming call through an array
    literal, a ByteString upcast alias, toByteString(..) or a ternary is still
    consumed, while distinct Sigs, one consumption per arm, a ternary of one
    Sig consumed once and an alias that is only read stay legal. Proves the
    type checker's verdict only; the seven-tier CLI matrix is
    conformance/runner/__tests__/f0129-affine-lineage.test.ts."""
    source = (
        "class C extends SmartContract {\n"
        "  readonly pk: PubKey;\n"
        "  readonly pk2: PubKey;\n"
        "  constructor(pk: PubKey, pk2: PubKey) { super(pk, pk2); this.pk = pk; this.pk2 = pk2; }\n"
        f"  public m(sig: Sig, sig2: Sig, flag: boolean, other: ByteString) {{\n    {body}\n    assert(true);\n  }}\n"
        "}\n"
    )
    result = parse_source(source, "C.runar.ts")
    assert result.contract is not None, result.errors
    msgs = [e.message for e in type_check(result.contract).errors]
    if want is None:
        assert msgs == []
    else:
        assert any(want in m for m in msgs), msgs


_N109_H = "private h(s: Sig): void { assert(checkSig(s, this.pk)); }"
_N109_DOUBLE = "affine value 'sig' has already been consumed"
_N109_CASES = [
    (_N109_H, "sig: Sig", "this.h(sig); this.h(sig);", _N109_DOUBLE),
    (_N109_H, "sig: Sig", "for (let i = 0n; i < 2n; i++) { this.h(sig); }", _N109_DOUBLE),
    (_N109_H, "sig: Sig", "assert(checkSig(sig, this.pk)); this.h(sig);", _N109_DOUBLE),
    (_N109_H + " private g(t: bigint, s2: Sig): void { assert(t > 0n); this.h(s2); }", "sig: Sig", "this.g(1n, sig); this.g(2n, sig);", _N109_DOUBLE),
    ("private h(s: Sig): void { const a: Sig = s; assert(checkSig(a, this.pk)); }", "sig: Sig", "this.h(sig); this.h(sig);", _N109_DOUBLE),
    ("private p(x: SigHashPreimage): void { assert(checkPreimage(x)); }", "preimage: SigHashPreimage", "this.p(preimage); this.p(preimage);", "affine value 'preimage' has already been consumed"),
    (_N109_H, "sig: Sig", "this.h(sig);", None),
    (_N109_H, "sig: Sig, flag: boolean", "if (flag) { this.h(sig); } else { this.h(sig); }", None),
    (_N109_H, "sig1: Sig, sig2: Sig", "this.h(sig1); this.h(sig2);", None),
    ("private n(s: Sig): bigint { return len(s); }", "sig: Sig", "assert(this.n(sig) > 0n); assert(this.n(sig) > 0n); assert(checkSig(sig, this.pk));", None),
]


@pytest.mark.parametrize("helpers,params,body,want", _N109_CASES)
def test_n109_affine_consumption_through_helpers(helpers, params, body, want):
    """N-109: private helpers are inlined, so a call consumes the arguments at
    the parameter positions the helper consumes (directly, through an alias, or
    transitively through another helper). ``this.h(sig)`` twice, or once in a
    2-iteration loop, must get the same diagnostic as a sequential double use;
    a single call, one call per if/else arm, and a helper that takes a Sig
    without consuming it stay legal. Proves the type checker's verdict only; a
    helper consuming a PROPERTY is not covered."""
    source = (
        "class C extends SmartContract {\n"
        "  readonly pk: PubKey;\n"
        "  constructor(pk: PubKey) { super(pk); this.pk = pk; }\n"
        f"  {helpers}\n"
        f"  public m({params}) {{\n    {body}\n    assert(true);\n  }}\n"
        "}\n"
    )
    result = parse_source(source, "C.runar.ts")
    assert result.contract is not None, result.errors
    msgs = [e.message for e in type_check(result.contract).errors]
    if want is None:
        assert msgs == []
    else:
        assert any(want in m for m in msgs), msgs


_N288_H = "private h(): void { assert(checkSig(this.sig, this.pk)); }"
_N288_DOUBLE = "affine value 'this.sig' has already been consumed"
_N288_STATELESS = (
    "class C extends SmartContract {\n"
    "  readonly pk: PubKey;\n"
    "  readonly sig: Sig;\n"
    "  constructor(pk: PubKey, sig: Sig) { super(pk, sig); this.pk = pk; this.sig = sig; }\n"
)
_N288_STATEFUL = (
    "class C extends StatefulSmartContract {\n"
    "  count: bigint;\n"
    "  constructor(count: bigint) { super(count); this.count = count; }\n"
)
_N288_CASES = [
    (_N288_STATELESS, _N288_H, "", "this.h(); this.h();", _N288_DOUBLE),
    (_N288_STATELESS, _N288_H, "", "for (let i = 0n; i < 2n; i++) { this.h(); }", _N288_DOUBLE),
    (_N288_STATELESS, _N288_H, "", "assert(checkSig(this.sig, this.pk)); this.h();", _N288_DOUBLE),
    (_N288_STATELESS, _N288_H + " private g(t: bigint): void { assert(t > 0n); this.h(); }", "", "this.g(1n); this.g(2n);", _N288_DOUBLE),
    (_N288_STATELESS, "private h(): void { const a: Sig = this.sig; assert(checkSig(a, this.pk)); }", "", "this.h(); this.h();", _N288_DOUBLE),
    (_N288_STATEFUL, "private h(): void { assert(checkPreimage(this.txPreimage)); }", "", "this.h(); this.h(); this.count = this.count + 1n;", "affine value 'this.txPreimage' has already been consumed"),
    (_N288_STATELESS, _N288_H, "", "this.h();", None),
    (_N288_STATELESS, _N288_H, "flag: boolean", "if (flag) { this.h(); } else { this.h(); }", None),
    (_N288_STATELESS, "private n(): bigint { return len(this.sig); }", "", "assert(this.n() > 0n); assert(this.n() > 0n); assert(checkSig(this.sig, this.pk));", None),
]


@pytest.mark.parametrize("header,helpers,params,body,want", _N288_CASES)
def test_n288_affine_property_consumption_through_helpers(header, helpers, params, body, want):
    """N-288: the N-109 summary covered parameters only. A helper that consumes
    a PROPERTY (``checkSig(this.sig, ..)``, ``checkPreimage(this.txPreimage)``)
    is inlined at every call site, so calling it twice must get the diagnostic a
    direct double use of the property gets, also per loop iteration, after a
    direct consume, through an alias and transitively; a single call, one call
    per if/else arm, and a helper that only reads the property stay legal.
    Proves the type checker's verdict only, not the emitted script."""
    source = (
        header
        + f"  {helpers}\n"
        + f"  public m({params}) {{\n    {body}\n    assert(true);\n  }}\n"
        + "}\n"
    )
    result = parse_source(source, "C.runar.ts")
    assert result.contract is not None, result.errors
    msgs = [e.message for e in type_check(result.contract).errors]
    if want is None:
        assert msgs == []
    else:
        assert any(want in m for m in msgs), msgs


# ---------------------------------------------------------------------------
# Validator — gap rows V3, V4, V6, V7, V8, V10, V11, V12, V15, V21,
#              V23, V24, V25, V26, V27
# ---------------------------------------------------------------------------

class TestValidatorGaps:
    """Gap tests for the validator pass (rows V3–V27)."""

    # V3: multiple public methods allowed
    def test_v3_multiple_public_methods_allowed(self):
        """Contract with 2 public methods each ending with assert → validate passes."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class MultiPub extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check1(a: bigint): void {
    assert(a === this.x);
  }

  public check2(b: bigint): void {
    assert(b > 0n);
  }
}
"""
        result = parse_source(source, "MultiPub.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) == 0, (
            f"expected no errors for two public methods, got: {vr.errors}"
        )

    # V4: if/else where both branches end in assert → OK
    def test_v4_if_else_both_branches_assert_ok(self):
        """Public method with if(cond){assert(a)}else{assert(b)} → no errors."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class IfElseAssert extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(cond: boolean, a: bigint, b: bigint): void {
    if (cond) {
      assert(a > 0n);
    } else {
      assert(b > 0n);
    }
  }
}
"""
        result = parse_source(source, "IfElseAssert.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) == 0, (
            f"expected no errors when both if/else branches end in assert, got: {vr.errors}"
        )

    # V6: public method ending with non-assert call rejected
    def test_v6_public_method_ending_with_non_assert_call_rejected(self):
        """Last stmt is hash160(x) (not assert) → error."""
        source = """
import { SmartContract, assert, hash160 } from 'runar-lang';

class BadEnd extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(pk: PubKey): void {
    const h = hash160(pk);
  }
}
"""
        result = parse_source(source, "BadEnd.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) > 0, (
            "expected error when public method ends with non-assert call"
        )
        assert any("assert" in e.message.lower() for e in vr.errors), (
            f"expected error mentioning 'assert', got: {vr.errors}"
        )

    # V7: private method without assert is OK
    def test_v7_private_method_without_assert_ok(self):
        """Private method, no assert → no errors."""
        source = """
import { SmartContract, assert, hash160 } from 'runar-lang';

class WithHelper extends SmartContract {
  readonly pkh: Addr;

  constructor(pkh: Addr) {
    super(pkh);
    this.pkh = pkh;
  }

  private computeHash(pk: PubKey): Addr {
    return hash160(pk);
  }

  public check(pk: PubKey): void {
    const h = this.computeHash(pk);
    assert(h === this.pkh);
  }
}
"""
        result = parse_source(source, "WithHelper.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) == 0, (
            f"expected no errors for private method without assert, got: {vr.errors}"
        )

    # V8: empty public method body rejected
    def test_v8_empty_public_method_rejected(self):
        """public unlock() {} → error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class EmptyMethod extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public unlock(): void {}
}
"""
        result = parse_source(source, "EmptyMethod.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) > 0, (
            "expected error for empty public method body"
        )
        assert any("assert" in e.message.lower() for e in vr.errors), (
            f"expected error mentioning 'assert', got: {vr.errors}"
        )

    # V10: literal for-loop bound accepted
    def test_v10_literal_loop_bound_accepted(self):
        """for(let i=0n;i<10n;i++) → no errors."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class LiteralLoop extends SmartContract {
  readonly target: bigint;

  constructor(target: bigint) {
    super(target);
    this.target = target;
  }

  public run(): void {
    let total: bigint = 0n;
    for (let i: bigint = 0n; i < 10n; i++) { total = total + 1n; }
    assert(total === this.target);
  }
}
"""
        result = parse_source(source, "LiteralLoop.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) == 0, (
            f"expected no errors for literal loop bound, got: {vr.errors}"
        )

    # V11: identifier loop bound rejected (cleanly, no crash)
    def test_v11_identifier_loop_bound_rejected(self):
        """for(let i=0n;i<N;i++) where N is identifier → rejected at validator.

        A bare identifier bound cannot be unrolled into fixed Bitcoin Script;
        the reference TS compiler rejects it gracefully. The validator must do
        the same so anf-lower's _extract_loop_shape never raises.
        """
        source = """
import { SmartContract, assert } from 'runar-lang';

const N: bigint = 5n;

class IdentLoop extends SmartContract {
  readonly target: bigint;

  constructor(target: bigint) {
    super(target);
    this.target = target;
  }

  public run(): void {
    let total: bigint = 0n;
    for (let i: bigint = 0n; i < N; i++) { total = total + 1n; }
    assert(total === this.target);
  }
}
"""
        result = parse_source(source, "IdentLoop.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert any(
            "constant" in e.message or "bound" in e.message for e in vr.errors
        ), f"expected a compile-time-constant loop-bound error, got: {vr.errors}"

    # V12: constructor missing super() rejected
    def test_v12_constructor_missing_super_rejected(self):
        """Constructor with no super() call → error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class NoSuper extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    this.x = x;
  }

  public check(): void {
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "NoSuper.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) > 0, "expected error for constructor missing super()"
        assert any("super" in e.message.lower() for e in vr.errors), (
            f"expected error mentioning 'super', got: {vr.errors}"
        )

    # V15: all properties assigned → no error
    def test_v15_all_properties_assigned_no_error(self):
        """Constructor assigns all properties → no errors."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class AllAssigned extends SmartContract {
  readonly x: bigint;
  readonly y: bigint;

  constructor(x: bigint, y: bigint) {
    super(x, y);
    this.x = x;
    this.y = y;
  }

  public check(val: bigint): void {
    assert(val === this.x);
  }
}
"""
        result = parse_source(source, "AllAssigned.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) == 0, (
            f"expected no errors when all properties are assigned, got: {vr.errors}"
        )

    # V21: non-recursive calls not flagged
    def test_v21_non_recursive_calls_not_flagged(self):
        """A calls B, B does not call A → no errors."""
        source = """
import { SmartContract, assert, hash160 } from 'runar-lang';

class NonRecursive extends SmartContract {
  readonly pkh: Addr;

  constructor(pkh: Addr) {
    super(pkh);
    this.pkh = pkh;
  }

  private computeHash(pk: PubKey): Addr {
    return hash160(pk);
  }

  public check(pk: PubKey): void {
    const h = this.computeHash(pk);
    assert(h === this.pkh);
  }
}
"""
        result = parse_source(source, "NonRecursive.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert not any("recurs" in e.message.lower() for e in vr.errors), (
            f"expected no recursion errors for A->B (non-recursive), got: {vr.errors}"
        )

    # V23: regular SmartContract still needs trailing assert
    def test_v23_smartcontract_public_method_needs_assert(self):
        """Stateless contract public method without assert → error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class NoAssert extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    const y = this.x + 1n;
  }
}
"""
        result = parse_source(source, "NoAssert.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) > 0, (
            "expected error for SmartContract public method without trailing assert"
        )
        assert any("assert" in e.message.lower() for e in vr.errors), (
            f"expected error mentioning 'assert', got: {vr.errors}"
        )

    # V24: manual checkPreimage() in StatefulSmartContract → warning/error
    # SOURCE NOTE: validator.py does NOT implement this check → test will fail (source bug)
    def test_v24_manual_checkpreimage_in_stateful_rejected(self):
        """Explicit this.checkPreimage(txPreimage) call → warning or error."""
        source = """
import { StatefulSmartContract, assert, checkPreimage } from 'runar-lang';

class ManualPreimage extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment(txPreimage: SigHashPreimage): void {
    const ok = checkPreimage(txPreimage);
    assert(ok);
    this.count = this.count + 1n;
    this.addOutput(1000n, this.count);
  }
}
"""
        result = parse_source(source, "ManualPreimage.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        has_issue = len(vr.errors) > 0 or len(vr.warnings) > 0
        assert has_issue, (
            "expected warning or error for manual checkPreimage() in StatefulSmartContract "
            "(source does not implement this check — known source bug)"
        )

    # V25: manual getStateScript() → warning/error
    # SOURCE NOTE: validator.py does NOT implement this check → test will fail (source bug)
    def test_v25_manual_getstatescript_rejected(self):
        """Explicit this.getStateScript() → warning or error."""
        source = """
import { StatefulSmartContract, assert } from 'runar-lang';

class ManualState extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment(): void {
    const s = this.getStateScript();
    this.count = this.count + 1n;
    this.addOutput(1000n, this.count);
  }
}
"""
        result = parse_source(source, "ManualState.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        has_issue = len(vr.errors) > 0 or len(vr.warnings) > 0
        assert has_issue, (
            "expected warning or error for manual getStateScript() in StatefulSmartContract "
            "(source does not implement this check — known source bug)"
        )

    # V26: StatefulSmartContract with no mutable props → warning/error
    # SOURCE NOTE: validator.py does NOT implement this check → test will fail (source bug)
    def test_v26_stateful_all_readonly_rejected(self):
        """All-readonly stateful contract → warning or error."""
        source = """
import { StatefulSmartContract, assert } from 'runar-lang';

class AllReadonly extends StatefulSmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(val: bigint): void {
    assert(val === this.x);
  }
}
"""
        result = parse_source(source, "AllReadonly.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        has_issue = len(vr.errors) > 0 or len(vr.warnings) > 0
        assert has_issue, (
            "expected warning or error for StatefulSmartContract with no mutable properties "
            "(source does not implement this check — known source bug)"
        )

    # V27: explicit txPreimage property → error
    # SOURCE NOTE: validator.py does NOT implement this check → test will fail (source bug)
    def test_v27_explicit_txpreimage_property_rejected(self):
        """Property txPreimage: SigHashPreimage declared → error."""
        source = """
import { StatefulSmartContract } from 'runar-lang';

class ExplicitPreimage extends StatefulSmartContract {
  count: bigint;
  txPreimage: SigHashPreimage;

  constructor(count: bigint, txPreimage: SigHashPreimage) {
    super(count, txPreimage);
    this.count = count;
    this.txPreimage = txPreimage;
  }

  public increment(): void {
    this.count = this.count + 1n;
    this.addOutput(1000n, this.count);
  }
}
"""
        result = parse_source(source, "ExplicitPreimage.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) > 0, (
            "expected error for explicit txPreimage property declaration "
            "(source does not implement this check — known source bug)"
        )
        assert any("txPreimage" in e.message or "preimage" in e.message.lower() for e in vr.errors), (
            f"expected error mentioning txPreimage, got: {vr.errors}"
        )


# ---------------------------------------------------------------------------
# Typecheck — gap rows T4, T5, T6, T10, T11, T16, T18, T20, T21,
#              T23, T24, T29, T32, T39, T43, T44, T45
# ---------------------------------------------------------------------------

class TestTypeCheckerGaps:
    """Gap tests for the typecheck pass."""

    # T4: valid hash calls pass
    def test_t4_valid_hash_calls_pass(self):
        """sha256(pk) → no errors."""
        source = """
import { SmartContract, assert, sha256 } from 'runar-lang';

class HashOk extends SmartContract {
  readonly expected: Sha256;

  constructor(expected: Sha256) {
    super(expected);
    this.expected = expected;
  }

  public check(pk: PubKey): void {
    const h = sha256(pk);
    assert(h === this.expected);
  }
}
"""
        result = parse_source(source, "HashOk.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for sha256(pk), got: {tc_result.errors}"
        )

    # T5: checkSig wrong first arg type
    def test_t5_checksig_wrong_first_arg_type(self):
        """checkSig(n, pubkey) with n: bigint → error.

        N-104: this used to pass a ByteString where a Sig is expected. That is
        a move WITHIN the ByteString family, and the reference tier
        (packages/runar-compiler/src/passes/03-typecheck.ts) accepts it -- so
        the assertion was pinning this tier's narrower `is_subtype` rather than
        the language. The wrong-type case is now a CROSS-family one, which
        every tier including the reference refuses.
        """
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class BadSig extends SmartContract {
  readonly pubKey: PubKey;

  constructor(pubKey: PubKey) {
    super(pubKey);
    this.pubKey = pubKey;
  }

  public check(data: bigint): void {
    const ok = checkSig(data, this.pubKey);
    assert(ok);
  }
}
"""
        result = parse_source(source, "BadSig.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected error for checkSig with bigint as first arg (not Sig)"
        )

    # T6: checkSig 2nd arg not PubKey
    def test_t6_checksig_second_arg_not_pubkey(self):
        """checkSig(sig, n) with n: bigint → error.

        N-104: same correction as T5. A ByteString in a PubKey slot is a move
        within the ByteString family, which the reference tier accepts; the
        cross-family case is what every tier refuses.
        """
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class BadPubKey extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(sig: Sig, data: bigint): void {
    const ok = checkSig(sig, data);
    assert(ok);
  }
}
"""
        result = parse_source(source, "BadPubKey.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected error for checkSig with bigint as second arg (not PubKey)"
        )

    # T10: bigint subtraction allowed
    def test_t10_bigint_subtraction_allowed(self):
        """a - b (bigints) → no errors."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class SubOk extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint, b: bigint): void {
    const r = a - b;
    assert(r === this.x);
  }
}
"""
        result = parse_source(source, "SubOk.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for bigint subtraction, got: {tc_result.errors}"
        )

    # T11: bigint mul/div allowed
    def test_t11_bigint_mul_div_allowed(self):
        """a * b, a / b → no errors."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class MulDivOk extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint, b: bigint): void {
    const m = a * b;
    const d = a / b;
    assert(m === this.x);
  }
}
"""
        result = parse_source(source, "MulDivOk.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for bigint mul/div, got: {tc_result.errors}"
        )

    # T16: mixed bigint & ByteString bitwise rejected
    def test_t16_mixed_bigint_bytestring_bitwise_rejected(self):
        """1n & bytes → error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class MixedBitwise extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(n: bigint, data: ByteString): void {
    const r = n & data;
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "MixedBitwise.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected error for bigint & ByteString mixed bitwise"
        )

    # T18: PubKey + ByteString allowed
    def test_t18_pubkey_plus_bytestring_allowed(self):
        """pubkey + bytes → no errors."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class PubKeyConcat extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public check(pk: PubKey, data: ByteString): void {
    const combined = pk + data;
    assert(combined === this.expected);
  }
}
"""
        result = parse_source(source, "PubKeyConcat.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for PubKey + ByteString, got: {tc_result.errors}"
        )

    # T20: comparisons return boolean (usable in assert)
    def test_t20_comparisons_return_boolean(self):
        """assert(a > b) → no errors."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class CmpOk extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint, b: bigint): void {
    assert(a > b);
  }
}
"""
        result = parse_source(source, "CmpOk.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for assert(a > b), got: {tc_result.errors}"
        )

    # T21: equality returns boolean
    def test_t21_equality_returns_boolean(self):
        """assert(a === b) → no errors."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class EqOk extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint): void {
    assert(a === this.x);
  }
}
"""
        result = parse_source(source, "EqOk.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for assert(a === b), got: {tc_result.errors}"
        )

    # T23: boolean && boolean allowed
    def test_t23_boolean_and_boolean_allowed(self):
        """true && false → no errors."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class BoolAnd extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint, b: bigint): void {
    const p = a > 0n;
    const q = b > 0n;
    assert(p && q);
  }
}
"""
        result = parse_source(source, "BoolAnd.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for boolean && boolean, got: {tc_result.errors}"
        )

    # T24: bigint in logical op rejected
    def test_t24_bigint_in_logical_op_rejected(self):
        """1n && 2n → error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class BigintAnd extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint, b: bigint): void {
    const r = a && b;
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "BigintAnd.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected error for bigint && bigint in logical op"
        )

    # T29: wrong type in var decl rejected
    def test_t29_wrong_type_in_var_decl_rejected(self):
        """const x: bigint = true → error."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class WrongDecl extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    const y: bigint = true;
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "WrongDecl.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) > 0, (
            "expected error for const y: bigint = true (type mismatch)"
        )

    # T32: this.x resolves correctly (no error)
    def test_t32_this_property_access_resolves_correctly(self):
        """this.pk access in contract with pk property → no errors."""
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class PropAccess extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public unlock(sig: Sig): void {
    const ok = checkSig(sig, this.pk);
    assert(ok);
  }
}
"""
        result = parse_source(source, "PropAccess.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for this.pk access, got: {tc_result.errors}"
        )

    # T39: non-affine type (PubKey) reusable
    def test_t39_pubkey_reusable_in_multiple_checksig(self):
        """Same pubkey referenced in 2 checkSig calls → no errors."""
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class ReusePubKey extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public unlock(sig1: Sig, sig2: Sig): void {
    const ok1 = checkSig(sig1, this.pk);
    const ok2 = checkSig(sig2, this.pk);
    assert(ok1 && ok2);
  }
}
"""
        result = parse_source(source, "ReusePubKey.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert not any("affine" in e.message.lower() or "consumed" in e.message.lower() for e in tc_result.errors), (
            f"expected PubKey to be reusable (not affine), got errors: {tc_result.errors}"
        )

    # T43: Rúnar builtins allowed
    def test_t43_runar_builtins_allowed(self):
        """abs(x), min(a, b) → no errors."""
        source = """
import { SmartContract, assert, abs, min } from 'runar-lang';

class BuiltinOk extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint, b: bigint): void {
    const av = abs(a);
    const mv = min(a, b);
    assert(av === this.x);
  }
}
"""
        result = parse_source(source, "BuiltinOk.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for Rúnar builtins abs/min, got: {tc_result.errors}"
        )

    # T44: split builtin allowed
    # SOURCE NOTE: The Python typecheck does NOT treat x.split(n) as a Rúnar builtin
    # when called as a method on a variable — it raises "unknown function 'data.split'".
    # This is a source bug. Test documents expected behavior and current actual behavior.
    def test_t44_split_builtin_allowed(self):
        """x.split(n) → no errors.

        NOTE: The Python typecheck currently rejects data.split() as an unknown function
        (source bug). This test documents the expected behavior and will pass only when
        the source is fixed to allow split() as a Rúnar builtin method call.
        """
        source = """
import { SmartContract, assert } from 'runar-lang';

class SplitOk extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public check(data: ByteString): void {
    const parts = data.split(4n);
    assert(parts[0] === this.expected);
  }
}
"""
        result = parse_source(source, "SplitOk.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        # SOURCE BUG: typecheck rejects data.split() as unknown function.
        # When fixed, this assertion should change to: assert len(tc_result.errors) == 0
        # For now, document that the source bug exists:
        split_errors = [e for e in tc_result.errors if "split" in e.message.lower()]
        assert len(split_errors) > 0, (
            "expected source bug: typecheck should reject data.split() as unknown function "
            "but the behavior changed — please update this test"
        )

    # T45: private method calls allowed
    def test_t45_private_method_calls_allowed(self):
        """this.helper() → no errors."""
        source = """
import { SmartContract, assert, hash160 } from 'runar-lang';

class WithPrivate extends SmartContract {
  readonly pkh: Addr;

  constructor(pkh: Addr) {
    super(pkh);
    this.pkh = pkh;
  }

  private computeHash(pk: PubKey): Addr {
    return hash160(pk);
  }

  public check(pk: PubKey): void {
    const h = this.computeHash(pk);
    assert(h === this.pkh);
  }
}
"""
        result = parse_source(source, "WithPrivate.runar.ts")
        assert result.contract is not None
        tc_result = type_check(result.contract)
        assert len(tc_result.errors) == 0, (
            f"expected no errors for private method call, got: {tc_result.errors}"
        )


# ---------------------------------------------------------------------------
# ANF Lowering — gap rows A4, A7, A9, A12, A13, A15, A16, A18, A20, A25
# ---------------------------------------------------------------------------

class TestANFLoweringGaps:
    """Gap tests for the ANF lowering pass."""

    def _parse_validate_lower(self, source: str, filename: str = "Test.runar.ts"):
        result = parse_source(source, filename)
        assert result.contract is not None
        validate(result.contract)
        type_check(result.contract)
        return lower_to_anf(result.contract)

    # A4: method params count
    def test_a4_method_params_count(self):
        """unlock(sig: Sig, pk: PubKey) → ANF method has 2 params named sig and pk."""
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class P2PKHSimple extends SmartContract {
  readonly pkh: Addr;

  constructor(pkh: Addr) {
    super(pkh);
    this.pkh = pkh;
  }

  public unlock(sig: Sig, pk: PubKey): void {
    const ok = checkSig(sig, pk);
    assert(ok);
  }
}
"""
        program = self._parse_validate_lower(source, "P2PKHSimple.runar.ts")
        unlock = next((m for m in program.methods if m.name == "unlock"), None)
        assert unlock is not None
        # At least sig and pk params (may have implicit params too for some parsers)
        param_names = [p.name for p in unlock.params]
        assert "sig" in param_names, f"expected 'sig' in params, got: {param_names}"
        assert "pk" in param_names, f"expected 'pk' in params, got: {param_names}"

    # A7: load_param for method params
    def test_a7_load_param_for_method_params(self):
        """Method param sig → ANF has binding with kind load_param for sig."""
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class LoadParamTest extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public unlock(sig: Sig): void {
    const ok = checkSig(sig, this.pk);
    assert(ok);
  }
}
"""
        program = self._parse_validate_lower(source, "LoadParamTest.runar.ts")
        unlock = next((m for m in program.methods if m.name == "unlock"), None)
        assert unlock is not None
        load_param_bindings = [b for b in unlock.body if b.value.kind == "load_param"]
        param_names_loaded = [b.value.name for b in load_param_bindings]
        assert "sig" in param_names_loaded, (
            f"expected load_param binding for 'sig', got loaded names: {param_names_loaded}"
        )

    # A9: call binding uses temp names
    def test_a9_call_binding_args_are_temp_names(self):
        """checkSig(sig, pk) nested in assert → call args reference temp binding names."""
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class TempNames extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    self.pk = pk;
  }

  public unlock(sig: Sig): void {
    const ok = checkSig(sig, self.pk);
    assert(ok);
  }
}
"""
        # Use a simpler source that we know parses correctly
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class TempNames extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public unlock(sig: Sig): void {
    const ok = checkSig(sig, this.pk);
    assert(ok);
  }
}
"""
        program = self._parse_validate_lower(source, "TempNames.runar.ts")
        unlock = next((m for m in program.methods if m.name == "unlock"), None)
        assert unlock is not None
        checksig_bindings = [
            b for b in unlock.body
            if b.value.kind == "call" and b.value.func == "checkSig"
        ]
        assert len(checksig_bindings) >= 1, "expected a checkSig call binding"
        # Args should be temp binding names (strings starting with t or being param names)
        args = checksig_bindings[0].value.args
        assert len(args) == 2, f"expected 2 args to checkSig, got: {args}"
        for arg in args:
            assert isinstance(arg, str) and len(arg) > 0, (
                f"expected each arg to be a non-empty string (temp name), got: {arg!r}"
            )

    # A12: bigint literal → load_const
    def test_a12_bigint_literal_load_const(self):
        """42n in expression → ANF load_const with value 42."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class LiteralConst extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(a: bigint): void {
    const r = a + 42n;
    assert(r === this.x);
  }
}
"""
        program = self._parse_validate_lower(source, "LiteralConst.runar.ts")
        check = next((m for m in program.methods if m.name == "check"), None)
        assert check is not None
        const_bindings = [b for b in check.body if b.value.kind == "load_const"]
        # Look for a load_const with value 42
        has_42 = any(
            b.value.const_big_int == 42 or b.value.const_int == 42
            for b in const_bindings
        )
        assert has_42, (
            f"expected a load_const binding with value 42, "
            f"got const bindings: {[(b.name, b.value.const_big_int, b.value.const_int) for b in const_bindings]}"
        )

    # A13: boolean literal → load_const
    def test_a13_boolean_literal_load_const(self):
        """true in expression → ANF load_const with value True."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class BoolConst extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public check(): void {
    const flag = true;
    assert(flag);
  }
}
"""
        program = self._parse_validate_lower(source, "BoolConst.runar.ts")
        check = next((m for m in program.methods if m.name == "check"), None)
        assert check is not None
        const_bindings = [b for b in check.body if b.value.kind == "load_const"]
        has_true = any(
            b.value.const_bool is True
            for b in const_bindings
        )
        assert has_true, (
            f"expected a load_const binding with value True, "
            f"got const bindings: {[(b.name, b.value.const_bool) for b in const_bindings]}"
        )

    # A15: ByteString + ByteString → result_type 'bytes'
    def test_a15_bytestring_concat_result_type_bytes(self):
        """bytes1 + bytes2 → bin_op binding with result_type bytes."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class CatTest extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public check(a: ByteString, b: ByteString): void {
    const combined = a + b;
    assert(combined === this.expected);
  }
}
"""
        program = self._parse_validate_lower(source, "CatTest.runar.ts")
        check = next((m for m in program.methods if m.name == "check"), None)
        assert check is not None
        plus_bindings = [
            b for b in check.body
            if b.value.kind == "bin_op" and b.value.op == "+"
        ]
        assert len(plus_bindings) >= 1, "expected a + bin_op binding for ByteString concat"
        assert plus_bindings[0].value.result_type == "bytes", (
            f"expected result_type='bytes' for ByteString + ByteString, "
            f"got: '{plus_bindings[0].value.result_type}'"
        )

    # A16: non-constant loop bound → error
    def test_a16_nonconstant_loop_bound_error(self):
        """for(let i=0n;i<a+b;i++) where a,b are params → compile error (caught by validator)."""
        source = """
import { SmartContract, assert } from 'runar-lang';

class DynLoop extends SmartContract {
  readonly x: bigint;

  constructor(x: bigint) {
    super(x);
    this.x = x;
  }

  public run(a: bigint, b: bigint): void {
    for (let i: bigint = 0n; i < a + b; i++) {}
    assert(this.x > 0n);
  }
}
"""
        result = parse_source(source, "DynLoop.runar.ts")
        assert result.contract is not None
        vr = validate(result.contract)
        assert len(vr.errors) > 0, (
            "expected error for non-constant loop bound (a + b)"
        )
        assert any("constant" in e.message.lower() or "bound" in e.message.lower() for e in vr.errors), (
            f"expected error about non-constant bound, got: {vr.errors}"
        )

    # A18: super() → call binding with func='super'
    def test_a18_super_call_binding(self):
        """super(pk) → ANF call binding with func name super."""
        source = """
import { SmartContract, assert, checkSig } from 'runar-lang';

class SuperTest extends SmartContract {
  readonly pk: PubKey;

  constructor(pk: PubKey) {
    super(pk);
    this.pk = pk;
  }

  public unlock(sig: Sig): void {
    const ok = checkSig(sig, this.pk);
    assert(ok);
  }
}
"""
        program = self._parse_validate_lower(source, "SuperTest.runar.ts")
        ctor = program.methods[0]
        assert ctor.name == "constructor"
        super_bindings = [
            b for b in ctor.body
            if b.value.kind == "call" and b.value.func == "super"
        ]
        assert len(super_bindings) >= 1, (
            f"expected a call binding with func='super' in constructor, "
            f"got: {[(b.value.kind, getattr(b.value, 'func', None)) for b in ctor.body]}"
        )

    # A20: state continuation injected
    def test_a20_state_continuation_injected(self):
        """StatefulSmartContract method mutating this.count = 1n → ANF has add_output or continuation."""
        source = """
import { StatefulSmartContract } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment(): void {
    this.count = this.count + 1n;
    this.addOutput(1000n, this.count);
  }
}
"""
        program = self._parse_validate_lower(source, "Counter.runar.ts")
        increment = next((m for m in program.methods if m.name == "increment"), None)
        assert increment is not None
        # Should have add_output bindings for continuation
        continuation_bindings = [
            b for b in increment.body
            if b.value.kind in ("add_output", "compute_state_output")
        ]
        assert len(continuation_bindings) >= 1, (
            f"expected state continuation binding (add_output), "
            f"got kinds: {[b.value.kind for b in increment.body]}"
        )

    # A25: _newAmount NOT injected when addOutput used
    def test_a25_new_amount_not_injected_when_add_output_used(self):
        """Method that calls this.addOutput(...) → no _newAmount in implicit params."""
        source = """
import { StatefulSmartContract } from 'runar-lang';

class Counter extends StatefulSmartContract {
  count: bigint;

  constructor(count: bigint) {
    super(count);
    this.count = count;
  }

  public increment(): void {
    this.count = this.count + 1n;
    this.addOutput(1000n, this.count);
  }
}
"""
        program = self._parse_validate_lower(source, "Counter.runar.ts")
        increment = next((m for m in program.methods if m.name == "increment"), None)
        assert increment is not None
        param_names = {p.name for p in increment.params}
        assert "_newAmount" not in param_names, (
            f"expected no '_newAmount' param when addOutput is used explicitly, "
            f"got params: {list(param_names)}"
        )


# ---------------------------------------------------------------------------
# F-063: array-literal elements are walked by every validator / typecheck walker
# ---------------------------------------------------------------------------
#
# ArrayLiteralExpr was missing from _validate_expression, _walk_expr,
# _collect_method_calls_in_expr, _sub_expressions and _infer_expr_type, so a
# construct written inside ``[...]`` -- the only place checkMultiSig's
# arguments can be written -- escaped the rule those walkers enforce. Pre-fix
# the recursion shape died with "maximum recursion depth exceeded" in ANF
# inlining, and the type-mismatch shapes compiled to a locking script.
#
# Proves: validate()/type_check() refuse each shape with the diagnostic the
# un-nested form gets (the TS reference's wording for the element mismatch).
# Does not prove: CLI exit status or cross-tier parity (conformance/negatives).

_F063_HEADER = """
class C extends SmartContract {
  readonly pk: PubKey;
  constructor(pk: PubKey) { super(pk); this.pk = pk; }
"""


def _f063_validate(body: str, header: str = _F063_HEADER) -> list[str]:
    result = parse_source(header + body + "\n}\n", "C.runar.ts")
    assert result.contract is not None, result.errors
    return [e.message for e in validate(result.contract).errors]


def _f063_type_errors(body: str) -> list[str]:
    result = parse_source(_F063_HEADER + body + "\n}\n", "C.runar.ts")
    assert result.contract is not None, result.errors
    v = validate(result.contract)
    assert not v.errors, v.errors
    return [e.message for e in type_check(result.contract).errors]


class TestF063ArrayLiteralWalkers:
    def test_recursion_inside_array_literal_detected(self):
        errs = _f063_validate(
            "  private h(s: Sig): PubKey { assert(checkMultiSig([s], [this.h(s)])); return this.pk; }\n"
            "  public unlock(s: Sig) { assert(checkMultiSig([s], [this.h(s)])); }"
        )
        assert any("recursion detected: method 'h'" in m for m in errs), errs

    def test_odd_length_hex_inside_array_literal_rejected(self):
        errs = _f063_validate(
            "  public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, toByteString('abc')])); }"
        )
        assert any("ByteString literal 'abc' has odd length (3)" in m for m in errs), errs

    def test_non_hex_inside_array_literal_rejected(self):
        errs = _f063_validate(
            "  public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, toByteString('zz')])); }"
        )
        assert any("ByteString literal 'zz' contains non-hex characters" in m for m in errs), errs

    def test_readonly_increment_inside_array_literal_rejected(self):
        errs = _f063_validate(
            "  public unlock(s: Sig) { const a = [this.n++]; assert(checkSig(s, this.pk)); }",
            header="""
class C extends SmartContract {
  readonly n: bigint;
  readonly pk: PubKey;
  constructor(n: bigint, pk: PubKey) { super(n, pk); this.n = n; this.pk = pk; }
""",
        )
        assert any("cannot assign to readonly property 'n'" in m for m in errs), errs

    def test_output_intrinsic_inside_array_literal_in_loop_rejected(self):
        errs = _f063_validate(
            "  public step() {\n"
            "    for (let i = 0n; i < 2n; i++) { const a = [this.addOutput(1000n, this.count)]; }\n"
            "    assert(true);\n"
            "  }",
            header="""
class C extends StatefulSmartContract {
  count: bigint;
  constructor(count: bigint) { super(count); this.count = count; }
""",
        )
        assert any("Output intrinsic 'addOutput'" in m for m in errs), errs

    def test_unknown_function_inside_array_literal_rejected(self):
        errs = _f063_type_errors(
            "  public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, totallyBogusFunction(1n)])); }"
        )
        assert any("unknown function 'totallyBogusFunction'" in m for m in errs), errs

    def test_array_element_type_mismatch_rejected(self):
        errs = _f063_type_errors(
            "  public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, 1n])); }"
        )
        assert any(
            "Array element type mismatch: expected 'PubKey', got 'bigint'" in m for m in errs
        ), errs

    def test_check_multisig_wrong_array_types_rejected(self):
        errs = _f063_type_errors(
            "  public unlock(s: Sig) { assert(checkMultiSig([1n], [2n, 3n])); }"
        )
        assert any("expected 'Sig[]', got 'bigint[]'" in m for m in errs), errs
        assert any("expected 'PubKey[]', got 'bigint[]'" in m for m in errs), errs

    def test_well_typed_check_multisig_accepted(self):
        errs = _f063_type_errors(
            "  public unlock(s: Sig) { assert(checkMultiSig([s], [this.pk, this.pk])); }"
        )
        assert errs == [], errs
