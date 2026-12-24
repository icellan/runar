"""F-0025 — the verifyRabinSig key-provenance rule (F-286) and the key-write
rule (N-205) must count a private helper called as a bare ``check(...)``.

ANF lowering resolves a bare identifier callee that names a private method to
that method, exactly like ``this.check(...)``. The rule collected call sites
only for the ``this.`` spellings, so a helper reached once as
``this.check(..., this.pk)`` and once as bare ``check(..., n)`` with ``n`` a
spending-method argument compiled: the spender picks the modulus (``n = 1``,
``sig = 0`` passes on chain) and forges any oracle message.

What this proves: the Python tier's validator treats a bare site as a call
site: the attack shape, its ordering / alias / helper-chain variants and the
N-205 key-write variant are refused with the shared diagnostics, and a helper
reached only by bare calls that all pass a property is accepted.
What it does NOT prove: the other tiers (each has its own F-0025 test; no
cross-tier fixture exists for this shape), the forged spend itself, or the
``--ir`` path, where both spellings are already the same ``method_call`` node.
"""
from __future__ import annotations

import pytest

from runar_compiler.frontend.parser_dispatch import parse_source
from runar_compiler.frontend.validator import validate

MSG = (
    "verifyRabinSig public key (4th argument) must be a contract property or a literal; "
    "a spender-supplied Rabin modulus lets anyone forge a signature"
)

_HELPER = """
  private check(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
    return verifyRabinSig(m, s, p, k);
  }"""

_OUTER = _HELPER + """
  private outer(m: ByteString, s: RabinSig, p: ByteString, k: RabinPubKey): boolean {
    return check(m, s, p, k);
  }"""

_P = ", n: RabinPubKey"


def _ts(body: str, extra_params: str = "", extra_methods: str = _HELPER) -> str:
    return (
        "import { SmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';\n"
        "class C extends SmartContract {\n"
        "  readonly pk: RabinPubKey;\n"
        "  readonly pk2: RabinPubKey;\n"
        "  constructor(pk: RabinPubKey, pk2: RabinPubKey) {\n"
        "    super(pk, pk2);\n"
        "    this.pk = pk;\n"
        "    this.pk2 = pk2;\n"
        "  }\n"
        f"  public settle(msg: ByteString, sig: RabinSig, padding: ByteString{extra_params}) {{\n"
        f"{body}\n"
        "  }\n"
        f"{extra_methods}\n"
        "}\n"
    )


def _errors(source: str) -> list[str]:
    result = parse_source(source, "C.runar.ts")
    assert result.contract is not None, [e.message for e in result.errors]
    return [d.message for d in validate(result.contract).errors]


REFUSED = {
    "reported attack: this.check(prop) plus bare check(param)": _ts(
        "    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, n));", _P
    ),
    "bare site first": _ts(
        "    assert(check(msg, sig, padding, n));\n    assert(this.check(msg, sig, padding, this.pk));", _P
    ),
    "only a bare site, fed a parameter": _ts("    assert(check(msg, sig, padding, n));", _P),
    "bare site fed a local alias of a parameter": _ts(
        "    const k = n;\n    assert(this.check(msg, sig, padding, this.pk));\n"
        "    assert(check(msg, sig, padding, k));",
        _P,
    ),
    "bare site inside a helper chain": _ts(
        "    assert(this.check(msg, sig, padding, this.pk));\n    assert(this.outer(msg, sig, padding, n));",
        _P,
        _OUTER,
    ),
}

ACCEPTED = {
    "only bare sites, all fed a property": _ts("    assert(check(msg, sig, padding, this.pk));"),
    "this-call and bare call, both fed a property": _ts(
        "    assert(this.check(msg, sig, padding, this.pk));\n    assert(check(msg, sig, padding, this.pk2));"
    ),
}

_KEY_WRITE = """
import { StatefulSmartContract, assert, ByteString, RabinSig, RabinPubKey, verifyRabinSig } from 'runar-lang';

class C extends StatefulSmartContract {
  key: RabinPubKey;

  constructor(key: RabinPubKey) {
    super(key);
    this.key = key;
  }

  public settle(msg: ByteString, sig: RabinSig, padding: ByteString) {
    assert(verifyRabinSig(msg, sig, padding, this.key));
  }

  public rotate(n: RabinPubKey) {
    this.setKey(this.key);
    setKey(n);
  }

  private setKey(k: RabinPubKey): void {
    this.key = k;
  }
}
"""


@pytest.mark.parametrize("label", list(REFUSED))
def test_refuses_spender_modulus_through_a_bare_helper_call(label: str) -> None:
    assert MSG in _errors(REFUSED[label])


@pytest.mark.parametrize("label", list(ACCEPTED))
def test_accepts_bare_helper_calls_fed_a_property(label: str) -> None:
    assert _errors(ACCEPTED[label]) == []


def test_refuses_key_write_through_a_bare_helper_call() -> None:
    want = "verifyRabinSig public key property 'key' may only be assigned a contract property or a literal"
    errs = _errors(_KEY_WRITE)
    assert any(want in e for e in errs), errs
