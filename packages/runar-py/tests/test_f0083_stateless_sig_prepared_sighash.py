"""F-0083: ``prepare_call`` returned an EMPTY ``sighash`` for a stateless method
with ``Sig`` params and no ``checkPreimage`` (P2PKH unlock, multisig), so an
external signer driving ``prepare_call`` / ``finalize_call`` had nothing to
sign.

Proves: ``PreparedCall.sighash`` is hash256 of the BIP-143 ALL|FORKID preimage
of input 0 over the FULL locking script (built by the SDK's BIP-143, which
``test_bip143_interop.py`` pins against @bsv/sdk vectors); a ``sign_hash``
wallet signing it directly yields a tx the default-on MockProvider gate runs
through the bsv-sdk ``Spend`` interpreter and accepts on every input; the
P2PKH tx is byte-identical to what ``call()`` broadcasts with the same key
(RFC 6979); both Sigs of a two-key method sign the one digest; and the Sig-only
method of a contract whose OTHER method uses checkPreimage (so it carries an
OP_CODESEPARATOR) signs the full script.

The terminal-output prepare path is covered too.

Does not prove: the stateless WITH-checkPreimage digest (unchanged here).
"""

from __future__ import annotations

import hashlib
import json


from runar.builtins import hash160
from runar.ecdsa import ecdsa_sign
from runar.sdk.contract import RunarContract
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.oppushtx import compute_op_push_tx_preimage
from runar.sdk.provider import MockProvider
from runar.sdk.types import DeployOptions, RunarArtifact, Utxo

import runar_compiler.compiler as compiler  # conftest puts compilers/python on sys.path

KEY_A = "00" * 31 + "07"
KEY_B = "00" * 31 + "09"

P2PKH_SRC = """
class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;
  constructor(pubKeyHash: Addr) { super(pubKeyHash); this.pubKeyHash = pubKeyHash; }
  public unlock(sig: Sig, pubKey: PubKey): void {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
"""

TWO_SIG_SRC = """
class TwoSig extends SmartContract {
  readonly a: PubKey;
  readonly b: PubKey;
  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
  public unlock(sigA: Sig, sigB: Sig): void {
    assert(checkSig(sigA, this.a));
    assert(checkSig(sigB, this.b));
  }
}
"""

MIXED_SRC = """
class Mixed extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public cov(txPreimage: SigHashPreimage): void {
    assert(checkPreimage(txPreimage));
  }
  public a(sig: Sig): void {
    assert(checkSig(sig, this.owner));
  }
}
"""


def _artifact(src: str, name: str) -> RunarArtifact:
    result = compiler.compile_from_source_str_with_result(src, name)
    errs = [d.message for d in result.diagnostics if d.severity == "error"]
    assert result.artifact is not None, errs
    return RunarArtifact.from_dict(json.loads(compiler.artifact_to_json(result.artifact)))


def _pub(key: str) -> str:
    return LocalSigner(key).get_public_key()


def _deploy(artifact: RunarArtifact, ctor: list):
    provider = MockProvider("testnet")
    signer = LocalSigner(KEY_A)
    provider.add_utxo(signer.get_address(), Utxo(
        txid="ab" * 32, output_index=0, satoshis=500_000,
        script=build_p2pkh_script(signer.get_public_key()),
    ))
    contract = RunarContract(artifact, ctor)
    contract.deploy(provider, signer, DeployOptions(satoshis=50_000))
    return contract, provider, signer


def _expected_digest(tx_hex: str, utxo: Utxo) -> str:
    pre = bytes.fromhex(compute_op_push_tx_preimage(tx_hex, 0, utxo.script, utxo.satoshis, -1, 0x41))
    return hashlib.sha256(hashlib.sha256(pre).digest()).hexdigest()


def _prepare_sign_finalize(contract, provider, signer, method, args, keys) -> str:
    utxo = contract.get_utxo()
    prepared = contract.prepare_call(method, args, provider, signer)
    assert len(prepared.sig_indices) == len(keys), prepared.sig_indices
    assert prepared.sighash == _expected_digest(prepared.tx_hex, utxo), (
        f"PreparedCall.sighash {prepared.sighash!r} is not the input-0 ALL|FORKID digest"
    )
    digest = bytes.fromhex(prepared.sighash)
    sigs = {idx: ecdsa_sign(int(k, 16), digest).hex() + "41"
            for idx, k in zip(prepared.sig_indices, keys)}
    contract.finalize_call(prepared, sigs, provider)
    tx = provider.get_broadcasted_txs()[-1]
    assert provider.last_validated_input_count == _input_count(tx) >= 1, (
        "every input of the externally-signed tx must be executed and accepted by Spend"
    )
    return tx


def _input_count(tx_hex: str) -> int:
    # version (4 bytes) then a varint input count; all test txs have < 0xfd inputs.
    return int(tx_hex[8:10], 16)


def test_p2pkh_prepared_sighash_matches_call():
    art = _artifact(P2PKH_SRC, "P2PKH.runar.ts")
    pkh = hash160(bytes.fromhex(_pub(KEY_A))).hex()

    c, p, s = _deploy(art, [pkh])
    ext_tx = _prepare_sign_finalize(c, p, s, "unlock", [None, None], [KEY_A])

    c2, p2, s2 = _deploy(art, [pkh])
    c2.call("unlock", [None, None], p2, s2)
    assert ext_tx == p2.get_broadcasted_txs()[-1], "finalize_call tx must equal call() tx"


def test_two_sig_prepared_sighash_validates():
    art = _artifact(TWO_SIG_SRC, "TwoSig.runar.ts")
    c, p, s = _deploy(art, [_pub(KEY_A), _pub(KEY_B)])
    _prepare_sign_finalize(c, p, s, "unlock", [None, None], [KEY_A, KEY_B])


def test_mixed_sig_only_method_prepared_sighash():
    art = _artifact(MIXED_SRC, "Mixed.runar.ts")
    c, p, s = _deploy(art, [_pub(KEY_A)])
    _prepare_sign_finalize(c, p, s, "a", [None], [KEY_A])


def test_p2pkh_terminal_prepared_sighash_matches_call():
    """Terminal prepare path (CallOptions.terminal_outputs): same digest."""
    from runar.sdk.types import CallOptions, TerminalOutput

    art = _artifact(P2PKH_SRC, "P2PKH.runar.ts")
    pkh = hash160(bytes.fromhex(_pub(KEY_A))).hex()
    opts = CallOptions(terminal_outputs=[
        TerminalOutput(script_hex=build_p2pkh_script(_pub(KEY_A)), satoshis=40_000),
    ])

    c, p, s = _deploy(art, [pkh])
    utxo = c.get_utxo()
    prepared = c.prepare_call("unlock", [None, None], p, s, opts)
    assert prepared.sighash == _expected_digest(prepared.tx_hex, utxo)
    sig = ecdsa_sign(int(KEY_A, 16), bytes.fromhex(prepared.sighash)).hex() + "41"
    c.finalize_call(prepared, {prepared.sig_indices[0]: sig}, p)
    tx = p.get_broadcasted_txs()[-1]
    assert p.last_validated_input_count == _input_count(tx) >= 1

    c2, p2, s2 = _deploy(art, [pkh])
    c2.call("unlock", [None, None], p2, s2, opts)
    assert tx == p2.get_broadcasted_txs()[-1]


# F1 (review r1): a stateless method with no SigHashPreimage param that still
# EXECUTES an OP_CODESEPARATOR (checkPreimage on a ByteString) needs the
# post-separator subscript, which the SDK cannot determine without a covenant
# preimage. prepare_call must leave ``sighash`` EMPTY (fail closed) on both
# prepare paths. Only the CALLED method's separators count: Sig-only methods
# before, between and after other methods' separators (behind a
# constructor-arg push) keep their digest and Spend accepts their spends.
# Does not prove: the parent_stateful arm of the helper (unreachable here).
F1_SRC = """
class F1 extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public a(pre: ByteString, sig: Sig): void {
    assert(checkPreimage(pre));
    assert(checkSig(sig, this.owner));
  }
}
"""

ORDER_SRC = """
class Order extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public first(sig: Sig): void { assert(checkSig(sig, this.owner)); }
  public cov(txPreimage: SigHashPreimage): void { assert(checkPreimage(txPreimage)); }
  public mid(sig: Sig): void { assert(checkSig(sig, this.owner)); }
  public f1(pre: ByteString, sig: Sig): void {
    assert(checkPreimage(pre));
    assert(checkSig(sig, this.owner));
  }
  public last(sig: Sig): void { assert(checkSig(sig, this.owner)); }
}
"""


def _assert_empty_both_paths(c, p, s, method):
    from runar.sdk.types import CallOptions, TerminalOutput

    prepared = c.prepare_call(method, ["00", None], p, s)
    assert prepared.sig_indices == [1]
    assert prepared.sighash == "", f"{method}: executes an OP_CODESEPARATOR with no covenant preimage"
    opts = CallOptions(terminal_outputs=[
        TerminalOutput(script_hex=build_p2pkh_script(_pub(KEY_A)), satoshis=40_000),
    ])
    assert c.prepare_call(method, ["00", None], p, s, opts).sighash == ""


def test_f1_single_method_code_separator_fails_closed():
    art = _artifact(F1_SRC, "F1.runar.ts")
    assert len(art.code_separator_indices or []) == 1
    c, p, s = _deploy(art, [_pub(KEY_A)])
    _assert_empty_both_paths(c, p, s, "a")


def test_order_only_called_method_separators_count():
    art = _artifact(ORDER_SRC, "Order.runar.ts")
    assert len(art.code_separator_indices or []) == 2
    for m in ("first", "mid", "last"):
        c, p, s = _deploy(art, [_pub(KEY_A)])
        _prepare_sign_finalize(c, p, s, m, [None], [KEY_A])
    c, p, s = _deploy(art, [_pub(KEY_A)])
    _assert_empty_both_paths(c, p, s, "f1")
