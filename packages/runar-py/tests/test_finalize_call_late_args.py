"""finalize_call's late-argument hook (port of the TS SDK's
``finalizecall-late-args.test.ts``).

A byte-string argument passed to ``prepare_call`` as a same-length hex
placeholder can be supplied to ``finalize_call`` after signing: that is what a
value DERIVED FROM a signature needs (the WOTS+ hybrid wallet signs sha256 of
the ECDSA signature). The unlocking script is not covered by the sighash and
the length is unchanged, so the signature and the fee computed at prepare time
both still hold.

MockProvider validates every broadcast by executing it on bsv-sdk's Spend
(real secp256k1 + script execution), so "accepted" below means the script ran.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from runar.sdk.contract import RunarContract
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import BroadcastRejected, MockProvider
from runar.sdk.types import DeployOptions, RunarArtifact, Utxo

compiler = pytest.importorskip("runar_compiler.compiler")

KEY = "00" * 31 + "07"
DATA = "ab" * 40
PLACEHOLDER = "00" * 40

SRC = '''from runar import SmartContract, ByteString, Bigint, PubKey, Sig, Sha256, public, assert_, check_sig, sha256


class LateArg(SmartContract):
    commit: Sha256

    def __init__(self, commit: Sha256):
        super().__init__(commit)
        self.commit = commit

    @public
    def spend(self, data: ByteString, sig: Sig, pub_key: PubKey, n: Bigint):
        assert_(sha256(data) == self.commit)
        assert_(check_sig(sig, pub_key))
        assert_(n == 5)
'''

_ARTIFACT: RunarArtifact | None = None


def _artifact() -> RunarArtifact:
    global _ARTIFACT
    if _ARTIFACT is None:
        result = compiler.compile_from_source_str_with_result(SRC, "LateArg.runar.py")
        errs = [d.message for d in result.diagnostics if d.severity == "error"]
        assert result.artifact is not None, errs
        _ARTIFACT = RunarArtifact.from_dict(json.loads(compiler.artifact_to_json(result.artifact)))
    return _ARTIFACT


def _setup():
    provider = MockProvider("testnet")
    signer = LocalSigner(KEY)
    pub_key = signer.get_public_key()
    provider.add_utxo(signer.get_address(), Utxo(
        txid="11" * 32, output_index=0, satoshis=500_000, script=build_p2pkh_script(pub_key),
    ))
    commit = hashlib.sha256(bytes.fromhex(DATA)).hexdigest()
    contract = RunarContract(_artifact(), [commit])
    contract.connect(provider, signer)
    contract.deploy(provider, signer, DeployOptions(satoshis=10_000))
    prepared = contract.prepare_call("spend", [PLACEHOLDER, None, pub_key, 5])
    sig = signer.sign(prepared.tx_hex, 0, prepared.contract_utxo.script, prepared.contract_utxo.satoshis)
    return contract, provider, prepared, sig


def test_without_the_late_value_the_placeholder_is_broadcast_and_rejected():
    contract, _, prepared, sig = _setup()
    with pytest.raises(BroadcastRejected, match="invalid transaction: input 0"):
        contract.finalize_call(prepared, {1: sig})


def test_a_same_length_late_value_replaces_the_placeholder_and_is_accepted():
    contract, provider, prepared, sig = _setup()
    txid, _ = contract.finalize_call(prepared, {1: sig}, late_args={0: DATA})
    assert len(txid) == 64
    report = provider.last_validation_report
    assert report["script_vm_available"] is True
    # Every input (contract input 0 and the funding input) really executed.
    assert report["unknown"] == 0
    assert report["validated"] == report["total"] == 2
    assert DATA in provider.get_broadcasted_txs()[-1]


@pytest.mark.parametrize("late, match", [
    ({0: DATA + "ab"}, "same byte length"),
    ({1: "30" * 72}, "Sig"),
    ({3: "05"}, "bigint"),
    ({9: DATA}, "no argument"),
    ({-1: "05"}, "no argument"),
    ({True: DATA}, "no argument"),
    ({0: "zz" * 40}, "hex"),
    ({0: "ab " * 40}, "hex"),
    ({0: bytes.fromhex(DATA)}, "hex"),
])
def test_refusals_happen_before_anything_is_broadcast_and_a_retry_succeeds(late, match):
    contract, provider, prepared, sig = _setup()
    before = len(provider.get_broadcasted_txs())
    with pytest.raises(ValueError, match=match):
        contract.finalize_call(prepared, {1: sig}, late_args=late)
    assert len(provider.get_broadcasted_txs()) == before
    # Nothing was consumed: the corrected call on the SAME PreparedCall succeeds.
    contract.finalize_call(prepared, {1: sig}, late_args={0: DATA})
    assert len(provider.get_broadcasted_txs()) == before + 1


# --- Stateful: finalize assembles the unlocking script on a different path
# (stateful prefix, OP_PUSH_TX preimage, method selector), so the late value
# must reach it there too. Mirrors the TS describe block "finalizeCall late
# arguments on a stateful call".

STATEFUL_SRC = '''from runar import StatefulSmartContract, ByteString, Bigint, PubKey, Sig, Sha256, Readonly, public, assert_, check_sig, sha256


class LateState(StatefulSmartContract):
    commit: Readonly[Sha256]
    owner: Readonly[PubKey]
    count: Bigint

    def __init__(self, commit: Sha256, owner: PubKey, count: Bigint):
        super().__init__(commit, owner, count)
        self.commit = commit
        self.owner = owner
        self.count = count

    @public
    def bump(self, data: ByteString, sig: Sig):
        assert_(sha256(data) == self.commit)
        assert_(check_sig(sig, self.owner))
        self.count = self.count + 1
'''

_STATEFUL_ARTIFACT: RunarArtifact | None = None


def _stateful_artifact() -> RunarArtifact:
    global _STATEFUL_ARTIFACT
    if _STATEFUL_ARTIFACT is None:
        result = compiler.compile_from_source_str_with_result(STATEFUL_SRC, "LateState.runar.py")
        errs = [d.message for d in result.diagnostics if d.severity == "error"]
        assert result.artifact is not None, errs
        _STATEFUL_ARTIFACT = RunarArtifact.from_dict(json.loads(compiler.artifact_to_json(result.artifact)))
    return _STATEFUL_ARTIFACT


def _setup_stateful():
    """Deploy LateState(count 0), prepare ``bump`` with a zero placeholder for
    ``data``, and sign input 0 by ECDSA-signing ``prepared.sighash`` (hash256
    of the ALL|FORKID preimage over the OP_CODESEPARATOR-trimmed subscript) --
    the documented external-signer path."""
    from runar.ecdsa import ecdsa_sign

    provider = MockProvider("testnet")
    signer = LocalSigner(KEY)
    pub_key = signer.get_public_key()
    provider.add_utxo(signer.get_address(), Utxo(
        txid="33" * 32, output_index=0, satoshis=500_000, script=build_p2pkh_script(pub_key),
    ))
    commit = hashlib.sha256(bytes.fromhex(DATA)).hexdigest()
    contract = RunarContract(_stateful_artifact(), [commit, pub_key, 0])
    contract.connect(provider, signer)
    contract.deploy(provider, signer, DeployOptions(satoshis=10_000))
    prepared = contract.prepare_call("bump", [PLACEHOLDER, None])
    assert prepared.sig_indices == [1]
    digest = bytes.fromhex(prepared.sighash)
    assert len(digest) == 32
    sig = ecdsa_sign(int(KEY, 16), digest).hex() + "41"  # ALL | FORKID
    return contract, provider, prepared, sig


def test_stateful_without_the_late_value_the_placeholder_is_broadcast_and_rejected():
    contract, _, prepared, sig = _setup_stateful()
    with pytest.raises(BroadcastRejected, match="invalid transaction: input 0"):
        contract.finalize_call(prepared, {1: sig})
    assert contract.get_state()["count"] == 0


def test_stateful_the_late_value_is_accepted_and_the_state_advances():
    contract, provider, prepared, sig = _setup_stateful()
    txid, _ = contract.finalize_call(prepared, {1: sig}, late_args={0: DATA})
    assert len(txid) == 64
    report = provider.last_validation_report
    assert report["script_vm_available"] is True
    assert report["unknown"] == 0
    assert report["validated"] == report["total"] == 2
    assert DATA in provider.get_broadcasted_txs()[-1]
    assert contract.get_state()["count"] == 1


def test_stateful_still_refuses_a_length_change():
    contract, provider, prepared, sig = _setup_stateful()
    before = len(provider.get_broadcasted_txs())
    with pytest.raises(ValueError, match="same byte length"):
        contract.finalize_call(prepared, {1: sig}, late_args={0: DATA + "ab"})
    assert len(provider.get_broadcasted_txs()) == before
    assert contract.get_state()["count"] == 0
