"""N-227 (port of sdk:ts N-085): a zero-mutable-field ``StatefulSmartContract``
call underpays MockProvider's 100 sat/KB fee floor.

``AllReadonlyCleanstack`` has ZERO mutable fields, so its ``state_fields`` is
empty and ``prepare_call``'s ``is_stateful`` is ``False`` — even though the
contract IS ``parent_stateful`` (``parent_class == "StatefulSmartContract"``)
and still auto-injects ``checkPreimage`` / OP_CODESEPARATOR at method entry
(its ``claim`` method carries a visible ``txPreimage`` ABI param, so
``needs_op_push_tx`` is true via ``preimage_index is not None``). That routes
the call through ``prepare_call``'s "stateless" branch (``elif
needs_op_push_tx or sig_indices``), which — before this fix — never
recomputed fee/change from the REAL (final) unlocking script the way the
``is_stateful`` branch's rebuild does.

The injected OP_CODESEPARATOR sits right at method entry, so the BIP-143
scriptCode (everything after it) is almost the WHOLE locking script — far
bigger than the generic placeholder preimage the earlier sizing pass
assumed. The real unlocking script ends up hundreds of bytes bigger than
what fee/change were computed against, so the broadcast tx pays less than
the fee its own (larger) byte size requires.

Proves: the Python SDK's ``claim()`` call on a zero-mutable-field
StatefulSmartContract broadcasts a tx whose actual fee (computed from the
REAL broadcast bytes this test parses itself: sum of input satoshis, each
input valued by the deploy tx output it spends, minus sum of output satoshis)
meets the 100 sat/KB floor
``MockProvider``'s fee rate reports. It also relies on
``MockProvider.broadcast``'s default-on ``spend.validate()`` check (see
``provider.py``, active here since ``bsv-sdk`` is installed) to prove the
rebuilt unlock is still a VALID spend of the locking script — not just
correctly sized.

F-0978: this test used to assume that the second input was the seeded
100,000-sat coin. Deploy spends that coin and the call spends the deploy's
CHANGE, so the fee it computed was thousands of sats too high and a call
missing the N-227 rebuild still passed.

Does NOT prove: the same fix in TypeScript (already fixed, N-085), Go, Rust,
Zig, Ruby or Java — each tier is a separate item slot. It also does not
prove anything about continuation-bearing (non-empty ``state_fields``)
stateful calls, which already take the ``is_stateful`` branch and were
unaffected by this bug, nor about a zero-mutable-field call that also merges
``additional_contract_inputs`` (N-258 made that merge work; the sibling test
below pins the narrowed fail-closed guard).
"""

from __future__ import annotations

import json

import pytest

from runar.sdk.contract import RunarContract
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider
from runar.sdk.types import CallOptions, DeployOptions, RunarArtifact, Utxo

compiler = pytest.importorskip("runar_compiler.compiler")

KEY = "0000000000000000000000000000000000000000000000000000000000000003"

SRC = """import { StatefulSmartContract, PubKey, Sig, assert, checkSig } from 'runar-lang';

class AllReadonlyCleanstack extends StatefulSmartContract {
  readonly owner: PubKey;

  constructor(owner: PubKey) {
    super(owner);
    this.owner = owner;
  }

  public claim(sig: Sig): void {
    const ownerCopy = this.owner;
    assert(checkSig(sig, this.owner));
  }
}
"""


def _artifact() -> RunarArtifact:
    result = compiler.compile_from_source_str_with_result(SRC, "AllReadonlyCleanstack.runar.ts")
    errs = [d.message for d in result.diagnostics if d.severity == "error"]
    assert result.artifact is not None, errs
    return RunarArtifact.from_dict(json.loads(compiler.artifact_to_json(result.artifact)))


def _parse_tx(hex_str: str) -> tuple[list[tuple[str, int]], list[int]]:
    """Minimal raw-tx hex parser: returns ([(prev txid in display order, prev
    index)] per input, [satoshis] per output).

    Deliberately independent of any crate/library's internal tx types — reads
    the standard non-segwit Bitcoin tx wire format directly off the bytes the
    SDK broadcast.
    """
    data = bytes.fromhex(hex_str)
    pos = 0

    def read_varint() -> int:
        nonlocal pos
        first = data[pos]
        pos += 1
        if first == 0xFD:
            v = int.from_bytes(data[pos:pos + 2], "little")
            pos += 2
            return v
        if first == 0xFE:
            v = int.from_bytes(data[pos:pos + 4], "little")
            pos += 4
            return v
        if first == 0xFF:
            v = int.from_bytes(data[pos:pos + 8], "little")
            pos += 8
            return v
        return first

    pos += 4  # version
    input_count = read_varint()
    outpoints = []
    for _ in range(input_count):
        outpoints.append((
            data[pos:pos + 32][::-1].hex(),
            int.from_bytes(data[pos + 32:pos + 36], "little"),
        ))
        pos += 32 + 4  # prev txid + prev index
        script_len = read_varint()
        pos += script_len
        pos += 4  # sequence
    output_count = read_varint()
    output_satoshis = []
    for _ in range(output_count):
        output_satoshis.append(int.from_bytes(data[pos:pos + 8], "little"))
        pos += 8
        script_len = read_varint()
        pos += script_len

    return outpoints, output_satoshis


def test_claim_on_all_readonly_cleanstack_pays_fee_floor():
    art = _artifact()

    # Sanity on the premise: zero mutable state fields, but still a real
    # StatefulSmartContract (auto-injects checkPreimage).
    assert art.parent_class == "StatefulSmartContract"
    assert not art.state_fields

    signer = LocalSigner(KEY)
    address = signer.get_address()
    pub_key = signer.get_public_key()

    provider = MockProvider("testnet")  # broadcast validation default-on
    provider.add_utxo(address, Utxo(
        txid="aa" * 32, output_index=0, satoshis=100_000, script=build_p2pkh_script(pub_key),
    ))

    contract = RunarContract(art, [pub_key])
    deploy_txid, _ = contract.deploy(provider, signer, DeployOptions(satoshis=5_000, change_address=address))

    # claim(sig, txPreimage): both auto-resolved. is_stateful is False here,
    # so neither param is hidden from the caller — mirrors the TS N-085
    # repro's [null, null].
    contract.call("claim", [None, None], provider, signer)

    deploy_hex, call_hex = provider.get_broadcasted_txs()
    _, deploy_outputs = _parse_tx(deploy_hex)
    outpoints, call_outputs = _parse_tx(call_hex)

    # Total input value: every coin the call can spend is an output of the
    # deploy tx (the contract coin and the deploy change), so look each input
    # up there. MockProvider names a broadcast by the txid deploy returned.
    assert {txid for txid, _ in outpoints} == {deploy_txid}
    total_in = sum(deploy_outputs[vout] for _, vout in outpoints)

    actual_fee = total_in - sum(call_outputs)
    fee_rate = provider.get_fee_rate()
    tx_size_bytes = len(call_hex) // 2
    import math
    required_fee = math.ceil(tx_size_bytes * fee_rate / 1000.0)

    assert actual_fee >= required_fee, (
        f"fee too low: paid {actual_fee} sats, required >= {required_fee} sats "
        f"(tx size {tx_size_bytes} bytes, fee rate {fee_rate} sat/KB)"
    )


P2PK_ONLY_SRC = """import { SmartContract, PubKey, Sig, assert, checkSig } from 'runar-lang';

class P2PKOnly extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public unlock(sig: Sig): void { assert(checkSig(sig, this.owner)); }
}
"""


def test_merge_without_per_input_unlock_builder_is_refused():
    """N-227 Part 2, retargeted by N-258 (user decision R99): a call that
    spends ``additional_contract_inputs`` on a path with NO real per-input
    unlock builder must fail closed rather than broadcast an invalid tx.

    N-227 originally pinned this on the zero-mutable-field
    AllReadonlyCleanstack. N-258 gave that path real per-input unlocks
    (``test_n258_zero_mutable_field_merge.py`` proves the merge passes bsv-sdk
    Spend on every input) and narrowed the guard to the paths that still only
    have the SIZING placeholder: a plain SmartContract (no auto-injected
    checkPreimage) or a caller-supplied preimage. This pins the plain
    SmartContract case. Both contract outpoints are known to the provider, so
    the error can only come from the guard. Does NOT prove the
    caller-supplied-preimage case.
    """
    result = compiler.compile_from_source_str_with_result(P2PK_ONLY_SRC, "P2PKOnly.runar.ts")
    assert result.artifact is not None
    art = RunarArtifact.from_dict(json.loads(compiler.artifact_to_json(result.artifact)))
    assert art.parent_class == "SmartContract"

    signer = LocalSigner(KEY)
    address = signer.get_address()
    pub_key = signer.get_public_key()
    locking_hex = RunarContract(art, [pub_key]).get_locking_script()
    primary = Utxo(txid="aa" * 32, output_index=0, satoshis=5_000, script=locking_hex)
    extra = Utxo(txid="cc" * 32, output_index=1, satoshis=7_000, script=locking_hex)

    provider = MockProvider("testnet")
    provider.add_utxo(address, Utxo(
        txid="bb" * 32, output_index=0, satoshis=100_000, script=build_p2pkh_script(pub_key),
    ))
    provider.add_contract_utxo(locking_hex, primary)
    provider.add_contract_utxo(locking_hex + ":extra", extra)

    contract = RunarContract.from_utxo(art, primary)
    with pytest.raises(ValueError, match="additional_contract_inputs is not supported"):
        contract.call(
            "unlock", [None], provider, signer,
            CallOptions(additional_contract_inputs=[extra]),
        )
    assert provider.get_broadcasted_txs() == []
