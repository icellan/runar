"""F-0071: a terminal call's ``funding_utxos`` must be SIGNED.

``_prepare_terminal`` appended every ``CallOptions.funding_utxos`` entry as a
P2PKH input with an empty scriptSig ('00') and only ever signed ``fee_utxo``
(input 1). ``finalize_call`` rewrites input 0 alone, so the broadcast tx carried
unsigned funding inputs, which a node rejects ("OP_DUP requires at least one
item"). The Go SDK already signs them (``prepareCallTerminal``: fee input first,
then each funding input, all with ``fundingSigner``).

Proves, for a real-key terminal ``call()`` with ``funding_utxos`` (alone, and
together with ``fee_utxo`` so the input-index offset is exercised):
  * every non-primary input of the BROADCAST tx carries ``<sig> <pubkey>``;
  * the pubkey is the ``funding_signer``'s (not the method signer's) and hashes
    to the spent UTXO's P2PKH hash;
  * the DER signature verifies (pure-Python ECDSA) over the BIP-143
    ALL|FORKID digest of that input;
  * when bsv-sdk >= 2.5.0 is installed, the validating MockProvider executed
    EVERY input through the bsv-sdk ``Spend`` interpreter and accepted it.

Two modes, neither of which uses an always-ack provider (gated by
``test_always_ack_allowlist.py``):
  * bsv-sdk >= 2.5.0: real ``deploy()`` + ``call()`` on a validating
    MockProvider; the checks run on the BROADCAST tx.
  * bsv-sdk < 2.5.0 (no Script VM, so a validating provider cannot broadcast):
    the contract is restored with ``from_utxo`` and the tx is built with
    ``prepare_call`` (no broadcast). For an OP_TRUE contract with no Sig params
    ``prepared.tx_hex`` already carries every funding/fee signature, and
    ``finalize_call`` only rewrites input 0, so the checks run on that tx.

Does not prove: the digest in the pure-Python check is computed by the SDK's own
BIP-143 builder, so on its own it is self-consistent only; the independent
oracle is bsv-sdk ``Spend`` (asserted when available). Says nothing about the
surplus of the funding inputs being burned as fee (no change output) or about
the stateful terminal ``_codePart`` prefix -- both are separate items.
"""

from __future__ import annotations

import hashlib
import re

import pytest

from runar._ripemd160 import ripemd160_digest
from runar.ecdsa import ecdsa_verify
from runar.sdk.contract import RunarContract
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner, _bip143_sighash, _parse_raw_tx
from runar.sdk.provider import MockProvider, _bsv_sdk_version
from runar.sdk.types import (
    Abi, AbiMethod, CallOptions, DeployOptions, RunarArtifact, TerminalOutput, Utxo,
)


def _script_vm_usable() -> bool:
    m = re.match(r'(\d+)\.(\d+)\.(\d+)', _bsv_sdk_version() or '')
    return m is not None and tuple(int(x) for x in m.groups()) >= (2, 5, 0)


SCRIPT_VM = _script_vm_usable()

METHOD_KEY = '11' * 32
FUNDING_KEY = '22' * 32


def _artifact() -> RunarArtifact:
    # OP_TRUE contract: input 0 always validates, so any rejection is on the
    # funding / fee inputs under test.
    return RunarArtifact(
        version='runar-v0.1.0',
        contract_name='Burn',
        abi=Abi(constructor_params=[], methods=[
            AbiMethod(name='cancel', params=[], is_public=True),
        ]),
        script='51',
    )


def _hash160(b: bytes) -> bytes:
    return ripemd160_digest(hashlib.sha256(b).digest())


def _script_sigs(raw_hex: str) -> list[bytes]:
    """Return each input's raw scriptSig bytes."""
    data = bytes.fromhex(raw_hex)
    pos = 4

    def varint() -> int:
        nonlocal pos
        first = data[pos]
        pos += 1
        if first < 0xfd:
            return first
        n = {0xfd: 2, 0xfe: 4, 0xff: 8}[first]
        v = int.from_bytes(data[pos:pos + n], 'little')
        pos += n
        return v

    out = []
    for _ in range(varint()):
        pos += 36
        ln = varint()
        out.append(data[pos:pos + ln])
        pos += ln + 4
    return out


def _split_two_pushes(script: bytes) -> tuple[bytes, bytes]:
    assert script, 'empty scriptSig (unsigned input)'
    n1 = script[0]
    assert 1 <= n1 <= 75, f'unexpected first opcode 0x{n1:02x}'
    sig = script[1:1 + n1]
    rest = script[1 + n1:]
    assert rest and 1 <= rest[0] <= 75, 'scriptSig is not <sig> <pubkey>'
    pk = rest[1:1 + rest[0]]
    assert len(rest) == 1 + rest[0], 'trailing bytes after <pubkey>'
    return sig, pk


def _p2pkh_utxo(txid_byte: str, sats: int, signer: LocalSigner) -> Utxo:
    return Utxo(txid=txid_byte * 32, output_index=0, satoshis=sats,
                script=build_p2pkh_script(signer.get_public_key()))


@pytest.mark.parametrize('with_fee_utxo', [False, True], ids=['funding-only', 'fee+funding'])
def test_terminal_funding_utxos_are_signed_by_funding_signer(with_fee_utxo):
    provider = MockProvider('testnet')
    method_signer = LocalSigner(METHOD_KEY)
    funding_signer = LocalSigner(FUNDING_KEY)
    assert method_signer.get_public_key() != funding_signer.get_public_key()

    if SCRIPT_VM:
        provider.add_utxo(method_signer.get_address(),
                          _p2pkh_utxo('aa', 5_000_000, method_signer))
        contract = RunarContract(_artifact(), [])
        contract.deploy(provider, method_signer, DeployOptions(satoshis=50_000))
    else:
        contract = RunarContract.from_utxo(_artifact(), Utxo(
            txid='d0' * 32, output_index=0, satoshis=50_000, script='51'))

    # Funding / fee UTXOs belong to the funding key only.
    funding = [_p2pkh_utxo('c1', 20_000, funding_signer),
               _p2pkh_utxo('c2', 7_000, funding_signer)]
    fee = _p2pkh_utxo('fe', 3_000, funding_signer) if with_fee_utxo else None
    for u in funding + ([fee] if fee else []):
        provider.add_utxo(funding_signer.get_address(), u)

    payout = build_p2pkh_script('bb' * 20)
    opts = CallOptions(
        terminal_outputs=[TerminalOutput(script_hex=payout, satoshis=70_000)],
        funding_utxos=funding,
        fee_utxo=fee,
        funding_signer=funding_signer,
    )
    if SCRIPT_VM:
        contract.call('cancel', [], provider, method_signer, opts)
        raw = provider.get_broadcasted_txs()[-1]
    else:
        raw = contract.prepare_call('cancel', [], provider, method_signer, opts).tx_hex

    # Input order: contract (0), fee (1, when set), then funding inputs.
    expected = ([fee] if fee else []) + funding
    sigs = _script_sigs(raw)
    assert len(sigs) == 1 + len(expected)

    tx = _parse_raw_tx(bytes.fromhex(raw))
    for k, utxo in enumerate(expected):
        idx = 1 + k
        sig, pk = _split_two_pushes(sigs[idx])
        assert pk.hex() == funding_signer.get_public_key(), f'input {idx}: wrong key'
        assert _hash160(pk).hex() == utxo.script[6:46], f'input {idx}: pkh mismatch'
        assert sig[-1] == 0x41, f'input {idx}: sighash byte 0x{sig[-1]:02x}'
        digest = _bip143_sighash(tx, idx, bytes.fromhex(utxo.script), utxo.satoshis, 0x41)
        assert ecdsa_verify(sig, pk, digest), f'input {idx}: signature does not verify'

    if SCRIPT_VM:
        # Non-vacuity: the provider skips outpoints it does not know, so pin
        # that EVERY input (contract + fee + funding) was actually executed.
        assert provider.last_validated_input_count == 1 + len(expected)
