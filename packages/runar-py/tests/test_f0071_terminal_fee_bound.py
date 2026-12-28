"""F-0071: a terminal call with ``terminal_outputs`` has no change output, so
every satoshi the outputs do not take is miner fee. The SDK refuses a fee above
max(50_000, 10 x estimate) unless the caller sets ``allow_high_fee``. All seven
SDKs use the same rule; the numbers below appear in the test of each tier.
"""
from __future__ import annotations

import pytest

from runar.sdk import (
    CallOptions, LocalSigner, MockProvider, RunarArtifact, RunarContract, TerminalOutput, Utxo,
)

SMALL = "76a914" + "bb" * 20 + "88ac"
# One 60,000-byte output: 60,062 bytes in total, so 6,007 sats at 100 sat/KB.
BIG = "6a" + "00" * 59_999
ARTIFACT = {
    "version": "runar-v0.1.0", "compilerVersion": "0.1.0", "contractName": "Escrow", "script": "51", "asm": "",
    "abi": {"constructor": {"params": []}, "methods": [{"name": "settle", "params": [], "isPublic": True}]},
}


def _coin(txid: str, sats: int) -> Utxo:
    return Utxo(txid=txid * 32, output_index=0, satoshis=sats, script=SMALL)


CASES = [
    ("floor", 51_000, SMALL, 1_000, 100, {}, False),
    ("above-floor", 51_001, SMALL, 1_000, 100, {}, True),
    ("fee-coin-at-floor", 50_000, SMALL, 50_000, 100, {"fee_utxo": _coin("fe", 50_000)}, False),
    ("fee-coin-above-floor", 50_000, SMALL, 50_000, 100, {"fee_utxo": _coin("fe", 50_001)}, True),
    ("funding-at-floor", 50_000, SMALL, 77_000, 100, {"funding_utxos": [_coin("c1", 70_000), _coin("c2", 7_000)]}, False),
    ("funding-above-floor", 50_000, SMALL, 1, 100, {"funding_utxos": [_coin("c1", 20_000), _coin("c2", 7_000)]}, True),
    ("10x-estimate", 60_071, BIG, 1, 100, {}, False),
    ("above-10x-estimate", 60_072, BIG, 1, 100, {}, True),
    ("higher-rate", 300_311, BIG, 1, 500, {}, False),
    ("above-higher-rate", 300_312, BIG, 1, 500, {}, True),
    ("rate-0", 60_071, BIG, 1, 0, {}, False),
    ("above-rate-0", 60_072, BIG, 1, 0, {}, True),
    ("rate-1", 60_071, BIG, 1, 1, {}, False),
    ("above-rate-1", 60_072, BIG, 1, 1, {}, True),
    ("override", 5_000_000, SMALL, 1_000, 100, {"allow_high_fee": True}, False),
    ("dust", 1, SMALL, 1, 100, {}, False),
    ("dust-with-fee-coin", 1, SMALL, 1, 100, {"fee_utxo": _coin("fe", 20)}, False),
]


@pytest.mark.parametrize("contract_sats,script,payout,rate,extra,refused",
                         [c[1:] for c in CASES], ids=[c[0] for c in CASES])
def test_f0071_terminal_fee_bound(contract_sats, script, payout, rate, extra, refused):
    signer = LocalSigner("00" * 31 + "03")
    provider = MockProvider("testnet")
    provider.set_fee_rate(rate)
    contract = RunarContract.from_utxo(
        RunarArtifact.from_dict(ARTIFACT),
        Utxo(txid="d0" * 32, output_index=0, satoshis=contract_sats, script="51"),
    )
    opts = CallOptions(terminal_outputs=[TerminalOutput(script_hex=script, satoshis=payout)], **extra)
    if not refused:
        assert contract.prepare_call("settle", [], provider, signer, opts).tx_hex
        return
    for build in (contract.prepare_call, contract.call):
        with pytest.raises(ValueError, match="allow_high_fee"):
            build("settle", [], provider, signer, opts)
    assert provider.get_broadcasted_txs() == []
