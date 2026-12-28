"""Fee rate 0 is a valid rate and a negative rate is refused, as in the
TypeScript SDK (user decision 2026-12-28).

Test proves: 0 gives fee 0 in the estimators, both builders and deploy; a
negative, NaN or infinite rate is a ValueError from the estimators, the coin
selection, both builders, deploy and a terminal call, with nothing broadcast.
Test does not prove: that a miner accepts a transaction without a fee.
"""

import pytest

from runar.sdk import (
    CallOptions, DeployOptions, LocalSigner, MockProvider, RunarArtifact, RunarContract, TerminalOutput, Utxo,
    build_call_transaction, build_deploy_transaction, build_p2pkh_script, estimate_call_fee, estimate_deploy_fee,
    select_utxos,
)

CHANGE = "76a914" + "ff" * 20 + "88ac"
COIN = Utxo(txid="ab" * 32, output_index=0, satoshis=100_000, script=CHANGE)
ARTIFACT = RunarArtifact.from_dict({
    "version": "runar-v0.1.0", "compilerVersion": "0.1.0", "contractName": "Escrow", "script": "51", "asm": "",
    "abi": {"constructor": {"params": []}, "methods": [{"name": "settle", "params": [], "isPublic": True}]},
})
BAD_RATES = [-1, -0.5, float("nan"), float("inf")]


def _provider(rate, address):
    provider = MockProvider("testnet")
    provider.set_fee_rate(rate)
    provider.add_utxo(address, Utxo(txid="ab" * 32, output_index=0, satoshis=100_000, script=build_p2pkh_script(address)))
    return provider


def test_rate_zero_is_used():
    assert estimate_deploy_fee(1, 25, 0) == 0
    assert estimate_call_fee(25, 1, 1, 0) == 0
    assert estimate_deploy_fee(1, 25) == 23
    assert len(select_utxos([COIN, COIN], 100_000, 25, 0)) == 1
    # 50_000 = 50c3000000000000 as the change value: no fee is taken.
    tx, _ = build_deploy_transaction("51", [COIN], 50_000, "", CHANGE, 0)
    assert tx.count("50c3000000000000") == 2
    assert build_call_transaction(COIN, "51", "51", 60_000, "", CHANGE, None, 0)[2] == 40_000


def test_a_rate_below_one_rounds_the_fee_up():
    assert estimate_deploy_fee(1, 25, 0.5) == 1  # 226 bytes: 0.113 sats
    assert estimate_deploy_fee(1, 1_000, 0.5) == 1  # 1,203 bytes: 0.6015 sats
    assert estimate_call_fee(25, 1, 1, 0.5) == 1
    assert isinstance(estimate_deploy_fee(1, 25, 0.5), int)
    assert build_call_transaction(COIN, "51", "51", 60_000, "", CHANGE, None, 0.5)[2] == 39_999


@pytest.mark.parametrize("rate", BAD_RATES)
def test_a_bad_rate_is_refused(rate):
    for build in (
        lambda: estimate_deploy_fee(1, 25, rate),
        lambda: estimate_call_fee(25, 1, 1, rate),
        lambda: select_utxos([COIN], 1, 25, rate),
        lambda: build_deploy_transaction("51", [COIN], 50_000, "", CHANGE, rate),
        lambda: build_call_transaction(COIN, "51", "51", 60_000, "", CHANGE, None, rate),
    ):
        with pytest.raises(ValueError, match="invalid fee rate"):
            build()


def test_deploy_at_the_provider_rate():
    signer = LocalSigner("00" * 31 + "03")
    provider = _provider(0, signer.get_address())
    RunarContract(ARTIFACT, []).deploy(provider, signer, DeployOptions(satoshis=100_000))
    assert len(provider.get_broadcasted_txs()) == 1

    provider = _provider(-1, signer.get_address())
    with pytest.raises(ValueError, match="invalid fee rate"):
        RunarContract(ARTIFACT, []).deploy(provider, signer, DeployOptions(satoshis=50_000))
    assert provider.get_broadcasted_txs() == []


def test_a_terminal_call_refuses_a_negative_rate():
    signer = LocalSigner("00" * 31 + "03")
    contract = RunarContract.from_utxo(ARTIFACT, Utxo(txid="d0" * 32, output_index=0, satoshis=60_000, script="51"))
    opts = CallOptions(terminal_outputs=[TerminalOutput(script_hex=CHANGE, satoshis=1)])
    with pytest.raises(ValueError, match="invalid fee rate"):
        contract.prepare_call("settle", [], _provider(-1, signer.get_address()), signer, opts)
