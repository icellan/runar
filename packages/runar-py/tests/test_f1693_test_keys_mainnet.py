"""F-1693: the private keys of ALICE and the other test keys are public, and
nothing stopped a mainnet deploy that one of them pays for."""

import pytest

from runar import test_keys
from runar.sdk import DeployOptions, MockProvider, RunarContract, Utxo
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.types import RunarArtifact

KEYS = [v.priv_key for v in vars(test_keys).values() if isinstance(v, test_keys.TestKeyPair)]


def deploy(key, network):
    signer = LocalSigner(key)
    provider = MockProvider(network)
    address = signer.get_address()
    provider.add_utxo(address, Utxo(
        txid='ab' * 32, output_index=0, satoshis=100_000, script=build_p2pkh_script(address)))
    contract = RunarContract(RunarArtifact(contract_name='Always', script='51'), [])
    return contract.deploy(provider, signer, DeployOptions(satoshis=1000))


@pytest.mark.parametrize('key', [*KEYS, 'c3' * 32])  # c3...: Go's Charlie
def test_a_test_key_cannot_fund_a_mainnet_deploy(key):
    with pytest.raises(ValueError, match='Always.deploy: the funding address .* test key'):
        deploy(key, 'mainnet')
    deploy(key, 'testnet')


def test_an_ordinary_key_deploys_on_mainnet():
    assert len(KEYS) == 10
    deploy('0123456789abcdef' * 4, 'mainnet')
