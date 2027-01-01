"""F-1693: the private keys of ALICE and the other test keys are public, and
nothing stopped a mainnet deploy that one of them pays for."""

import pytest

from runar import hash160, test_keys
from runar.sdk import DeployOptions, MockProvider, RunarContract, Utxo
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.types import RunarArtifact

KEYS = [v.priv_key for v in vars(test_keys).values() if isinstance(v, test_keys.TestKeyPair)]


ORDINARY = '0123456789abcdef' * 4


def deploy(key, network, change_address=None, address_network='mainnet'):
    signer = LocalSigner(key, network=address_network)
    provider = MockProvider(network)
    address = signer.get_address()
    provider.add_utxo(address, Utxo(
        txid='ab' * 32, output_index=0, satoshis=100_000, script=build_p2pkh_script(address)))
    contract = RunarContract(RunarArtifact(contract_name='Always', script='51'), [])
    return contract.deploy(provider, signer, DeployOptions(satoshis=1000, change_address=change_address))


@pytest.mark.parametrize('key', [*KEYS, 'c3' * 32])  # c3...: Go's Charlie
def test_a_test_key_cannot_fund_a_mainnet_deploy(key):
    with pytest.raises(ValueError, match='Always.deploy: the funding address .* test key'):
        deploy(key, 'mainnet')
    deploy(key, 'testnet')


def test_an_ordinary_key_deploys_on_mainnet():
    assert len(KEYS) == 10
    deploy(ORDINARY, 'mainnet')


@pytest.mark.parametrize('key', [*KEYS, 'c3' * 32])
def test_a_test_key_is_refused_in_its_testnet_address_form(key):
    with pytest.raises(ValueError, match='the funding address [mn].* test key'):
        deploy(key, 'mainnet', address_network='testnet')


@pytest.mark.parametrize('key', [*KEYS, 'c3' * 32])
def test_mainnet_change_cannot_go_to_a_test_key(key):
    pub_key = LocalSigner(key).get_public_key()
    for form in (LocalSigner(key).get_address(), LocalSigner(key, network='testnet').get_address(),
                 pub_key, hash160(bytes.fromhex(pub_key)).hex().upper()):
        with pytest.raises(ValueError, match='Always.deploy: the change address .* test key'):
            deploy(ORDINARY, 'mainnet', form)
        deploy(ORDINARY, 'testnet', form)


@pytest.mark.parametrize('network', ['', 'main'])
def test_an_unknown_network_is_not_a_test_network(network):
    with pytest.raises(ValueError, match='test key'):
        deploy(KEYS[0], network)
    deploy(ORDINARY, network)
