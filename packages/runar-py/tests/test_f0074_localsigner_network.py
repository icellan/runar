"""F-0074: LocalSigner derived every address with the mainnet 0x00 P2PKH
version byte and had no network option, so a testnet/regtest caller got a
``1...`` address and listed funding UTXOs at the wrong address.

Proves, for BOTH backends (bsv-sdk when installed, and the pure-Python
fallback forced via ``_BSV_SDK_AVAILABLE=False``): ``network='testnet'`` and
``'regtest'`` give the 0x6f address, the default and ``'mainnet'`` give the
0x00 address, an unknown network is refused, and both addresses build the
same P2PKH script (same hash160).
Does not prove: WIF input (Python LocalSigner takes hex keys only), or that
the network matches the provider's.
"""

import pytest

import runar.sdk.local_signer as ls_module
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner

KEY_ONE = '00' * 31 + '01'
MAINNET = '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH'
TESTNET = 'mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r'
P2PKH = '76a914751e76e8199196d454941c45d1b3a323f1433bd688ac'

BACKENDS = ['fallback']
if ls_module._BSV_SDK_AVAILABLE:
    BACKENDS.append('bsv')


@pytest.fixture(params=BACKENDS)
def backend(request, monkeypatch):
    if request.param == 'fallback':
        monkeypatch.setattr(ls_module, '_BSV_SDK_AVAILABLE', False)
    return request.param


def test_default_is_mainnet(backend):
    assert LocalSigner(KEY_ONE)._backend == backend
    assert LocalSigner(KEY_ONE).get_address() == MAINNET
    assert LocalSigner(KEY_ONE, network='mainnet').get_address() == MAINNET


@pytest.mark.parametrize('network', ['testnet', 'regtest'])
def test_testnet_and_regtest_use_0x6f(backend, network):
    assert LocalSigner(KEY_ONE, network=network).get_address() == TESTNET


def test_unknown_network_refused(backend):
    with pytest.raises(ValueError, match='network'):
        LocalSigner(KEY_ONE, network='stn')


def test_both_addresses_build_same_p2pkh():
    assert build_p2pkh_script(MAINNET) == P2PKH
    assert build_p2pkh_script(TESTNET) == P2PKH
