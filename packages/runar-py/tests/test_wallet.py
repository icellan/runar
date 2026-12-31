"""Tests for BRC-100 wallet integration — WalletClient, WalletSigner, WalletProvider.

Uses a mock WalletClient to test WalletSigner and WalletProvider without
any real wallet or network access.
"""

import hashlib
import pytest

from runar._ripemd160 import ripemd160_digest
from runar.sdk.wallet import WalletClient, WalletProvider, WalletSigner
from runar.sdk.types import Utxo, RunarArtifact, Abi, AbiParam, AbiMethod, DeployOptions
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.contract import RunarContract


# ---------------------------------------------------------------------------
# Mock WalletClient
# ---------------------------------------------------------------------------

MOCK_PUB_KEY = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'

# A valid minimal DER-encoded ECDSA signature (r=0xab*32, s=0xcd*32)
MOCK_DER_SIG = (
    bytes([0x30, 0x44])
    + bytes([0x02, 0x20]) + bytes([0xab] * 32)
    + bytes([0x02, 0x20]) + bytes([0xcd] * 32)
)


class MockWalletClient(WalletClient):
    """In-memory mock wallet for testing."""

    def __init__(self):
        self.get_public_key_calls: list[tuple] = []
        self.create_signature_calls: list[tuple] = []
        self.create_action_calls: list[tuple] = []
        self.list_outputs_calls: list[tuple] = []
        self._outputs: list[dict] = []
        self._action_result: dict = {'txid': 'aa' * 32}

    def set_outputs(self, outputs: list[dict]) -> None:
        self._outputs = outputs

    def set_action_result(self, result: dict) -> None:
        self._action_result = result

    def get_public_key(self, protocol_id: tuple, key_id: str) -> str:
        self.get_public_key_calls.append((protocol_id, key_id))
        return MOCK_PUB_KEY

    def create_signature(self, hash_to_sign: bytes, protocol_id: tuple, key_id: str) -> bytes:
        self.create_signature_calls.append((hash_to_sign, protocol_id, key_id))
        return MOCK_DER_SIG

    def create_action(self, description: str, outputs: list[dict]) -> dict:
        self.create_action_calls.append((description, outputs))
        return dict(self._action_result)

    def list_outputs(self, basket: str, tags: list[str], limit: int = 100) -> list[dict]:
        self.list_outputs_calls.append((basket, tags, limit))
        return list(self._outputs)


def _mock_pub_key_hash() -> str:
    """Compute hash160 of MOCK_PUB_KEY."""
    pub_bytes = bytes.fromhex(MOCK_PUB_KEY)
    sha = hashlib.sha256(pub_bytes).digest()
    # F-0371: not hashlib.new('ripemd160'), which raises ValueError on OpenSSL 3
    # hosts without the legacy provider (F-135).
    return ripemd160_digest(sha).hex()


# A minimal valid transaction hex with 1 input and 1 output.
MINIMAL_TX_HEX = (
    '01000000'           # version 1
    + '01'               # 1 input
    + '00' * 32          # prevTxid (32 zero bytes)
    + '00000000'         # prevIndex 0
    + '00'               # empty scriptSig
    + 'ffffffff'         # sequence
    + '01'               # 1 output
    + '5000000000000000' # 80 satoshis (LE)
    + '01'               # script length 1
    + '51'               # OP_1
    + '00000000'         # locktime 0
)
MINIMAL_TXID = hashlib.sha256(
    hashlib.sha256(bytes.fromhex(MINIMAL_TX_HEX)).digest()
).digest()[::-1].hex()


# ---------------------------------------------------------------------------
# WalletClient ABC
# ---------------------------------------------------------------------------

class TestWalletClientABC:
    def test_cannot_instantiate_abc(self):
        """WalletClient cannot be instantiated directly."""
        with pytest.raises(TypeError):
            WalletClient()  # type: ignore[abstract]

    def test_mock_implements_all_methods(self):
        """MockWalletClient implements all abstract methods."""
        client = MockWalletClient()
        assert hasattr(client, 'get_public_key')
        assert hasattr(client, 'create_signature')
        assert hasattr(client, 'create_action')
        assert hasattr(client, 'list_outputs')


# ---------------------------------------------------------------------------
# WalletSigner — constructor
# ---------------------------------------------------------------------------

class TestWalletSignerConstructor:
    def test_accepts_mock_wallet(self):
        """WalletSigner can be constructed with a mock wallet."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        assert signer is not None


# ---------------------------------------------------------------------------
# WalletSigner.get_public_key
# ---------------------------------------------------------------------------

class TestWalletSignerGetPublicKey:
    def test_delegates_to_wallet(self):
        """get_public_key calls wallet.get_public_key with correct args."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'myapp'), key_id='42')

        pk = signer.get_public_key()

        assert pk == MOCK_PUB_KEY
        assert len(wallet.get_public_key_calls) == 1
        assert wallet.get_public_key_calls[0] == ((2, 'myapp'), '42')

    def test_caches_after_first_call(self):
        """Public key is cached after the first call."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')

        signer.get_public_key()
        signer.get_public_key()
        signer.get_public_key()

        assert len(wallet.get_public_key_calls) == 1

    def test_returns_66_hex_chars(self):
        """Public key is 33 bytes = 66 hex chars."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')

        pk = signer.get_public_key()
        assert len(pk) == 66


# ---------------------------------------------------------------------------
# WalletSigner.get_address
# ---------------------------------------------------------------------------

class TestWalletSignerGetAddress:
    def test_returns_base58check_address_matching_local_signer(self):
        """F-146: get_address returns the Base58Check P2PKH address (Signer
        contract), the same mainnet address LocalSigner gives for the same key.

        Proves: the address equals LocalSigner's for key 1 (MOCK_PUB_KEY = G)
        and decodes back to the key's hash160. Does not prove: anything about a
        live provider lookup by address.
        """
        from runar.sdk.local_signer import LocalSigner

        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')

        address = signer.get_address()

        local = LocalSigner('00' * 31 + '01')
        assert local.get_public_key() == MOCK_PUB_KEY
        assert address == local.get_address()
        assert address == '1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH'
        assert build_p2pkh_script(address) == '76a914' + _mock_pub_key_hash() + '88ac'


# ---------------------------------------------------------------------------
# WalletSigner.sign
# ---------------------------------------------------------------------------

class TestWalletSignerSign:
    def test_calls_create_signature(self):
        """sign() calls wallet.create_signature with a 32-byte hash."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')

        signer.sign(MINIMAL_TX_HEX, 0, '51', 100)

        assert len(wallet.create_signature_calls) == 1
        hash_to_sign, proto, kid = wallet.create_signature_calls[0]
        assert len(hash_to_sign) == 32
        assert proto == (2, 'test')
        assert kid == '1'

    def test_returns_der_plus_sighash(self):
        """sign() returns DER hex ending with sighash flag byte."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')

        sig = signer.sign(MINIMAL_TX_HEX, 0, '51', 100)

        # Ends with 0x41 (SIGHASH_ALL | FORKID)
        assert sig[-2:] == '41'
        # Starts with DER prefix 0x30
        assert sig[:2] == '30'
        # All hex
        assert all(c in '0123456789abcdef' for c in sig)

    def test_default_sighash_all_forkid(self):
        """Default sighash type is 0x41."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')

        sig = signer.sign(MINIMAL_TX_HEX, 0, '51', 100)
        assert sig[-2:] == '41'

    def test_custom_sighash_type(self):
        """Respects custom sighash type."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')

        sig = signer.sign(MINIMAL_TX_HEX, 0, '51', 100, sighash_type=0xc1)
        assert sig[-2:] == 'c1'

    def test_deterministic_sighash(self):
        """Same inputs produce the same sighash."""
        w1 = MockWalletClient()
        w2 = MockWalletClient()
        s1 = WalletSigner(w1, protocol_id=(2, 'test'), key_id='1')
        s2 = WalletSigner(w2, protocol_id=(2, 'test'), key_id='1')

        s1.sign(MINIMAL_TX_HEX, 0, '51', 100)
        s2.sign(MINIMAL_TX_HEX, 0, '51', 100)

        hash1 = w1.create_signature_calls[0][0]
        hash2 = w2.create_signature_calls[0][0]
        assert hash1 == hash2


# ---------------------------------------------------------------------------
# WalletSigner.sign_hash
# ---------------------------------------------------------------------------

class TestWalletSignerSignHash:
    def test_signs_precomputed_hash(self):
        """sign_hash delegates to wallet.create_signature."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')

        sighash_hex = 'ab' * 32
        result = signer.sign_hash(sighash_hex)

        assert len(wallet.create_signature_calls) == 1
        assert wallet.create_signature_calls[0][0] == bytes.fromhex(sighash_hex)
        # Result is DER hex without sighash flag
        assert result == MOCK_DER_SIG.hex()


# ---------------------------------------------------------------------------
# WalletProvider — constructor
# ---------------------------------------------------------------------------

class TestWalletProviderConstructor:
    def test_defaults(self):
        """WalletProvider stores constructor args with defaults."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='mybasket')

        assert provider.basket == 'mybasket'
        assert provider.funding_tag == 'funding'
        assert provider.arc_url is None
        assert provider.broadcast_url == 'https://arcade-us-1.bsvblockchain.tech/tx'
        assert provider.overlay_url is None
        assert provider.get_network() == 'mainnet'
        assert provider.get_fee_rate() == 100

    def test_custom_options(self):
        """WalletProvider accepts custom options."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(
            wallet, signer,
            basket='app',
            funding_tag='fund',
            arc_url='https://my-arc.example.com',
            overlay_url='https://overlay.example.com',
            network='testnet',
            fee_rate=50,
        )

        assert provider.funding_tag == 'fund'
        assert provider.arc_url == 'https://my-arc.example.com'
        assert provider.broadcast_url == 'https://my-arc.example.com/v1/tx'
        assert provider.overlay_url == 'https://overlay.example.com'
        assert provider.get_network() == 'testnet'
        assert provider.get_fee_rate() == 50

    def test_r179_default_endpoint_follows_network(self):
        """R-179: arc_url and network were defaulted independently, so a
        testnet provider reported get_network() == 'testnet' and broadcast to
        the MAINNET ARC. The default is now BSV Broadcaster, which has one
        endpoint per network, so the default is derived from the network."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        cases = [
            ({}, 'https://arcade-us-1.bsvblockchain.tech/tx'),
            ({'network': 'mainnet'}, 'https://arcade-us-1.bsvblockchain.tech/tx'),
            ({'network': 'testnet'}, 'https://arcade-v2-testnet-us-1.bsvblockchain.tech/tx'),
        ]
        for kwargs, url in cases:
            provider = WalletProvider(wallet, signer, basket='app', **kwargs)
            assert provider.arc_url is None
            assert provider.broadcast_url == url

    def test_r179_testnet_with_an_explicit_arc_url_keeps_the_arc_path(self):
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(
            wallet, signer, basket='app',
            network='testnet', arc_url='https://arc.testnet.example',
        )
        assert provider.get_network() == 'testnet'
        assert provider.arc_url == 'https://arc.testnet.example'
        assert provider.broadcast_url == 'https://arc.testnet.example/v1/tx'

    def test_r179_network_without_a_default_is_refused(self):
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        with pytest.raises(ValueError) as excinfo:
            WalletProvider(wallet, signer, basket='app', network='regtest')
        assert 'regtest' in str(excinfo.value)


class _FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self) -> bytes:
        return self._body


class TestWalletProviderBroadcast:
    def _provider(self, **kwargs):
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        return WalletProvider(wallet, signer, basket='app', **kwargs)

    def test_posts_to_bsv_broadcaster_by_default(self, monkeypatch):
        import hashlib
        local_txid = hashlib.sha256(hashlib.sha256(bytes.fromhex('0100')).digest()).digest()[::-1].hex()
        calls = []

        def fake_urlopen(req, timeout=None):
            calls.append(req)
            # F-042 applies to BSV Broadcaster too: the body must echo THIS tx's txid.
            return _FakeResponse(
                ('{"txid": "%s", "status": 202, "txStatus": "RECEIVED"}' % local_txid).encode()
            )

        monkeypatch.setattr('runar.sdk.wallet.urlopen', fake_urlopen)
        provider = self._provider(network='testnet')

        assert provider.broadcast('0100') == local_txid
        assert calls[0].full_url == 'https://arcade-v2-testnet-us-1.bsvblockchain.tech/tx'
        assert calls[0].get_method() == 'POST'
        assert calls[0].get_header('Content-type') == 'application/octet-stream'
        assert calls[0].data == bytes.fromhex('0100')

    def test_error_names_the_service(self, monkeypatch):
        from io import BytesIO
        from urllib.error import HTTPError

        def refuse(req, timeout=None):
            raise HTTPError(req.full_url, 400, 'Bad Request', {}, BytesIO(b'bad tx'))

        monkeypatch.setattr('runar.sdk.wallet.urlopen', refuse)

        with pytest.raises(RuntimeError, match=r'BSV Broadcaster broadcast failed \(400\): bad tx'):
            self._provider(network='testnet').broadcast('0100')
        with pytest.raises(RuntimeError, match=r'ARC broadcast failed \(400\): bad tx'):
            self._provider(arc_url='https://arc.example').broadcast('0100')


# ---------------------------------------------------------------------------
# WalletProvider.get_utxos
# ---------------------------------------------------------------------------

class TestWalletProviderGetUtxos:
    def test_drops_output_with_empty_or_missing_locking_script(self):
        """N-043: an output without a usable script is dropped (TS reference)."""
        # PROVES: empty / absent locking_script is not returned (and not
        # silently replaced by the expected P2PKH script); the matching output is.
        # DOES NOT PROVE: behaviour against a real BRC-100 wallet.
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')
        expected_script = build_p2pkh_script(MOCK_PUB_KEY)
        wallet.set_outputs([
            {'outpoint': 'aa' * 32 + '.0', 'satoshis': 1, 'locking_script': expected_script, 'spendable': True},
            {'outpoint': 'bb' * 32 + '.1', 'satoshis': 2, 'locking_script': '', 'spendable': True},
            {'outpoint': 'cc' * 32 + '.2', 'satoshis': 3, 'spendable': True},
        ])
        utxos = provider.get_utxos('ignored')
        assert [(u.txid, u.script) for u in utxos] == [('aa' * 32, expected_script)]

    def test_filters_spendable_p2pkh(self):
        """get_utxos returns only spendable P2PKH UTXOs matching the signer."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        expected_script = build_p2pkh_script(MOCK_PUB_KEY)
        wallet.set_outputs([
            {
                'outpoint': 'aa' * 32 + '.0',
                'satoshis': 50_000,
                'locking_script': expected_script,
                'spendable': True,
            },
            {
                'outpoint': 'bb' * 32 + '.1',
                'satoshis': 30_000,
                'locking_script': expected_script,
                'spendable': False,  # not spendable
            },
            {
                'outpoint': 'cc' * 32 + '.2',
                'satoshis': 20_000,
                'locking_script': '5151',  # wrong script
                'spendable': True,
            },
        ])

        utxos = provider.get_utxos('ignored_address')

        assert len(utxos) == 1
        assert utxos[0].txid == 'aa' * 32
        assert utxos[0].output_index == 0
        assert utxos[0].satoshis == 50_000
        assert utxos[0].script == expected_script

    def test_calls_wallet_list_outputs(self):
        """get_utxos calls wallet.list_outputs with correct basket and tags."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='mybasket', funding_tag='myfund')

        provider.get_utxos('addr')

        assert len(wallet.list_outputs_calls) == 1
        basket, tags, limit = wallet.list_outputs_calls[0]
        assert basket == 'mybasket'
        assert tags == ['myfund']
        assert limit == 100

    def test_empty_outputs(self):
        """get_utxos returns empty list when wallet has no outputs."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        utxos = provider.get_utxos('addr')
        assert utxos == []


# ---------------------------------------------------------------------------
# WalletProvider.get_transaction
# ---------------------------------------------------------------------------

class TestWalletProviderGetTransaction:
    def test_returns_from_cache(self):
        """get_transaction returns data from the tx cache."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        provider.cache_tx(MINIMAL_TXID, MINIMAL_TX_HEX)
        tx = provider.get_transaction(MINIMAL_TXID)

        assert tx.txid == MINIMAL_TXID
        assert tx.version == 1
        assert len(tx.outputs) == 1

    def test_raises_for_unknown_txid(self):
        """get_transaction raises for an unknown txid. F-0584: it used to return
        an empty transaction, which a caller cannot tell from a real one."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        with pytest.raises(RuntimeError, match='could not fetch tx unknown'):
            provider.get_transaction('unknown')


# ---------------------------------------------------------------------------
# WalletProvider.get_contract_utxo
# ---------------------------------------------------------------------------

class TestWalletProviderGetContractUtxo:
    def test_returns_none(self):
        """get_contract_utxo always returns None (managed by overlay)."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        assert provider.get_contract_utxo('hash') is None


# ---------------------------------------------------------------------------
# WalletProvider.ensure_funding
# ---------------------------------------------------------------------------

class TestWalletProviderEnsureFunding:
    def test_no_action_when_funded(self):
        """ensure_funding does nothing when balance is sufficient."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        expected_script = build_p2pkh_script(MOCK_PUB_KEY)
        wallet.set_outputs([{
            'outpoint': 'aa' * 32 + '.0',
            'satoshis': 100_000,
            'locking_script': expected_script,
            'spendable': True,
        }])

        provider.ensure_funding(50_000)

        assert len(wallet.create_action_calls) == 0

    def test_creates_action_when_underfunded(self):
        """ensure_funding calls create_action when balance is insufficient."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        # No existing UTXOs
        wallet.set_outputs([])
        wallet.set_action_result({'txid': 'ff' * 32, 'raw_tx': MINIMAL_TX_HEX})

        provider.ensure_funding(10_000)

        assert len(wallet.create_action_calls) == 1
        desc, outputs = wallet.create_action_calls[0]
        assert desc == 'Runar contract funding'
        assert len(outputs) == 1
        assert outputs[0]['satoshis'] == 10_000


# ---------------------------------------------------------------------------
# WalletProvider.cache_tx / get_raw_transaction
# ---------------------------------------------------------------------------

class TestWalletProviderTxCache:
    def test_cache_and_retrieve(self):
        """Cached transactions can be retrieved via get_raw_transaction."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        # F-0584: a cached tx must hash to its txid, so the key is the real one.
        txid = hashlib.sha256(hashlib.sha256(bytes.fromhex('deadbeef')).digest()).digest()[::-1].hex()
        provider.cache_tx(txid, 'deadbeef')
        assert provider.get_raw_transaction(txid) == 'deadbeef'

    def test_raises_for_uncached_without_overlay(self):
        """get_raw_transaction raises when tx is not cached and no overlay."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        with pytest.raises(RuntimeError, match='could not fetch'):
            provider.get_raw_transaction('unknown')


# ---------------------------------------------------------------------------
# deploy_with_wallet on RunarContract
# ---------------------------------------------------------------------------

def _simple_artifact() -> RunarArtifact:
    """Minimal stateless contract with a single 'spend' method."""
    return RunarArtifact(
        version='runar-v0.1.0',
        contract_name='TestContract',
        abi=Abi(
            constructor_params=[],
            methods=[AbiMethod(name='spend', params=[], is_public=True)],
        ),
        script='51',
    )


class TestDeployWithWallet:
    def test_requires_wallet_provider(self):
        """deploy_with_wallet raises when not connected to a WalletProvider."""
        contract = RunarContract(_simple_artifact(), [])

        with pytest.raises(RuntimeError, match='WalletProvider'):
            contract.deploy_with_wallet()

    def test_deploy_calls_create_action(self):
        """deploy_with_wallet delegates to wallet.create_action."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='mybasket')

        wallet.set_action_result({'txid': 'dd' * 32})

        contract = RunarContract(_simple_artifact(), [])
        contract.connect(provider, signer)

        txid, output_index = contract.deploy_with_wallet(satoshis=500)

        assert txid == 'dd' * 32
        assert output_index == 0

        # Verify create_action was called
        assert len(wallet.create_action_calls) == 1
        desc, outputs = wallet.create_action_calls[0]
        assert 'deployment' in desc.lower()
        assert len(outputs) == 1
        assert outputs[0]['satoshis'] == 500
        assert outputs[0]['basket'] == 'mybasket'

    def test_deploy_tracks_utxo(self):
        """After deploy_with_wallet, the contract tracks the current UTXO."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        wallet.set_action_result({'txid': 'ee' * 32})

        contract = RunarContract(_simple_artifact(), [])
        contract.connect(provider, signer)

        contract.deploy_with_wallet(satoshis=1000)

        utxo = contract.get_utxo()
        assert utxo is not None
        assert utxo.txid == 'ee' * 32
        assert utxo.output_index == 0
        assert utxo.satoshis == 1000

    def test_deploy_custom_description(self):
        """deploy_with_wallet passes custom description."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        wallet.set_action_result({'txid': 'ff' * 32})

        contract = RunarContract(_simple_artifact(), [])
        contract.connect(provider, signer)

        contract.deploy_with_wallet(description='My custom deploy')

        desc, _ = wallet.create_action_calls[0]
        assert desc == 'My custom deploy'

    def test_deploy_default_satoshis(self):
        """deploy_with_wallet defaults to 1 satoshi."""
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')

        wallet.set_action_result({'txid': '11' * 32})

        contract = RunarContract(_simple_artifact(), [])
        contract.connect(provider, signer)

        contract.deploy_with_wallet()

        _, outputs = wallet.create_action_calls[0]
        assert outputs[0]['satoshis'] == 1


# ---------------------------------------------------------------------------
# Integration: WalletSigner implements Signer ABC
# ---------------------------------------------------------------------------

class TestWalletSignerIsSigner:
    def test_isinstance_signer(self):
        """WalletSigner is a valid Signer instance."""
        from runar.sdk.signer import Signer
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        assert isinstance(signer, Signer)


# ---------------------------------------------------------------------------
# Integration: WalletProvider implements Provider ABC
# ---------------------------------------------------------------------------

class TestWalletProviderIsProvider:
    def test_isinstance_provider(self):
        """WalletProvider is a valid Provider instance."""
        from runar.sdk.provider import Provider
        wallet = MockWalletClient()
        signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
        provider = WalletProvider(wallet, signer, basket='test')
        assert isinstance(provider, Provider)


# ---------------------------------------------------------------------------
# F-042: WalletProvider.broadcast must fail closed on the ARC path
# ---------------------------------------------------------------------------
#
# Before F-042 a 200 was trusted blindly: its txid was returned (or '' when the
# body carried none) without reading ARC's txStatus, so a 200 whose txStatus was
# REJECTED / DOUBLE_SPEND_ATTEMPTED / SEEN_IN_ORPHAN_MEMPOOL, or which carried an
# ARC error `status`, was reported as broadcast and cached; transport failures
# escaped as a bare URLError / TimeoutError.
#
# PROVES: against a real local HTTP server standing in for ARC, broadcast raises
# RuntimeError on a 500, a 4xx with an ARC error body, each rejecting txStatus,
# a 200 with an error `status` field, a 200 with no txid, a 200 whose txid is
# another transaction's, a timeout and a refused connection, and caches nothing
# then; only an accepting 200 echoing this transaction's txid returns it.
# DOES NOT PROVE: behaviour against the live ARC service, or the complete set of
# txStatus values a deployment may emit (the list mirrors @bsv/sdk's ARC
# broadcaster).

import json as _json
import socket as _socket
import socketserver as _socketserver
import threading as _threading
from http.server import BaseHTTPRequestHandler as _BaseHandler, HTTPServer as _HTTPServer


class _QuickHTTPServer(_HTTPServer):
    # HTTPServer.server_bind calls socket.getfqdn(), which can stall for tens
    # of seconds on macOS; the stub ARC does not need a server name.
    def server_bind(self):
        _socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

_F042_RAW_TX = '01000000000000000000'
_F042_LOCAL_TXID = hashlib.sha256(
    hashlib.sha256(bytes.fromhex(_F042_RAW_TX)).digest()
).digest()[::-1].hex()


def _f042_provider(url):
    wallet = MockWalletClient()
    signer = WalletSigner(wallet, protocol_id=(2, 'test'), key_id='1')
    return WalletProvider(wallet, signer, basket='b', arc_url=url)


@pytest.fixture
def f042_arc():
    servers = []

    def start(status, body):
        class Handler(_BaseHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers.get('Content-Length', 0)))
                payload = body.encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        srv = _QuickHTTPServer(('127.0.0.1', 0), Handler)
        _threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f'http://127.0.0.1:{srv.server_address[1]}'

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def _f042_expect_rejected(provider, pattern):
    with pytest.raises(RuntimeError, match=pattern):
        provider.broadcast(_F042_RAW_TX)
    assert _F042_LOCAL_TXID not in provider._tx_cache


class TestF042WalletBroadcastFailsClosed:
    def test_http_500(self, f042_arc):
        _f042_expect_rejected(_f042_provider(f042_arc(500, '{"detail":"boom"}')), r'(?s)500.*boom')

    def test_4xx_with_arc_error_body(self, f042_arc):
        body = _json.dumps({'type': 'https://bitcoin-sv.github.io/arc/#/errors?id=_461',
                            'title': 'Malformed transaction', 'status': 461,
                            'detail': 'Transaction is malformed'})
        _f042_expect_rejected(_f042_provider(f042_arc(461, body)), r'(?s)461.*Malformed')

    @pytest.mark.parametrize('status', ['REJECTED', 'DOUBLE_SPEND_ATTEMPTED', 'SEEN_IN_ORPHAN_MEMPOOL'])
    def test_200_with_rejecting_tx_status(self, f042_arc, status):
        body = _json.dumps({'txid': _F042_LOCAL_TXID, 'txStatus': status,
                            'extraInfo': 'nope', 'status': 200})
        _f042_expect_rejected(_f042_provider(f042_arc(200, body)), status)

    def test_200_with_arc_error_status_field(self, f042_arc):
        body = _json.dumps({'txid': _F042_LOCAL_TXID, 'status': 465,
                            'title': 'Fee too low', 'detail': 'fee too low'})
        _f042_expect_rejected(_f042_provider(f042_arc(200, body)), r'(?s)465.*Fee too low')

    def test_200_without_txid(self, f042_arc):
        _f042_expect_rejected(_f042_provider(f042_arc(200, '{"txStatus":"SEEN_ON_NETWORK"}')), 'txid')

    def test_200_with_foreign_txid(self, f042_arc):
        foreign = 'cc' * 32
        body = _json.dumps({'txid': foreign, 'txStatus': 'SEEN_ON_NETWORK'})
        _f042_expect_rejected(_f042_provider(f042_arc(200, body)),
                              rf'(?s){foreign}.*{_F042_LOCAL_TXID}')

    def test_timeout(self, monkeypatch):
        import runar.sdk.wallet as wallet_mod

        def hang(*_a, **_k):
            raise TimeoutError('timed out')

        monkeypatch.setattr(wallet_mod, 'urlopen', hang)
        _f042_expect_rejected(_f042_provider('http://127.0.0.1:9'), r'(?s)NOT broadcast.*timed out')

    def test_connection_refused(self):
        probe = _socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        _f042_expect_rejected(_f042_provider(f'http://127.0.0.1:{port}'), r'(?si)NOT broadcast.*refused')

    def test_200_accepted_returns_arc_txid(self, f042_arc):
        body = _json.dumps({'txid': _F042_LOCAL_TXID, 'txStatus': 'SEEN_ON_NETWORK',
                            'status': 200, 'title': 'OK'})
        provider = _f042_provider(f042_arc(200, body))
        assert provider.broadcast(_F042_RAW_TX) == _F042_LOCAL_TXID
        assert provider._tx_cache[_F042_LOCAL_TXID] == _F042_RAW_TX
