"""RFC 8391 WOTS+ hybrid wallet helper.

Port of the TypeScript SDK's ``packages/runar-sdk/src/wots-plus-wallet.ts``.
Builds and spends outputs of the hybrid ECDSA + WOTS+ wallet template
(``runar/templates/post-quantum-wots-plus-wallet.json``, a byte-identical copy
of the canonical template). No compiler needed: the compiled artifact ships in
the template. Cross-SDK fixture: ``conformance/sdk-wots-plus-wallet/``.

ONE-TIME KEYS. Each WOTS+ key (one leaf index) must sign exactly one digest,
ever. This helper is stateless and does NOT track used indices: re-signing a
spend of the same output after any change (a fee bump, a different change
output, a different funding input) produces a new ECDSA signature, so a new
digest, and a second WOTS+ signature under the same key. Use a fresh index for
every output, record each index once it has signed, and never re-sign a
changed transaction with it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from importlib import resources

from runar.sdk.contract import RunarContract
from runar.sdk.script_utils import is_hex_bytes
from runar.sdk.signer import Signer
from runar.sdk.types import CallOptions, RunarArtifact, TransactionData
from runar.wots_plus import (
    WOTS_PLUS_SIG_BYTES,
    WOTSPlusKeyPair,
    wots_plus_addresses,
    wots_plus_keygen,
    wots_plus_sign,
)

SIGHASH_ALL_FORKID = 0x41

_TEMPLATE: dict | None = None


def wots_plus_wallet_template() -> dict:
    """The embedded wallet template (parsed JSON; do not mutate)."""
    global _TEMPLATE
    if _TEMPLATE is None:
        text = (resources.files('runar') / 'templates' / 'post-quantum-wots-plus-wallet.json').read_text('utf-8')
        _TEMPLATE = json.loads(text)
    return _TEMPLATE


def _to_bytes(value: str, length: int, what: str) -> bytes:
    if not isinstance(value, str) or not is_hex_bytes(value) or len(value) != 2 * length:
        got = len(value) // 2 if isinstance(value, str) else type(value).__name__
        raise ValueError(f'{what} must be {length} bytes of hex, got {got}')
    return bytes.fromhex(value)


@dataclass(frozen=True)
class WotsPlusWalletKey:
    """One WOTS+ key: the leaf ``index`` of the XMSS tree (sk_seed, pub_seed).
    All byte values are lowercase hex."""

    index: int
    sk_seed: str
    pub_seed: str
    ots_address: str
    ltree_address: str
    public_key: str
    """The 104-byte verifyWOTSPlus public key. Pushed when spending."""
    public_key_hash: str
    """sha256(public_key): what the output's locking script commits to."""


def wots_plus_wallet_key(
    sk_seed: str, pub_seed: str, index: int, layer: int = 0, tree: int = 0,
) -> WotsPlusWalletKey:
    """Derive the WOTS+ key at leaf ``index`` of the XMSS tree (sk_seed,
    pub_seed): OTS address type 0 and L-tree address type 1 with that index
    (and the given layer / tree, default 0). sk_seed is SECRET; pub_seed is
    public."""
    sk = _to_bytes(sk_seed, 32, 'WOTS+ sk_seed')
    ps = _to_bytes(pub_seed, 32, 'WOTS+ pub_seed')
    ots, lt = wots_plus_addresses(index, layer, tree)
    pk = wots_plus_keygen(sk, ps, ots, lt).pub_key
    return WotsPlusWalletKey(
        index=index,
        sk_seed=sk.hex(),
        pub_seed=ps.hex(),
        ots_address=ots.hex(),
        ltree_address=lt.hex(),
        public_key=pk.hex(),
        public_key_hash=hashlib.sha256(pk).hexdigest(),
    )


def wots_plus_wallet_contract(ecdsa_pub_key_hash: str, key: WotsPlusWalletKey) -> RunarContract:
    """A RunarContract for a new wallet output: the template filled with
    hash160(ECDSA pubkey) and sha256(WOTS+ public key). Connect a provider and
    signer, then deploy() it as usual."""
    _to_bytes(ecdsa_pub_key_hash, 20, 'ecdsa_pub_key_hash')
    _to_bytes(key.public_key_hash, 32, 'WOTS+ public_key_hash')
    artifact = RunarArtifact.from_dict(wots_plus_wallet_template()['artifact'])
    return RunarContract(artifact, [ecdsa_pub_key_hash.lower(), key.public_key_hash.lower()])


def spend_wots_plus_wallet(
    contract: RunarContract,
    key: WotsPlusWalletKey,
    signer: Signer,
    options: CallOptions | None = None,
) -> tuple[str, TransactionData]:
    """Spend a wallet output. ``signer`` holds the ECDSA key the output
    commits to (hash160 of its public key); the contract must be connected to
    a provider and a funding signer (``connect``). ECDSA-signs the input with
    SIGHASH_ALL|FORKID, WOTS+-signs sha256(ecdsa_sig) with ``key``, and
    broadcasts. Spends the key: see ONE-TIME KEYS in the module docstring."""
    sk = _to_bytes(key.sk_seed, 32, 'WOTS+ sk_seed')
    ps = _to_bytes(key.pub_seed, 32, 'WOTS+ pub_seed')
    ots = _to_bytes(key.ots_address, 20, 'WOTS+ ots_address')
    lt = _to_bytes(key.ltree_address, 20, 'WOTS+ ltree_address')
    pk = _to_bytes(key.public_key, 104, 'WOTS+ public_key')

    # spend(wotsSig, wotsPubKey, sig, pubKey): the WOTS+ signature is only
    # known after the ECDSA one, so it goes in as a same-length placeholder
    # and is supplied to finalize_call as a late argument.
    prepared = contract.prepare_call(
        'spend', ['00' * WOTS_PLUS_SIG_BYTES, key.public_key, None, signer.get_public_key()],
        options=options,
    )
    # Stateless contract (no OP_CODESEPARATOR): the scriptCode is the whole
    # locking script of the output being spent.
    utxo = prepared.contract_utxo
    ecdsa_sig = signer.sign(prepared.tx_hex, 0, utxo.script, utxo.satoshis, SIGHASH_ALL_FORKID)
    if not isinstance(ecdsa_sig, str) or not is_hex_bytes(ecdsa_sig) or len(ecdsa_sig) < 2:
        raise ValueError('spend_wots_plus_wallet: the signer returned a non-hex signature')
    if int(ecdsa_sig[-2:], 16) != SIGHASH_ALL_FORKID:
        raise ValueError(
            f'spend_wots_plus_wallet: the signer returned sighash type 0x{ecdsa_sig[-2:]}, not '
            'SIGHASH_ALL|FORKID (0x41). Any other type leaves outputs or inputs unbound by the '
            'ECDSA signature the WOTS+ key signs.'
        )
    digest = hashlib.sha256(bytes.fromhex(ecdsa_sig)).digest()
    wots_sig = wots_plus_sign(digest, WOTSPlusKeyPair(sk, ps, ots, lt, pk)).hex()
    return contract.finalize_call(prepared, {2: ecdsa_sig}, late_args={0: wots_sig})
