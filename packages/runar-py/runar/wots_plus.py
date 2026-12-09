"""RFC 8391 WOTS+ (WOTSP-SHA2_256: n = 32, w = 16, len = 67) with the XMSS
L-tree: the native-Python counterpart of the ``verifyWOTSPlus`` builtin.

Port of packages/runar-testing/src/crypto/wots-plus.ts, checked byte for byte
against the RFC reference implementation (tests/vectors/wots-rfc8391/).

    PRF(SEED, ADRS) = SHA-256(toByte(3,32) || SEED || ADRS)
    F(KEY, M)       = SHA-256(toByte(0,32) || KEY || M)
    H(KEY, M)       = SHA-256(toByte(1,32) || KEY || M)

Public key (104 bytes): pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32),
an address being ADRS words 0..4 (big-endian). Secret-key expansion follows
xmss-reference / NIST SP 800-208 (only relevant for reproducing vectors).
"""

from __future__ import annotations

import hashlib
import hmac

N = 32
W = 16
LEN = 67
ADDRESS_BYTES = 20
WOTS_PLUS_PUBKEY_BYTES = N + 2 * ADDRESS_BYTES + N  # 104
WOTS_PLUS_SIG_BYTES = LEN * N  # 2144


def _to_byte(x: int) -> bytes:
    return x.to_bytes(32, "big")


def _sha(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def _adrs(prefix: bytes, w5: int, w6: int, w7: int) -> bytes:
    return prefix + w5.to_bytes(4, "big") + w6.to_bytes(4, "big") + w7.to_bytes(4, "big")


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _prf(seed: bytes, adrs: bytes) -> bytes:
    return _sha(_to_byte(3), seed, adrs)


def _chain(x: bytes, start: int, steps: int, pub_seed: bytes, ots: bytes, chain_index: int) -> bytes:
    tmp = x
    for k in range(start, start + steps):
        key = _prf(pub_seed, _adrs(ots, chain_index, k, 0))
        bm = _prf(pub_seed, _adrs(ots, chain_index, k, 1))
        tmp = _sha(_to_byte(0), key, _xor(tmp, bm))
    return tmp


def _digits(msg: bytes) -> list[int]:
    d = [v for b in msg for v in (b >> 4, b & 15)]
    csum = sum(W - 1 - v for v in d) << 4
    return d + [(csum >> 12) & 15, (csum >> 8) & 15, (csum >> 4) & 15]


def wots_plus_ltree(wots_pk: bytes, pub_seed: bytes, ltree_address: bytes) -> bytes:
    nodes = [wots_pk[i * N:(i + 1) * N] for i in range(LEN)]
    height = 0
    while len(nodes) > 1:
        nxt = []
        for i in range(0, len(nodes) - 1, 2):
            idx = i // 2
            key = _prf(pub_seed, _adrs(ltree_address, height, idx, 0))
            bm1 = _prf(pub_seed, _adrs(ltree_address, height, idx, 1))
            bm2 = _prf(pub_seed, _adrs(ltree_address, height, idx, 2))
            nxt.append(_sha(_to_byte(1), key, _xor(nodes[i], bm1), _xor(nodes[i + 1], bm2)))
        if len(nodes) % 2 == 1:
            nxt.append(nodes[-1])
        nodes = nxt
        height += 1
    return nodes[0]


def _secret(sk_seed: bytes, pub_seed: bytes, ots: bytes, i: int) -> bytes:
    return _sha(_to_byte(4), sk_seed, pub_seed, _adrs(ots, i, 0, 0))


def wots_plus_pk_gen(sk_seed: bytes, pub_seed: bytes, ots_address: bytes) -> bytes:
    """The full 2144-byte WOTS+ public key (all 67 chain ends)."""
    return b"".join(
        _chain(_secret(sk_seed, pub_seed, ots_address, i), 0, W - 1, pub_seed, ots_address, i)
        for i in range(LEN)
    )


def _is_uint(x, bits: int) -> bool:
    # bool is an int subclass: True is not a key index.
    return type(x) is int and 0 <= x < (1 << bits)


def wots_plus_addresses(index: int, layer: int = 0, tree: int = 0) -> tuple[bytes, bytes]:
    """The OTS (type 0) and L-tree (type 1) addresses of the WOTS+ key at leaf
    ``index`` of XMSS tree ``tree`` in hypertree layer ``layer``: ADRS words
    0..4 (big-endian) = layer, tree hi, tree lo, type, index. Port of the TS
    runtime's ``wotsPlusAddresses``."""
    if not _is_uint(index, 32):
        raise ValueError(f'WOTS+ key index must be an integer in [0, 2^32), got {index!r}')
    if not _is_uint(layer, 32):
        raise ValueError(f'XMSS layer must be an integer in [0, 2^32), got {layer!r}')
    if not _is_uint(tree, 64):
        raise ValueError(f'XMSS tree address must fit in 64 bits, got {tree!r}')

    def prefix(type_: int) -> bytes:
        return (layer.to_bytes(4, 'big') + tree.to_bytes(8, 'big')
                + type_.to_bytes(4, 'big') + index.to_bytes(4, 'big'))

    return prefix(0), prefix(1)


class WOTSPlusKeyPair:
    """RFC 8391 WOTS+ key pair for verifyWOTSPlus."""

    def __init__(self, sk_seed: bytes, pub_seed: bytes, ots_address: bytes,
                 ltree_address: bytes, pub_key: bytes):
        self.sk_seed = sk_seed
        self.pub_seed = pub_seed
        self.ots_address = ots_address
        self.ltree_address = ltree_address
        self.pub_key = pub_key  # pubSeed || otsAddress || ltreeAddress || leaf (104 bytes)


def wots_plus_keygen(sk_seed: bytes, pub_seed: bytes, ots_address: bytes,
                     ltree_address: bytes) -> WOTSPlusKeyPair:
    """Derive a key pair from 32-byte seeds and 20-byte OTS / L-tree addresses."""
    if len(sk_seed) != N or len(pub_seed) != N:
        raise ValueError("wots_plus_keygen: seeds must be 32 bytes")
    if len(ots_address) != ADDRESS_BYTES or len(ltree_address) != ADDRESS_BYTES:
        raise ValueError("wots_plus_keygen: addresses must be 20 bytes")
    leaf = wots_plus_ltree(wots_plus_pk_gen(sk_seed, pub_seed, ots_address), pub_seed, ltree_address)
    return WOTSPlusKeyPair(sk_seed, pub_seed, ots_address, ltree_address,
                           pub_seed + ots_address + ltree_address + leaf)


def wots_plus_sign(msg: bytes, kp: WOTSPlusKeyPair) -> bytes:
    """Sign a 32-byte digest. One-time: never sign twice with one key."""
    if len(msg) != N:
        raise ValueError("wots_plus_sign: msg must be a 32-byte digest")
    d = _digits(msg)
    return b"".join(
        _chain(_secret(kp.sk_seed, kp.pub_seed, kp.ots_address, i), 0, d[i], kp.pub_seed, kp.ots_address, i)
        for i in range(LEN)
    )


def wots_plus_verify(msg: bytes, sig: bytes, pk: bytes) -> bool:
    """Real RFC 8391 WOTS+ verification against the XMSS leaf in pk."""
    if len(msg) != N or len(sig) != WOTS_PLUS_SIG_BYTES or len(pk) != WOTS_PLUS_PUBKEY_BYTES:
        return False
    pub_seed = pk[:N]
    ots = pk[N:N + ADDRESS_BYTES]
    lt = pk[N + ADDRESS_BYTES:N + 2 * ADDRESS_BYTES]
    leaf = pk[N + 2 * ADDRESS_BYTES:]
    d = _digits(msg)
    full = b"".join(
        _chain(sig[i * N:(i + 1) * N], d[i], W - 1 - d[i], pub_seed, ots, i) for i in range(LEN)
    )
    return hmac.compare_digest(wots_plus_ltree(full, pub_seed, lt), leaf)
