"""OP_PUSH_TX helper for checkPreimage contracts.

Computes the BIP-143 sighash preimage and OP_PUSH_TX signature for contracts
that use checkPreimage() (both stateful and stateless).

The OP_PUSH_TX technique uses private key k=1 (public key = generator point G).
The on-chain script derives the signature from the preimage, so both must be
provided in the unlocking script.

Zero external dependencies — uses only hashlib and pure-Python ECDSA with k=1.
"""

from __future__ import annotations

import hashlib
import struct

# secp256k1 curve parameters
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

SIGHASH_ALL_FORKID = 0x41

# 32 zero bytes — BIP-143 fills zeroed digest fields (hashPrevouts /
# hashSequence / hashOutputs) with this under the relaxed sighash flags.
_ZERO32 = b'\x00' * 32

# F-0321: the largest satoshis value any tier accepts (int64 max).
_MAX_SATOSHIS = (1 << 63) - 1


def compute_op_push_tx(
    tx_hex: str,
    input_index: int,
    subscript: str,
    satoshis: int,
    code_separator_index: int = -1,
    sig_hash_type: int = SIGHASH_ALL_FORKID,
) -> tuple[str, str]:
    """Compute the OP_PUSH_TX DER signature and BIP-143 preimage.

    Returns (sig_hex, preimage_hex) where sig_hex includes the sighash byte.

    ``sig_hash_type`` (issue #123) drives both which preimage fields are zeroed
    (hashPrevouts / hashSequence / hashOutputs) and the appended sighash flag
    byte. Defaults to 0x41 (ALL|FORKID); it must match the method's declared
    ``@sighash`` mode or the on-chain OP_PUSH_TX binding fails to verify.
    """
    preimage = _op_push_tx_preimage_bytes(
        tx_hex, input_index, subscript, satoshis, code_separator_index, sig_hash_type,
    )
    sighash = _sha256d(preimage)

    # Sign with k=1 private key
    sig_r, sig_s = _ecdsa_sign_k1(sighash)

    # Enforce low-S
    half_n = _N >> 1
    if sig_s > half_n:
        sig_s = _N - sig_s

    # DER encode
    der = _der_encode(sig_r, sig_s)
    sig_hex = der.hex() + format(sig_hash_type & 0xFF, '02x')
    preimage_hex = preimage.hex()

    return sig_hex, preimage_hex


def compute_op_push_tx_preimage(
    tx_hex: str,
    input_index: int,
    subscript: str,
    satoshis: int,
    code_separator_index: int = -1,
    sig_hash_type: int = SIGHASH_ALL_FORKID,
) -> str:
    """N-253: the BIP-143 preimage hex ``compute_op_push_tx`` returns, WITHOUT
    the k=1 ECDSA signature -- same arguments, same validation, same bytes.

    Post-BUG-100 the OP_PUSH_TX signature is derived on-chain from the preimage
    and the unlocking script has no slot for one, so the stateful prepare_call
    path uses this instead of signing and discarding a signature.
    """
    return _op_push_tx_preimage_bytes(
        tx_hex, input_index, subscript, satoshis, code_separator_index, sig_hash_type,
    ).hex()


def _op_push_tx_preimage_bytes(
    tx_hex: str,
    input_index: int,
    subscript: str,
    satoshis: int,
    code_separator_index: int,
    sig_hash_type: int,
) -> bytes:
    # F-0321: the sighash type must be one byte with the FORKID bit set. A type
    # without FORKID (e.g. 0x01) can never satisfy a BSV node, and a value above
    # 0xff used to be accepted with its appended flag byte masked (0x141 -> 0x41).
    if (not isinstance(sig_hash_type, int) or sig_hash_type < 0
            or sig_hash_type > 0xFF or not sig_hash_type & 0x40):
        raise ValueError(
            f"compute_op_push_tx: sighash type {sig_hash_type!r} is not a one-byte FORKID type"
        )
    # N-041: the subscript is the locking script of the UTXO being spent (e.g.
    # a provider's contract UTXO). An empty one can never match the script the
    # node executes, so refuse it.
    if not subscript:
        raise ValueError(
            f"compute_op_push_tx: refusing to build a preimage for input {input_index} "
            "with an empty subscript (scriptCode)"
        )
    # F-0322: -1 is the only "no separator" value. Anything below it used to be
    # treated as "no separator" too, signing the untrimmed subscript.
    if code_separator_index < -1:
        raise ValueError(
            f"compute_op_push_tx: code_separator_index {code_separator_index} is "
            "negative (use -1 for no separator)"
        )
    # If OP_CODESEPARATOR is present, use only the script after it as scriptCode.
    effective_subscript = subscript
    if code_separator_index >= 0:
        # R-178: an out-of-range index used to leave the subscript UNTRIMMED
        # and sign it — a wrong scriptCode, silently, from a fund-moving
        # primitive. There is no correct signature for a separator offset that
        # is not in the script.
        trim_pos = (code_separator_index + 1) * 2
        if trim_pos > len(subscript):
            raise ValueError(
                f"compute_op_push_tx: code_separator_index {code_separator_index} is "
                f"past the end of the subscript ({len(subscript) // 2} bytes)"
            )
        effective_subscript = subscript[trim_pos:]

        # N-155: a code_separator_index pointing at the LAST byte of the
        # subscript passes the "past the end" check above (trim_pos == len,
        # not >) but trims effective_subscript down to the empty string --
        # the same unsignable condition the empty-subscript check above
        # exists to catch, just reached a different way. Refuse it too, with
        # the same message.
        if not effective_subscript:
            raise ValueError(
                f"compute_op_push_tx: refusing to build a preimage for input {input_index} "
                "with an empty subscript (scriptCode)"
            )

        # X-0043: an in-range index that is not an OP_CODESEPARATOR trims the
        # subscript at a place the node never does, so the preimage commits to
        # a scriptCode the node never computes. The index must be one of the
        # separators the opcode walk finds (a 0xab inside push data is data).
        # Imported here because contract.py imports this module.
        from runar.sdk.contract import _find_codesep_offsets
        if code_separator_index not in _find_codesep_offsets(subscript):
            raise ValueError(
                f"compute_op_push_tx: code_separator_index {code_separator_index} "
                "is not an OP_CODESEPARATOR in the subscript"
            )
    tx_bytes = bytes.fromhex(tx_hex)
    tx = _parse_raw_tx(tx_bytes)
    subscript_bytes = bytes.fromhex(effective_subscript)

    return _bip143_preimage(tx, input_index, subscript_bytes, satoshis, sig_hash_type)


# ---------------------------------------------------------------------------
# ECDSA with k=1 (OP_PUSH_TX)
# ---------------------------------------------------------------------------

def _modinv(a: int, m: int) -> int:
    """Modular inverse using extended Euclidean algorithm."""
    if a < 0:
        a = a % m
    g, x, _ = _extended_gcd(a, m)
    if g != 1:
        raise ValueError('no modular inverse')
    return x % m


def _extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    if a == 0:
        return b, 0, 1
    g, x, y = _extended_gcd(b % a, a)
    return g, y - (b // a) * x, x


def _ec_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 == y2:
        lam = (3 * x1 * x1) * _modinv(2 * y1, _P) % _P
    elif x1 == x2:
        return None
    else:
        lam = (y2 - y1) * _modinv(x2 - x1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _ec_mul(k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    result = None
    addend = point
    while k > 0:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return result


def _ecdsa_sign_k1(msg_hash: bytes) -> tuple[int, int]:
    """Sign a message hash with private key = 1 and nonce k = 1.

    For OP_PUSH_TX, we use private key d=1 (pubkey = G).
    We use deterministic k=1 for the nonce (since the on-chain
    script derives the signature algebraically, the exact k doesn't matter
    as long as it's consistent).
    """
    z = int.from_bytes(msg_hash, 'big')
    # k = 1, R = k*G = G
    r = _Gx % _N
    # s = k^{-1} * (z + r*d) mod N, where d=1, k=1
    s = _modinv(1, _N) * (z + r * 1) % _N  # k_inv = 1
    return r, s


def _der_encode(r: int, s: int) -> bytes:
    """DER-encode an ECDSA signature (r, s)."""
    r_bytes = _int_to_signed_bytes(r)
    s_bytes = _int_to_signed_bytes(s)
    payload = b'\x02' + bytes([len(r_bytes)]) + r_bytes + b'\x02' + bytes([len(s_bytes)]) + s_bytes
    return b'\x30' + bytes([len(payload)]) + payload


def _int_to_signed_bytes(n: int) -> bytes:
    """Convert a positive integer to DER integer bytes (minimal, signed)."""
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    if b[0] & 0x80:
        b = b'\x00' + b
    return b


# ---------------------------------------------------------------------------
# BIP-143 preimage computation
# ---------------------------------------------------------------------------

def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _bip143_preimage(
    tx: dict,
    input_index: int,
    subscript: bytes,
    satoshis: int,
    sig_hash_type: int = SIGHASH_ALL_FORKID,
) -> bytes:
    # F-0321: a negative index used to alias the LAST input (Python negative
    # indexing) and build -- and sign -- that input's preimage instead.
    if not 0 <= input_index < len(tx['inputs']):
        raise ValueError(
            f"BIP-143 preimage: input index {input_index} out of range "
            f"({len(tx['inputs'])} inputs)"
        )
    # F-0321: one rule in every tier: 0 <= satoshis <= 2^63 - 1 (the int64
    # range the typed tiers take). A negative amount, or one at or above 2^64,
    # used to die in struct.pack with struct.error.
    if not 0 <= satoshis <= _MAX_SATOSHIS:
        raise ValueError(
            f"BIP-143 preimage: satoshis {satoshis} is outside [0, 2^63 - 1]"
        )

    base = sig_hash_type & 0x1F
    acp = (sig_hash_type & 0x80) != 0

    # hashPrevouts — issue #123: ANYONECANPAY zeroes it (only this input signed).
    if acp:
        hash_prevouts = _ZERO32
    else:
        prevouts = b''
        for inp in tx['inputs']:
            prevouts += inp['prev_txid_bytes'] + struct.pack('<I', inp['prev_output_index'])
        hash_prevouts = _sha256d(prevouts)

    # hashSequence — zeroed under anything but pure SIGHASH_ALL (NONE / SINGLE /
    # ANYONECANPAY all clear it).
    if base == 0x01 and not acp:  # ALL
        sequences = b''
        for inp in tx['inputs']:
            sequences += struct.pack('<I', inp['sequence'])
        hash_sequence = _sha256d(sequences)
    else:
        hash_sequence = _ZERO32

    # hashOutputs by sighash base:
    #   ALL    -> hash256(all outputs)
    #   SINGLE -> hash256(the single output at THIS input's index), or 32 zero
    #             bytes when input_index >= len(outputs)
    #   NONE   -> 32 zero bytes (no outputs committed)
    def _serialize_output(out: dict) -> bytes:
        return (struct.pack('<Q', out['satoshis'])
                + _encode_varint(len(out['script']))
                + out['script'])

    if base == 0x02:  # NONE
        hash_outputs = _ZERO32
    elif base == 0x03:  # SINGLE
        if input_index < len(tx['outputs']):
            hash_outputs = _sha256d(_serialize_output(tx['outputs'][input_index]))
        else:
            hash_outputs = _ZERO32
    else:  # ALL
        outputs_data = b''
        for out in tx['outputs']:
            outputs_data += _serialize_output(out)
        hash_outputs = _sha256d(outputs_data)

    # Build preimage
    inp = tx['inputs'][input_index]
    preimage = b''
    preimage += struct.pack('<I', tx['version'])
    preimage += hash_prevouts
    preimage += hash_sequence
    preimage += inp['prev_txid_bytes']
    preimage += struct.pack('<I', inp['prev_output_index'])
    preimage += _encode_varint(len(subscript))
    preimage += subscript
    preimage += struct.pack('<Q', satoshis)
    preimage += struct.pack('<I', inp['sequence'])
    preimage += hash_outputs
    preimage += struct.pack('<I', tx['locktime'])
    preimage += struct.pack('<I', sig_hash_type)

    return preimage


# ---------------------------------------------------------------------------
# Minimal raw transaction parser
# ---------------------------------------------------------------------------

def _parse_raw_tx(data: bytes) -> dict:
    """The SDK's one raw-transaction parser (F-0332).

    Used by the OP_PUSH_TX builder, MockProvider's structural broadcast check,
    LocalSigner's fallback backend and the wallet module. Every read is
    bounds-checked and every byte must be consumed: a short read raises
    "transaction hex too short", and bytes after the locktime raise "trailing".
    The wallet and local_signer modules used to carry their own copies; the
    wallet one (like this one) sliced without checking and so read a SHORT
    script when the declared length ran past the end, and all three accepted
    trailing bytes.
    """
    offset = 0

    def read(n: int) -> bytes:
        nonlocal offset
        if n > len(data) - offset:
            raise ValueError('raw transaction: transaction hex too short')
        result = data[offset:offset + n]
        offset += n
        return result

    def read_u32() -> int:
        return struct.unpack('<I', read(4))[0]

    def read_u64() -> int:
        return struct.unpack('<Q', read(8))[0]

    def read_varint() -> int:
        first = read(1)[0]
        if first < 0xfd:
            return first
        elif first == 0xfd:
            return struct.unpack('<H', read(2))[0]
        elif first == 0xfe:
            return struct.unpack('<I', read(4))[0]
        else:
            return struct.unpack('<Q', read(8))[0]

    version = read_u32()

    input_count = read_varint()
    inputs = []
    for _ in range(input_count):
        prev_txid = read(32)
        prev_out_idx = read_u32()
        script_len = read_varint()
        _ = read(script_len)  # skip scriptSig
        sequence = read_u32()
        inputs.append({
            'prev_txid_bytes': prev_txid,
            'prev_output_index': prev_out_idx,
            'sequence': sequence,
        })

    output_count = read_varint()
    outputs = []
    for _ in range(output_count):
        sats = read_u64()
        script_len = read_varint()
        script = read(script_len)
        outputs.append({'satoshis': sats, 'script': script})

    locktime = read_u32()
    if offset != len(data):
        raise ValueError(
            f'raw transaction: {len(data) - offset} trailing byte(s) after the locktime'
        )

    return {
        'version': version,
        'inputs': inputs,
        'outputs': outputs,
        'locktime': locktime,
    }


def _encode_varint(n: int) -> bytes:
    if n < 0xfd:
        return bytes([n])
    elif n <= 0xffff:
        return b'\xfd' + struct.pack('<H', n)
    elif n <= 0xffffffff:
        return b'\xfe' + struct.pack('<I', n)
    else:
        return b'\xff' + struct.pack('<Q', n)
