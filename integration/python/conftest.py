"""
Shared fixtures and helpers for Python integration tests.

Run with:
    PYTHONPATH=../../compilers/python:../../packages/runar-py pytest -v

Requires:
    - A BSV regtest node at localhost:18332 (user=bitcoin, pass=bitcoin)
    - bsv-sdk pip package for real ECDSA signing
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
from base64 import b64encode
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

import pytest

import sys

from runar_compiler.compiler import compile_from_source, artifact_to_json
from runar.sdk import (
    DeployOptions, ExternalSigner, RPCProvider, RunarArtifact, RunarContract, insert_unlocking_script,
)
from runar.sdk.state import encode_push_data
from runar.sdk.rpc_provider import RPCNodeError
from runar.sdk.local_signer import LocalSigner
from runar._ripemd160 import ripemd160_digest


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

_THIS_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = _THIS_DIR.parent.parent


# ---------------------------------------------------------------------------
# RPC config
# ---------------------------------------------------------------------------

RPC_URL = os.environ.get("RPC_URL", "http://localhost:18332")
RPC_USER = os.environ.get("RPC_USER", "bitcoin")
RPC_PASS = os.environ.get("RPC_PASS", "bitcoin")


# ---------------------------------------------------------------------------
# RPC helpers
# ---------------------------------------------------------------------------

def rpc_call(method: str, *params: object) -> object:
    """Make a JSON-RPC call to the regtest node."""
    body = json.dumps({
        "jsonrpc": "1.0",
        "id": "runar-py",
        "method": method,
        "params": list(params),
    }).encode()

    auth = b64encode(f"{RPC_USER}:{RPC_PASS}".encode()).decode()
    req = Request(
        RPC_URL,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Basic {auth}",
        },
    )

    resp = urlopen(req, timeout=600)
    data = json.loads(resp.read())

    if data.get("error"):
        msg = data["error"].get("message", str(data["error"]))
        raise RuntimeError(f"RPC {method}: {msg}")

    return data["result"]


def is_node_available() -> bool:
    """Check whether the regtest node is reachable."""
    try:
        rpc_call("getblockcount")
        return True
    except Exception:
        return False


def mine(blocks: int) -> None:
    """Mine blocks on regtest."""
    try:
        rpc_call("generate", blocks)
    except Exception:
        addr = rpc_call("getnewaddress")
        rpc_call("generatetoaddress", blocks, addr)


_REGTEST_CONFIRMED = False


def require_regtest() -> None:
    """Raise unless the connected node reports chain == "regtest" (GK-BUG-001).

    Called by every helper that spends from the node's wallet, so funding can
    never reach a mainnet/testnet node whatever order the fixtures ran in.
    Only a confirmed regtest answer is cached.
    """
    global _REGTEST_CONFIRMED
    if _REGTEST_CONFIRMED:
        return
    info = rpc_call("getblockchaininfo")
    chain = info.get("chain") if isinstance(info, dict) else None
    if chain != "regtest":
        raise RuntimeError(
            f"SAFETY: connected to {chain!r} network, not regtest! "
            "Refusing to fund or mine."
        )
    _REGTEST_CONFIRMED = True


def fund_address(address: str, btc_amount: float = 1.0) -> None:
    """Import an address and send coins to it, then mine a block."""
    require_regtest()
    rpc_call("importaddress", address, "", False)
    rpc_call("sendtoaddress", address, btc_amount)
    mine(1)


# ---------------------------------------------------------------------------
# Base58Check encoding
# ---------------------------------------------------------------------------

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58_encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    result = ""
    while num > 0:
        num, remainder = divmod(num, 58)
        result = _BASE58_ALPHABET[remainder] + result
    # Leading zero bytes become '1' characters
    for byte in data:
        if byte == 0:
            result = "1" + result
        else:
            break
    return result


def _regtest_address(pub_key_hash: str) -> str:
    """Derive a regtest P2PKH address from a hex pubKeyHash (version byte 0x6f)."""
    version_byte = bytes([0x6F])
    payload = version_byte + bytes.fromhex(pub_key_hash)
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _base58_encode(payload + checksum)


def _hash160(data: bytes) -> str:
    """RIPEMD160(SHA256(data)), returned as hex.

    Uses runar._ripemd160.ripemd160_digest to handle OpenSSL-3 hosts
    where hashlib.new('ripemd160') is unavailable.
    """
    sha = hashlib.sha256(data).digest()
    ripe = ripemd160_digest(sha)
    return ripe.hex()


# ---------------------------------------------------------------------------
# Wallet / Signer creation
# ---------------------------------------------------------------------------

_wallet_index = os.getpid() * 1000


def create_wallet() -> dict:
    """Create a deterministic wallet using a sequential counter.

    Seeded from PID to avoid collisions between parallel test processes.
    """
    global _wallet_index
    _wallet_index += 1
    priv_hex = format(_wallet_index, '064x')
    local = LocalSigner(priv_hex)
    pub_hex = local.get_public_key()
    pub_key_hash = _hash160(bytes.fromhex(pub_hex))

    return {
        "privKeyHex": priv_hex,
        "pubKeyHex": pub_hex,
        "pubKeyHash": pub_key_hash,
    }


def create_funded_wallet(provider: RPCProvider, btc_amount: float = 1.0) -> dict:
    """Create a funded wallet with an ExternalSigner suitable for the SDK.

    Returns dict with keys: privKeyHex, pubKeyHex, pubKeyHash, address, signer.
    """
    wallet = create_wallet()
    address = _regtest_address(wallet["pubKeyHash"])

    # Import and fund
    require_regtest()
    rpc_call("importaddress", address, "", False)
    rpc_call("sendtoaddress", address, btc_amount)
    mine(1)

    # Build ExternalSigner wrapping LocalSigner
    local = LocalSigner(wallet["privKeyHex"])

    def _sign_fn(tx_hex: str, input_index: int, subscript: str, satoshis: int, sighash_type: int | None) -> str:
        return local.sign(tx_hex, input_index, subscript, satoshis, sighash_type or 0x41)

    signer = ExternalSigner(
        wallet["pubKeyHex"],
        address,
        _sign_fn,
    )

    return {
        "privKeyHex": wallet["privKeyHex"],
        "pubKeyHex": wallet["pubKeyHex"],
        "pubKeyHash": wallet["pubKeyHash"],
        "address": address,
        "signer": signer,
    }


# ---------------------------------------------------------------------------
# Compilation helper
# ---------------------------------------------------------------------------

def compile_contract(rel_path: str) -> RunarArtifact:
    """Compile a contract from a path relative to the project root.

    Returns an SDK RunarArtifact ready for RunarContract.
    """
    abs_path = str(PROJECT_ROOT / rel_path)
    compiler_artifact = compile_from_source(abs_path)
    artifact_dict = json.loads(artifact_to_json(compiler_artifact))
    return RunarArtifact.from_dict(artifact_dict)


# ---------------------------------------------------------------------------
# Provider helper
# ---------------------------------------------------------------------------

#: The reason SV Node gives for a spend whose unlocking script fails (a false
#: assert, a failed checkSig, a script error such as OP_SPLIT out of range).
#: The Rust, Java, Zig and Go suites pin the same text.
SCRIPT_VERIFY_FAILED = "mandatory-script-verify-flag-failed"

#: BroadcastOutcome kinds recorded in ``provider.broadcast_log``.
ACCEPTED = "accepted"
ACCEPTED_MINE_FAILED = "accepted-then-mine-failed"
NODE_REJECTED = "node-rejected"
OTHER = "other"


def check_node_rejected(added: list, reason: str) -> str | None:
    """The pure check behind :func:`assert_node_rejected`.

    ``added`` is the ``(kind, detail)`` broadcast-log entries the call under
    test produced. Returns None when, and only when: the call broadcast at
    least once (an exception with no broadcast is an SDK-side refusal, not
    consensus); the node accepted none of those broadcasts -- including an
    accepted tx whose confirming mine then failed (GK-BUG-004); and the last
    one was refused by the node at sendrawtransaction with a message
    containing ``reason``. Otherwise returns why not.
    """
    if not reason:
        return "no rejection reason given"
    if not added:
        return "the call never handed a transaction to the node (SDK-side failure)"
    for kind, detail in added:
        if kind in (ACCEPTED, ACCEPTED_MINE_FAILED):
            return f"the node ACCEPTED a transaction from this call ({kind}: {detail})"
    kind, detail = added[-1]
    if kind != NODE_REJECTED:
        return f"the node never ruled on the spend ({kind}: {detail})"
    if reason not in detail:
        return f"the node rejected the spend for the wrong reason: expected {reason!r}, got {detail!r}"
    return None


@contextlib.contextmanager
def assert_node_rejected(provider: RPCProvider, reason: str = SCRIPT_VERIFY_FAILED):
    """``with assert_node_rejected(provider): <call>`` -- the call must raise,
    and what it broadcast must show the NODE refused the spend for ``reason``.

    ``pytest.raises(Exception)`` plus a moved ``broadcast_attempts`` counter
    used to be the pattern, and since GK-BUG-004 it is vacuous: an ACCEPTED
    transaction whose confirming mine fails also raises after an attempt.
    """
    before = len(provider.broadcast_log)
    try:
        yield
    except Exception as err:  # noqa: BLE001 -- classified below, not swallowed
        why = check_node_rejected(provider.broadcast_log[before:], reason)
        if why is not None:
            pytest.fail(f"not a node rejection: {why}; call error: {err!r}")
        return
    pytest.fail("the spend was ACCEPTED (the call raised nothing), so nothing was rejected")


def assert_only_change_rejected(provider: RPCProvider, spend, bad, good, deploy=None) -> None:
    """Pair a negative with an accepted control that differs in ONE input (F-0259).

    ``spend(value)`` builds and broadcasts the spend from the one input under
    test. The node must refuse ``spend(bad)`` and must then accept
    ``spend(good)``. When the input is fixed at deploy time, pass
    ``deploy(value)``; it runs before the node is asked to refuse anything and
    its result becomes the second argument, ``spend(value, deployed)``.

    The node reports every failing guard with the same text, so
    :func:`assert_node_rejected` alone passes when the spend is refused for a
    reason the test never meant (a malformed unlock, a second guard). The
    accepted control rules out everything the two spends share. It cannot rule
    out two guards that read the SAME input, so choose a ``bad`` value that
    violates only the guard named by the test.
    """
    def args(value):
        return (value,) if deploy is None else (value, deploy(value))

    bad_args = args(bad)
    with assert_node_rejected(provider):
        spend(*bad_args)
    good_args = args(good)
    before = len(provider.broadcast_log)
    try:
        spend(*good_args)
    except Exception as err:  # noqa: BLE001 -- reported, not swallowed
        pytest.fail(f"the control must be accepted, or the rejection proves nothing: {err!r}")
    added = provider.broadcast_log[before:]
    if not added or added[-1][0] != ACCEPTED:
        pytest.fail(f"the control never had a spend accepted by the node: {added!r}")


def deploy_hybrid_and_sign(provider: RPCProvider, wallet: dict, source: str, second_pk: bytes, satoshis: int = 50_000):
    """Deploy a hybrid wallet and build the ECDSA-signed transaction that spends it.

    The hybrid wallets (P256Wallet, P384Wallet, SPHINCSWallet) lock to
    ``(hash160(ecdsaPubKey), hash160(second_pk))`` and need a second signature
    over the ECDSA signature bytes. ``contract.call()`` cannot drive that: it
    only produces the ECDSA signature after the other arguments are fixed. So
    the spend is built by hand: one input (the contract UTXO), one P2PKH output.

    Returns ``(ecdsa_sig_bytes, unlock)``; ``unlock(second_sig)`` gives the raw
    transaction hex carrying <secondSig> <second_pk> <ecdsaSig> <ecdsaPubKey>.
    The unlocking script is not part of the BIP-143 preimage, so the ECDSA
    signature stays valid whatever ``unlock`` attaches.
    """
    contract = RunarContract(compile_contract(source), [wallet["pubKeyHash"], _hash160(second_pk)])
    contract.deploy(provider, wallet["signer"], DeployOptions(satoshis=satoshis))
    utxo = contract.get_utxo()
    assert utxo is not None

    receiver = "76a914" + wallet["pubKeyHash"] + "88ac"
    unsigned = (
        "01000000" + "01"
        + bytes.fromhex(utxo.txid)[::-1].hex() + utxo.output_index.to_bytes(4, "little").hex()
        + "00" + "ffffffff"
        + "01" + (satoshis - 1_000).to_bytes(8, "little").hex() + f"{len(receiver) // 2:02x}" + receiver
        + "00000000"
    )
    ecdsa_sig_hex = wallet["signer"].sign(unsigned, 0, utxo.script, utxo.satoshis)

    def unlock(second_sig: bytes) -> str:
        return insert_unlocking_script(
            unsigned, 0,
            encode_push_data(second_sig.hex()) + encode_push_data(second_pk.hex())
            + encode_push_data(ecdsa_sig_hex) + encode_push_data(wallet["pubKeyHex"]),
        )

    return bytes.fromhex(ecdsa_sig_hex), unlock


def _instrument_broadcast(provider: RPCProvider) -> RPCProvider:
    """Patch ``provider.broadcast`` so each call logs the raw tx size in
    bytes to stderr before delegating to the SDK implementation. The SDK
    itself is left untouched — this wrapper lives only in the integration
    suite to give CI logs a uniform per-broadcast tx-size line.

    It also records what each broadcast came to in ``provider.broadcast_log``
    (``(kind, detail)``, one entry per attempt), classified by WHICH RPC
    failed and by the SDK's typed ``RPCNodeError``, never by message text:
    accepted / accepted-then-mine-failed / node-rejected (the node's message)
    / other (transport failure, malformed reply).
    """
    original = provider.broadcast
    original_rpc = provider._rpc_call
    provider.broadcast_attempts = 0
    provider.broadcast_log = []
    send_outcome: list = []

    def rpc_call(method, *params):
        if method != "sendrawtransaction":
            return original_rpc(method, *params)
        try:
            result = original_rpc(method, *params)
        except RPCNodeError as e:
            send_outcome.append((NODE_REJECTED, e.message))
            raise
        except Exception as e:
            send_outcome.append((OTHER, repr(e)))
            raise
        send_outcome.append((ACCEPTED, result))
        return result

    provider._rpc_call = rpc_call  # type: ignore[method-assign]

    def broadcast(tx, *args, **kwargs):
        # Count the ATTEMPT, before the node can reject it. Negative tests
        # assert on this: `pytest.raises(Exception)` catches anything at all,
        # including the SDK refusing to build the transaction or a UTXO-fetch
        # failure, so on its own it cannot show that CONSENSUS rejected the
        # spend. `provider.broadcast_attempts` rising across the failing call
        # is what pins the rejection to the node.
        provider.broadcast_attempts += 1
        # ``tx`` may be either a Transaction-like object exposing ``to_hex()``
        # or already a hex string, depending on which SDK call path invoked
        # the provider. Handle both shapes defensively.
        try:
            tx_hex = tx.to_hex()
        except AttributeError:
            tx_hex = tx if isinstance(tx, str) else ""
        size_bytes = len(tx_hex) // 2
        print(f"[runar-integration] tx broadcast: {size_bytes} bytes", file=sys.stderr, flush=True)
        send_outcome.clear()
        try:
            txid = original(tx, *args, **kwargs)
        except Exception as e:
            sent = send_outcome[-1] if send_outcome else (OTHER, repr(e))
            if sent[0] == ACCEPTED:
                # sendrawtransaction accepted it; the failure came after
                # (the confirming mine, or the reply's shape).
                provider.broadcast_log.append((ACCEPTED_MINE_FAILED, repr(e)))
            else:
                provider.broadcast_log.append(sent)
            raise
        provider.broadcast_log.append((ACCEPTED, txid))
        return txid

    provider.broadcast = broadcast  # type: ignore[method-assign]
    return provider


def create_provider() -> RPCProvider:
    """Create an RPCProvider configured for regtest with auto-mine."""
    return _instrument_broadcast(RPCProvider.regtest(RPC_URL, RPC_USER, RPC_PASS))


# ---------------------------------------------------------------------------
# EC scalar helpers (secp256k1) -- for EC tests
# ---------------------------------------------------------------------------

EC_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
EC_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
EC_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
EC_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8


def _mod_pow(base: int, exp: int, mod: int) -> int:
    return pow(base, exp, mod)


def _mod_inverse(a: int, m: int) -> int:
    return _mod_pow(((a % m) + m) % m, m - 2, m)


def ec_double(px: int, py: int) -> tuple[int, int]:
    s = (3 * px * px * _mod_inverse(2 * py, EC_P)) % EC_P
    rx = ((s * s - 2 * px) % EC_P + EC_P) % EC_P
    ry = ((s * (px - rx) - py) % EC_P + EC_P) % EC_P
    return rx, ry


def ec_add(p1x: int, p1y: int, p2x: int, p2y: int) -> tuple[int, int]:
    if p1x == p2x and p1y == p2y:
        return ec_double(p1x, p1y)
    s = ((p2y - p1y) * _mod_inverse(p2x - p1x, EC_P) % EC_P + EC_P) % EC_P
    rx = ((s * s - p1x - p2x) % EC_P + EC_P) % EC_P
    ry = ((s * (p1x - rx) - p1y) % EC_P + EC_P) % EC_P
    return rx, ry


def ec_mul(px: int, py: int, k: int) -> tuple[int, int]:
    k = ((k % EC_N) + EC_N) % EC_N
    rx, ry = 0, 0
    qx, qy = px, py
    first = True
    while k > 0:
        if k & 1:
            if first:
                rx, ry = qx, qy
                first = False
            else:
                rx, ry = ec_add(rx, ry, qx, qy)
        qx, qy = ec_double(qx, qy)
        k >>= 1
    return rx, ry


def ec_mul_gen(k: int) -> tuple[int, int]:
    return ec_mul(EC_GX, EC_GY, k)


def encode_point(x: int, y: int) -> str:
    return f"{x:064x}{y:064x}"


# ---------------------------------------------------------------------------
# WOTS+ helpers
# ---------------------------------------------------------------------------

WOTS_W = 16
WOTS_N = 32
WOTS_LEN1 = 64
WOTS_LEN2 = 3
WOTS_LEN = WOTS_LEN1 + WOTS_LEN2


def _wots_sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _wots_chain(x: bytes, start: int, steps: int, pub_seed: bytes, chain_idx: int) -> bytes:
    """WOTS+ chain: F(pubSeed || chainIdx_byte || stepIdx_byte || msg).
    Must match the on-chain script which uses 1-byte indices in a single 66-byte hash.
    """
    tmp = bytes(x)
    for i in range(start, start + steps):
        tmp = _wots_sha256(pub_seed + bytes([chain_idx, i]) + tmp)
    return tmp


def wots_keygen(seed: bytes, pub_seed: bytes) -> dict:
    """Generate a WOTS+ keypair. Returns dict with sk, pk (hex), pubSeed."""
    sk = []
    for i in range(WOTS_LEN):
        buf = seed + i.to_bytes(4, "big")
        sk.append(_wots_sha256(buf))

    pk_parts = []
    for i in range(WOTS_LEN):
        pk_parts.append(_wots_chain(sk[i], 0, WOTS_W - 1, pub_seed, i))

    all_pk = b"".join(pk_parts)
    pk_root = _wots_sha256(all_pk)
    pk = pub_seed + pk_root

    return {
        "sk": sk,
        "pk": pk.hex(),
        "pubSeed": pub_seed,
    }


# ---------------------------------------------------------------------------
# Rabin helpers
# ---------------------------------------------------------------------------

def wots_sign(msg: bytes, sk: list[bytes], pub_seed: bytes) -> bytes:
    """Sign a message with WOTS+. Returns the 2,144-byte signature (67 × 32 bytes)."""
    msg_hash = _wots_sha256(msg)
    msg_digits = _wots_extract_digits(msg_hash)
    csum_digits = _wots_checksum_digits(msg_digits)
    all_digits = msg_digits + csum_digits

    sig_parts = []
    for i in range(WOTS_LEN):
        sig_parts.append(_wots_chain(sk[i], 0, all_digits[i], pub_seed, i))
    return b"".join(sig_parts)


def _wots_extract_digits(msg_hash: bytes) -> list[int]:
    digits = []
    for i in range(WOTS_N):
        digits.append(msg_hash[i] >> 4)
        digits.append(msg_hash[i] & 0x0F)
    return digits


def _wots_checksum_digits(msg_digits: list[int]) -> list[int]:
    csum = 0
    for d in msg_digits:
        csum += WOTS_W - 1 - d
    digits = [0] * WOTS_LEN2
    c = csum
    for i in range(WOTS_LEN2 - 1, -1, -1):
        digits[i] = c % WOTS_W
        c //= WOTS_W
    return digits


# ---------------------------------------------------------------------------
# Rabin helpers
# ---------------------------------------------------------------------------

def generate_rabin_key_pair() -> dict:
    """Generate a deterministic Rabin keypair for testing.

    Uses 130-bit primes matching the TS helper.
    n must be > 2^256 so (sig²+padding) % n has the same byte width
    as SHA-256 output — otherwise OP_EQUALVERIFY fails.
    """
    p = 1361129467683753853853498429727072846227
    q = 1361129467683753853853498429727082846007
    return {"p": p, "q": q, "n": p * q}


def rabin_sign(msg: bytes, kp: dict) -> dict:
    """Rabin-sign a message. Returns dict with sig (int) and padding (int).

    On-chain verification: (sig² + padding) mod n === hash mod n
    So we need: sig² ≡ hash - padding (mod n).
    """
    p, q, n = kp["p"], kp["q"], kp["n"]
    h = hashlib.sha256(msg).digest()
    # Interpret hash as unsigned little-endian (matches Bitcoin Script)
    hash_bn = _buffer_to_unsigned_le(h)

    for padding in range(1000):
        target = (hash_bn - padding) % n
        if target < 0:
            target += n
        if not _is_qr(target, p) or not _is_qr(target, q):
            continue
        sp = pow(target, (p + 1) // 4, p)
        sq = pow(target, (q + 1) // 4, q)
        sig = _crt(sp, p, sq, q)
        # Verify: (sig² + padding) mod n === hash mod n
        if (sig * sig + padding) % n == hash_bn % n:
            return {"sig": sig, "padding": padding}
        # Try negative root
        sig_alt = n - sig
        if (sig_alt * sig_alt + padding) % n == hash_bn % n:
            return {"sig": sig_alt, "padding": padding}

    raise RuntimeError("Rabin sign: no valid padding found")


def _buffer_to_unsigned_le(buf: bytes) -> int:
    """Interpret bytes as unsigned little-endian integer (matches Bitcoin Script)."""
    result = 0
    for i, b in enumerate(buf):
        result += b << (i * 8)
    return result


def _is_qr(a: int, p: int) -> bool:
    """Check if a is a quadratic residue mod p (Euler criterion)."""
    if a % p == 0:
        return True
    return pow(a, (p - 1) // 2, p) == 1


def _crt(a1: int, m1: int, a2: int, m2: int) -> int:
    """Chinese Remainder Theorem: find x such that x ≡ a1 (mod m1), x ≡ a2 (mod m2)."""
    m = m1 * m2
    p1 = pow(m2, m1 - 2, m1)
    p2 = pow(m1, m2 - 2, m2)
    return (a1 * m2 * p1 + a2 * m1 * p2) % m


# ---------------------------------------------------------------------------
# Pytest fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session", autouse=True)
def ensure_blocks():
    """Ensure at least 101 blocks exist for coinbase maturity."""
    # Chain check first and OUTSIDE the swallow below: this fixture is
    # registered before ensure_regtest, so it runs first (GK-BUG-001).
    if is_node_available():
        require_regtest()
    try:
        count = rpc_call('getblockcount')
        if count < 101:
            mine(101 - count)
    except Exception:
        pass  # Node might not be available; per-test skips handle that


@pytest.fixture(scope="session", autouse=True)
def ensure_regtest():
    """Verify the connected node is on regtest before running any tests."""
    if not is_node_available():
        return  # skip_if_no_node will handle per-test skipping
    require_regtest()


@pytest.fixture(autouse=True)
def fail_if_no_node():
    """Hard-fail every test if the regtest node is not available.

    A silent skip here would let CI pass even when the node is down — masking
    broken deploy/call flows. Fail fast instead so the missing node is
    visible in the first failing test's traceback.
    """
    if not is_node_available():
        pytest.fail(
            "BSV regtest node not available. Integration tests require a live node. "
            "Start with: cd integration && ./regtest.sh start"
        )
