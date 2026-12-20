from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
import pytest
from conftest import load_contract

contract_mod = load_contract(str(Path(__file__).parent / "SchnorrZKP.runar.py"))
SchnorrZKP = contract_mod.SchnorrZKP

from runar import ec_mul_gen, hash256, cat, bin2num, EC_N


def _derive_challenge(r_point: bytes, pub_key: bytes) -> int:
    """Fiat-Shamir challenge: e = bin2num(hash256(R || P))"""
    return bin2num(hash256(cat(r_point, pub_key)))


def test_schnorr_verify():
    # Private key k, public key P = k*G
    k = 12345
    pub_key = ec_mul_gen(k)

    # Prover: pick random r, compute R = r*G
    r = 67890
    r_point = ec_mul_gen(r)

    # Derive challenge via Fiat-Shamir
    e = _derive_challenge(r_point, pub_key)

    # Response s = r + e*k (mod n)
    s = (r + e * k) % EC_N

    c = SchnorrZKP(pub_key=pub_key)
    c.verify(r_point, s)


def test_schnorr_wrong_s():
    k = 12345
    pub_key = ec_mul_gen(k)
    r = 67890
    r_point = ec_mul_gen(r)
    e = _derive_challenge(r_point, pub_key)
    s = (r + e * k) % EC_N

    c = SchnorrZKP(pub_key=pub_key)
    # F-061: was `try: ...; assert False; except AssertionError/Exception: pass`,
    # which caught the AssertionError the `assert False` line itself raises —
    # the test was green no matter what verify() did. pytest.raises makes the
    # expected-failure signal come from the actual `with` block under test.
    with pytest.raises(AssertionError):
        c.verify(r_point, s + 1)


def test_compile():
    from pathlib import Path
    from runar import compile_check
    source_path = str(Path(__file__).parent / "SchnorrZKP.runar.py")
    with open(source_path) as f:
        source = f.read()
    compile_check(source, "SchnorrZKP.runar.py")


# ---------------------------------------------------------------------------
# BUG-001 adversarial tests: s-bound malleability gate
# ---------------------------------------------------------------------------
# See examples/ts/schnorr-zkp/SchnorrZKP.test.ts for the canonical commentary.


def test_rejects_s_at_n():
    """s = secp256k1 group order is rejected (within(s, 1, n) is half-open)."""
    k = 12345
    pub_key = ec_mul_gen(k)
    r = 67890
    r_point = ec_mul_gen(r)
    c = SchnorrZKP(pub_key=pub_key)
    # F-061: was `try: ...; assert False; except (AssertionError, Exception): pass`,
    # which caught the AssertionError the `assert False` line itself raises —
    # the test was green regardless of whether verify() rejects s = n.
    with pytest.raises(AssertionError):
        c.verify(r_point, EC_N)


def test_rejects_s_zero():
    """s = 0 is rejected (within(s, 1, n) requires s >= 1)."""
    k = 12345
    pub_key = ec_mul_gen(k)
    r = 67890
    r_point = ec_mul_gen(r)
    c = SchnorrZKP(pub_key=pub_key)
    # F-061: was `try: ...; assert False; except (AssertionError, Exception): pass`,
    # which caught the AssertionError the `assert False` line itself raises —
    # the test was green regardless of whether verify() rejects s = 0.
    with pytest.raises(AssertionError):
        c.verify(r_point, 0)


def test_rejects_s_plus_n_honest_proof(monkeypatch):
    """F-0842: an honest proof (R, s) verifies; the same proof as (R, s + n) is
    rejected by the `within(s, 1, n)` gate and by nothing else.

    test_rejects_s_at_n / test_rejects_s_zero above pass an R that is not the
    commitment for that s, so the proof equation rejects them whether or not
    the gate exists. Here the proof equation HOLDS for s + n (k*G == (k+n)*G),
    so only the gate can reject. The monkeypatch half removes the gate and
    shows (R, s + n) is then accepted, i.e. this test goes red if the
    `within` assert is deleted.
    """
    k = 12345
    pub_key = ec_mul_gen(k)
    r = 67890
    r_point = ec_mul_gen(r)
    e = _derive_challenge(r_point, pub_key)
    s = (r + e * k) % EC_N

    c = SchnorrZKP(pub_key=pub_key)
    c.verify(r_point, s)
    with pytest.raises(AssertionError):
        c.verify(r_point, s + EC_N)

    monkeypatch.setattr(contract_mod, "within", lambda *_a, **_k: True)
    c.verify(r_point, s + EC_N)


def test_nonce_reuse_recovers_key():
    """Reusing r across two proofs leaks the private key off-chain.

    Schnorr is fragile against nonce reuse: with two proofs (e1, s1) and
    (e2, s2) sharing the same r:
        s1 - s2 = (e1 - e2) * k  ->  k = (e1 - e2)^{-1} * (s1 - s2)
    Both proofs verify on-chain — the gate is a prover-side responsibility.
    """
    k = 0xC0FFEE
    pub_key = ec_mul_gen(k)
    r = 12345
    r_point = ec_mul_gen(r)
    e1 = _derive_challenge(r_point, pub_key)
    s1 = (r + e1 * k) % EC_N
    e2 = (e1 + 1) % EC_N
    s2 = (r + e2 * k) % EC_N
    # Off-chain key recovery from the (s1, s2) pair sharing r:
    recovered = ((s1 - s2) * pow(e1 - e2, -1, EC_N)) % EC_N
    assert recovered == k, f"expected {k}, got {recovered}"
    # Each proof verifies individually (on-chain has no way to detect r reuse).
    c = SchnorrZKP(pub_key=pub_key)
    c.verify(r_point, s1)
