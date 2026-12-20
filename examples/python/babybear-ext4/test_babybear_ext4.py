"""Runtime tests for BabyBearExt4Demo.

Verifies the business-logic assertions hold against known ext4 test vectors.
Also acts as an import-regression test: if `bb_ext4_*` helpers are ever
dropped from `runar/__init__.py`, `load_contract` will fail at import time.
"""

from pathlib import Path

from conftest import load_contract
from runar import (
    bb_ext4_mul0, bb_ext4_mul1, bb_ext4_mul2, bb_ext4_mul3,
    bb_ext4_inv0, bb_ext4_inv1, bb_ext4_inv2, bb_ext4_inv3,
)


contract_mod = load_contract(str(Path(__file__).parent / "BabyBearExt4Demo.runar.py"))
BabyBearExt4Demo = contract_mod.BabyBearExt4Demo


def test_check_mul_with_known_vectors():
    a = (7, 11, 13, 17)
    b = (1, 0, 0, 0)  # identity
    e = (
        bb_ext4_mul0(*a, *b),
        bb_ext4_mul1(*a, *b),
        bb_ext4_mul2(*a, *b),
        bb_ext4_mul3(*a, *b),
    )
    assert e == a, e
    c = BabyBearExt4Demo()
    c.check_mul(*a, *b, *e)


def test_check_inv_roundtrip():
    a = (100, 200, 300, 400)
    inv = (
        bb_ext4_inv0(*a),
        bb_ext4_inv1(*a),
        bb_ext4_inv2(*a),
        bb_ext4_inv3(*a),
    )
    prod = (
        bb_ext4_mul0(*a, *inv),
        bb_ext4_mul1(*a, *inv),
        bb_ext4_mul2(*a, *inv),
        bb_ext4_mul3(*a, *inv),
    )
    assert prod == (1, 0, 0, 0), prod
    c = BabyBearExt4Demo()
    c.check_inv(*a, *inv)


def test_check_mul_nontrivial():
    a = (2, 3, 5, 7)
    b = (11, 13, 17, 19)
    e = (
        bb_ext4_mul0(*a, *b),
        bb_ext4_mul1(*a, *b),
        bb_ext4_mul2(*a, *b),
        bb_ext4_mul3(*a, *b),
    )
    c = BabyBearExt4Demo()
    c.check_mul(*a, *b, *e)


# F-1028 / F-1030: independently computed Ext4 vectors (BabyBear p = 2013265921,
# quartic extension x^4 = 11). The tests above derive their expected tuples from the
# same `bb_ext4_*` helpers the contract calls (or use the identity), so they cannot
# catch a wrong reduction, and `check_fri_fold` was never called at all.
#
# The mul vector was computed with a plain-Python schoolbook product + reduction
# (4x4 convolution, x^(4+k) -> 11*x^k) sharing no code with the SDK; the same reference
# reproduces all 226 vectors of tests/vectors/babybear_ext4_mul.json. The fold vector is
# the Plonky3-generated "generator power: x = g^1" row of tests/vectors/fri_colinearity.json
# (x = 31, distinct f(x)/f(-x), non-scalar alpha). Each tuple is accepted as a control,
# then each expected coordinate is mutated alone (+1 mod p) and must be rejected, so
# dropping any one per-coordinate assertion makes exactly one row fail. This proves the
# native Python contract's assertion structure + helpers against the reference, not
# emitted Script.
import pytest  # noqa: E402

FIELD_P = 2013265921
MUL_A = (2013265920, 2013265919, 2013265900, 1234567)  # three coefficients within 21 of p
MUL_B = (2013265919, 2013265918, 7, 2013265800)
MUL_E = (1972526257, 95089617, 370057285, 2010796957)

FOLD_X = 31
FOLD_FX = (1082605915, 1318806220, 797456116, 1030451475)
FOLD_FNX = (1911913, 1095584267, 552172615, 686283703)
FOLD_ALPHA = (151366831, 679764828, 1591477843, 518711627)
FOLD_EG = (1199941803, 1032289871, 927308593, 1013705011)

# -1 = unmodified control; 0..3 = mutate that single coordinate
MUTATED_COORDINATE = [-1, 0, 1, 2, 3]


def _mutate(e, i):
    return tuple((v + 1) % FIELD_P if k == i else v for k, v in enumerate(e))


@pytest.mark.parametrize("i", MUTATED_COORDINATE)
def test_check_mul_independent_reduced_near_modulus_product(i):
    c = BabyBearExt4Demo()
    e = _mutate(MUL_E, i)
    if i == -1:
        c.check_mul(*MUL_A, *MUL_B, *e)
    else:
        with pytest.raises(AssertionError):
            c.check_mul(*MUL_A, *MUL_B, *e)


@pytest.mark.parametrize("i", MUTATED_COORDINATE)
def test_check_fri_fold_plonky3_vector(i):
    c = BabyBearExt4Demo()
    eg = _mutate(FOLD_EG, i)
    if i == -1:
        c.check_fri_fold(FOLD_X, *FOLD_FX, *FOLD_FNX, *FOLD_ALPHA, *eg)
    else:
        with pytest.raises(AssertionError):
            c.check_fri_fold(FOLD_X, *FOLD_FX, *FOLD_FNX, *FOLD_ALPHA, *eg)
