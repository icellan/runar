import pytest
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from conftest import load_contract

contract_mod = load_contract(str(Path(__file__).parent / "FungibleTokenExample.runar.py"))
FungibleToken = contract_mod.FungibleToken

from runar import ALICE, BOB, hash256


def compact_size(value: int) -> bytes:
    if value < 0xfd:
        return value.to_bytes(1, 'little')
    if value <= 0xffff:
        return b'\xfd' + value.to_bytes(2, 'little')
    if value <= 0xffffffff:
        return b'\xfe' + value.to_bytes(4, 'little')
    return b'\xff' + value.to_bytes(8, 'little')


def merge_fixture(output_count: bytes = compact_size(253)):
    body = b'\x51' * 204 + ALICE.pub_key + (7).to_bytes(8, 'little') + (5).to_bytes(8, 'little')
    script = b'\x61\xab' + body
    parent = (
        (2).to_bytes(4, 'little') + b'\x01' + b'\x00' * 36 + b'\x00' + b'\xff' * 4
        + output_count
        + (1).to_bytes(8, 'little') + compact_size(len(script)) + script
        + (b'\x00' * 9) * 252 + b'\x00' * 4
    )
    mine = b'a' * 36
    all_prevouts = mine + hash256(parent) + b'\x00' * 4
    script_code = compact_size(len(body)) + body
    preimage = (
        (2).to_bytes(4, 'little') + hash256(all_prevouts) + b'\x00' * 32 + mine
        + script_code + b'\x00' * 8 + b'\xff' * 4 + b'\x00' * 32
        + b'\x00' * 4 + (0x41).to_bytes(4, 'little')
    )
    return parent, all_prevouts, preimage


def test_transfer():
    c = FungibleToken(owner=ALICE.pub_key, balance=1000, merge_balance=0, token_id=b'\xab' * 16)
    c.transfer(ALICE.test_sig, BOB.pub_key, 300, 546)
    assert len(c._outputs) == 2


def test_transfer_exceeds_balance_fails():
    c = FungibleToken(owner=ALICE.pub_key, balance=100, merge_balance=0, token_id=b'\xab' * 16)
    with pytest.raises(AssertionError):
        c.transfer(ALICE.test_sig, BOB.pub_key, 200, 546)


def test_send():
    c = FungibleToken(owner=ALICE.pub_key, balance=1000, merge_balance=0, token_id=b'\xab' * 16)
    c.send(ALICE.test_sig, BOB.pub_key, 546)
    assert len(c._outputs) == 1


def test_merge():
    c = FungibleToken(owner=ALICE.pub_key, balance=50, merge_balance=0, token_id=b'\xab' * 16)
    all_prevouts = b'\x00' * 72
    parent = b'\x00' * 64
    with pytest.raises(AssertionError):
        c.merge(ALICE.test_sig, 150, all_prevouts, parent, 546)


def test_merge_accepts_companion_parent_with_fd_output_count():
    c = FungibleToken(owner=ALICE.pub_key, balance=50, merge_balance=0, token_id=b'\xab' * 16)
    parent, all_prevouts, c.tx_preimage = merge_fixture()
    c.merge(ALICE.test_sig, 12, all_prevouts, parent, 546)
    assert len(c._outputs) == 1
    assert c._outputs[0]["values"] == [ALICE.pub_key, 50, 12]


def test_merge_rejects_noncanonical_fd_output_count():
    c = FungibleToken(owner=ALICE.pub_key, balance=50, merge_balance=0, token_id=b'\xab' * 16)
    parent, all_prevouts, c.tx_preimage = merge_fixture(b'\xfd\xfc\x00')
    with pytest.raises(AssertionError):
        c.merge(ALICE.test_sig, 12, all_prevouts, parent, 546)


# ---------------------------------------------------------------------------
# F-0863: the merge parent-input walker. merge_fixture above uses ONE parent
# input with an EMPTY unlocking script, so the `1 < in_count` / `2 < in_count`
# cursor advances, the unlocking-script length guard and the companion
# identity asserts had no row that isolates them. Every rejection below is
# derived from an accepted baseline by changing exactly ONE thing.
# ---------------------------------------------------------------------------

_BODY_PRIMARY = 7
_BODY_MERGE = 5


def _companion_body(primary: int = _BODY_PRIMARY, merge: int = _BODY_MERGE, code_byte: int = 0x51) -> bytes:
    return (
        bytes([code_byte]) * 204
        + ALICE.pub_key
        + primary.to_bytes(8, 'little')
        + merge.to_bytes(8, 'little')
    )


def _parent_with_inputs(script_sig_lens, script: bytes) -> bytes:
    ins = b''.join(
        b'\x00' * 36 + compact_size(n) + b'\x00' * n + b'\xff' * 4 for n in script_sig_lens
    )
    return (
        (2).to_bytes(4, 'little') + compact_size(len(script_sig_lens)) + ins
        + b'\x01'
        + (1).to_bytes(8, 'little') + compact_size(len(script)) + script
        + b'\x00' * 4
    )


def _merge_args_from_parent(parent: bytes, vout: int = 0):
    body = _companion_body()
    mine = b'a' * 36
    all_prevouts = mine + hash256(parent) + vout.to_bytes(4, 'little')
    script_code = compact_size(len(body)) + body
    preimage = (
        (2).to_bytes(4, 'little') + hash256(all_prevouts) + b'\x00' * 32 + mine
        + script_code + b'\x00' * 8 + b'\xff' * 4 + b'\x00' * 32
        + b'\x00' * 4 + (0x41).to_bytes(4, 'little')
    )
    return all_prevouts, preimage


def _run_merge(parent: bytes, other_balance: int = _BODY_PRIMARY + _BODY_MERGE, vout: int = 0, contract=None):
    cls = contract or FungibleToken
    c = cls(owner=ALICE.pub_key, balance=50, merge_balance=0, token_id=b'\xab' * 16)
    all_prevouts, c.tx_preimage = _merge_args_from_parent(parent, vout)
    c.merge(ALICE.test_sig, other_balance, all_prevouts, parent, 546)
    return c


def _honest_parent(script_sig_lens):
    return _parent_with_inputs(script_sig_lens, b'\x61\xab' + _companion_body())


@pytest.mark.parametrize(
    "script_sig_lens",
    [
        [0],
        [0, 107],
        [107, 0],
        [71, 0, 107],
        [252],
        [252, 252, 252],
        [253],
        [253, 300, 4000],
        [0, 253, 0],
        [0, 0, 300],
        [65535],
    ],
)
def test_merge_accepts_parents_with_one_to_three_inputs_up_to_65535_byte_unlocking_scripts(script_sig_lens):
    c = _run_merge(_honest_parent(script_sig_lens))
    assert c._outputs[0]["values"] == [ALICE.pub_key, 50, _BODY_PRIMARY + _BODY_MERGE]


@pytest.mark.parametrize(
    "script_sig_lens",
    [[65536], [65536, 0], [0, 65536], [0, 0, 65536]],
)
def test_merge_rejects_unlocking_script_one_past_the_supported_length(script_sig_lens):
    # Baseline: the same shape with every script clamped to 65535 is accepted,
    # so the ONLY change is the length whose 0xfe varint trips `assert_(sl <= 253)`.
    _run_merge(_honest_parent([min(n, 65535) for n in script_sig_lens]))
    with pytest.raises(AssertionError):
        _run_merge(_honest_parent(script_sig_lens))


def test_merge_rejects_a_parent_with_four_inputs():
    _run_merge(_honest_parent([0, 0, 0]))
    with pytest.raises(AssertionError):
        _run_merge(_honest_parent([0, 0, 0, 0]))


def test_merge_rejects_a_companion_whose_code_differs_by_one_byte():
    _run_merge(_honest_parent([0]))
    other_code = _parent_with_inputs([0], b'\x61\xab' + _companion_body(code_byte=0x52))
    with pytest.raises(AssertionError):
        _run_merge(other_code)


def test_merge_rejects_a_non_token_companion_utxo():
    p2pkh = b'\x76\xa9\x14' + b'\x11' * 20 + b'\x88\xac'
    with pytest.raises(AssertionError):
        _run_merge(_parent_with_inputs([0], p2pkh))


def test_merge_rejects_a_companion_outpoint_beyond_the_outputs_of_its_parent():
    _run_merge(_honest_parent([0]), vout=0)
    with pytest.raises(AssertionError):
        _run_merge(_honest_parent([0]), vout=1)


def test_merge_reads_the_output_the_companion_spends():
    # Two token outputs as `transfer` makes them, with totals 12 and 9.
    scripts = [b'\x61\xab' + _companion_body(), b'\x61\xab' + _companion_body(9, 0)]
    outs = b''.join((1).to_bytes(8, 'little') + compact_size(len(s)) + s for s in scripts)
    parent = _parent_with_inputs([8000], b'')
    parent = parent[: 5 + 36 + 3 + 8000 + 4] + b'\x02' + outs + b'\x00' * 4
    assert _run_merge(parent, other_balance=12, vout=0)._outputs[0]["values"] == [ALICE.pub_key, 50, 12]
    assert _run_merge(parent, other_balance=9, vout=1)._outputs[0]["values"] == [ALICE.pub_key, 50, 9]
    for other_balance, vout in [(9, 0), (12, 1), (9, 2), (12, 2)]:
        with pytest.raises(AssertionError):
            _run_merge(parent, other_balance=other_balance, vout=vout)


def test_merge_rejects_a_companion_with_another_script_prologue():
    # The two bytes before the code are not in this input's scriptCode.
    _run_merge(_honest_parent([0]))
    with pytest.raises(AssertionError):
        _run_merge(_parent_with_inputs([0], b'\x51\x6a' + _companion_body()))


def test_merge_rejects_a_forged_other_parent_tx():
    parent = _honest_parent([0])
    all_prevouts, preimage = _merge_args_from_parent(parent)
    forged = bytearray(parent)
    forged[-1] ^= 0xff  # locktime byte: same shape, different hash
    c = FungibleToken(owner=ALICE.pub_key, balance=50, merge_balance=0, token_id=b'\xab' * 16)
    c.tx_preimage = preimage
    with pytest.raises(AssertionError):
        c.merge(ALICE.test_sig, _BODY_PRIMARY + _BODY_MERGE, all_prevouts, bytes(forged), 546)


def test_merge_rejects_an_other_balance_that_is_not_the_companion_state_tail_sum():
    _run_merge(_honest_parent([0]))
    with pytest.raises(AssertionError):
        _run_merge(_honest_parent([0]), other_balance=_BODY_PRIMARY + _BODY_MERGE + 1)


def test_merge_rejects_a_fake_output_list_hidden_in_a_long_unlocking_script(tmp_path):
    """A real >=253-byte script has a 0xfd + LE16 varint.

    A walker that takes the 0xfd byte for the length reads 253 and skips
    1 + 253 + 4 bytes, landing INSIDE the script data, which the parent's
    builder controls. Planting `outCount | amount | varint | forged token
    script` there lets the builder claim any companion balance. The contract
    reads the two length bytes instead. The mutation half takes that branch out
    of a copy of the source and shows the forged balance is then ACCEPTED.
    """
    forged_primary = 1_000_000
    forged_script = b'\x61\xab' + _companion_body(primary=forged_primary, merge=0)
    forged_outputs = b'\x01' + (1).to_bytes(8, 'little') + compact_size(len(forged_script)) + forged_script
    landing = (5 + 36 + 1 + 253 + 4) - (5 + 36 + 3)  # walker landing offset inside the script data
    data = b'\x00' * landing + forged_outputs + b'\x00' * 10
    p2pkh = b'\x76\xa9\x14' + b'\x11' * 20 + b'\x88\xac'
    parent = (
        (2).to_bytes(4, 'little') + b'\x01' + b'\x00' * 36 + compact_size(len(data)) + data + b'\xff' * 4
        + b'\x01' + (1).to_bytes(8, 'little') + compact_size(len(p2pkh)) + p2pkh + b'\x00' * 4
    )

    with pytest.raises(AssertionError):
        _run_merge(parent, other_balance=forged_primary)

    src = (Path(__file__).parent / "FungibleTokenExample.runar.py").read_text()
    assert src.count("if sl == 253:") == 3
    mutated_dir = tmp_path / "mutated"
    mutated_dir.mkdir()
    mutated_path = mutated_dir / "FungibleTokenExample.runar.py"
    mutated_path.write_text(src.replace("if sl == 253:", "if sl == 1253:"))
    mutated = load_contract(str(mutated_path)).FungibleToken
    c = _run_merge(parent, other_balance=forged_primary, contract=mutated)
    assert c._outputs[0]["values"] == [ALICE.pub_key, 50, forged_primary]


def test_merge_negative_other_balance_fails():
    c = FungibleToken(owner=ALICE.pub_key, balance=100, merge_balance=0, token_id=b'\xab' * 16)
    all_prevouts = b'\x00' * 72
    with pytest.raises(AssertionError):
        c.merge(ALICE.test_sig, -1, all_prevouts, b'\x00' * 64, 546)


def test_merge_tampered_prevouts_fails():
    c = FungibleToken(owner=ALICE.pub_key, balance=30, merge_balance=0, token_id=b'\xab' * 16)
    tampered_prevouts = b'\xff' * 72
    with pytest.raises(AssertionError):
        c.merge(ALICE.test_sig, 70, tampered_prevouts, b'\x00' * 64, 546)


def test_merge_with_pre_existing_merge_balance():
    c = FungibleToken(owner=ALICE.pub_key, balance=20, merge_balance=10, token_id=b'\xab' * 16)
    all_prevouts = b'\x00' * 72
    with pytest.raises(AssertionError):
        c.merge(ALICE.test_sig, 50, all_prevouts, b'\x00' * 64, 546)


def test_transfer_exact_balance():
    c = FungibleToken(owner=ALICE.pub_key, balance=100, merge_balance=0, token_id=b'\xab' * 16)
    c.transfer(ALICE.test_sig, BOB.pub_key, 100, 546)
    assert len(c._outputs) == 1


def test_transfer_uses_merge_balance():
    c = FungibleToken(owner=ALICE.pub_key, balance=60, merge_balance=40, token_id=b'\xab' * 16)
    c.transfer(ALICE.test_sig, BOB.pub_key, 80, 546)
    assert len(c._outputs) == 2


def test_send_uses_merge_balance():
    c = FungibleToken(owner=ALICE.pub_key, balance=60, merge_balance=40, token_id=b'\xab' * 16)
    c.send(ALICE.test_sig, BOB.pub_key, 546)
    assert len(c._outputs) == 1


def test_transfer_zero_amount_fails():
    c = FungibleToken(owner=ALICE.pub_key, balance=1000, merge_balance=0, token_id=b'\xab' * 16)
    with pytest.raises(AssertionError):
        c.transfer(ALICE.test_sig, BOB.pub_key, 0, 546)


# ---------------------------------------------------------------------------
# F-1152: merge from BOTH input perspectives. Every merge success above puts
# the spending input's outpoint FIRST in all_prevouts, so the `else` arm of the
# final `if my_outpoint == first_outpoint` never ran. Two independent token
# UTXOs with DISTINCT totals are built here, each with a continuation script
# derived from its own state and its own parent transaction:
#   A: balance 30, merge_balance 0  (total 30)
#   B: balance 50, merge_balance 20 (total 70)
# Python harness: the preimage is a hand-built byte string and the contract is
# run natively; this is not a real spend.
# ---------------------------------------------------------------------------


def _pair_side(primary: int, merge: int) -> dict:
    body = bytes([0x51]) * 204 + ALICE.pub_key + primary.to_bytes(8, 'little') + merge.to_bytes(8, 'little')
    parent = _parent_with_inputs([0], b'\x61\xab' + body)
    return dict(primary=primary, merge=merge, body=body, parent=parent, outpoint=hash256(parent) + b'\x00' * 4)


def _run_pair_merge(me: dict, other: dict, me_first: bool):
    mine = me['outpoint']
    all_prevouts = mine + other['outpoint'] if me_first else other['outpoint'] + mine
    script_code = compact_size(len(me['body'])) + me['body']
    preimage = (
        (2).to_bytes(4, 'little') + hash256(all_prevouts) + b'\x00' * 32 + mine
        + script_code + b'\x00' * 8 + b'\xff' * 4 + b'\x00' * 32
        + b'\x00' * 4 + (0x41).to_bytes(4, 'little')
    )
    c = FungibleToken(owner=ALICE.pub_key, balance=me['primary'], merge_balance=me['merge'], token_id=b'\xab' * 16)
    c.tx_preimage = preimage
    c.merge(ALICE.test_sig, other['primary'] + other['merge'], all_prevouts, other['parent'], 546)
    assert len(c._outputs) == 1
    return c._outputs[0]["values"]


def test_merge_first_and_second_input_perspectives_yield_identical_tuple():
    a = _pair_side(30, 0)
    b = _pair_side(50, 20)
    total_a = a['primary'] + a['merge']
    total_b = b['primary'] + b['merge']
    assert total_a != total_b
    assert a['body'] != b['body']

    from_first = _run_pair_merge(a, b, me_first=True)
    from_second = _run_pair_merge(b, a, me_first=False)
    # The first input's total is the primary slot, the second's the secondary
    # slot, whichever input is the one spending.
    assert from_first == [ALICE.pub_key, total_a, total_b]
    assert from_second == from_first


def test_merge_swapped_assignment_yields_swapped_identical_tuple():
    a = _pair_side(30, 0)
    b = _pair_side(50, 20)
    from_first = _run_pair_merge(b, a, me_first=True)
    from_second = _run_pair_merge(a, b, me_first=False)
    assert from_first == [ALICE.pub_key, 70, 30]
    assert from_second == from_first


def _pair_side_with_code(primary: int, merge: int, code_byte: int) -> dict:
    body = bytes([code_byte]) * 204 + ALICE.pub_key + primary.to_bytes(8, 'little') + merge.to_bytes(8, 'little')
    parent = _parent_with_inputs([0], b'\x61\xab' + body)
    return dict(primary=primary, merge=merge, body=body, parent=parent, outpoint=hash256(parent) + b'\x00' * 4)


def test_merge_pair_scripts_are_independent_and_share_only_the_code_part():
    # F-1154: each continuation script is derived from its own state, so the two
    # bodies differ in the 49-byte state tail and agree before it.
    a = _pair_side(30, 0)
    b = _pair_side(50, 20)
    assert a['body'] != b['body']
    assert a['body'][:-49] == b['body'][:-49]
    assert a['body'][-49:] != b['body'][-49:]
    assert _run_pair_merge(a, b, me_first=True) == [ALICE.pub_key, 30, 70]
    assert _run_pair_merge(b, a, me_first=False) == [ALICE.pub_key, 30, 70]


def test_merge_rejects_companion_whose_code_part_differs_by_one_byte():
    # F-1154: the same valid pair as the baseline above, except the companion's
    # code body is 0x52 instead of 0x51. Only the code-prefix identity check can
    # refuse it (lengths, outpoints, hashes and totals are all consistent).
    a = _pair_side(30, 0)
    b_other_code = _pair_side_with_code(50, 20, 0x52)
    with pytest.raises(AssertionError):
        _run_pair_merge(a, b_other_code, me_first=True)
    with pytest.raises(AssertionError):
        _run_pair_merge(b_other_code, a, me_first=False)


def test_compile():
    from pathlib import Path
    from runar import compile_check
    source_path = str(Path(__file__).parent / "FungibleTokenExample.runar.py")
    with open(source_path) as f:
        source = f.read()
    compile_check(source, "FungibleTokenExample.runar.py")
