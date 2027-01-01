"""F-0977: the native intent intrinsics returned an empty value or did nothing, so a
contract that relies on them passed any native test. They make the assertion of
the compiled script now, on the witnesses a test sets.

Does not prove: the binding of the outputs to hashOutputs, which needs a
preimage; the compiled script makes it.
"""

import contextlib

import pytest

import runar

SCRIPT = b"\x76\xa9\x88\xac"
PKH = b"\x11" * 20
OUTPUT = runar.build_change_output(PKH, 5000)


@contextlib.contextmanager
def witnesses(script=b"", outputs=b"", locktime=0):
    previous = (runar.set_mock_prev_output_script(2, script),
                runar.set_mock_serialised_outputs(outputs), runar.set_mock_locktime(locktime))
    try:
        yield
    finally:
        runar.set_mock_prev_output_script(2, previous[0])
        runar.set_mock_serialised_outputs(previous[1])
        runar.set_mock_locktime(previous[2])


def bind(*args):
    assert runar.extract_prev_output_script(*args) == SCRIPT


def pay(index, pkh, amount):
    runar.require_output_p2pkh(index, pkh, amount)


@pytest.mark.parametrize("setup,call,args,passes", [
    (dict(script=SCRIPT), bind, (2, runar.hash256(SCRIPT)), True),
    (dict(script=SCRIPT + b"\0"), bind, (2, runar.hash256(SCRIPT)), False),
    (dict(), bind, (2, runar.hash256(SCRIPT)), False),
    (dict(script=SCRIPT), bind, (1, runar.hash256(SCRIPT)), False),
    (dict(script=SCRIPT), bind, (2, runar.hash256(SCRIPT[:3]), 3), True),
    (dict(script=SCRIPT), bind, (2, runar.hash256(SCRIPT[:3]), 4), False),
    (dict(script=SCRIPT), bind, (2, runar.hash256(SCRIPT), 5), False),
    (dict(outputs=OUTPUT), pay, (0, PKH, 5000), True),
    (dict(outputs=OUTPUT + b"\0"), pay, (0, PKH, 5000), True),
    (dict(), pay, (0, PKH, 5000), False),
    (dict(outputs=OUTPUT), pay, (0, PKH, 5001), False),
    (dict(outputs=OUTPUT), pay, (0, b"\x22" * 20, 5000), False),
    (dict(outputs=b"\0" + OUTPUT), pay, (0, PKH, 5000), False),
    (dict(outputs=OUTPUT), pay, (1, PKH, 5000), False),
    (dict(outputs=OUTPUT), pay, (0, PKH[:19], 5000), False),
    (dict(locktime=499999999), runar.current_block_height, (), True),
    (dict(locktime=500000000), runar.current_block_height, (), False),
])
def test_intent_mock(setup, call, args, passes):
    with witnesses(**setup):
        if passes:
            call(*args)
        else:
            with pytest.raises((AssertionError, ValueError)):
                call(*args)


def test_the_locktime_and_sequence_setters():
    assert runar.set_mock_locktime(800000) == 0
    assert runar.set_mock_sequence(0xFFFFFFFF) == 0xFFFFFFFE
    try:
        assert runar.extract_locktime(b"") == runar.current_block_height() == 800000
        assert runar.extract_sequence(b"") == 0xFFFFFFFF
    finally:
        runar.set_mock_locktime(0)
        runar.set_mock_sequence(0xFFFFFFFE)


def test_a_mock_left_set():
    """Leaves every mock set. The conftest fixture resets them for the next test."""
    runar.set_mock_locktime(7)
    runar.set_mock_sequence(8)
    runar.set_mock_prev_output_script(2, b'x')
    runar.set_mock_serialised_outputs(b'y')
    runar.set_mock_continuation_amount(9)


def test_a_mock_left_set_does_not_reach_the_next_test():
    # The setters return the previous value.
    assert (runar.set_mock_locktime(0), runar.set_mock_sequence(0), runar.set_mock_prev_output_script(2, b''),
            runar.set_mock_serialised_outputs(b''), runar.set_mock_continuation_amount(0)) == (
        0, 0xFFFFFFFE, b'', b'', 10000)
