from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent.parent))
from conftest import load_contract

contract_mod = load_contract(str(Path(__file__).parent / "RawOutputTest.runar.py"))
RawOutputTest = contract_mod.RawOutputTest


def test_send_to_script_runs():
    c = RawOutputTest(count=0)
    c.send_to_script(b"\x76\xa9\x14" + b"\x00" * 20 + b"\x88\xac")
    assert c.count == 1


def test_send_to_script_emits_raw_then_continuation():
    # F-1025: read the emitted records, separately from the live counter. From
    # count 4 one call must record exactly two ordered outputs: the 1000-sat raw
    # output carrying the caller's bytes (index 0), then a zero-satoshi state
    # continuation carrying the incremented count 5 (index 1).
    # Proves the Python mock's output bookkeeping only (it reads the base class's
    # `_outputs` list, the only record the mock keeps); it does not prove the
    # compiled Script enforces this output set.
    script = b"\x76\xa9\x14" + b"\x00" * 20 + b"\x88\xac"
    c = RawOutputTest(count=4)
    c.send_to_script(script)
    assert c.count == 5
    assert c._outputs == [
        {"kind": "raw", "satoshis": 1000, "script_bytes": script},
        {"kind": "state", "satoshis": 0, "values": [5]},
    ]


def test_compile():
    from runar import compile_check
    source_path = str(Path(__file__).parent / "RawOutputTest.runar.py")
    with open(source_path) as f:
        source = f.read()
    compile_check(source, "RawOutputTest.runar.py")
