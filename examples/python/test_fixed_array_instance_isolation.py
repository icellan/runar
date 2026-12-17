"""FixedArray initializers must not be shared between native instances (F-0571).

The Python fixtures declare FixedArray initializers as class attributes holding
one list object (`board: FixedArray[Bigint, 9] = [0, 0, ...]`). Methods mutate
that list in place (`self.board[k] = ...`), so without a per-instance copy a
native move on one instance changed every other instance and every later test.

Proves: a native mutation of a FixedArray property (flat and nested) on one
instance leaves a second instance, and the class default, untouched. Does not
prove anything about the compiled script; the compiler reads the initializer
from the source, not from the host object.
"""
from pathlib import Path

from conftest import load_contract
from runar import ALICE

HERE = Path(__file__).parent


def _cls(subdir, filename, name):
    return getattr(load_contract(str(HERE / subdir / filename)), name)


def test_tic_tac_toe_move_does_not_leak_into_other_instances():
    TicTacToe = _cls("tic-tac-toe", "TicTacToe.v2.runar.py", "TicTacToe")
    a = TicTacToe(ALICE.pub_key, 100)
    b = TicTacToe(ALICE.pub_key, 100)
    a.status = b.status = 1
    a.turn = 1
    a.move(0, ALICE.pub_key, ALICE.test_sig)

    assert a.board[0] == 1
    assert b.board[0] == 0
    assert TicTacToe.board[0] == 0, "the class default itself was mutated"
    assert a.board is not b.board


def test_array_write_bump_does_not_leak_into_other_instances():
    ArrayWrite = _cls("fixed-array-write", "ArrayWrite.runar.py", "ArrayWrite")
    a, b = ArrayWrite(), ArrayWrite()
    a.bump(2)

    assert a.table == [0, 0, 1, 0]
    assert b.table == [0, 0, 0, 0]
    assert ArrayWrite.table == [0, 0, 0, 0]


def test_nested_grid_write_does_not_leak_into_other_instances():
    Grid2x2 = _cls("fixed-array-nested", "Grid2x2.v2.runar.py", "Grid2x2")
    a, b = Grid2x2(), Grid2x2()
    a.set00(7)

    assert a.grid == [[7, 0], [0, 0]]
    assert b.grid == [[0, 0], [0, 0]]
    assert Grid2x2.grid == [[0, 0], [0, 0]]
