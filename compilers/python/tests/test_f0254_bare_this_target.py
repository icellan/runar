"""F-0254 -- on ``.runar.rb`` a source-level ``this`` is an ordinary name.

This tier folded ``this.x`` into the contract property there, so it compiled
``this.count = v`` and ``this.arr[1]`` while the Go tier refused them.

What this proves: each such write and element use is refused in this tier on
.runar.rb and .runar.py (which already refused), and a scalar read keeps the
control's script. What it does NOT prove: the other tiers (see
conformance/negatives/f0254-bare-this-target-parity.test.ts).
"""
from __future__ import annotations

import pytest

from runar_compiler.compiler import CompilationError, compile_from_source

RB = """require 'runar'

class P < Runar::StatefulSmartContract
  prop :count, Bigint
  prop :arr, FixedArray[Bigint, 3], default: [0, 0, 0]

  def initialize(count)
    super(count)
    @count = count
  end

  runar_public
  def go
    STMT
  end
end
"""

PY = """from runar import StatefulSmartContract, Bigint, FixedArray, public


class P(StatefulSmartContract):
    count: Bigint
    arr: FixedArray[Bigint, 3] = [0, 0, 0]

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    @public
    def go(self):
        STMT
"""

SURFACES = [("P.runar.rb", RB, "@"), ("P.runar.py", PY, "self.")]
SENTENCE = "Invalid assignment target: only a local variable"


def compile_script(tmp_path, file: str, wrap: str, stmt: str) -> str:
    path = tmp_path / file
    path.write_text(wrap.replace("STMT", stmt))
    return compile_from_source(str(path)).script


@pytest.mark.parametrize("file,wrap,recv", SURFACES)
@pytest.mark.parametrize("stmt", ["this.count = RECVcount + 1", "this.count += 1"])
def test_refuses_a_write(tmp_path, file, wrap, recv, stmt):
    with pytest.raises(CompilationError, match=SENTENCE):
        compile_script(tmp_path, file, wrap, stmt.replace("RECV", recv))


@pytest.mark.parametrize("file,wrap,recv", SURFACES)
@pytest.mark.parametrize("stmt", ["this.arr[1] = 5", "RECVcount = this.arr[1]"])
def test_refuses_an_element_use(tmp_path, file, wrap, recv, stmt):
    stmt = stmt.replace("RECV", recv)
    assert compile_script(tmp_path, file, wrap, stmt.replace("this.", recv))
    with pytest.raises((CompilationError, RuntimeError)):
        compile_script(tmp_path, file, wrap, stmt)


@pytest.mark.parametrize("file,wrap,recv", SURFACES)
def test_scalar_read_keeps_the_control_script(tmp_path, file, wrap, recv):
    control = compile_script(tmp_path, file, wrap, f"{recv}count = {recv}count + 1")
    assert compile_script(tmp_path, file, wrap, f"{recv}count = this.count + 1") == control


AFFINE_RB = """require 'runar'

class A < Runar::SmartContract
  prop :sig, Sig, readonly: true
  prop :pk, PubKey, readonly: true

  def initialize(sig, pk)
    super(sig, pk)
    @sig = sig
    @pk = pk
  end

  runar_public a: PubKey
  def unlock(a)
    assert check_sig(FIRST, @pk)
    assert check_sig(SECOND, a)
  end
end
"""

AFFINE_PY = """from runar import SmartContract, Sig, PubKey, public, assert_, check_sig


class A(SmartContract):
    sig: Sig
    pk: PubKey

    def __init__(self, sig: Sig, pk: PubKey):
        super().__init__(sig, pk)
        self.sig = sig
        self.pk = pk

    @public
    def unlock(self, a: PubKey):
        assert_(check_sig(FIRST, self.pk))
        assert_(check_sig(SECOND, a))
"""


@pytest.mark.parametrize("file,src,own", [("A.runar.rb", AFFINE_RB, "@sig"), ("A.runar.py", AFFINE_PY, "self.sig")])
@pytest.mark.parametrize("first,second", [("this.sig", "this.sig"), ("OWN", "this.sig"), ("this.sig", "OWN")])
def test_a_sig_property_is_consumed_once_however_it_is_spelled(tmp_path, file, src, own, first, second):
    path = tmp_path / file
    path.write_text(src.replace("FIRST", first).replace("SECOND", second).replace("OWN", own))
    with pytest.raises(CompilationError, match=r"affine value 'this\.sig' has already been consumed"):
        compile_from_source(str(path))
