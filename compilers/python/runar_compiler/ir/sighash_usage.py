"""F-0128: the ``@sighash`` field-usage rules (frontend/sighash_validate.py,
issue #123) on the ``--ir`` path.

IR input skips the validator, so a public method declaring a relaxed
``sigHashType`` compiled even when it read a preimage field that mode zeroes
or bound outputs that mode does not commit to. The rules are re-derived on the
ANF in the source rule order, with diagnostics shared verbatim by all seven
tiers (TS reference: packages/runar-compiler/src/passes/ir-sighash-usage.ts,
which documents the ANF reading of each source usage and what the ANF cannot
carry).

Per public method that declares a sigHashType, walking its body at every
depth and into each private method a ``method_call`` reaches:

  hashPrevouts read    call extractHashPrevouts
  hashSequence read    call extractHashSequence
  hashOutputs read     call extractOutputHash / extractOutputs
  prevout-script bind  load_param _prevOutScript_<digits>
  output assertion     load_param _serialisedOutputs
  state / data outputs add_output, add_raw_output / add_data_output, counted in
                       the public method's own body only (a delegated output
                       intrinsic keeps N-055's diagnostic)
  state continuation   StatefulSmartContract and the N-101 shape's needs_change
"""

from __future__ import annotations

import re

from runar_compiler.ir.stateful_scaffold import _shape
from runar_compiler.ir.types import ANFBinding, ANFMethod, ANFProgram

_PREVOUT_SCRIPT_WITNESS = re.compile(r"^_prevOutScript_[0-9]+\Z")


class _Scan:
    def __init__(self) -> None:
        self.hash_prevouts: list[str] = []
        self.hash_sequence: list[str] = []
        self.hash_outputs: list[str] = []
        self.prevout_script = 0
        self.output_asserts = 0
        self.state_outputs = 0
        self.data_outputs = 0


def _scan_method(program: ANFProgram, method: ANFMethod) -> _Scan:
    scan = _Scan()
    privates: dict[str, ANFMethod] = {}
    for m in program.methods:
        if not m.is_public and m.name != "constructor":
            privates.setdefault(m.name, m)
    visiting: set[str] = set()

    def walk(bindings: list[ANFBinding], in_helper: bool) -> None:
        for b in bindings:
            v = b.value
            k = v.kind
            if k == "call":
                if v.func == "extractHashPrevouts":
                    scan.hash_prevouts.append(v.func)
                elif v.func == "extractHashSequence":
                    scan.hash_sequence.append(v.func)
                elif v.func in ("extractOutputHash", "extractOutputs"):
                    scan.hash_outputs.append(v.func)
            elif k == "load_param":
                name = v.name or ""
                if _PREVOUT_SCRIPT_WITNESS.match(name):
                    scan.prevout_script += 1
                if name == "_serialisedOutputs":
                    scan.output_asserts += 1
            elif k in ("add_output", "add_raw_output"):
                if not in_helper:
                    scan.state_outputs += 1
            elif k == "add_data_output":
                if not in_helper:
                    scan.data_outputs += 1
            elif k == "method_call":
                target = privates.get(v.method or "")
                if target is not None and target.name not in visiting:
                    visiting.add(target.name)
                    walk(target.body or [], True)
                    visiting.discard(target.name)
            elif k == "if":
                walk(v.then or [], in_helper)
                walk(v.else_ or [], in_helper)
            elif k == "loop":
                walk(v.body or [], in_helper)

    walk(method.body or [], False)
    return scan


def _method_violation(program: ANFProgram, method: ANFMethod, stateful: bool) -> str | None:
    mode = method.sighash_type
    if mode is None:
        return None
    base = mode & 0x1F
    acp = (mode & 0x80) != 0
    p = f"IR validation: method '{method.name}' declares sigHashType {mode}"
    scan = _scan_method(program, method)
    needs_continuation = stateful and _shape(program, method)[0]

    if acp:
        if scan.hash_prevouts:
            return f"{p}: '{scan.hash_prevouts[0]}' reads hashPrevouts, which ANYONECANPAY zeroes; the covenant cannot constrain the input set"
        if scan.prevout_script > 0:
            return f"{p}: 'extractPrevOutputScript' binds a companion input's prevout script, but ANYONECANPAY zeroes hashPrevouts, so the input set is unconstrained"
    if not (base == 0x01 and not acp) and scan.hash_sequence:
        return f"{p}: '{scan.hash_sequence[0]}' reads hashSequence, which every mode other than SIGHASH_ALL zeroes"
    if base == 0x02:
        if needs_continuation:
            return f"{p}: the method binds a state continuation through hashOutputs, but NONE commits to no outputs"
        if scan.hash_outputs:
            return f"{p}: '{scan.hash_outputs[0]}' reads hashOutputs, which NONE zeroes"
        if scan.output_asserts > 0:
            return f"{p}: 'requireOutputP2PKH' asserts an output, but NONE commits to no outputs"
        n = scan.state_outputs + scan.data_outputs
        if n > 0:
            return f"{p}: the method emits {n} output(s), but NONE commits to no outputs"
    if base == 0x03:
        if scan.output_asserts > 0:
            return f"{p}: 'requireOutputP2PKH' asserts an output at a fixed index, but SINGLE commits only to the output at this input's index"
        mutate_only = needs_continuation and scan.state_outputs == 0 and scan.data_outputs == 0
        state_outputs = scan.state_outputs if scan.state_outputs > 0 else (1 if needs_continuation else 0)
        committed = state_outputs + scan.data_outputs
        if not mutate_only and committed > 1:
            return f"{p}: SINGLE commits only to the output at this input's index, but the method binds {committed} outputs"
    return None


def assert_ir_sighash_usage(program: ANFProgram, parent_class: str) -> None:
    """Raise the first ``@sighash`` field-usage violation, public methods in
    declaration order. ``parent_class`` is the declared or inferred one."""
    stateful = parent_class == "StatefulSmartContract"
    for m in program.methods:
        if not m.is_public or m.name == "constructor":
            continue
        violation = _method_violation(program, m, stateful)
        if violation is not None:
            raise ValueError(violation)
