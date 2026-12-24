"""X-0044 round 2, review finding B1: where the compiled script ABORTS, the
SDK ANF interpreter must abort too.

``verifyRabinSig`` used to answer False for padding >= 65536 and sig >= n
(n = 0 included). The compiled script aborts there, at two OP_VERIFY gates
(measured on the real Spend engine by
conformance/anf-interpreter/rabin-verdict-abort.test.ts), so a consumer such
as ``assert(!verifyRabinSig(..))`` or the any-of-N ``||`` pattern reported a
spend valid that the chain rejects.

Proves: on the conformance probe the abort inputs raise ValueError with the
shared diagnostic in lenient and strict mode, the in-range controls still
answer, and an operand type the arm does not recognise is refused.
Does not prove: anything about the compiled script (the conformance suite
checks that).
"""

import json
import os

import pytest

from runar.sdk.anf_interpreter import compute_new_state_and_data_outputs, execute_strict

_PROBE = os.path.join(
    os.path.dirname(__file__), '..', '..', '..',
    'conformance', 'anf-interpreter', 'programs', 'rabin-verdict-probe.anf.json',
)
N = 1852673427797059126777135760139020137744618460251467317973768694675137031965589
SIG = 1011159305375618200267677620818782366501514136804506503535747769708739280075305
MSG = '582d3030343420726162696e20766572646963742070726f6265'
OTHER = '582d3030343420726162696e2070726f6265'
PAD_ABORT = 'verifyRabinSig: padding >= 65536, the script aborts here (OP_VERIFY)'
SIG_ABORT = 'verifyRabinSig: sig >= n, the script aborts here (OP_VERIFY)'


def _anf():
    with open(_PROBE) as f:
        return json.load(f)


def _args(**kw):
    a = {'msg': MSG, 'sig': SIG, 'padding': '0400', 'otherMsg': OTHER}
    a.update(kw)
    return a


@pytest.mark.parametrize('run', [compute_new_state_and_data_outputs, execute_strict])
@pytest.mark.parametrize('pk,args,diag', [
    (N, _args(sig=N), SIG_ABORT),
    (N, _args(sig=SIG + N), SIG_ABORT),
    (N, _args(padding='000001'), PAD_ABORT),
    (0, _args(sig=0, padding=''), SIG_ABORT),
])
def test_script_abort_inputs_abort(run, pk, args, diag):
    with pytest.raises(ValueError, match=diag.replace('(', r'\(').replace(')', r'\)')):
        run(_anf(), 'probe', {'okValid': False, 'okInvalid': True}, args, [pk, False, True])


def test_in_range_controls_still_answer():
    state, _, _ = compute_new_state_and_data_outputs(
        _anf(), 'probe', {'okValid': False, 'okInvalid': True}, _args(), [N, False, True])
    assert state['okValid'] is True and state['okInvalid'] is False
    state, _, _ = compute_new_state_and_data_outputs(
        _anf(), 'probe', {'okValid': True, 'okInvalid': True}, _args(padding='ffff'), [N, False, True])
    assert state['okValid'] is False


def test_unsupported_operand_is_refused():
    with pytest.raises(ValueError, match='unsupported operand'):
        compute_new_state_and_data_outputs(
            _anf(), 'probe', {'okValid': False, 'okInvalid': True}, _args(padding=[4, 0]), [N, False, True])
