"""F-0450 (CL-BUG-302): serialize_state flattened a grouped FixedArray value
without looking at its shape. ``[[1, 2, 3], [4]]`` in a 2x2 field has four
leaves, so it was written as ``[[1, 2], [3, 4]]``; extra leaves were dropped and
missing ones surfaced as an IndexError.

Proves: a value whose length differs from the declared one at any depth is
refused with a ValueError naming the element, from ``serialize_state``,
``deploy`` and ``call``, with nothing broadcast.
Does NOT prove: that a well-shaped state is the one the method expects.
"""

from __future__ import annotations

import json
import re

import pytest

import runar_compiler.compiler as compiler  # conftest puts compilers/python on sys.path
from runar.sdk.contract import RunarContract
from runar.sdk.deployment import build_p2pkh_script
from runar.sdk.local_signer import LocalSigner
from runar.sdk.provider import MockProvider
from runar.sdk.state import serialize_state
from runar.sdk.types import CallOptions, DeployOptions, RunarArtifact, Utxo

SRC = '''class Grid extends StatefulSmartContract {
  grid: FixedArray<FixedArray<bigint, 2>, 2> = [[1n, 2n], [3n, 4n]];
  constructor() { super(); }
  public bump() {
    this.grid[0][0] = this.grid[0][0] + 1n;
    assert(true);
  }
}
'''

BAD = [
    ([[1, 2, 3], [4, 5]], "'grid[0]' must have 2 elements, got 3"),
    ([[1, 2, 3], [4]], "'grid[0]' must have 2 elements, got 3"),
    ([[1, 2], [3]], "'grid[1]' must have 2 elements, got 1"),
    ([[1, 2], [3, 4], [5, 6]], "'grid' must have 2 elements, got 3"),
    ([1, 2, 3, 4], "'grid' must have 2 elements, got 4"),
    ([1, 2], "'grid[0]' must be a list of 2 elements, got int"),
    (7, "'grid' must be a list of 2 elements, got int"),
]


@pytest.fixture(scope="module")
def artifact():
    result = compiler.compile_from_source_str_with_result(SRC, "Grid.runar.ts")
    assert result.artifact is not None, result.diagnostics
    return RunarArtifact.from_dict(json.loads(compiler.artifact_to_json(result.artifact)))


@pytest.fixture
def setup(artifact):
    signer = LocalSigner("00" * 31 + "03")
    provider = MockProvider("testnet")
    for txid in ("aa", "bb"):
        provider.add_utxo(signer.get_address(), Utxo(
            txid=txid * 32, output_index=0, satoshis=500_000,
            script=build_p2pkh_script(signer.get_public_key()),
        ))
    return RunarContract(artifact, []), provider, signer


@pytest.mark.parametrize("grid,message", BAD)
def test_deploy_refuses_a_misshaped_grid(setup, grid, message):
    contract, provider, signer = setup
    contract.set_state({"grid": grid})
    with pytest.raises(ValueError, match=re.escape(message)):
        contract.deploy(provider, signer, DeployOptions(satoshis=5000))
    assert provider.get_broadcasted_txs() == []


def test_call_refuses_a_misshaped_grid(setup):
    contract, provider, signer = setup
    contract.deploy(provider, signer, DeployOptions(satoshis=5000))
    grid, message = BAD[1]
    for options in (
        CallOptions(new_state={"grid": grid}),
        CallOptions(outputs=[{"satoshis": 5000, "state": {"grid": grid}}]),
    ):
        with pytest.raises(ValueError, match=re.escape(message)):
            contract.call("bump", [], provider, signer, options)
    good = contract.get_state()
    contract.set_state({"grid": grid})
    with pytest.raises(ValueError, match=re.escape(message)):
        contract.call("bump", [], provider, signer)
    assert len(provider.get_broadcasted_txs()) == 1

    contract.set_state(good)
    contract.call("bump", [], provider, signer)
    assert contract.get_state()["grid"] == [[2, 2], [3, 4]]


def test_tuples_and_leaf_names_are_still_accepted(artifact):
    want = "".join(f"0{n}00000000000000" for n in (1, 2, 3, 4)) + "00" * 32
    spent = {"_spentOutpointHash": "00" * 32}
    assert serialize_state(artifact.state_fields, {"grid": ((1, 2), (3, 4)), **spent}) == want
    leaves = {"grid__0__0": 1, "grid__0__1": 2, "grid__1__0": 3, "grid__1__1": 4}
    assert serialize_state(artifact.state_fields, {**leaves, **spent}) == want
