"""F-0198: the WhatsOnChain and RPC providers returned ordinal and token outputs
from get_utxos, and deploy and call spent them as fee inputs.

Proves: over the shared vector (conformance/sdk-woc/funding-script-vectors.json)
both providers return only the bare P2PKH outputs. The effect on deploy is shown
by packages/runar-sdk/src/__tests__/f0198-funding-listing-scripts.test.ts.
Does not prove: anything about an ordinal in a bare P2PKH output.
"""

import json
import pathlib
from unittest.mock import patch

from runar.sdk.rpc_provider import RPCProvider
from runar.sdk.woc_provider import WhatsOnChainProvider

from test_f040_woc_utxo_script import _serve

VECTORS = json.loads(
    (pathlib.Path(__file__).resolve().parents[3] / "conformance" / "sdk-woc" / "funding-script-vectors.json").read_text()
)


def _rows(utxos):
    return [
        {"txid": u.txid, "outputIndex": u.output_index, "satoshis": u.satoshis, "script": u.script}
        for u in utxos
    ]


def test_vector_has_outputs_of_both_kinds():
    assert 0 < len(VECTORS["expected"]) < len(VECTORS["outputs"])


def test_woc_get_utxos_keeps_bare_p2pkh_only():
    with _serve(VECTORS["address"], VECTORS["unspentBody"], VECTORS["rawTxHex"]):
        got = WhatsOnChainProvider("mainnet").get_utxos(VECTORS["address"])
    assert _rows(got) == VECTORS["expected"]


def test_rpc_get_utxos_keeps_bare_p2pkh_only():
    provider = RPCProvider("http://localhost:8332", "u", "p")
    with patch.object(provider, "_rpc_call", return_value=VECTORS["listunspent"]):
        got = provider.get_utxos(VECTORS["address"])
    assert _rows(got) == VECTORS["expected"]
