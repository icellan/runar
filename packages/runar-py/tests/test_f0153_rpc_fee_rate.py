"""F-0153 (AG-BUG-052 part 4): RPCProvider.get_fee_rate returned the constant
1 sat/KB. RunarContract.deploy and .call read the provider's rate and hand it
to the fee estimator, so every transaction built through RPCProvider paid
1 sat/KB: a hundredth of the 100 sat/KB BSV relay default that the TS, Go,
Rust, Zig and Java RPC providers and the Python WoC/GorillaPool providers all
return. A node enforcing that minimum rejects such a transaction or leaves it
unconfirmed.

Proves: RPCProvider.get_fee_rate returns 100 (sat/KB, the TS reference
value); a deploy transaction built by build_deploy_transaction at that rate,
sized as it will be once its P2PKH inputs are signed, pays at least
ceil(size * 100 / 1000) sats.
Does not prove: that 100 sat/KB clears any particular live node's
minrelaytxfee (it is a fixed default, not read from the node), nor anything
about the call-path fee estimator beyond sharing the rate.
"""

from __future__ import annotations

import struct

from runar.sdk.deployment import build_deploy_transaction
from runar.sdk.rpc_provider import RPCProvider
from runar.sdk.types import Utxo

RELAY_MIN_SAT_PER_KB = 100
# Signed P2PKH scriptSig: push(sig<=72+sighash) + push(33-byte pubkey).
SIGNED_SCRIPTSIG_BYTES = 107


def _provider() -> RPCProvider:
    return RPCProvider.regtest('http://localhost:18332', 'u', 'p')


def test_rpc_provider_fee_rate_is_relay_default():
    assert _provider().get_fee_rate() == 100


def test_deploy_tx_at_provider_rate_meets_relay_minimum():
    p2pkh = '76a914' + '11' * 20 + '88ac'
    utxos = [
        Utxo(txid='aa' * 32, output_index=0, satoshis=50_000, script=p2pkh),
        Utxo(txid='bb' * 32, output_index=1, satoshis=50_000, script=p2pkh),
    ]
    locking_script = '51' * 1500  # 1500-byte contract script
    satoshis = 1_000

    tx_hex, _ = build_deploy_transaction(
        locking_script, utxos, satoshis, '22' * 20, '',
        fee_rate=_provider().get_fee_rate(),
    )

    # Each unsigned input carries a 1-byte empty scriptSig; signing replaces
    # it with a 1-byte varint + 107-byte scriptSig.
    signed_size = len(tx_hex) // 2 + len(utxos) * SIGNED_SCRIPTSIG_BYTES
    # Change is the last output: 8-byte LE value, 1-byte len, 25-byte P2PKH
    # script, then the 4-byte locktime.
    tail = tx_hex[-((8 + 1 + 25 + 4) * 2):]
    change = struct.unpack('<Q', bytes.fromhex(tail[:16]))[0]
    fee = sum(u.satoshis for u in utxos) - satoshis - change
    required = (signed_size * RELAY_MIN_SAT_PER_KB + 999) // 1000

    assert fee >= required
