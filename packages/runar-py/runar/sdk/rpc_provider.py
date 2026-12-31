"""RPCProvider — JSON-RPC provider for Bitcoin nodes.

Uses only stdlib (urllib.request) for HTTP — no external dependencies required.
"""

from __future__ import annotations

import json
import math
import re
from base64 import b64encode
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from runar.sdk.provider import Provider
from runar.sdk.types import TransactionData, TxOutput, Utxo
from runar.sdk.errors import assert_script_hex_under_limit
from runar.sdk.input_limits import MAX_SCRIPT_BYTES
from runar.sdk.script_utils import is_bare_p2pkh_script


class RPCNodeError(RuntimeError):
    """The node's own JSON-RPC error reply (as opposed to a transport failure).

    Carries the RPC ``method``, the node's ``code`` and ``message``. The text
    is unchanged from the plain RuntimeError it replaces, and it is still a
    RuntimeError, so existing ``except RuntimeError`` callers are unaffected.
    """

    def __init__(self, text: str, method: str, code: object, message: str) -> None:
        super().__init__(text)
        self.method = method
        self.code = code
        self.message = message


# localhost, 127.0.0.0/8 or [::1], and an optional port.
_LOOPBACK_AUTHORITY = re.compile(
    r'(?:localhost|127(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}'
    r'|\[(?:::1|(?:0{1,4}:){7}0{0,3}1)\])(?::[0-9]*)?',
    # ASCII: without it IGNORECASE also folds U+017F (long s) to "s".
    re.IGNORECASE | re.ASCII,
)


def _check_rpc_url(url: str, has_credentials: bool) -> None:
    """Refuse to send the user and password over plain http, which is not
    encrypted, to any host but a loopback one (F-0073). Everything before the
    first ``/`` counts as the host, so a ``?``, ``#``, backslash or ``@`` in it
    cannot hide another host.
    """
    scheme, sep, rest = url.partition('://')
    if not sep:
        scheme, rest = 'http', url
    scheme = scheme.lower()
    authority = rest.split('/', 1)[0]
    if '@' in authority:
        raise ValueError(
            'RPCProvider: refusing a node URL with credentials in the URL; '
            'pass user and password to RPCProvider instead'
        )
    if scheme not in ('http', 'https'):
        raise ValueError(
            f"RPCProvider: unsupported URL scheme '{scheme}://' (only http:// and https:// are supported)"
        )
    if scheme == 'http' and has_credentials and not _LOOPBACK_AUTHORITY.fullmatch(authority):
        raise ValueError(
            'RPCProvider: refusing to send RPC credentials over plaintext http to '
            f"non-loopback host '{authority}'; use an https:// URL or tunnel the node to localhost"
        )


class _NoRedirect(HTTPRedirectHandler):
    """urllib re-sends the Authorization header to a redirect target, on any host."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


class RPCProvider(Provider):
    """Implements Provider by making JSON-RPC calls to a Bitcoin node."""

    def __init__(
        self,
        url: str,
        user: str,
        password: str,
        *,
        auto_mine: bool = False,
        network: str = 'testnet',
    ):
        self._url = url
        self._has_credentials = bool(user or password)
        self._auth = b64encode(f'{user}:{password}'.encode()).decode()
        self._auto_mine = auto_mine
        self._network = network

    @classmethod
    def regtest(cls, url: str, user: str, password: str) -> RPCProvider:
        """Create an RPCProvider configured for regtest (auto-mines after broadcast)."""
        return cls(url, user, password, auto_mine=True, network='regtest')

    def _rpc_call(self, method: str, *params: object) -> object:
        _check_rpc_url(self._url, self._has_credentials)
        body = json.dumps({
            'jsonrpc': '1.0',
            'id': 'runar',
            'method': method,
            'params': list(params),
        }).encode()

        req = Request(
            self._url,
            data=body,
            headers={
                'Content-Type': 'application/json',
                'Authorization': f'Basic {self._auth}',
            },
        )

        # An http proxy would see the credentials; https goes through a tunnel.
        opener = build_opener(_NoRedirect)
        if self._has_credentials and not self._url.lower().startswith('https:'):
            opener = build_opener(_NoRedirect, ProxyHandler({}))
        try:
            resp = opener.open(req, timeout=600)
        except HTTPError as e:
            # Bitcoin RPC returns HTTP 500 for rejected transactions
            # but the response body contains the JSON-RPC error details
            body = e.read()
            try:
                data = json.loads(body)
                if data.get('error'):
                    msg = data['error'].get('message', str(data['error']))
                    code = data['error'].get('code', '')
                    raise RPCNodeError(f'RPC error {code}: {msg}', method, code, msg)
            except (json.JSONDecodeError, KeyError):
                pass
            raise RuntimeError(f'RPC {method}: HTTP {e.code} {e.reason}') from e

        data = json.loads(resp.read())

        if data.get('error'):
            msg = data['error'].get('message', str(data['error']))
            raise RPCNodeError(f'RPC {method}: {msg}', method, data['error'].get('code'), msg)

        return data['result']

    def _mine(self, blocks: int) -> None:
        self._rpc_call('generate', blocks)

    def get_transaction(self, txid: str) -> TransactionData:
        raw = self._rpc_call('getrawtransaction', txid, True)
        if not isinstance(raw, dict):
            raise RuntimeError(
                f'RPC getrawtransaction: expected an object response, got {type(raw).__name__}'
            )
        raw_hex = raw.get('hex', '')

        outputs: list[TxOutput] = []
        for o in raw.get('vout', []):
            val_btc = o.get('value', 0.0)
            sats = round(val_btc * 1e8)
            sp = o.get('scriptPubKey', {})
            script_hex = sp.get('hex', '')
            outputs.append(TxOutput(satoshis=sats, script=script_hex))

        return TransactionData(
            txid=txid,
            version=1,
            outputs=outputs,
            raw=raw_hex,
        )

    def broadcast(self, tx) -> str:
        # Accept either a bsv-sdk Transaction object or a raw hex string
        if isinstance(tx, str):
            raw_tx = tx
        else:
            raw_tx = tx.hex()
        txid = self._rpc_call('sendrawtransaction', raw_tx)
        if not isinstance(txid, str):
            raise RuntimeError(
                f'RPC sendrawtransaction: expected a string response, got {type(txid).__name__}'
            )
        if self._auto_mine:
            self._mine(1)
        return txid

    def get_utxos(self, address: str) -> list[Utxo]:
        """Return the bare P2PKH outputs of ``address``.

        Any other output is left out (F-0198): it can be an ordinal or token,
        which a fee input would destroy.
        """
        result = self._rpc_call('listunspent', 0, 9999999, [address])
        if not isinstance(result, list):
            raise RuntimeError(
                f'RPC listunspent: expected an array response, got {type(result).__name__}'
            )
        utxos: list[Utxo] = []
        for u in result:
            utxos.append(Utxo(
                txid=u['txid'],
                output_index=int(u['vout']),
                satoshis=round(u['amount'] * 1e8),
                script=u.get('scriptPubKey', ''),
            ))
        # DoS-bound: reject pathological scripts at the provider boundary.
        for u in utxos:
            if not u.script:
                continue
            assert_script_hex_under_limit(
                u.script, MAX_SCRIPT_BYTES,
                f"RPCProvider.get_utxos({address})",
            )
        return [u for u in utxos if is_bare_p2pkh_script(u.script)]

    def get_contract_utxo(self, script_hash: str) -> Utxo | None:
        return None

    def get_network(self) -> str:
        return self._network

    def get_raw_transaction(self, txid: str) -> str:
        raw_hex = self._rpc_call('getrawtransaction', txid, False)
        if not isinstance(raw_hex, str):
            raise RuntimeError(
                f'RPC getrawtransaction: expected a string response, got {type(raw_hex).__name__}'
            )
        return raw_hex

    def get_fee_rate(self) -> int:
        # BSV standard relay fee: 100 sat/KB, as every other tier's RPC
        # provider returns (F-0153: was 1, under the relay minimum).
        return 100
