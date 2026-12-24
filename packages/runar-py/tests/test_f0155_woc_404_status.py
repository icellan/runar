"""F-0155 (AG-BUG-071): WhatsOnChainProvider.get_contract_utxo decided
"no UTXO" with ``'404' in str(e)``. The error text carries the request path,
so a genuine HTTP 500 (or any non-404 failure) for a script hash containing
the digits ``404`` -- or a 500 whose body mentions ``404`` -- was reported as
"no contract UTXO" instead of an error.

Proves, with a stubbed urlopen: get_contract_utxo returns None only for a real
HTTP 404 status; a 500 for a script hash containing ``404`` raises; a 500
whose body says ``404 not found`` raises; a network error (no HTTP status)
for such a script hash propagates; an empty 200 listing is still None.
Does NOT prove: anything about the live WoC API's status codes, or about
the other providers (GorillaPool, RPC).
"""

from __future__ import annotations

import io
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

import pytest

from runar.sdk.woc_provider import WhatsOnChainProvider

# A script hash that contains the digits "404".
HASH_404 = "ab404cd0" + "0" * 56
HASH_PLAIN = "ab" + "0" * 62


def _respond(status: int, body: bytes):
    def fake_urlopen(req, timeout=None):
        if status == 200:
            resp = MagicMock()
            resp.read.return_value = body
            return resp
        raise HTTPError(req.full_url, status, "status", {}, io.BytesIO(body))

    return patch("runar.sdk.woc_provider.urlopen", side_effect=fake_urlopen)


def test_http_500_for_hash_containing_404_raises():
    with _respond(500, b"Internal Server Error"):
        with pytest.raises(RuntimeError, match=r"\(500\)"):
            WhatsOnChainProvider("mainnet").get_contract_utxo(HASH_404)


def test_http_500_with_404_in_body_raises():
    with _respond(500, b"upstream said 404 not found"):
        with pytest.raises(RuntimeError, match=r"\(500\)"):
            WhatsOnChainProvider("mainnet").get_contract_utxo(HASH_PLAIN)


def test_genuine_http_404_is_none():
    with _respond(404, b"Not Found"):
        assert WhatsOnChainProvider("mainnet").get_contract_utxo(HASH_404) is None


def test_empty_listing_is_none():
    with _respond(200, b"[]"):
        assert WhatsOnChainProvider("mainnet").get_contract_utxo(HASH_404) is None


def test_network_error_for_hash_containing_404_propagates():
    def boom(req, timeout=None):
        raise URLError("connection refused")

    with patch("runar.sdk.woc_provider.urlopen", side_effect=boom):
        with pytest.raises(URLError):
            WhatsOnChainProvider("mainnet").get_contract_utxo(HASH_404)
