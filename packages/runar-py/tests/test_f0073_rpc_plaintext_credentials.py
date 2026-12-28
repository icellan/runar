"""F-0073: RPCProvider sent the node's user and password as HTTP Basic, which is
not encrypted, to any ``http://`` host.

Proves: with the shared URL vectors (``conformance/sdk-rpc/url-vectors.json``) a
refused URL never reaches the HTTP layer and an allowed one does; a redirect is
not followed; and ``http_proxy`` does not take a loopback request to a proxy.
Does not prove anything about TLS itself, or about a DNS or hosts-file override
of ``localhost``.
"""

import json
import pathlib
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

import pytest

from runar.sdk.rpc_provider import RPCProvider

VECTORS = json.loads(
    (pathlib.Path(__file__).resolve().parents[3] / "conformance" / "sdk-rpc" / "url-vectors.json").read_text()
)["vectors"]

REFUSAL = {
    "plaintext": "refusing to send RPC credentials over plaintext http to non-loopback host",
    "userinfo": "credentials in the URL",
    "scheme": "unsupported URL scheme",
}


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: f"{v['url']}-{v['credentials']}")
def test_url_vector(v: dict) -> None:
    user, password = ("user", "s3cret") if v["credentials"] else ("", "")
    p = RPCProvider(v["url"], user, password)
    # Every request of this provider goes through OpenerDirector.open.
    with patch("urllib.request.OpenerDirector.open", side_effect=ConnectionError("sent")) as sent:
        if v["verdict"] == "allowed":
            with pytest.raises(ConnectionError, match="sent"):
                p.get_raw_transaction("00")
            assert sent.call_count == 1
        else:
            with pytest.raises(ValueError, match=REFUSAL[v["verdict"]]):
                p.get_raw_transaction("00")
            assert sent.call_count == 0


@pytest.fixture
def node():
    hits: list = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            hits.append((self.path, self.headers.get("Authorization")))
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/moved")
                self.end_headers()
                return
            body = b'{"result":"00","error":null}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST

        def log_message(self, *_):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_port, hits
    srv.shutdown()
    srv.server_close()


def test_redirect_is_not_followed(node) -> None:
    port, hits = node
    with pytest.raises(RuntimeError, match="302"):
        RPCProvider(f"http://127.0.0.1:{port}/redirect", "u", "p").get_raw_transaction("00")
    assert [path for path, _ in hits] == ["/redirect"]


def test_loopback_request_does_not_go_to_a_proxy(node, monkeypatch) -> None:
    port, hits = node
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")  # nothing listens here
    monkeypatch.delenv("no_proxy", raising=False)
    monkeypatch.delenv("NO_PROXY", raising=False)
    assert RPCProvider(f"http://127.0.0.1:{port}", "u", "p").get_raw_transaction("00") == "00"
    assert hits == [("/", "Basic dTpw")]
