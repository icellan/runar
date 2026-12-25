//! F-0584: `WalletProvider::get_raw_transaction` returned whatever the overlay
//! service sent for `/api/tx/<txid>/hex`, and `get_transaction` labelled cached
//! bytes with the requested txid, returning an EMPTY transaction when it had
//! nothing or could not parse what it had.
//!
//! Proves: another well-formed transaction is refused on the overlay path, on a
//! cache hit and in `from_txid`; the matching one is still returned; malformed
//! bodies (including multi-byte UTF-8), a dead overlay, an HTTP error and an
//! unknown txid each give an error that says what happened, never an empty
//! transaction. Does not prove: anything about a live overlay (a one-shot local
//! HTTP server stands in for it). Vectors are the Go / Python F-0584 ones.

use runar_lang::sdk::{
    Provider, RunarArtifact, RunarContract, WalletActionOutput, WalletActionResult, WalletClient,
    WalletOutput, WalletProvider,
};
use std::io::{Read, Write};
use std::net::TcpListener;

/// 2-in/2-out, output 0 = 10000 sat "51".
const VICTIM_HEX: &str = concat!(
    "0200000002000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "000000000151ffffffff404142434445464748494a4b4c4d4e4f505152535455565758595a5b",
    "5c5d5e5f0300000000feffffff021027000000000000015122020000000000001976a914abab",
    "abababababababababababababababababab88ace8030000",
);
const VICTIM_TXID: &str = "e2800c48c8673f5053d85747c22f4666612ab306fb91a9738b38103913f8c0f7";
/// A different, well-formed tx: output 0 = 10000 sat "52".
const ATTACKER_HEX: &str = concat!(
    "01000000011111111111111111111111111111111111111111111111111111111111111111",
    "010000000100ffffffff011027000000000000015200000000",
);
const ATTACKER_TXID: &str = "3245bc4ac6de07fcecb8ad314026e75439e4dbdbd4f8bfa4bf7c8c1ee3883d54";

struct NoWallet;

impl WalletClient for NoWallet {
    fn get_public_key(&self, _: &(u32, &str), _: &str) -> Result<String, String> {
        Err("unused".into())
    }
    fn create_signature(&self, _: &[u8], _: &(u32, &str), _: &str) -> Result<Vec<u8>, String> {
        Err("unused".into())
    }
    fn create_action(&self, _: &str, _: &[WalletActionOutput]) -> Result<WalletActionResult, String> {
        Err("unused".into())
    }
    fn list_outputs(&self, _: &str, _: &[&str], _: usize) -> Result<Vec<WalletOutput>, String> {
        Err("unused".into())
    }
}

fn provider(overlay_url: Option<String>) -> WalletProvider<NoWallet> {
    WalletProvider::new(
        NoWallet, (2, "test".into()), "1".into(), "b".into(), None, None, overlay_url, None, None,
    )
}

/// One-shot overlay answering its first request with `status` and `body`.
fn overlay(status: &str, body: &str) -> Option<String> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let reply = format!(
        "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status, body.len(), body
    );
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0, "request ended early");
            req.extend_from_slice(&buf[..n]);
        }
        let _ = s.write_all(reply.as_bytes());
    });
    Some(url)
}

fn want_err<T>(what: &str, r: Result<T, String>, parts: &[&str]) {
    let e = r.err().unwrap_or_else(|| panic!("{what}: accepted"));
    for p in parts {
        assert!(e.contains(p), "{what}: error {e:?} does not mention {p:?}");
    }
}

fn artifact() -> RunarArtifact {
    serde_json::from_value(serde_json::json!({
        "version": "runar-v0.1.0", "compilerVersion": "0.1.0", "contractName": "One",
        "abi": { "constructor": { "params": [] },
                 "methods": [{ "name": "unlock", "params": [], "isPublic": true }] },
        "script": "51", "asm": "OP_1", "buildTimestamp": ""
    }))
    .unwrap()
}

#[test]
fn overlay_answer_for_another_tx_is_refused() {
    let want = ["txid mismatch", ATTACKER_TXID];
    want_err("raw", provider(overlay("200 OK", ATTACKER_HEX)).get_raw_transaction(VICTIM_TXID), &want);
    want_err("tx", provider(overlay("200 OK", ATTACKER_HEX)).get_transaction(VICTIM_TXID), &want);
    let p = provider(overlay("200 OK", ATTACKER_HEX));
    want_err("from_txid", RunarContract::from_txid(artifact(), VICTIM_TXID, 0, &p), &want);
}

#[test]
fn cache_hit_for_another_tx_is_refused() {
    let mut p = provider(None);
    p.cache_tx(VICTIM_TXID, ATTACKER_HEX);
    let want = ["txid mismatch", ATTACKER_TXID];
    want_err("raw", p.get_raw_transaction(VICTIM_TXID), &want);
    want_err("tx", p.get_transaction(VICTIM_TXID), &want);
    want_err("from_txid", RunarContract::from_txid(artifact(), VICTIM_TXID, 0, &p), &want);
}

#[test]
fn matching_overlay_answer_is_returned() {
    let body = format!("{VICTIM_HEX}\n");
    assert_eq!(provider(overlay("200 OK", &body)).get_raw_transaction(VICTIM_TXID).unwrap(), VICTIM_HEX);
    let upper = VICTIM_TXID.to_uppercase();
    assert_eq!(provider(overlay("200 OK", &body)).get_raw_transaction(&upper).unwrap(), VICTIM_HEX);
    let tx = provider(overlay("200 OK", &body)).get_transaction(VICTIM_TXID).unwrap();
    assert_eq!((tx.inputs.len(), tx.outputs.len(), tx.locktime), (2, 2, 1000));
    assert_eq!((tx.outputs[0].satoshis, tx.outputs[0].script.as_str()), (10000, "51"));
    assert_eq!(tx.raw.as_deref(), Some(VICTIM_HEX));
}

#[test]
fn malformed_overlay_body_is_refused() {
    let zz = "zz".repeat(40);
    // "+1" parses as a u8, and a multi-byte character straddles a digit pair.
    for body in ["", "0100000", zz.as_str(), "0100", "+1+1", "0\u{20ac}"] {
        want_err(body, provider(overlay("200 OK", body)).get_raw_transaction(VICTIM_TXID), &["WalletProvider", VICTIM_TXID]);
        want_err(body, provider(overlay("200 OK", body)).get_transaction(VICTIM_TXID), &["WalletProvider", VICTIM_TXID]);
    }
}

#[test]
fn overlay_failure_is_reported_as_what_it_was() {
    want_err("503", provider(overlay("503 Service Unavailable", "down")).get_raw_transaction(VICTIM_TXID), &["HTTP 503"]);
    want_err("404", provider(overlay("404 Not Found", "")).get_raw_transaction(VICTIM_TXID), &["not in cache or overlay"]);
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    want_err("refused", provider(Some(dead)).get_raw_transaction(VICTIM_TXID), &["overlay request failed"]);
}

#[test]
fn unknown_tx_is_an_error_not_an_empty_transaction() {
    want_err("no overlay", provider(None).get_transaction(VICTIM_TXID), &["not in cache", VICTIM_TXID]);
    want_err("404", provider(overlay("404 Not Found", "")).get_transaction(VICTIM_TXID), &["not in cache or overlay"]);
}
