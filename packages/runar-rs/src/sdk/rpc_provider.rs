//! RPCProvider — JSON-RPC provider for Bitcoin nodes.
//!
//! `http://` URLs use a stdlib TcpStream; `https://` URLs use ureq (rustls).
//! Credentials are refused over plaintext http to a non-loopback host (F-0073).

use bsv::transaction::Transaction as BsvTransaction;
use super::types::{TransactionData, TxOutput, Utxo};
use super::provider::Provider;
use super::errors::{assert_script_hex_under_limit, MAX_SCRIPT_BYTES};
use super::script_utils::is_bare_p2pkh_script;
use serde_json::Value;
use std::io::{Read as IoRead, Write as IoWrite};
use std::net::TcpStream;

/// RPCProvider implements Provider by making JSON-RPC calls to a Bitcoin node.
/// Plain http (loopback only when credentials are set) uses stdlib TCP;
/// https goes through ureq with TLS.
pub struct RPCProvider {
    url: String,
    user: String,
    pass: String,
    network: String,
    auto_mine: bool,
}

impl RPCProvider {
    /// Create a new RPCProvider.
    pub fn new(url: &str, user: &str, pass: &str) -> Self {
        Self {
            url: url.to_string(),
            user: user.to_string(),
            pass: pass.to_string(),
            network: "testnet".to_string(),
            auto_mine: false,
        }
    }

    /// Create an RPCProvider configured for regtest (auto-mines after broadcast).
    pub fn new_regtest(url: &str, user: &str, pass: &str) -> Self {
        Self {
            url: url.to_string(),
            user: user.to_string(),
            pass: pass.to_string(),
            network: "regtest".to_string(),
            auto_mine: true,
        }
    }

    fn rpc_call(&self, method: &str, params: &[Value]) -> Result<Value, String> {
        let body = serde_json::json!({
            "jsonrpc": "1.0",
            "id": "runar",
            "method": method,
            "params": params,
        });
        let body_str = body.to_string();

        // Base64 encode auth
        let auth = base64_encode(&format!("{}:{}", self.user, self.pass));

        // F-0073: decide the transport before any socket opens. https:// goes
        // through ureq (rustls); it used to be stripped to host:port and sent
        // over plain TCP, Basic-auth header included.
        let has_creds = !self.user.is_empty() || !self.pass.is_empty();
        // The http branch connects to exactly the host:port the gate checked
        // (one parse, F-0073 r1 Finding A).
        let (host_port, path) = match check_rpc_url(&self.url, has_creds)? {
            RpcTransport::Tls => {
                let json_str = post_via_ureq(&self.url, &auth, &body_str)?;
                return parse_rpc_response(&json_str, method);
            }
            RpcTransport::PlainHttp { host_port, path } => (host_port, path),
        };

        let request = format!(
            "POST {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/json\r\n\
             Authorization: Basic {}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n\
             {}",
            path, host_port, auth, body_str.len(), body_str
        );

        let mut stream = TcpStream::connect(&host_port)
            .map_err(|e| format!("RPC connect to {}: {}", host_port, e))?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(600)))
            .map_err(|e| format!("set timeout: {}", e))?;
        stream.write_all(request.as_bytes())
            .map_err(|e| format!("RPC write: {}", e))?;

        let mut response = String::new();
        stream.read_to_string(&mut response)
            .map_err(|e| format!("RPC read: {}", e))?;

        // Extract JSON body after \r\n\r\n
        let body_start = response.find("\r\n\r\n")
            .ok_or_else(|| "RPC: no HTTP body separator found".to_string())?;
        let json_str = &response[body_start + 4..];

        // Handle chunked transfer encoding
        let json_str = if response.contains("Transfer-Encoding: chunked") {
            decode_chunked(json_str)?
        } else {
            json_str.to_string()
        };

        parse_rpc_response(&json_str, method)
    }

    fn mine(&self, blocks: u32) -> Result<(), String> {
        self.rpc_call("generate", &[Value::from(blocks)])?;
        Ok(())
    }
}

/// Parse a JSON-RPC response body; a non-null `error` becomes
/// `RPC <method>: <message>`.
fn parse_rpc_response(json_str: &str, method: &str) -> Result<Value, String> {
    let json: Value = serde_json::from_str(json_str)
        .map_err(|e| format!("RPC parse response: {} (body: {})", e, &json_str[..json_str.len().min(200)]))?;

    if let Some(err) = json.get("error") {
        if !err.is_null() {
            let msg = err.get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown error");
            return Err(format!("RPC {}: {}", method, msg));
        }
    }

    Ok(json["result"].clone())
}

impl Provider for RPCProvider {
    fn get_transaction(&self, txid: &str) -> Result<TransactionData, String> {
        let raw = self.rpc_call("getrawtransaction", &[Value::from(txid), Value::from(true)])?;
        let raw_hex = raw["hex"].as_str().unwrap_or("").to_string();

        let mut outputs = Vec::new();
        if let Some(vout) = raw["vout"].as_array() {
            for o in vout {
                let val_btc = o["value"].as_f64().unwrap_or(0.0);
                let sats = (val_btc * 1e8).round() as i64;
                let script_hex = o["scriptPubKey"]["hex"].as_str().unwrap_or("").to_string();
                outputs.push(TxOutput {
                    satoshis: sats,
                    script: script_hex,
                });
            }
        }

        Ok(TransactionData {
            txid: txid.to_string(),
            version: 1,
            inputs: Vec::new(),
            outputs,
            locktime: 0,
            raw: Some(raw_hex),
        })
    }

    fn broadcast(&mut self, tx: &BsvTransaction) -> Result<String, String> {
        let raw_tx = tx.to_hex().map_err(|e| format!("broadcast: to_hex failed: {}", e))?;
        let txid = self.rpc_call("sendrawtransaction", &[Value::from(raw_tx)])?;
        let txid_str = txid.as_str()
            .ok_or_else(|| "RPC sendrawtransaction: expected string txid".to_string())?
            .to_string();
        if self.auto_mine {
            // GK-BUG-004: the tx is already in the mempool, but the caller asked
            // for it to be confirmed; reporting success here would hand back a
            // txid for a block that never came. Mirrors Go / Java / TS.
            self.mine(1).map_err(|e| {
                format!("broadcast succeeded (txid {}) but auto-mine failed: {}", txid_str, e)
            })?;
        }
        Ok(txid_str)
    }

    /// Lists the address's bare P2PKH outputs. Any other output is left out
    /// (F-0198): it can be an ordinal or token, which a fee input would destroy.
    fn get_utxos(&self, address: &str) -> Result<Vec<Utxo>, String> {
        let result = self.rpc_call("listunspent", &[
            Value::from(0),
            Value::from(9999999),
            Value::Array(vec![Value::from(address)]),
        ])?;

        let utxo_list = result.as_array()
            .ok_or_else(|| "RPC listunspent: expected array".to_string())?;

        let mut utxos = Vec::new();
        for u in utxo_list {
            utxos.push(Utxo {
                txid: u["txid"].as_str().unwrap_or("").to_string(),
                output_index: u["vout"].as_u64().unwrap_or(0) as u32,
                satoshis: (u["amount"].as_f64().unwrap_or(0.0) * 1e8).round() as i64,
                script: u["scriptPubKey"].as_str().unwrap_or("").to_string(),
            });
        }
        // DoS-bound: reject pathological scripts at the provider boundary.
        for u in &utxos {
            if u.script.is_empty() { continue; }
            assert_script_hex_under_limit(
                &u.script, MAX_SCRIPT_BYTES,
                &format!("RPCProvider.get_utxos({})", address),
            )?;
        }
        utxos.retain(|u| is_bare_p2pkh_script(&u.script));
        Ok(utxos)
    }

    fn get_contract_utxo(&self, _script_hash: &str) -> Result<Option<Utxo>, String> {
        Ok(None)
    }

    fn get_network(&self) -> &str {
        &self.network
    }

    fn get_raw_transaction(&self, txid: &str) -> Result<String, String> {
        let result = self.rpc_call("getrawtransaction", &[Value::from(txid), Value::from(false)])?;
        result.as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "getrawtransaction: expected string".to_string())
    }

    fn get_fee_rate(&self) -> Result<i64, String> {
        Ok(100)
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Split a node URL into (authority, request path). The authority ends at the
/// first '/'. This is the ONLY authority parser: the loopback gate checks and
/// the TcpStream connects to the same string (F-0073 r1 Finding A). A '?' or
/// '#' before the first '/' stays in the authority, where the gate refuses it.
fn parse_url(url: &str) -> Result<(String, String), String> {
    let url = url.strip_prefix("http://").unwrap_or(url);
    let url = url.strip_prefix("https://").unwrap_or(url);
    let (host_port, path) = if let Some(idx) = url.find('/') {
        (&url[..idx], &url[idx..])
    } else {
        (url, "/")
    };
    Ok((host_port.to_string(), path.to_string()))
}

enum RpcTransport {
    /// `https://`: send through ureq (rustls). Never plain TCP.
    Tls,
    /// `http://` (or no scheme): the checked authority and request path.
    PlainHttp { host_port: String, path: String },
}

/// Classify the node URL and refuse anything that would put credentials on
/// the wire in cleartext (F-0073). Nothing is connected or sent on refusal.
fn check_rpc_url(url: &str, has_creds: bool) -> Result<RpcTransport, String> {
    let (scheme, rest) = match url.find("://") {
        Some(i) => (url[..i].to_ascii_lowercase(), &url[i + 3..]),
        None => ("http".to_string(), url),
    };
    let (authority, path) = parse_url(rest)?;
    let authority = authority.as_str();
    if authority.contains('@') {
        return Err("RPCProvider: refusing a node URL with credentials in the URL; \
                    pass user and password to RPCProvider::new instead".to_string());
    }
    match scheme.as_str() {
        "https" => Ok(RpcTransport::Tls),
        "http" => {
            if has_creds && !(is_wellformed_authority(authority) && is_loopback_authority(authority)) {
                return Err(format!(
                    "RPCProvider: refusing to send RPC credentials over plaintext http to \
                     non-loopback host '{}'; use an https:// URL or tunnel the node to localhost",
                    authority
                ));
            }
            Ok(RpcTransport::PlainHttp { host_port: authority.to_string(), path })
        }
        other => Err(format!(
            "RPCProvider: unsupported URL scheme '{}://' (only http:// and https:// are supported)",
            other
        )),
    }
}

/// Host/port characters only: `[A-Za-z0-9.-:]`, or one bracketed IPv6
/// literal whose `]` is followed by nothing or `:<digits>`.
fn is_wellformed_authority(authority: &str) -> bool {
    let host_chars = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':');
    if let Some(stripped) = authority.strip_prefix('[') {
        let Some(i) = stripped.find(']') else { return false };
        let (inner, after) = (&stripped[..i], &stripped[i + 1..]);
        let port_ok = after.is_empty()
            || after.strip_prefix(':').map_or(false, |p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        // Must be a real IPv6 literal so the connector parses it as a
        // SocketAddr and never hands it to the resolver.
        inner.parse::<std::net::Ipv6Addr>().is_ok() && port_ok
    } else {
        !authority.is_empty() && host_chars(authority)
    }
}

/// True only for `localhost`, `127.0.0.0/8` and `[::1]` (with optional port).
/// Callers must check `is_wellformed_authority` first.
fn is_loopback_authority(authority: &str) -> bool {
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        match stripped.find(']') {
            Some(i) => &stripped[..i],
            None => return false,
        }
    } else {
        match authority.rsplit_once(':') {
            Some((h, _)) => h,
            None => authority,
        }
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

/// POST a JSON-RPC body through ureq (TLS for https://) and return the
/// response body. bitcoind answers RPC errors with HTTP 500 and a JSON error
/// body, so a status error still yields its body for `parse_rpc_response`.
/// Redirects are disabled: the Authorization header must not follow one.
fn post_via_ureq(url: &str, auth: &str, body: &str) -> Result<String, String> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(std::time::Duration::from_secs(600))
        .build();
    let resp = match agent
        .post(url)
        .set("Content-Type", "application/json")
        .set("Authorization", &format!("Basic {}", auth))
        .send_string(body)
    {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(format!("RPC request: {}", e)),
    };
    let mut out = String::new();
    resp.into_reader()
        .read_to_string(&mut out)
        .map_err(|e| format!("RPC read: {}", e))?;
    Ok(out)
}

fn base64_encode(input: &str) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut result = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        result.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        result.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < bytes.len() {
            result.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if i + 2 < bytes.len() {
            result.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        i += 3;
    }
    result
}

fn decode_chunked(input: &str) -> Result<String, String> {
    let mut result = String::new();
    let mut remaining = input;
    loop {
        let remaining_trimmed = remaining.trim_start();
        let line_end = remaining_trimmed.find("\r\n")
            .unwrap_or(remaining_trimmed.len());
        let size_str = &remaining_trimmed[..line_end];
        let size = usize::from_str_radix(size_str.trim(), 16)
            .map_err(|e| format!("chunked decode: bad size '{}': {}", size_str, e))?;
        if size == 0 {
            break;
        }
        let data_start = line_end + 2;
        if data_start + size > remaining_trimmed.len() {
            // Partial chunk, take what we have
            result.push_str(&remaining_trimmed[data_start..]);
            break;
        }
        result.push_str(&remaining_trimmed[data_start..data_start + size]);
        remaining = &remaining_trimmed[data_start + size..];
        if remaining.starts_with("\r\n") {
            remaining = &remaining[2..];
        }
    }
    Ok(result)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_provider_new_sets_fields() {
        let p = RPCProvider::new("http://localhost:8332", "user", "pass");
        assert_eq!(p.url, "http://localhost:8332");
        assert_eq!(p.user, "user");
        assert_eq!(p.pass, "pass");
        assert_eq!(p.network, "testnet");
        assert!(!p.auto_mine);
    }

    #[test]
    fn rpc_provider_new_regtest_sets_fields() {
        let p = RPCProvider::new_regtest("http://localhost:18332", "bitcoin", "bitcoin");
        assert_eq!(p.url, "http://localhost:18332");
        assert_eq!(p.user, "bitcoin");
        assert_eq!(p.pass, "bitcoin");
        assert_eq!(p.network, "regtest");
        assert!(p.auto_mine);
    }

    #[test]
    fn rpc_provider_get_network() {
        let p = RPCProvider::new("http://localhost:8332", "u", "p");
        assert_eq!(p.get_network(), "testnet");

        let p2 = RPCProvider::new_regtest("http://localhost:18332", "u", "p");
        assert_eq!(p2.get_network(), "regtest");
    }

    #[test]
    fn rpc_provider_get_fee_rate() {
        let p = RPCProvider::new("http://localhost:8332", "u", "p");
        assert_eq!(p.get_fee_rate().unwrap(), 100);
    }

    // -----------------------------------------------------------------------
    // Helper unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn parse_url_with_path() {
        let (host, path) = parse_url("http://localhost:8332/rpc").unwrap();
        assert_eq!(host, "localhost:8332");
        assert_eq!(path, "/rpc");
    }

    #[test]
    fn parse_url_without_path() {
        let (host, path) = parse_url("http://localhost:8332").unwrap();
        assert_eq!(host, "localhost:8332");
        assert_eq!(path, "/");
    }

    #[test]
    fn parse_url_strips_https() {
        let (host, _) = parse_url("https://node.example.com:443/api").unwrap();
        assert_eq!(host, "node.example.com:443");
    }

    #[test]
    fn base64_encode_basic() {
        assert_eq!(base64_encode("user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_encode(""), "");
    }

    #[test]
    fn base64_encode_with_padding() {
        // "a" -> "YQ==" (needs 2 padding chars)
        assert_eq!(base64_encode("a"), "YQ==");
        // "ab" -> "YWI=" (needs 1 padding char)
        assert_eq!(base64_encode("ab"), "YWI=");
        // "abc" -> "YWJj" (no padding)
        assert_eq!(base64_encode("abc"), "YWJj");
    }

    #[test]
    fn decode_chunked_single_chunk() {
        let input = "5\r\nhello\r\n0\r\n";
        let result = decode_chunked(input).unwrap();
        assert_eq!(result, "hello");
    }

    // -----------------------------------------------------------------------
    // GK-BUG-004: auto-mine failure must not be swallowed
    // -----------------------------------------------------------------------

    /// One-shot-per-connection JSON-RPC stub: answers each request by method
    /// name and records the methods it saw.
    fn spawn_stub_node(
        answer: fn(&str) -> String,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = match stream { Ok(s) => s, Err(_) => return };
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read headers + Content-Length body.
                loop {
                    let n = stream.read(&mut chunk).unwrap_or(0);
                    if n == 0 { break; }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(h) = text.find("\r\n\r\n") {
                        let len = text[..h]
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= h + 4 + len { break; }
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let body = &text[text.find("\r\n\r\n").map(|i| i + 4).unwrap_or(0)..];
                let method = serde_json::from_str::<Value>(body)
                    .ok()
                    .and_then(|v| v["method"].as_str().map(|s| s.to_string()))
                    .unwrap_or_default();
                seen2.lock().unwrap().push(method.clone());
                let resp_body = answer(&method);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(), resp_body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        (format!("http://{}", addr), seen)
    }

    fn one_input_tx() -> BsvTransaction {
        let hex = [
            "01000000", "01", &"11".repeat(32), "00000000", "0151", "ffffffff",
            "01", "e803000000000000", "0151", "00000000",
        ]
        .concat();
        BsvTransaction::from_hex(&hex).unwrap()
    }

    const STUB_TXID: &str = "aa00000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn broadcast_reports_auto_mine_failure_with_txid() {
        let (url, seen) = spawn_stub_node(|method| match method {
            "sendrawtransaction" => format!(r#"{{"result":"{}","error":null,"id":"runar"}}"#, STUB_TXID),
            _ => r#"{"result":null,"error":{"code":-32601,"message":"Method not found"},"id":"runar"}"#.to_string(),
        });
        let mut p = RPCProvider::new_regtest(&url, "u", "p");
        let err = p.broadcast(&one_input_tx()).expect_err(
            "broadcast returned Ok although the auto-mine after it failed",
        );
        assert!(err.contains(STUB_TXID), "error must carry the broadcast txid: {}", err);
        assert!(err.contains("auto-mine failed"), "error must name the failing step: {}", err);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.first().map(String::as_str), Some("sendrawtransaction"));
        assert!(seen.iter().any(|m| m == "generate"), "auto-mine was never attempted: {:?}", *seen);
    }

    #[test]
    fn broadcast_succeeds_when_auto_mine_succeeds() {
        let (url, _seen) = spawn_stub_node(|method| match method {
            "sendrawtransaction" => format!(r#"{{"result":"{}","error":null,"id":"runar"}}"#, STUB_TXID),
            "generate" => r#"{"result":["bb"],"error":null,"id":"runar"}"#.to_string(),
            _ => r#"{"result":null,"error":{"code":-1,"message":"unexpected"},"id":"runar"}"#.to_string(),
        });
        let mut p = RPCProvider::new_regtest(&url, "u", "p");
        assert_eq!(p.broadcast(&one_input_tx()).unwrap(), STUB_TXID);
    }

    // -----------------------------------------------------------------------
    // F-0073 (CL-BUG-360 / AG-BUG-048 rpc half): an https:// node URL used to
    // be stripped to host:port and spoken to over a plain TcpStream, so the
    // `Authorization: Basic base64(user:pass)` header crossed the network in
    // cleartext. These tests pin that credentials never leave in plaintext
    // except to a loopback host.
    //
    // What they prove: (1) an https:// URL never puts the request line, the
    // Authorization header, the credentials or the JSON-RPC body on the wire
    // in plaintext (a raw TCP listener sees only a TLS handshake, if
    // anything); (2) http:// to 127.0.0.1 still sends Basic auth (regtest
    // path); (3) http:// to a non-loopback host with credentials, userinfo
    // in the URL, and unknown schemes are refused before any socket opens;
    // (4) the https transport helper maps a node's HTTP-500 JSON error body
    // to the same `RPC <method>: <message>` error as the plaintext path.
    // What they do NOT prove: a full TLS handshake against a real TLS node
    // (no certificate-generating dependency is available offline); that rests
    // on ureq/rustls, the same client woc_provider.rs and gorillapool.rs use.
    // -----------------------------------------------------------------------

    /// Accepts ONE connection, records every byte it receives until the peer
    /// stops sending (EOF or 2 s idle), optionally answers, then closes.
    fn capture_one(
        reply: Option<String>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<u8>>) {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut stream, _) = match listener.accept() { Ok(s) => s, Err(_) => return Vec::new() };
            stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        // Plaintext request complete? Then answer it.
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some(hdr) = text.find("\r\n\r\n") {
                            let len = text[..hdr].lines()
                                .find_map(|l| l.strip_prefix("Content-Length: "))
                                .and_then(|v| v.trim().parse::<usize>().ok());
                            if let Some(len) = len {
                                if buf.len() >= hdr + 4 + len { break; }
                            }
                        }
                    }
                }
            }
            if let Some(r) = reply {
                let _ = stream.write_all(r.as_bytes());
            }
            buf
        });
        (addr, h)
    }

    fn contains(hay: &[u8], needle: &str) -> bool {
        hay.windows(needle.len()).any(|w| w == needle.as_bytes())
    }

    const F0073_USER: &str = "f0073user";
    const F0073_PASS: &str = "f0073-distinctive-rpc-secret";

    #[test]
    fn f0073_https_url_never_sends_credentials_in_plaintext() {
        let (addr, h) = capture_one(None);
        let p = RPCProvider::new(&format!("https://{}", addr), F0073_USER, F0073_PASS);
        let res = p.get_raw_transaction("00");
        let seen = h.join().unwrap();
        let b64 = base64_encode(&format!("{}:{}", F0073_USER, F0073_PASS));
        for needle in ["POST ", "Authorization", b64.as_str(), F0073_PASS, "getrawtransaction"] {
            assert!(
                !contains(&seen, needle),
                "https:// URL leaked {:?} over plaintext TCP; wire bytes: {:?}",
                needle, String::from_utf8_lossy(&seen)
            );
        }
        assert!(res.is_err(), "a non-TLS peer must not yield a successful https call: {:?}", res);
        // Positive wire check: the client really spoke TLS (handshake record
        // 0x16), so this test cannot pass on "nothing connected".
        assert_eq!(seen.first(), Some(&0x16u8),
            "https:// URL must open with a TLS handshake record; wire bytes: {:?}", seen);
    }

    #[test]
    fn f0073_http_loopback_still_sends_basic_auth() {
        let body = r#"{"result":"00","error":null,"id":"runar"}"#;
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(), body
        );
        let (addr, h) = capture_one(Some(reply));
        let p = RPCProvider::new(&format!("http://{}", addr), F0073_USER, F0073_PASS);
        assert_eq!(p.get_raw_transaction("00").unwrap(), "00");
        let seen = h.join().unwrap();
        let b64 = base64_encode(&format!("{}:{}", F0073_USER, F0073_PASS));
        assert!(contains(&seen, &format!("Authorization: Basic {}", b64)),
            "loopback http must still carry Basic auth: {:?}", String::from_utf8_lossy(&seen));
    }

    #[test]
    fn f0073_http_non_loopback_with_credentials_is_refused() {
        let p = RPCProvider::new("http://node.invalid:8332", F0073_USER, F0073_PASS);
        let err = p.get_raw_transaction("00").expect_err("must refuse");
        assert!(err.contains("refusing to send RPC credentials over plaintext http"),
            "expected a credential refusal, got: {}", err);
    }

    // The URL vectors every tier replays (conformance/sdk-rpc/url-vectors.json).
    #[test]
    fn f0073_shared_url_vectors() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance/sdk-rpc/url-vectors.json");
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let vectors = doc["vectors"].as_array().unwrap();
        assert!(!vectors.is_empty());
        for v in vectors {
            let got = match check_rpc_url(v["url"].as_str().unwrap(), v["credentials"].as_bool().unwrap()) {
                Ok(_) => "allowed",
                Err(e) if e.contains("over plaintext http") => "plaintext",
                Err(e) if e.contains("credentials in the URL") => "userinfo",
                Err(e) if e.contains("unsupported URL scheme") => "scheme",
                Err(e) => panic!("{}: {}", v["url"], e),
            };
            assert_eq!(got, v["verdict"], "{}", v["url"]);
        }
    }

    #[test]
    fn f0073_userinfo_in_url_is_refused() {
        let p = RPCProvider::new("http://a:b@127.0.0.1:1", "", "");
        let err = p.get_raw_transaction("00").expect_err("must refuse");
        assert!(err.contains("credentials in the URL"), "got: {}", err);
    }

    #[test]
    fn f0073_unsupported_scheme_is_refused() {
        let p = RPCProvider::new("ftp://127.0.0.1:1", F0073_USER, F0073_PASS);
        let err = p.get_raw_transaction("00").expect_err("must refuse");
        assert!(err.contains("unsupported URL scheme"), "got: {}", err);
    }

    // F-0073 r1 Finding A: the loopback gate and the TcpStream connector
    // must agree on the authority. Each URL below used to be classified as
    // loopback by the gate (which cut at / ? # or ignored text after ']')
    // while the connector (which cut only at '/') handed a non-loopback name
    // to TcpStream::connect; only the OS resolver stopped them. They must be
    // refused by the gate itself, before any lookup or socket.
    // Proves: the gate refuses these shapes with the refusal string (not a
    // resolver error) and the accepted loopback forms yield exactly the
    // host:port that is connected. Does not prove: resistance to a hosts-file
    // or DNS override of the name `localhost` (trusted by name, by design).
    #[test]
    fn f0073_authority_confusion_urls_are_refused_by_the_gate() {
        for url in [
            "http://localhost?.evil.com:8332",
            "http://127.0.0.1#.evil.com:80",
            "http://[::1].evil.com:80",
            "http://[::1]evil.com:80",
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
            "http://[127.0.0.1]:8332",
        ] {
            let p = RPCProvider::new(url, F0073_USER, F0073_PASS);
            let err = p.get_raw_transaction("00").expect_err(url);
            assert!(err.contains("refusing to send RPC credentials over plaintext http"),
                "{}: expected the gate's refusal, got: {}", url, err);
        }
        let p = RPCProvider::new("http://localhost@evil.com", F0073_USER, F0073_PASS);
        let err = p.get_raw_transaction("00").expect_err("userinfo");
        assert!(err.contains("credentials in the URL"), "got: {}", err);
    }

    #[test]
    fn f0073_loopback_forms_connect_to_the_checked_authority() {
        for (url, want_host, want_path) in [
            ("http://[::1]:8332", "[::1]:8332", "/"),
            ("http://127.0.0.1:8332", "127.0.0.1:8332", "/"),
            ("localhost:18332", "localhost:18332", "/"),
            ("127.0.0.1:18332", "127.0.0.1:18332", "/"),
            ("http://localhost:8332/wallet/w1", "localhost:8332", "/wallet/w1"),
        ] {
            match check_rpc_url(url, true) {
                Ok(RpcTransport::PlainHttp { host_port, path }) => {
                    assert_eq!(host_port, want_host, "{}", url);
                    assert_eq!(path, want_path, "{}", url);
                }
                Ok(RpcTransport::Tls) => panic!("{}: classified as TLS", url),
                Err(e) => panic!("{}: refused: {}", url, e),
            }
        }
    }

    #[test]
    fn f0073_tls_transport_maps_node_error_body() {
        // Drives the https transport helper over a plaintext stub (the helper
        // is scheme-agnostic; the scheme gate lives in rpc_call). bitcoind
        // answers RPC errors with HTTP 500 + a JSON error body.
        let body = r#"{"result":null,"error":{"code":-5,"message":"No such tx"},"id":"runar"}"#;
        let reply = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(), body
        );
        let (addr, h) = capture_one(Some(reply));
        let auth = base64_encode("u:p");
        let got = post_via_ureq(&format!("http://{}/", addr), &auth, "{}").unwrap();
        assert_eq!(parse_rpc_response(&got, "getrawtransaction").unwrap_err(),
            "RPC getrawtransaction: No such tx");
        let seen = h.join().unwrap();
        assert!(contains(&seen, &format!("Authorization: Basic {}", auth)));
    }
}
