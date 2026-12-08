//! RFC 8391 WOTS+ (WOTSP-SHA2_256: n = 32, w = 16, len = 67) with the XMSS
//! L-tree: the native-Rust counterpart of the `verifyWOTSPlus` builtin. Port
//! of `packages/runar-testing/src/crypto/wots-plus.ts`, checked byte for byte
//! against the RFC reference implementation (`tests/vectors/wots-rfc8391/`).
//!
//! ```text
//! PRF(SEED, ADRS) = SHA-256(toByte(3,32) || SEED || ADRS)
//! F(KEY, M)       = SHA-256(toByte(0,32) || KEY || M)
//! H(KEY, M)       = SHA-256(toByte(1,32) || KEY || M)
//! ```
//!
//! Public key (104 bytes): pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32),
//! an address being ADRS words 0..4 (big-endian). Secret-key expansion
//! follows xmss-reference / NIST SP 800-208 (only relevant for vectors).

use sha2::{Digest, Sha256};

const N: usize = 32;
const W: usize = 16;
const LEN: usize = 67;
const ADDRESS_BYTES: usize = 20;
/// verifyWOTSPlus public-key length.
pub const WOTS_PLUS_PUBKEY_BYTES: usize = N + 2 * ADDRESS_BYTES + N; // 104
/// verifyWOTSPlus signature length.
pub const WOTS_PLUS_SIG_BYTES: usize = LEN * N; // 2144

fn to_byte(x: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[31] = x;
    b
}

fn sha(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().to_vec()
}

fn adrs(prefix: &[u8], w5: u32, w6: u32, w7: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[..20].copy_from_slice(prefix);
    a[20..24].copy_from_slice(&w5.to_be_bytes());
    a[24..28].copy_from_slice(&w6.to_be_bytes());
    a[28..32].copy_from_slice(&w7.to_be_bytes());
    a
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

fn prf(seed: &[u8], a: &[u8; 32]) -> Vec<u8> {
    sha(&[&to_byte(3), seed, a])
}

fn chain(x: &[u8], start: usize, steps: usize, pub_seed: &[u8], ots: &[u8], chain_index: usize) -> Vec<u8> {
    let mut tmp = x.to_vec();
    for k in start..start + steps {
        let key = prf(pub_seed, &adrs(ots, chain_index as u32, k as u32, 0));
        let bm = prf(pub_seed, &adrs(ots, chain_index as u32, k as u32, 1));
        tmp = sha(&[&to_byte(0), &key, &xor(&tmp, &bm)]);
    }
    tmp
}

fn digits(msg: &[u8]) -> Vec<usize> {
    let mut d: Vec<usize> = msg.iter().flat_map(|b| [(b >> 4) as usize, (b & 15) as usize]).collect();
    let mut csum: usize = d.iter().map(|v| W - 1 - v).sum();
    csum <<= 4;
    d.extend([(csum >> 12) & 15, (csum >> 8) & 15, (csum >> 4) & 15]);
    d
}

fn ltree(wots_pk: &[u8], pub_seed: &[u8], lt: &[u8]) -> Vec<u8> {
    let mut nodes: Vec<Vec<u8>> = wots_pk.chunks(N).map(|c| c.to_vec()).collect();
    let mut height = 0u32;
    while nodes.len() > 1 {
        let mut next = Vec::with_capacity((nodes.len() + 1) / 2);
        let mut i = 0;
        while i + 1 < nodes.len() {
            let idx = (i / 2) as u32;
            let key = prf(pub_seed, &adrs(lt, height, idx, 0));
            let bm1 = prf(pub_seed, &adrs(lt, height, idx, 1));
            let bm2 = prf(pub_seed, &adrs(lt, height, idx, 2));
            next.push(sha(&[&to_byte(1), &key, &xor(&nodes[i], &bm1), &xor(&nodes[i + 1], &bm2)]));
            i += 2;
        }
        if nodes.len() % 2 == 1 {
            next.push(nodes[nodes.len() - 1].clone());
        }
        nodes = next;
        height += 1;
    }
    nodes.remove(0)
}

fn secret(sk_seed: &[u8], pub_seed: &[u8], ots: &[u8], i: usize) -> Vec<u8> {
    sha(&[&to_byte(4), sk_seed, pub_seed, &adrs(ots, i as u32, 0, 0)])
}

/// An RFC 8391 WOTS+ key pair for `verifyWOTSPlus`.
#[derive(Debug, Clone)]
pub struct WotsPlusKeyPair {
    pub sk_seed: Vec<u8>,
    pub pub_seed: Vec<u8>,
    pub ots_address: Vec<u8>,
    pub ltree_address: Vec<u8>,
    /// pubSeed || otsAddress || ltreeAddress || leaf (104 bytes).
    pub pub_key: Vec<u8>,
}

/// The full 2144-byte WOTS+ public key (all 67 chain ends).
pub fn wots_plus_pk_gen(sk_seed: &[u8], pub_seed: &[u8], ots: &[u8]) -> Vec<u8> {
    (0..LEN).flat_map(|i| chain(&secret(sk_seed, pub_seed, ots, i), 0, W - 1, pub_seed, ots, i)).collect()
}

/// Derive a key pair from 32-byte seeds and 20-byte OTS / L-tree addresses.
pub fn wots_plus_keygen(sk_seed: &[u8], pub_seed: &[u8], ots_address: &[u8], ltree_address: &[u8]) -> WotsPlusKeyPair {
    assert!(sk_seed.len() == N && pub_seed.len() == N, "wots_plus_keygen: seeds must be 32 bytes");
    assert!(ots_address.len() == ADDRESS_BYTES && ltree_address.len() == ADDRESS_BYTES, "wots_plus_keygen: addresses must be 20 bytes");
    let leaf = ltree(&wots_plus_pk_gen(sk_seed, pub_seed, ots_address), pub_seed, ltree_address);
    let pub_key = [pub_seed, ots_address, ltree_address, &leaf].concat();
    WotsPlusKeyPair {
        sk_seed: sk_seed.to_vec(),
        pub_seed: pub_seed.to_vec(),
        ots_address: ots_address.to_vec(),
        ltree_address: ltree_address.to_vec(),
        pub_key,
    }
}

/// Sign a 32-byte digest. One-time: never sign twice with one key.
pub fn wots_plus_sign(msg: &[u8], kp: &WotsPlusKeyPair) -> Vec<u8> {
    assert_eq!(msg.len(), N, "wots_plus_sign: msg must be a 32-byte digest");
    let d = digits(msg);
    (0..LEN)
        .flat_map(|i| chain(&secret(&kp.sk_seed, &kp.pub_seed, &kp.ots_address, i), 0, d[i], &kp.pub_seed, &kp.ots_address, i))
        .collect()
}

/// Real RFC 8391 WOTS+ verification against the XMSS leaf in `pk`.
pub fn wots_plus_verify(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
    if msg.len() != N || sig.len() != WOTS_PLUS_SIG_BYTES || pk.len() != WOTS_PLUS_PUBKEY_BYTES {
        return false;
    }
    let pub_seed = &pk[..N];
    let ots = &pk[N..N + ADDRESS_BYTES];
    let lt = &pk[N + ADDRESS_BYTES..N + 2 * ADDRESS_BYTES];
    let leaf = &pk[N + 2 * ADDRESS_BYTES..];
    let d = digits(msg);
    let full: Vec<u8> = (0..LEN)
        .flat_map(|i| chain(&sig[i * N..(i + 1) * N], d[i], W - 1 - d[i], pub_seed, ots, i))
        .collect();
    let got = ltree(&full, pub_seed, lt);
    got.iter().zip(leaf).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn field<'a>(obj: &'a str, key: &str) -> &'a str {
        let k = format!("\"{}\": \"", key);
        let start = obj.find(&k).unwrap_or_else(|| panic!("missing {key}")) + k.len();
        &obj[start..start + obj[start..].find('"').unwrap()]
    }

    /// Bytes emitted by the RFC reference implementation (xmss-reference 171ccbd).
    #[test]
    fn matches_rfc_reference_vectors() {
        check_vector_file(include_str!("../../../tests/vectors/wots-rfc8391/xmss-reference-vectors.json"), 5);
    }

    /// Deterministic random vectors from the same reference (random seeds,
    /// digests and all five address words).
    #[test]
    fn matches_random_reference_vectors() {
        check_vector_file(include_str!("../../../tests/vectors/wots-rfc8391/xmss-reference-random-vectors.json"), 24);
    }

    fn check_vector_file(raw: &str, want: usize) {
        let objs: Vec<&str> = raw.split("\"name\"").skip(1).collect();
        assert_eq!(objs.len(), want);
        for o in objs {
            let (sk, ps, msg) = (h(field(o, "skSeed")), h(field(o, "pubSeed")), h(field(o, "msg")));
            let ots = h(field(o, "otsAddr"))[..20].to_vec();
            let lt = h(field(o, "ltreeAddr"))[..20].to_vec();
            assert_eq!(wots_plus_pk_gen(&sk, &ps, &ots), h(field(o, "pk")), "pk");
            let kp = wots_plus_keygen(&sk, &ps, &ots, &lt);
            assert_eq!(kp.pub_key[72..].to_vec(), h(field(o, "leaf")), "leaf");
            assert_eq!(wots_plus_sign(&msg, &kp), h(field(o, "sig")), "sig");
            assert!(wots_plus_verify(&msg, &h(field(o, "sig")), &kp.pub_key));
        }
    }

    #[test]
    fn rejects_tamper_and_wrong_lengths() {
        let kp = wots_plus_keygen(&[7u8; 32], &[9u8; 32], &[0u8; 20], &[0u8; 20]);
        let msg = [0x42u8; 32];
        let sig = wots_plus_sign(&msg, &kp);
        assert!(wots_plus_verify(&msg, &sig, &kp.pub_key));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!wots_plus_verify(&msg, &bad, &kp.pub_key));
        assert!(!wots_plus_verify(&[0x43u8; 32], &sig, &kp.pub_key));
        assert!(!wots_plus_verify(&[&msg[..], &[0u8]].concat(), &sig, &kp.pub_key));
        assert!(!wots_plus_verify(&msg[..31], &sig, &kp.pub_key));
        assert!(!wots_plus_verify(&msg, &[&sig[..], &[0u8]].concat(), &kp.pub_key));
        assert!(!wots_plus_verify(&msg, &sig, &kp.pub_key[..103]));
    }
}
