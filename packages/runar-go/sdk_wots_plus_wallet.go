package runar

// ---------------------------------------------------------------------------
// RFC 8391 WOTS+ hybrid wallet helper (port of packages/runar-sdk/src/wots-plus-wallet.ts)
// ---------------------------------------------------------------------------
//
// Builds and spends outputs of the hybrid ECDSA + WOTS+ wallet template
// (templates/post-quantum-wots-plus-wallet.json, embedded below). No compiler
// needed: the compiled artifact ships in the template.
//
// ONE-TIME KEYS. Each WOTS+ key (one leaf index) must sign exactly one digest,
// ever. This helper is stateless and does NOT track used indices: re-signing
// a spend of the same output after any change (a fee bump, a different change
// output, a different funding input) produces a new ECDSA signature, so a new
// digest, and a second WOTS+ signature under the same key. Use a fresh index
// for every output, record each index once it has signed, and never re-sign a
// changed transaction with it.
// ---------------------------------------------------------------------------

import (
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

//go:embed templates/post-quantum-wots-plus-wallet.json
var wotsPlusWalletTemplateJSON []byte

const wotsPlusWalletSighash = 0x41 // SIGHASH_ALL | SIGHASH_FORKID

// WotsPlusWalletTemplateArtifact returns a fresh copy of the wallet template's
// compiled artifact.
func WotsPlusWalletTemplateArtifact() (*RunarArtifact, error) {
	var tpl struct {
		Artifact *RunarArtifact `json:"artifact"`
	}
	if err := json.Unmarshal(wotsPlusWalletTemplateJSON, &tpl); err != nil {
		return nil, fmt.Errorf("WOTS+ wallet template: %w", err)
	}
	if tpl.Artifact == nil {
		return nil, fmt.Errorf("WOTS+ wallet template: no artifact")
	}
	return tpl.Artifact, nil
}

func wpwBytes(hexStr string, n int, what string) ([]byte, error) {
	b, err := hex.DecodeString(hexStr)
	if err != nil || len(b) != n {
		return nil, fmt.Errorf("%s must be %d bytes of hex, got %d hex chars", what, n, len(hexStr))
	}
	return b, nil
}

// WotsPlusAddresses returns the 20-byte OTS (type 0) and L-tree (type 1)
// addresses of leaf `index`: ADRS words 0..4 (layer, tree hi, tree lo, type,
// index), big-endian.
func WotsPlusAddresses(index, layer uint32, tree uint64) (otsAddress, ltreeAddress []byte) {
	prefix := func(typ uint32) []byte {
		a := make([]byte, 20)
		binary.BigEndian.PutUint32(a[0:], layer)
		binary.BigEndian.PutUint64(a[4:], tree)
		binary.BigEndian.PutUint32(a[12:], typ)
		binary.BigEndian.PutUint32(a[16:], index)
		return a
	}
	return prefix(0), prefix(1)
}

// WotsPlusWalletKeyParams selects one WOTS+ key: the leaf Index of the XMSS
// tree (SkSeed, PubSeed), at the given Layer / Tree (default 0). SkSeed is
// SECRET; PubSeed is public. Both are 32 bytes of hex.
type WotsPlusWalletKeyParams struct {
	SkSeed  string
	PubSeed string
	Index   uint32
	Layer   uint32
	Tree    uint64
}

// WotsPlusWalletKey is one WOTS+ key: the leaf Index of the XMSS tree
// (SkSeed, PubSeed). All byte fields are lowercase hex.
type WotsPlusWalletKey struct {
	Index        uint32
	SkSeed       string
	PubSeed      string
	OtsAddress   string
	LtreeAddress string
	// PublicKey is the 104-byte verifyWOTSPlus public key. Pushed when spending.
	PublicKey string
	// PublicKeyHash is sha256(PublicKey): what the output's locking script commits to.
	PublicKeyHash string
}

// NewWotsPlusWalletKey derives the WOTS+ key at leaf p.Index: OTS address
// type 0 and L-tree address type 1 with that index, layer and tree.
func NewWotsPlusWalletKey(p WotsPlusWalletKeyParams) (*WotsPlusWalletKey, error) {
	sk, err := wpwBytes(p.SkSeed, 32, "WOTS+ skSeed")
	if err != nil {
		return nil, err
	}
	ps, err := wpwBytes(p.PubSeed, 32, "WOTS+ pubSeed")
	if err != nil {
		return nil, err
	}
	ots, ltree := WotsPlusAddresses(p.Index, p.Layer, p.Tree)
	kp := WotsPlusKeygen(sk, ps, ots, ltree)
	h := sha256.Sum256(kp.PubKey)
	return &WotsPlusWalletKey{
		Index:         p.Index,
		SkSeed:        strings.ToLower(p.SkSeed),
		PubSeed:       strings.ToLower(p.PubSeed),
		OtsAddress:    hex.EncodeToString(ots),
		LtreeAddress:  hex.EncodeToString(ltree),
		PublicKey:     hex.EncodeToString(kp.PubKey),
		PublicKeyHash: hex.EncodeToString(h[:]),
	}, nil
}

// Sign WOTS+-signs a 32-byte digest (hex) with this key and returns the
// 2144-byte signature (hex). ONE-TIME: see the package note on WOTS+ keys.
func (k *WotsPlusWalletKey) Sign(digestHex string) (string, error) {
	digest, err := wpwBytes(digestHex, 32, "WOTS+ digest")
	if err != nil {
		return "", err
	}
	sk, err := wpwBytes(k.SkSeed, 32, "WOTS+ skSeed")
	if err != nil {
		return "", err
	}
	ps, err := wpwBytes(k.PubSeed, 32, "WOTS+ pubSeed")
	if err != nil {
		return "", err
	}
	ots, err := wpwBytes(k.OtsAddress, 20, "WOTS+ otsAddress")
	if err != nil {
		return "", err
	}
	sig := WotsPlusSign(digest, WOTSPlusKeyPair{SkSeed: sk, PubSeed: ps, OtsAddress: ots})
	return hex.EncodeToString(sig), nil
}

// NewWotsPlusWalletContract returns a RunarContract for a new wallet output:
// the template filled with ecdsaPubKeyHash (hash160 of the ECDSA public key,
// 20 bytes of hex) and key.PublicKeyHash. Connect a provider and signer, then
// Deploy it as usual.
func NewWotsPlusWalletContract(ecdsaPubKeyHash string, key *WotsPlusWalletKey) (*RunarContract, error) {
	if _, err := wpwBytes(ecdsaPubKeyHash, 20, "ecdsaPubKeyHash"); err != nil {
		return nil, err
	}
	if key == nil {
		return nil, fmt.Errorf("NewWotsPlusWalletContract: nil key")
	}
	if _, err := wpwBytes(key.PublicKeyHash, 32, "WOTS+ publicKeyHash"); err != nil {
		return nil, err
	}
	art, err := WotsPlusWalletTemplateArtifact()
	if err != nil {
		return nil, err
	}
	return NewRunarContract(art, []interface{}{strings.ToLower(ecdsaPubKeyHash), key.PublicKeyHash}), nil
}

// SpendWotsPlusWallet spends a wallet output. signer holds the ECDSA key the
// output commits to (hash160 of its public key); the contract must be
// connected to a provider and a funding signer (Connect). It ECDSA-signs
// input 0 with SIGHASH_ALL|FORKID, WOTS+-signs sha256(ecdsaSig) with key, and
// broadcasts. Spends the key: see ONE-TIME KEYS above.
func SpendWotsPlusWallet(
	contract *RunarContract,
	key *WotsPlusWalletKey,
	signer Signer,
	options *CallOptions,
) (string, *TransactionData, error) {
	const where = "SpendWotsPlusWallet"
	if contract == nil || key == nil || signer == nil {
		return "", nil, fmt.Errorf("%s: contract, key and signer are required", where)
	}
	if _, err := wpwBytes(key.PublicKey, WotsPlusPubKeyBytes, "WOTS+ publicKey"); err != nil {
		return "", nil, err
	}
	pubKey, err := signer.GetPublicKey()
	if err != nil {
		return "", nil, fmt.Errorf("%s: signer public key: %w", where, err)
	}

	// spend(wotsSig, wotsPubKey, sig, pubKey): the WOTS+ signature is only
	// known after the ECDSA one, so it goes in as a same-length placeholder
	// and is supplied to FinalizeCallWithLateArgs as a late argument.
	prepared, err := contract.PrepareCall("spend",
		[]interface{}{strings.Repeat("00", WotsPlusSigBytes), key.PublicKey, nil, pubKey}, nil, nil, options)
	if err != nil {
		return "", nil, err
	}
	// Stateless contract (no OP_CODESEPARATOR): the scriptCode is the whole
	// locking script of the output being spent.
	scope := wotsPlusWalletSighash
	ecdsaSig, err := signer.Sign(prepared.TxHex, 0, prepared.contractUtxo.Script, prepared.contractUtxo.Satoshis, &scope)
	if err != nil {
		return "", nil, fmt.Errorf("%s: ECDSA signing: %w", where, err)
	}
	sigBytes, err := hex.DecodeString(ecdsaSig)
	if err != nil || len(sigBytes) == 0 {
		return "", nil, fmt.Errorf("%s: the signer returned a malformed signature", where)
	}
	if last := sigBytes[len(sigBytes)-1]; last != wotsPlusWalletSighash {
		return "", nil, fmt.Errorf("%s: the signer returned sighash type 0x%02x, not SIGHASH_ALL|FORKID (0x41). "+
			"Any other type leaves outputs or inputs unbound by the ECDSA signature the WOTS+ key signs", where, last)
	}
	digest := sha256.Sum256(sigBytes)
	wotsSig, err := key.Sign(hex.EncodeToString(digest[:]))
	if err != nil {
		return "", nil, err
	}
	return contract.FinalizeCallWithLateArgs(prepared, map[int]string{2: ecdsaSig}, map[int]string{0: wotsSig}, nil)
}
