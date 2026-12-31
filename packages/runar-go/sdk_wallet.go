package runar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	"golang.org/x/crypto/ripemd160"
)

// ---------------------------------------------------------------------------
// WalletClient — BRC-100 wallet abstraction
// ---------------------------------------------------------------------------

// WalletClient is an abstract interface for BRC-100 compatible wallets.
// Server-side applications provide their own implementation.
type WalletClient interface {
	// GetPublicKey returns the compressed public key hex for the given protocol/key pair.
	GetPublicKey(protocolID [2]interface{}, keyID string) (string, error)

	// CreateSignature signs a pre-hashed digest (32 bytes) using the wallet's key.
	// Returns DER-encoded ECDSA signature bytes.
	CreateSignature(hashToDirectlySign []byte, protocolID [2]interface{}, keyID string) ([]byte, error)

	// CreateAction creates a wallet action with the specified outputs.
	// Returns txid and raw transaction hex.
	CreateAction(description string, outputs []WalletActionOutput) (*WalletActionResult, error)

	// ListOutputs returns spendable outputs matching the given basket and tags.
	ListOutputs(basket string, tags []string, limit int) ([]WalletOutput, error)
}

// WalletActionOutput describes a single output for a wallet action.
type WalletActionOutput struct {
	LockingScript string
	Satoshis      int64
	Description   string
	Basket        string
	Tags          []string
}

// WalletActionResult is the result of creating a wallet action.
type WalletActionResult struct {
	Txid  string
	RawTx string // raw hex
}

// WalletOutput describes a spendable output from a wallet.
type WalletOutput struct {
	Satoshis      int64
	LockingScript string
	Spendable     bool
	Outpoint      string // "txid.voutIndex"
}

// ---------------------------------------------------------------------------
// WalletProvider — Provider backed by a BRC-100 WalletClient
// ---------------------------------------------------------------------------

// WalletProviderOptions configures a WalletProvider.
type WalletProviderOptions struct {
	Wallet        WalletClient
	Signer        Signer
	Basket        string
	FundingTag    string // default "funding"
	ArcUrl        string // optional ARC endpoint; default: BSV Broadcaster for Network
	OverlayUrl    string // optional
	OverlayTopics []string
	Network       string  // "mainnet" or "testnet"
	FeeRate       float64 // sat/KB; 0 means not set and gives 100
	// ArcTimeout bounds the ARC broadcast HTTP request (N-040). Without it, a
	// hung ARC deployment (accepts the connection, never responds) blocks
	// Broadcast forever. Default: 30s.
	ArcTimeout time.Duration
}

// WalletProvider implements the Provider interface using a BRC-100 WalletClient
// for UTXO management and funding, BSV Broadcaster (or ARC) for broadcast, and an optional overlay
// service for transaction lookups.
type WalletProvider struct {
	wallet        WalletClient
	signer        Signer
	basket        string
	fundingTag    string
	arcUrl        string // the caller's ARC endpoint, if any
	broadcastURL  string // where Broadcast posts: ARC /v1/tx or BSV Broadcaster /tx
	overlayUrl    string
	overlayTopics []string
	network       string
	feeRate       float64
	txCache       map[string]string // txid → raw hex
	mu            sync.Mutex
	client        *http.Client
}

// bsvBroadcasterURLs are the default broadcasters: the BSV Association's
// public BSV Broadcaster endpoints (called Arcade before 0.19.0, hence the
// hostnames). One per network, so the default always matches Network — see
// R-179. BSV Broadcaster submits at POST /tx, not ARC's POST /v1/tx.
var bsvBroadcasterURLs = map[string]string{
	"mainnet": "https://arcade-us-1.bsvblockchain.tech",
	"testnet": "https://arcade-v2-testnet-us-1.bsvblockchain.tech",
}

// NewWalletProvider creates a new WalletProvider with the given options.
func NewWalletProvider(opts WalletProviderOptions) *WalletProvider {
	fundingTag := opts.FundingTag
	if fundingTag == "" {
		fundingTag = "funding"
	}
	network := opts.Network
	if network == "" {
		network = "mainnet"
	}
	// R-179: the default endpoint is derived from the network, so a provider
	// the caller did not point anywhere broadcasts to the network it reports.
	// An explicit ArcUrl is the caller's choice and is used as given. A network
	// with no BSV Broadcaster endpoint is left with an empty broadcastURL and
	// refuses in Broadcast.
	arcUrl := opts.ArcUrl
	broadcastURL := ""
	if arcUrl != "" {
		broadcastURL = strings.TrimRight(arcUrl, "/") + "/v1/tx"
	} else if base, ok := bsvBroadcasterURLs[network]; ok {
		broadcastURL = base + "/tx"
	}
	feeRate := opts.FeeRate
	if feeRate == 0 {
		feeRate = 100
	}
	arcTimeout := opts.ArcTimeout
	if arcTimeout == 0 {
		arcTimeout = 30 * time.Second
	}
	return &WalletProvider{
		wallet:        opts.Wallet,
		signer:        opts.Signer,
		basket:        opts.Basket,
		fundingTag:    fundingTag,
		arcUrl:        arcUrl,
		broadcastURL:  broadcastURL,
		overlayUrl:    opts.OverlayUrl,
		overlayTopics: opts.OverlayTopics,
		network:       network,
		feeRate:       feeRate,
		txCache:       make(map[string]string),
		client:        &http.Client{Timeout: arcTimeout},
	}
}

// GetNetwork returns the network this provider is connected to.
func (p *WalletProvider) GetNetwork() string {
	return p.network
}

// GetFeeRate returns the configured fee rate in satoshis per KB, rounded up. A
// negative, NaN or infinite rate is an error.
func (p *WalletProvider) GetFeeRate() (int64, error) {
	if !(p.feeRate >= 0 && p.feeRate < math.MaxInt64) {
		return 0, fmt.Errorf("WalletProvider: invalid fee rate %v: expected a finite non-negative number of sats/KB", p.feeRate)
	}
	return int64(math.Ceil(p.feeRate)), nil
}

// GetUtxos returns spendable P2PKH UTXOs from the wallet that match the
// signer's public key. The address parameter is ignored (as in the TypeScript
// reference): outputs are filtered by the signer's own pubkey hash. A missing
// signer, a signer that cannot produce its public key, and an outpoint the
// wallet reports in a malformed form are all errors, rather than a silently
// disabled filter or a funding input at vout 0 (F-0582). There is no
// unfiltered mode.
func (p *WalletProvider) GetUtxos(address string) ([]UTXO, error) {
	if p.signer == nil {
		return nil, fmt.Errorf("WalletProvider.GetUtxos: no signer configured (the ownership filter needs the signer's public key)")
	}
	tags := []string{p.fundingTag}
	outputs, err := p.wallet.ListOutputs(p.basket, tags, 100)
	if err != nil {
		return nil, fmt.Errorf("WalletProvider.GetUtxos: listing outputs: %w", err)
	}

	// Derive the expected P2PKH script for the signer's public key.
	pubKeyHex, err := p.signer.GetPublicKey()
	if err != nil {
		return nil, fmt.Errorf("WalletProvider.GetUtxos: signer public key: %w", err)
	}
	pubKeyBytes, err := hex.DecodeString(pubKeyHex)
	if err != nil {
		return nil, fmt.Errorf("WalletProvider.GetUtxos: signer public key is not hex: %w", err)
	}
	expectedScript := "76a914" + walletHash160Hex(pubKeyBytes) + "88ac"

	var utxos []UTXO
	for _, out := range outputs {
		if !out.Spendable {
			continue
		}
		// N-043: an output without a usable locking script is dropped
		// (fail-closed), matching the TypeScript reference.
		if out.LockingScript == "" {
			continue
		}
		// Filter by the signer's P2PKH script.
		if out.LockingScript != expectedScript {
			continue
		}
		txid, vout, err := parseOutpointStrict(out.Outpoint)
		if err != nil {
			return nil, fmt.Errorf("WalletProvider.GetUtxos: %w", err)
		}
		utxos = append(utxos, UTXO{
			Txid:        txid,
			OutputIndex: vout,
			Satoshis:    out.Satoshis,
			Script:      out.LockingScript,
		})
	}
	return utxos, nil
}

// Broadcast sends a raw transaction to BSV Broadcaster, or to ARC when ArcUrl
// is set. Posts the raw bytes to broadcastURL with Content-Type
// application/octet-stream.
func (p *WalletProvider) Broadcast(tx *transaction.Transaction) (string, error) {
	// R-179: refuse rather than guess an endpoint for a network that has no
	// default; see NewWalletProvider.
	if p.broadcastURL == "" {
		return "", fmt.Errorf(
			"WalletProvider.Broadcast: no default broadcaster for network %q; "+
				"set WalletProviderOptions.ArcUrl explicitly", p.network)
	}
	rawHex := tx.Hex()
	rawBytes, err := hex.DecodeString(rawHex)
	if err != nil {
		return "", fmt.Errorf("WalletProvider.Broadcast: decoding tx hex: %w", err)
	}

	req, err := http.NewRequest("POST", p.broadcastURL, bytes.NewReader(rawBytes))
	if err != nil {
		return "", fmt.Errorf("WalletProvider.Broadcast: creating request: %w", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := p.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("WalletProvider.Broadcast: sending request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		service := "BSV Broadcaster"
		if p.arcUrl != "" {
			service = "ARC"
		}
		return "", fmt.Errorf("WalletProvider.Broadcast: %s returned %d: %s", service, resp.StatusCode, string(body))
	}

	txid, err := checkArcAccepted(body, tx.TxID().String())
	if err != nil {
		return "", err
	}

	// Cache the raw tx for later lookups.
	p.mu.Lock()
	p.txCache[txid] = rawHex
	p.mu.Unlock()

	return txid, nil
}

// arcRejectedTxStatuses are the ARC txStatus values returned with HTTP 200 for
// a transaction ARC did not accept. Mirrors @bsv/sdk's ARC broadcaster; any
// status or extraInfo containing ORPHAN (e.g. SEEN_IN_ORPHAN_MEMPOOL) is also a
// failure.
var arcRejectedTxStatuses = map[string]bool{
	"DOUBLE_SPEND_ATTEMPTED": true,
	"REJECTED":               true,
	"INVALID":                true,
	"MALFORMED":              true,
	"MINED_IN_STALE_BLOCK":   true,
}

// checkArcAccepted validates a 2xx ARC /v1/tx body (F-042). It returns ARC's
// txid only when ARC accepted the transaction and that txid is localTxid.
func checkArcAccepted(body []byte, localTxid string) (string, error) {
	var r struct {
		Txid      *string     `json:"txid"`
		TxStatus  string      `json:"txStatus"`
		ExtraInfo string      `json:"extraInfo"`
		Status    interface{} `json:"status"`
		Title     string      `json:"title"`
		Detail    string      `json:"detail"`
	}
	if err := json.Unmarshal(body, &r); err != nil {
		return "", fmt.Errorf("WalletProvider.Broadcast: ARC returned a non-JSON body: %s", string(body))
	}
	if code, ok := r.Status.(float64); ok && (code < 200 || code > 299) {
		return "", fmt.Errorf("WalletProvider.Broadcast: ARC broadcast failed (status %v): %s",
			code, strings.TrimSpace(r.Title+" "+r.Detail))
	}
	st := strings.ToUpper(r.TxStatus)
	if arcRejectedTxStatuses[st] || strings.Contains(st, "ORPHAN") ||
		strings.Contains(strings.ToUpper(r.ExtraInfo), "ORPHAN") {
		return "", fmt.Errorf("WalletProvider.Broadcast: ARC did not accept the transaction (txStatus %s): %s",
			r.TxStatus, r.ExtraInfo)
	}
	if r.Txid == nil || *r.Txid == "" {
		return "", fmt.Errorf("WalletProvider.Broadcast: ARC response carries no txid: %s", string(body))
	}
	if strings.ToLower(*r.Txid) != localTxid {
		return "", fmt.Errorf("WalletProvider.Broadcast: ARC reported txid %s but the transaction sent has txid %s",
			*r.Txid, localTxid)
	}
	return localTxid, nil
}

// GetTransaction fetches transaction data. Checks local cache first, then
// attempts the overlay service if configured.
func (p *WalletProvider) GetTransaction(txid string) (*TransactionData, error) {
	rawHex, err := p.GetRawTransaction(txid)
	if err != nil {
		return nil, fmt.Errorf("WalletProvider.GetTransaction: %w", err)
	}

	// Parse raw hex into TransactionData using go-sdk.
	tx, err := parseRawTxBounded(rawHex)
	if err != nil {
		return nil, fmt.Errorf("WalletProvider.GetTransaction: parsing tx: %w", err)
	}

	inputs := make([]TxInput, len(tx.Inputs))
	for i, inp := range tx.Inputs {
		var scriptHex string
		if inp.UnlockingScript != nil {
			scriptHex = hex.EncodeToString(*inp.UnlockingScript)
		}
		inputs[i] = TxInput{
			Txid:        inp.SourceTXID.String(),
			OutputIndex: int(inp.SourceTxOutIndex),
			Script:      scriptHex,
			Sequence:    inp.SequenceNumber,
		}
	}

	outputs := make([]TxOutput, len(tx.Outputs))
	for i, out := range tx.Outputs {
		var scriptHex string
		if out.LockingScript != nil {
			scriptHex = hex.EncodeToString(*out.LockingScript)
		}
		outputs[i] = TxOutput{
			Satoshis: int64(out.Satoshis),
			Script:   scriptHex,
		}
	}

	return &TransactionData{
		Txid:     txid,
		Version:  int(tx.Version),
		Inputs:   inputs,
		Outputs:  outputs,
		Locktime: int(tx.LockTime),
		Raw:      rawHex,
	}, nil
}

// GetContractUtxo returns nil — wallet-based providers do not support
// contract UTXO lookup by script hash.
func (p *WalletProvider) GetContractUtxo(scriptHash string) (*UTXO, error) {
	return nil, nil
}

// verifyRawTxTxid refuses rawHex unless it is non-empty hex whose reversed
// double SHA-256 is txid (F-0584). The overlay service is untrusted, and the
// cache can be filled by a path that did not check.
func verifyRawTxTxid(txid, rawHex string) error {
	raw, err := hex.DecodeString(rawHex)
	if err != nil || len(raw) == 0 {
		return fmt.Errorf("the bytes held for transaction %s are not a non-empty hex string", txid)
	}
	first := sha256.Sum256(raw)
	second := sha256.Sum256(first[:])
	for i, j := 0, len(second)-1; i < j; i, j = i+1, j-1 {
		second[i], second[j] = second[j], second[i]
	}
	if got := hex.EncodeToString(second[:]); got != strings.ToLower(txid) {
		return fmt.Errorf("txid mismatch: the bytes hash to %s, requested %s", got, txid)
	}
	return nil
}

// GetRawTransaction returns the raw hex of a transaction. Checks the local
// cache first, then the overlay service. Bytes from either must hash to txid
// (F-0584); an overlay failure other than a 404 is reported as what it is.
func (p *WalletProvider) GetRawTransaction(txid string) (string, error) {
	p.mu.Lock()
	cached, ok := p.txCache[txid]
	p.mu.Unlock()
	if ok {
		if err := verifyRawTxTxid(txid, cached); err != nil {
			return "", fmt.Errorf("WalletProvider.GetRawTransaction: cached tx: %w", err)
		}
		return cached, nil
	}

	// Try overlay service if configured.
	if p.overlayUrl != "" {
		url := strings.TrimRight(p.overlayUrl, "/") + "/api/tx/" + txid + "/hex"
		resp, err := p.client.Get(url)
		if err != nil {
			return "", fmt.Errorf("WalletProvider.GetRawTransaction: overlay request failed: %w", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return "", fmt.Errorf("WalletProvider.GetRawTransaction: reading the overlay response: %w", err)
			}
			rawHex := strings.TrimSpace(string(body))
			if err := verifyRawTxTxid(txid, rawHex); err != nil {
				return "", fmt.Errorf("WalletProvider.GetRawTransaction: overlay answer: %w", err)
			}
			p.mu.Lock()
			p.txCache[txid] = rawHex
			p.mu.Unlock()
			return rawHex, nil
		}
		if resp.StatusCode != http.StatusNotFound {
			return "", fmt.Errorf("WalletProvider.GetRawTransaction: overlay returned HTTP %d for transaction %s", resp.StatusCode, txid)
		}
	}

	return "", fmt.Errorf("WalletProvider.GetRawTransaction: transaction %s not found", txid)
}

// EnsureFunding checks that the signer's address has at least minSatoshis
// available. If the balance is insufficient, it creates a funding UTXO
// via the wallet's CreateAction.
func (p *WalletProvider) EnsureFunding(minSatoshis int64) error {
	if p.signer == nil {
		return fmt.Errorf("WalletProvider.EnsureFunding: no signer configured")
	}

	address, err := p.signer.GetAddress()
	if err != nil {
		return fmt.Errorf("WalletProvider.EnsureFunding: getting address: %w", err)
	}

	utxos, err := p.GetUtxos(address)
	if err != nil {
		return fmt.Errorf("WalletProvider.EnsureFunding: listing UTXOs: %w", err)
	}

	var total int64
	for _, u := range utxos {
		total += u.Satoshis
	}

	if total >= minSatoshis {
		return nil // already funded
	}

	// Build a P2PKH locking script for the signer's address.
	lockingScript := BuildP2PKHScript(address)

	_, err = p.wallet.CreateAction("fund contract deployment", []WalletActionOutput{
		{
			LockingScript: lockingScript,
			Satoshis:      minSatoshis,
			Description:   "funding for contract deployment",
			Basket:        p.basket,
			Tags:          []string{p.fundingTag},
		},
	})
	if err != nil {
		return fmt.Errorf("WalletProvider.EnsureFunding: creating funding action: %w", err)
	}

	return nil
}

// ---------------------------------------------------------------------------
// WalletSigner — Signer backed by a BRC-100 WalletClient
// ---------------------------------------------------------------------------

// WalletSignerOptions configures a WalletSigner.
type WalletSignerOptions struct {
	ProtocolID [2]interface{} // e.g., {2, "my app"}
	KeyID      string         // e.g., "1"
	Wallet     WalletClient
}

// WalletSigner implements the Signer interface by delegating key operations
// to a BRC-100 WalletClient.
type WalletSigner struct {
	protocolID   [2]interface{}
	keyID        string
	wallet       WalletClient
	cachedPubKey string
	mu           sync.Mutex
}

// NewWalletSigner creates a new WalletSigner with the given options.
func NewWalletSigner(opts WalletSignerOptions) *WalletSigner {
	return &WalletSigner{
		protocolID: opts.ProtocolID,
		keyID:      opts.KeyID,
		wallet:     opts.Wallet,
	}
}

// GetPublicKey returns the hex-encoded compressed public key from the wallet.
// The result is cached after the first call.
func (s *WalletSigner) GetPublicKey() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.cachedPubKey != "" {
		return s.cachedPubKey, nil
	}

	pubKey, err := s.wallet.GetPublicKey(s.protocolID, s.keyID)
	if err != nil {
		return "", fmt.Errorf("WalletSigner.GetPublicKey: %w", err)
	}
	s.cachedPubKey = pubKey
	return pubKey, nil
}

// GetAddress returns the BSV P2PKH address derived from the wallet's public key.
// Computes hash160 of the compressed public key and encodes as a Base58Check address.
func (s *WalletSigner) GetAddress() (string, error) {
	pubKeyHex, err := s.GetPublicKey()
	if err != nil {
		return "", fmt.Errorf("WalletSigner.GetAddress: %w", err)
	}

	pubKeyBytes, err := hex.DecodeString(pubKeyHex)
	if err != nil {
		return "", fmt.Errorf("WalletSigner.GetAddress: invalid pubkey hex: %w", err)
	}

	// Use go-sdk's address derivation from raw public key bytes.
	pubKey, err := script.NewAddressFromPublicKeyHash(walletHash160(pubKeyBytes), true)
	if err != nil {
		return "", fmt.Errorf("WalletSigner.GetAddress: address derivation failed: %w", err)
	}
	return pubKey.AddressString, nil
}

// Sign signs a transaction input by computing the BIP-143 sighash locally
// and delegating the actual ECDSA signing to the wallet.
func (s *WalletSigner) Sign(txHex string, inputIndex int, subscript string, satoshis int64, sigHashType *int) (string, error) {
	flag := sighash.AllForkID
	if sigHashType != nil {
		flag = sighash.Flag(*sigHashType)
	}

	// F-040: the subscript is the BIP-143 scriptCode. An empty one yields a
	// signature no OP_CHECKSIG accepts, so refuse it instead of signing.
	if subscript == "" {
		return "", fmt.Errorf("WalletSigner.Sign: refusing to sign input %d with an empty subscript (scriptCode); pass the locking script of the UTXO being spent", inputIndex)
	}

	tx, err := parseRawTxBounded(txHex)
	if err != nil {
		return "", fmt.Errorf("WalletSigner.Sign: failed to parse transaction: %w", err)
	}

	if inputIndex < 0 || inputIndex >= len(tx.Inputs) {
		return "", fmt.Errorf("WalletSigner.Sign: input index %d out of range (tx has %d inputs)", inputIndex, len(tx.Inputs))
	}

	lockScript, err := script.NewFromHex(subscript)
	if err != nil {
		return "", fmt.Errorf("WalletSigner.Sign: failed to parse subscript: %w", err)
	}

	tx.Inputs[inputIndex].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis:      uint64(satoshis),
		LockingScript: lockScript,
	})

	sigHashBytes, err := tx.CalcInputSignatureHash(uint32(inputIndex), flag)
	if err != nil {
		return "", fmt.Errorf("WalletSigner.Sign: sighash computation failed: %w", err)
	}

	// Delegate signing to the wallet.
	derBytes, err := s.wallet.CreateSignature(sigHashBytes, s.protocolID, s.keyID)
	if err != nil {
		return "", fmt.Errorf("WalletSigner.Sign: wallet signing failed: %w", err)
	}

	// Append sighash flag byte.
	result := append(derBytes, byte(flag))
	return hex.EncodeToString(result), nil
}

// ---------------------------------------------------------------------------
// DeployWithWallet — deploy a contract using a WalletProvider
// ---------------------------------------------------------------------------

// DeployWithWalletOptions configures a wallet-based deployment.
type DeployWithWalletOptions struct {
	Satoshis    int64
	Description string
	Basket      string
	Tags        []string
	// AcknowledgeUnsound names the builtins the caller accepts despite the
	// compiler not claiming they are sound (R-062). Required — naming each one
	// — when the artifact declares UnsoundPrimitives; ignored otherwise. Same
	// mechanism and same error as DeployOptions.AcknowledgeUnsound on Deploy.
	AcknowledgeUnsound []string
}

// DeployWithWalletResult is the result of a wallet-based deployment.
type DeployWithWalletResult struct {
	Txid  string
	RawTx string
}

// DeployWithWallet deploys the contract by creating a wallet action with
// the contract's locking script as an output. The wallet handles funding
// and transaction construction.
//
// The provider must be a *WalletProvider.
func (c *RunarContract) DeployWithWallet(options *DeployWithWalletOptions) (*DeployWithWalletResult, error) {
	wp, ok := c.provider.(*WalletProvider)
	if !ok {
		return nil, fmt.Errorf("RunarContract.DeployWithWallet: provider must be a *WalletProvider")
	}

	lockingScript := c.GetLockingScript()
	if lockingScript == "" {
		return nil, fmt.Errorf("RunarContract.DeployWithWallet: empty locking script")
	}

	// DoS-bound: reject pathological scripts BEFORE involving the wallet. Deploy
	// has run this since it was added; the wallet path never did.
	if guardErr := assertScriptHexUnderLimit(
		lockingScript, MaxScriptBytes,
		c.Artifact.ContractName+".DeployWithWallet",
	); guardErr != nil {
		return nil, guardErr
	}

	// R-062: the wallet is a SECOND funding path, and it must make the same
	// decision Deploy makes — refuse to fund a script reaching a builtin the
	// compiler does not claim is sound unless the caller says so here. Before
	// CreateAction, so no wallet is ever asked for the coins.
	if guardErr := assertUnsoundPrimitivesAcknowledged(
		c.Artifact, options.AcknowledgeUnsound,
		c.Artifact.ContractName+".DeployWithWallet",
	); guardErr != nil {
		return nil, guardErr
	}

	satoshis := options.Satoshis
	if satoshis <= 0 {
		satoshis = 1
	}

	description := options.Description
	if description == "" {
		description = "deploy " + c.Artifact.ContractName
	}

	basket := options.Basket
	if basket == "" {
		basket = wp.basket
	}

	result, err := wp.wallet.CreateAction(description, []WalletActionOutput{
		{
			LockingScript: lockingScript,
			Satoshis:      satoshis,
			Description:   "contract output",
			Basket:        basket,
			Tags:          options.Tags,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("RunarContract.DeployWithWallet: creating action: %w", err)
	}

	// Track the deployed UTXO.
	c.currentUtxo = &UTXO{
		Txid:        result.Txid,
		OutputIndex: 0,
		Satoshis:    satoshis,
		Script:      lockingScript,
	}

	// Cache the raw transaction for later lookups.
	if result.RawTx != "" {
		wp.mu.Lock()
		wp.txCache[result.Txid] = result.RawTx
		wp.mu.Unlock()
	}

	return &DeployWithWalletResult{
		Txid:  result.Txid,
		RawTx: result.RawTx,
	}, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// walletHash160 computes RIPEMD160(SHA256(data)).
func walletHash160(data []byte) []byte {
	h256 := sha256.Sum256(data)
	r := ripemd160.New()
	r.Write(h256[:])
	return r.Sum(nil)
}

// walletHash160Hex computes RIPEMD160(SHA256(data)) and returns hex.
func walletHash160Hex(data []byte) string {
	return hex.EncodeToString(walletHash160(data))
}

// parseOutpointStrict parses "txid.vout" and refuses anything else: the txid
// must be 64 hex characters and the vout a plain decimal that fits in 32 bits.
// A malformed wallet listing is an error instead of a funding input at
// vout 0 (F-0582).
func parseOutpointStrict(outpoint string) (string, int, error) {
	parts := strings.Split(outpoint, ".")
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("malformed outpoint %q: want \"<txid>.<vout>\"", outpoint)
	}
	if len(parts[0]) != 64 || !isHex(parts[0]) {
		return "", 0, fmt.Errorf("malformed outpoint %q: txid must be 64 hex characters", outpoint)
	}
	idx, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return "", 0, fmt.Errorf("malformed outpoint %q: vout is not a 32-bit decimal: %w", outpoint, err)
	}
	return parts[0], int(idx), nil
}
