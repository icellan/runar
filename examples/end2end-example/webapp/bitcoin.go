package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"sync/atomic"
	"time"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	crypto "github.com/bsv-blockchain/go-sdk/primitives/hash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
)

var rpcID atomic.Int64

func rpcURL() string {
	if v := os.Getenv("RPC_URL"); v != "" {
		return v
	}
	return "http://localhost:18332"
}

func rpcUser() string {
	if v := os.Getenv("RPC_USER"); v != "" {
		return v
	}
	return "bitcoin"
}

func rpcPass() string {
	if v := os.Getenv("RPC_PASS"); v != "" {
		return v
	}
	return "bitcoin"
}

type rpcRequest struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      int64       `json:"id"`
	Method  string      `json:"method"`
	Params  interface{} `json:"params"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Error makes a node's JSON-RPC error object an error value. rpcCall wraps it,
// so errors.As(err, new(*rpcError)) tells a caller the node received the
// request and answered it, as opposed to a transport failure or an unreadable
// reply, where the request's effect is unknown (F-0100).
func (e *rpcError) Error() string { return fmt.Sprintf("%s (code %d)", e.Message, e.Code) }

// rpcTimeout bounds one node call, body read included (F-1383). The handlers
// call the node while holding the game lock. A call that times out is one whose
// effect is unknown, which the broadcast paths already handle (F-0100).
var rpcTimeout = 30 * time.Second

func rpcCall(method string, params ...interface{}) (json.RawMessage, error) {
	if params == nil {
		params = []interface{}{}
	}

	// F-0699: a misconfigured RPC_URL is a local error, not a nil-request panic,
	// and nothing reaches the transport until the URL is usable.
	endpoint := rpcURL()
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("RPC %s: invalid RPC_URL %q: %w", method, endpoint, err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("RPC %s: invalid RPC_URL %q: want an http or https URL with a host", method, endpoint)
	}

	body, err := json.Marshal(rpcRequest{
		JSONRPC: "1.0",
		ID:      rpcID.Add(1),
		Method:  method,
		Params:  params,
	})
	if err != nil {
		return nil, fmt.Errorf("RPC %s: encode request: %w", method, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("RPC %s: invalid RPC_URL %q: %w", method, endpoint, err)
	}
	req.SetBasicAuth(rpcUser(), rpcPass())
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("RPC %s: %w", method, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("RPC %s: read reply: %w", method, err)
	}
	var rpcResp rpcResponse
	jsonErr := json.Unmarshal(respBody, &rpcResp)
	if resp.StatusCode != 200 {
		// bitcoind sends RPC errors as HTTP 500 (404 for an unknown method,
		// 400 for a bad request) with a JSON error body. Keep that error object
		// typed: it means the node answered. Any other status (a gateway's
		// 502/504, say) is not taken as the node's answer even if its body
		// looks like one.
		bitcoindStatus := resp.StatusCode == http.StatusInternalServerError ||
			resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest
		if bitcoindStatus && jsonErr == nil && rpcResp.Error != nil {
			return nil, fmt.Errorf("RPC %s HTTP %d: %w", method, resp.StatusCode, rpcResp.Error)
		}
		// The body goes to the server log only: these errors reach the
		// browser (F-1746).
		log.Printf("RPC %s HTTP %d: %.500q", method, resp.StatusCode, respBody)
		return nil, fmt.Errorf("RPC %s HTTP %d", method, resp.StatusCode)
	}

	if jsonErr != nil {
		return nil, fmt.Errorf("RPC %s: bad JSON: %w", method, jsonErr)
	}

	if rpcResp.Error != nil {
		return nil, fmt.Errorf("RPC %s: %w", method, rpcResp.Error)
	}

	return rpcResp.Result, nil
}

// decodeResult decodes a successful JSON-RPC envelope's result into v. A
// result of the wrong shape, and a null one (which json.Unmarshal would accept
// into a struct or slice without touching it), is an error naming the method,
// not a zero value: the node did answer, so the caller must not treat it as a
// usable reply (F-0752).
func decodeResult(method string, result json.RawMessage, v interface{}) error {
	if bytes.Equal(bytes.TrimSpace(result), []byte("null")) {
		return fmt.Errorf("RPC %s: unreadable result %s: null", method, string(result))
	}
	if err := json.Unmarshal(result, v); err != nil {
		return fmt.Errorf("RPC %s: unreadable result %s: %w", method, string(result), err)
	}
	return nil
}

// decodeTxid decodes a result that must be a 64-hex-digit transaction id.
func decodeTxid(method string, result json.RawMessage) (string, error) {
	var txid string
	if err := decodeResult(method, result, &txid); err != nil {
		return "", err
	}
	if b, err := hex.DecodeString(txid); err != nil || len(b) != 32 {
		return "", fmt.Errorf("RPC %s: unreadable result %s: not a 32-byte hex transaction id", method, string(result))
	}
	return txid, nil
}

// rpcTx is the part of getrawtransaction's verbose result the lookups read.
type rpcTx struct {
	Vout []struct {
		Value        float64 `json:"value"`
		N            uint32  `json:"n"`
		ScriptPubKey struct {
			Hex string `json:"hex"`
		} `json:"scriptPubKey"`
	} `json:"vout"`
}

// maxSupplyBTC bounds an output value a node can plausibly report.
const maxSupplyBTC = 21e6

// decodeTx decodes a verbose getrawtransaction result: a JSON object that
// carries a vout array whose values are in range. `{}` or an array would
// otherwise decode into an empty transaction without error.
func decodeTx(method string, result json.RawMessage) (*rpcTx, error) {
	var tx rpcTx
	if err := decodeResult(method, result, &tx); err != nil {
		return nil, err
	}
	if tx.Vout == nil {
		return nil, fmt.Errorf("RPC %s: unreadable result %s: no vout", method, string(result))
	}
	for i, v := range tx.Vout {
		if math.IsNaN(v.Value) || v.Value < 0 || v.Value > maxSupplyBTC {
			return nil, fmt.Errorf("RPC %s: unreadable result %s: output %d value %v is out of range", method, string(result), i, v.Value)
		}
	}
	return &tx, nil
}

// satsOf converts a decodeTx-validated BTC value to satoshis.
func satsOf(btc float64) uint64 { return uint64(math.Round(btc * 1e8)) }

func mine(nBlocks int) error {
	var hashes []string // block hashes; the result must at least be an array
	result, err := rpcCall("generate", nBlocks)
	if err == nil {
		err = decodeResult("generate", result, &hashes)
	}
	if err != nil {
		addr, err2 := rpcCall("getnewaddress")
		if err2 != nil {
			return fmt.Errorf("mine: %w", err)
		}
		var addrStr string
		if err := decodeResult("getnewaddress", addr, &addrStr); err != nil {
			return fmt.Errorf("mine: %w", err)
		}
		if addrStr == "" {
			return fmt.Errorf("mine: RPC getnewaddress: unreadable result %s: empty address", string(addr))
		}
		result, err = rpcCall("generatetoaddress", nBlocks, addrStr)
		if err == nil {
			err = decodeResult("generatetoaddress", result, &hashes)
		}
	}
	return err
}

type UTXO struct {
	Txid     string
	Vout     uint32
	Satoshis uint64
	Script   string
}

type Wallet struct {
	PrivKey   *ec.PrivateKey
	PubKey    *ec.PublicKey
	PubKeyHex string
	Address   string
	P2PKH     string
	Balance   int64
}

func newWallet() (*Wallet, error) {
	privKey, err := ec.NewPrivateKey()
	if err != nil {
		return nil, err
	}

	pubKey := privKey.PubKey()
	pubKeyHex := hex.EncodeToString(pubKey.Compressed())

	addr, err := script.NewAddressFromPublicKey(pubKey, false)
	if err != nil {
		return nil, err
	}

	pkh := crypto.Hash160(pubKey.Compressed())
	p2pkh := "76a914" + hex.EncodeToString(pkh) + "88ac"

	return &Wallet{
		PrivKey:   privKey,
		PubKey:    pubKey,
		PubKeyHex: pubKeyHex,
		Address:   addr.AddressString,
		P2PKH:     p2pkh,
		Balance:   0,
	}, nil
}

func fundWallet(address string, btcAmount float64) (string, error) {
	result, err := rpcCall("sendtoaddress", address, btcAmount)
	if err != nil {
		return "", err
	}
	return decodeTxid("sendtoaddress", result)
}

func findUTXO(txid, expectedScript string) (*UTXO, error) {
	result, err := rpcCall("getrawtransaction", txid, true)
	if err != nil {
		return nil, err
	}

	tx, err := decodeTx("getrawtransaction", result)
	if err != nil {
		return nil, err
	}

	for _, v := range tx.Vout {
		if v.ScriptPubKey.Hex == expectedScript {
			sats := satsOf(v.Value)
			return &UTXO{
				Txid:     txid,
				Vout:     v.N,
				Satoshis: sats,
				Script:   v.ScriptPubKey.Hex,
			}, nil
		}
	}

	return nil, fmt.Errorf("no output matching script in TX %s", txid)
}

// buildFundingTx locks contractSats in the contract. Each wallet pays its own
// half of the stake (Alice contractSats/2, Bob the remainder) out of its own
// input and gets its own surplus back as change (F-0750); the inputs are never
// pooled, so a wallet cannot subsidise the other's stake or have its surplus
// handed over as change. No fee is deducted, as before (regtest relays it), so
// each wallet's fee share is zero.
func buildFundingTx(alice, bob *Wallet, aliceUTXO, bobUTXO *UTXO, lockingScriptHex string, contractSats uint64) (string, error) {
	// Refuse before any unsigned subtraction below can wrap to ~2^64 (F-0511).
	aliceStake := contractSats / 2
	bobStake := contractSats - aliceStake
	if aliceUTXO.Satoshis < aliceStake {
		return "", fmt.Errorf("insufficient funds: alice's input is %d sats but her share of the stake is %d",
			aliceUTXO.Satoshis, aliceStake)
	}
	if bobUTXO.Satoshis < bobStake {
		return "", fmt.Errorf("insufficient funds: bob's input is %d sats but his share of the stake is %d",
			bobUTXO.Satoshis, bobStake)
	}

	tx := transaction.NewTransaction()

	aliceUnlocker, err := p2pkh.Unlock(alice.PrivKey, nil)
	if err != nil {
		return "", fmt.Errorf("alice unlocker: %w", err)
	}
	if err := tx.AddInputFrom(aliceUTXO.Txid, aliceUTXO.Vout, aliceUTXO.Script, aliceUTXO.Satoshis, aliceUnlocker); err != nil {
		return "", fmt.Errorf("add alice input: %w", err)
	}

	bobUnlocker, err := p2pkh.Unlock(bob.PrivKey, nil)
	if err != nil {
		return "", fmt.Errorf("bob unlocker: %w", err)
	}
	if err := tx.AddInputFrom(bobUTXO.Txid, bobUTXO.Vout, bobUTXO.Script, bobUTXO.Satoshis, bobUnlocker); err != nil {
		return "", fmt.Errorf("add bob input: %w", err)
	}

	lockScript, err := script.NewFromHex(lockingScriptHex)
	if err != nil {
		return "", fmt.Errorf("parse lock script: %w", err)
	}
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      contractSats,
		LockingScript: lockScript,
	})

	if aliceChange := aliceUTXO.Satoshis - aliceStake; aliceChange > 546 {
		aliceChangeScript, _ := script.NewFromHex(alice.P2PKH)
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      aliceChange,
			LockingScript: aliceChangeScript,
		})
	}
	if bobChange := bobUTXO.Satoshis - bobStake; bobChange > 546 {
		bobChangeScript, _ := script.NewFromHex(bob.P2PKH)
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      bobChange,
			LockingScript: bobChangeScript,
		})
	}

	if err := tx.Sign(); err != nil {
		return "", fmt.Errorf("sign funding tx: %w", err)
	}

	return tx.String(), nil
}

func broadcastTx(txHex string) (string, error) {
	result, err := rpcCall("sendrawtransaction", txHex)
	if err != nil {
		return "", err
	}
	return decodeTxid("sendrawtransaction", result)
}

func findAllUTXOs(txid, expectedScript string) ([]*UTXO, error) {
	result, err := rpcCall("getrawtransaction", txid, true)
	if err != nil {
		return nil, err
	}

	tx, err := decodeTx("getrawtransaction", result)
	if err != nil {
		return nil, err
	}

	var utxos []*UTXO
	for _, v := range tx.Vout {
		if v.ScriptPubKey.Hex == expectedScript {
			sats := satsOf(v.Value)
			utxos = append(utxos, &UTXO{
				Txid:     txid,
				Vout:     v.N,
				Satoshis: sats,
				Script:   v.ScriptPubKey.Hex,
			})
		}
	}
	return utxos, nil
}

// pushMinimal appends data with the shortest push a strict (MINIMALDATA) node
// accepts: OP_0 for empty, OP_1..OP_16 / OP_1NEGATE for those single bytes.
// AppendPushData always uses a length prefix, which such a node rejects.
func pushMinimal(s *script.Script, data []byte) error {
	switch {
	case len(data) == 0:
		return s.AppendOpcodes(script.Op0)
	case len(data) == 1 && data[0] >= 1 && data[0] <= 16:
		return s.AppendOpcodes(script.Op1 + data[0] - 1)
	case len(data) == 1 && data[0] == 0x81:
		return s.AppendOpcodes(script.Op1NEGATE)
	default:
		return s.AppendPushData(data)
	}
}

// scriptNum is the minimal Script-number encoding of a non-negative v.
func scriptNum(v *big.Int) []byte {
	b := leBytes(v)
	if len(b) > 0 && b[len(b)-1]&0x80 != 0 {
		b = append(b, 0x00)
	}
	return b
}

// Contract slots of PriceBet.settle's two signature parameters.
const (
	aliceSigSlot = 0 // checked when price > strikePrice
	bobSigSlot   = 1 // checked otherwise
)

// buildSettleTx spends a PriceBet through settle(price, rabinSig, padding,
// aliceSig, bobSig) — the oracle path (F-162). Only the winner signs: signer's
// signature goes in signerSlot and the other, unchecked, slot is left empty,
// so the loser's cooperation is not needed.
func buildSettleTx(contractUTXO *UTXO, payToP2PKH string, contractSats uint64,
	price int64, rabinSig, padding *big.Int, signer *Wallet, signerSlot int) (string, error) {
	tx := transaction.NewTransaction()

	if err := tx.AddInputFrom(contractUTXO.Txid, contractUTXO.Vout, contractUTXO.Script, contractSats, nil); err != nil {
		return "", fmt.Errorf("add contract input: %w", err)
	}

	payTo, err := script.NewFromHex(payToP2PKH)
	if err != nil {
		return "", fmt.Errorf("parse payout script: %w", err)
	}
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      contractSats,
		LockingScript: payTo,
	})

	sigHash, err := tx.CalcInputSignatureHash(0, sighash.AllForkID)
	if err != nil {
		return "", fmt.Errorf("calc sighash: %w", err)
	}
	sig, err := signer.PrivKey.Sign(sigHash)
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	slots := [2][]byte{}
	slots[signerSlot] = append(sig.Serialize(), byte(sighash.AllForkID))

	unlock := &script.Script{}
	for _, push := range [][]byte{
		scriptNum(big.NewInt(price)),
		leBytes(rabinSig),
		leBytes(padding),
		slots[aliceSigSlot],
		slots[bobSigSlot],
	} {
		if err := pushMinimal(unlock, push); err != nil {
			return "", err
		}
	}
	// Method selector: settle is PriceBet's first public method.
	if err := unlock.AppendOpcodes(script.Op0); err != nil {
		return "", err
	}
	tx.Inputs[0].UnlockingScript = unlock

	return tx.String(), nil
}
