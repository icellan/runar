package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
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

// rpcTimeout bounds every upstream RPC (F-1163). A variable so tests can shorten it.
var rpcTimeout = 30 * time.Second

// OP_PUSH_TX uses a well-known keypair (private key = 1, public key = G)
// to prove a pushed BIP-143 preimage matches the spending transaction.
var (
	opPushTxKey *ec.PrivateKey
)

func init() {
	keyBytes := make([]byte, 32)
	keyBytes[31] = 1
	opPushTxKey, _ = ec.PrivateKeyFromBytes(keyBytes)
}

func signOpPushTx(tx *transaction.Transaction, inputIdx uint32) (sigBytes []byte, preimage []byte, err error) {
	preimage, err = tx.CalcInputPreimage(inputIdx, sighash.AllForkID)
	if err != nil {
		return nil, nil, fmt.Errorf("calc preimage: %w", err)
	}

	hash := crypto.Sha256d(preimage)

	sig, err := opPushTxKey.Sign(hash)
	if err != nil {
		return nil, nil, fmt.Errorf("sign: %w", err)
	}

	sigBytes = append(sig.Serialize(), byte(sighash.AllForkID))
	return sigBytes, preimage, nil
}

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

func rpcCall(method string, params ...interface{}) (json.RawMessage, error) {
	return rpcCallContext(context.Background(), method, params...)
}

// rpcCallContext is rpcCall bound to ctx and to rpcTimeout, whichever ends
// first (F-1163). The deadline covers the response body read as well as the
// connection, and the wallet handlers call this while holding the table lock,
// so a node that never answers costs one bounded error, not a frozen table.
func rpcCallContext(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	if params == nil {
		params = []interface{}{}
	}

	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()

	body, _ := json.Marshal(rpcRequest{
		JSONRPC: "1.0",
		ID:      rpcID.Add(1),
		Method:  method,
		Params:  params,
	})

	req, err := http.NewRequestWithContext(ctx, "POST", rpcURL(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("RPC %s: build request: %w", method, err)
	}
	req.SetBasicAuth(rpcUser(), rpcPass())
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("RPC %s: %w", method, err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("RPC %s HTTP %d: %s", method, resp.StatusCode, string(respBody))
	}

	var rpcResp rpcResponse
	if err := json.Unmarshal(respBody, &rpcResp); err != nil {
		return nil, fmt.Errorf("RPC %s: bad JSON: %w", method, err)
	}

	if rpcResp.Error != nil {
		return nil, fmt.Errorf("RPC %s: %s", method, rpcResp.Error.Message)
	}

	return rpcResp.Result, nil
}

func mine(nBlocks int) error {
	_, err := rpcCall("generate", nBlocks)
	if err != nil {
		addr, err2 := rpcCall("getnewaddress")
		if err2 != nil {
			return fmt.Errorf("mine: %w", err)
		}
		var addrStr string
		json.Unmarshal(addr, &addrStr)
		_, err = rpcCall("generatetoaddress", nBlocks, addrStr)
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
	var txid string
	json.Unmarshal(result, &txid)
	return txid, nil
}

func findUTXO(txid, expectedScript string) (*UTXO, error) {
	result, err := rpcCall("getrawtransaction", txid, true)
	if err != nil {
		return nil, err
	}

	var tx struct {
		Vout []struct {
			Value        float64 `json:"value"`
			N            uint32  `json:"n"`
			ScriptPubKey struct {
				Hex string `json:"hex"`
			} `json:"scriptPubKey"`
		} `json:"vout"`
	}
	json.Unmarshal(result, &tx)

	for _, v := range tx.Vout {
		if v.ScriptPubKey.Hex == expectedScript {
			sats := uint64(v.Value*1e8 + 0.5)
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

func findAllUTXOs(txid, expectedScript string) ([]*UTXO, error) {
	result, err := rpcCall("getrawtransaction", txid, true)
	if err != nil {
		return nil, err
	}

	var tx struct {
		Vout []struct {
			Value        float64 `json:"value"`
			N            uint32  `json:"n"`
			ScriptPubKey struct {
				Hex string `json:"hex"`
			} `json:"scriptPubKey"`
		} `json:"vout"`
	}
	json.Unmarshal(result, &tx)

	var utxos []*UTXO
	for _, v := range tx.Vout {
		if v.ScriptPubKey.Hex == expectedScript {
			sats := uint64(v.Value*1e8 + 0.5)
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

// outputsPaying returns the outputs of the transaction txHex that pay
// p2pkhHex, as UTXOs under the transaction's own txid. It reads the
// transaction this app built and broadcast, so it does not depend on a node
// lookup that can fail or come back empty (F-0220).
func outputsPaying(txHex, p2pkhHex string) ([]*UTXO, error) {
	tx, err := transaction.NewTransactionFromHex(txHex)
	if err != nil {
		return nil, fmt.Errorf("parse built transaction: %w", err)
	}
	txid := tx.TxID().String()
	var utxos []*UTXO
	for i, o := range tx.Outputs {
		if o.LockingScript != nil && o.LockingScript.String() == p2pkhHex {
			utxos = append(utxos, &UTXO{Txid: txid, Vout: uint32(i), Satoshis: o.Satoshis, Script: p2pkhHex})
		}
	}
	return utxos, nil
}

func buildFundingTx(funder *Wallet, funderUTXO *UTXO, lockingScriptHex string, contractSats uint64) (string, error) {
	// The change below is unsigned arithmetic: an input short of the stake
	// would wrap to ~2^64 and be paid out as change (F-0511).
	if funderUTXO.Satoshis < contractSats {
		return "", fmt.Errorf("insufficient funds: input holds %d sats but the contract needs %d",
			funderUTXO.Satoshis, contractSats)
	}

	tx := transaction.NewTransaction()

	unlocker, err := p2pkh.Unlock(funder.PrivKey, nil)
	if err != nil {
		return "", fmt.Errorf("unlocker: %w", err)
	}
	if err := tx.AddInputFrom(funderUTXO.Txid, funderUTXO.Vout, funderUTXO.Script, funderUTXO.Satoshis, unlocker); err != nil {
		return "", fmt.Errorf("add input: %w", err)
	}

	lockScript, err := script.NewFromHex(lockingScriptHex)
	if err != nil {
		return "", fmt.Errorf("parse lock script: %w", err)
	}
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      contractSats,
		LockingScript: lockScript,
	})

	changeSats := funderUTXO.Satoshis - contractSats
	if changeSats > 546 {
		changeScript, _ := script.NewFromHex(funder.P2PKH)
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      changeSats,
			LockingScript: changeScript,
		})
	}

	if err := tx.Sign(); err != nil {
		return "", fmt.Errorf("sign funding tx: %w", err)
	}

	return tx.String(), nil
}

// buildDualFundingTx locks playerStake + houseStake in the contract and returns
// each party's change from its OWN input: the player gets playerUTXO minus
// playerStake, the house gets houseUTXO minus houseStake (F-0076: the change
// used to be pooled and split 50/50, paying house funds to the player). Like
// buildFundingTx it pays no fee. A change amount at or below dust is dropped.
func buildDualFundingTx(player, house *Wallet, playerUTXO, houseUTXO *UTXO, lockingScriptHex string, playerStake, houseStake uint64) (string, error) {
	if playerUTXO.Satoshis < playerStake {
		return "", fmt.Errorf("player input %d sats is below the player stake %d", playerUTXO.Satoshis, playerStake)
	}
	if houseUTXO.Satoshis < houseStake {
		return "", fmt.Errorf("house input %d sats is below the house stake %d", houseUTXO.Satoshis, houseStake)
	}

	tx := transaction.NewTransaction()

	playerUnlocker, err := p2pkh.Unlock(player.PrivKey, nil)
	if err != nil {
		return "", fmt.Errorf("player unlocker: %w", err)
	}
	if err := tx.AddInputFrom(playerUTXO.Txid, playerUTXO.Vout, playerUTXO.Script, playerUTXO.Satoshis, playerUnlocker); err != nil {
		return "", fmt.Errorf("add player input: %w", err)
	}

	houseUnlocker, err := p2pkh.Unlock(house.PrivKey, nil)
	if err != nil {
		return "", fmt.Errorf("house unlocker: %w", err)
	}
	if err := tx.AddInputFrom(houseUTXO.Txid, houseUTXO.Vout, houseUTXO.Script, houseUTXO.Satoshis, houseUnlocker); err != nil {
		return "", fmt.Errorf("add house input: %w", err)
	}

	lockScript, err := script.NewFromHex(lockingScriptHex)
	if err != nil {
		return "", fmt.Errorf("parse lock script: %w", err)
	}
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      playerStake + houseStake,
		LockingScript: lockScript,
	})

	if playerChange := playerUTXO.Satoshis - playerStake; playerChange > 546 {
		playerChangeScript, _ := script.NewFromHex(player.P2PKH)
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      playerChange,
			LockingScript: playerChangeScript,
		})
	}
	if houseChange := houseUTXO.Satoshis - houseStake; houseChange > 546 {
		houseChangeScript, _ := script.NewFromHex(house.P2PKH)
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      houseChange,
			LockingScript: houseChangeScript,
		})
	}

	if err := tx.Sign(); err != nil {
		return "", fmt.Errorf("sign funding tx: %w", err)
	}

	return tx.String(), nil
}

func buildCancelSpendingTx(player, house *Wallet, contractUTXO *UTXO, playerP2PKH, houseP2PKH string, playerRefund, houseRefund uint64, methodIndex byte) (string, error) {
	tx := transaction.NewTransaction()

	if err := tx.AddInputFrom(contractUTXO.Txid, contractUTXO.Vout, contractUTXO.Script, contractUTXO.Satoshis, nil); err != nil {
		return "", fmt.Errorf("add contract input: %w", err)
	}

	playerP2PKHScript, _ := script.NewFromHex(playerP2PKH)
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      playerRefund,
		LockingScript: playerP2PKHScript,
	})

	houseP2PKHScript, _ := script.NewFromHex(houseP2PKH)
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      houseRefund,
		LockingScript: houseP2PKHScript,
	})

	opPushTxSigBytes, preimage, err := signOpPushTx(tx, 0)
	if err != nil {
		return "", fmt.Errorf("op_push_tx: %w", err)
	}

	sigHash := crypto.Sha256d(preimage)

	playerSig, err := player.PrivKey.Sign(sigHash)
	if err != nil {
		return "", fmt.Errorf("player sign: %w", err)
	}
	playerSigBytes := append(playerSig.Serialize(), byte(sighash.AllForkID))

	houseSig, err := house.PrivKey.Sign(sigHash)
	if err != nil {
		return "", fmt.Errorf("house sign: %w", err)
	}
	houseSigBytes := append(houseSig.Serialize(), byte(sighash.AllForkID))

	// Stack order (bottom to top): [opPushTxSig] [playerSig] [houseSig] [preimage] [methodIndex]
	unlockScript := &script.Script{}
	_ = unlockScript.AppendPushData(opPushTxSigBytes)
	_ = unlockScript.AppendPushData(playerSigBytes)
	_ = unlockScript.AppendPushData(houseSigBytes)
	_ = unlockScript.AppendPushData(preimage)
	appendMethodIndex(unlockScript, methodIndex)

	tx.Inputs[0].UnlockingScript = unlockScript

	return tx.String(), nil
}

func buildSpendingTxWithUnlockScript(contractUTXO *UTXO, outputs []*transaction.TransactionOutput, buildUnlock func(tx *transaction.Transaction) (*script.Script, error)) (string, error) {
	tx := transaction.NewTransaction()

	if err := tx.AddInputFrom(contractUTXO.Txid, contractUTXO.Vout, contractUTXO.Script, contractUTXO.Satoshis, nil); err != nil {
		return "", fmt.Errorf("add contract input: %w", err)
	}

	for _, out := range outputs {
		tx.AddOutput(out)
	}

	unlockScript, err := buildUnlock(tx)
	if err != nil {
		return "", fmt.Errorf("build unlock script: %w", err)
	}

	tx.Inputs[0].UnlockingScript = unlockScript

	return tx.String(), nil
}

func signSighash(w *Wallet, sigHash []byte) ([]byte, error) {
	sig, err := w.PrivKey.Sign(sigHash)
	if err != nil {
		return nil, err
	}
	return append(sig.Serialize(), byte(sighash.AllForkID)), nil
}

func signWithHash(w *Wallet, hash []byte) ([]byte, error) {
	sig, err := w.PrivKey.Sign(hash)
	if err != nil {
		return nil, err
	}
	return append(sig.Serialize(), byte(sighash.AllForkID)), nil
}

func buildOpReturnTx(funder *Wallet, funderUTXO *UTXO, data []byte) (string, error) {
	tx := transaction.NewTransaction()

	unlocker, err := p2pkh.Unlock(funder.PrivKey, nil)
	if err != nil {
		return "", fmt.Errorf("unlocker: %w", err)
	}
	if err := tx.AddInputFrom(funderUTXO.Txid, funderUTXO.Vout, funderUTXO.Script, funderUTXO.Satoshis, unlocker); err != nil {
		return "", fmt.Errorf("add input: %w", err)
	}

	opReturnScript := &script.Script{}
	_ = opReturnScript.AppendOpcodes(script.OpFALSE, script.OpRETURN)
	_ = opReturnScript.AppendPushData([]byte("SCRIPT21"))
	_ = opReturnScript.AppendPushData(data)

	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      0,
		LockingScript: opReturnScript,
	})

	changeSats := funderUTXO.Satoshis
	if changeSats > 546 {
		changeScript, _ := script.NewFromHex(funder.P2PKH)
		tx.AddOutput(&transaction.TransactionOutput{
			Satoshis:      changeSats,
			LockingScript: changeScript,
		})
	}

	if err := tx.Sign(); err != nil {
		return "", fmt.Errorf("sign op_return tx: %w", err)
	}

	return tx.String(), nil
}

func broadcastTx(txHex string) (string, error) {
	result, err := rpcCall("sendrawtransaction", txHex)
	if err != nil {
		return "", err
	}
	// F-0223: the acknowledgment is data, not a formality. A null, empty,
	// non-string or mismatching result used to come back as ("", nil), and the
	// caller recorded a deployment with no txid, which the unsettled-contract
	// guard cannot see. The transaction id is also computable locally, so a
	// bad acknowledgment is reconciled against the node: if it holds the
	// transaction the local id is returned, otherwise the broadcast fails.
	tx, err := transaction.NewTransactionFromHex(txHex)
	if err != nil {
		return "", fmt.Errorf("broadcast: cannot parse the transaction being sent: %w", err)
	}
	localTxid := tx.TxID().String()

	var acked string
	if err := json.Unmarshal(result, &acked); err == nil && acked == localTxid {
		return localTxid, nil
	}

	if _, lookupErr := rpcCall("getrawtransaction", localTxid, true); lookupErr != nil {
		return "", fmt.Errorf("sendrawtransaction returned an unusable acknowledgment %s and the node does not report tx %s: %w", string(result), localTxid, lookupErr)
	}
	return localTxid, nil
}
