package helpers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var rpcID uint64

// rpcClient uses a longer timeout than http.DefaultClient to handle
// slow operations like mining 10001 blocks for Genesis activation and
// broadcasting multi-hundred-KB Groth16 WA transactions (the Script
// verifier on regtest can spend 10+ minutes on a single ~900 KB tx
// when the CI runner is under memory pressure).
var rpcClient = &http.Client{Timeout: 30 * time.Minute}

// NodeType returns the node type from the NODE_TYPE env var ("svnode" or "teranode").
func NodeType() string {
	if t := os.Getenv("NODE_TYPE"); t != "" {
		return t
	}
	return "svnode"
}

// IsTeranode returns true if running against a Teranode instance.
func IsTeranode() bool {
	return NodeType() == "teranode"
}

// btcToSats converts a BTC amount as returned by the node's JSON-RPC (a float
// such as 0.00007) to satoshis. It rounds: int64(btc*1e8) truncates, and
// 0.00007*1e8 is 6999.999... in floating point (F-0786).
func btcToSats(btc float64) int64 {
	return int64(math.Round(btc * 1e8))
}

func rpcURL() string {
	if u := os.Getenv("RPC_URL"); u != "" {
		return u
	}
	if IsTeranode() {
		return "http://localhost:19292"
	}
	return "http://localhost:18332"
}

func rpcUser() string {
	if u := os.Getenv("RPC_USER"); u != "" {
		return u
	}
	return "bitcoin"
}

func rpcPass() string {
	if p := os.Getenv("RPC_PASS"); p != "" {
		return p
	}
	return "bitcoin"
}

type rpcRequest struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      uint64        `json:"id"`
	Method  string        `json:"method"`
	Params  []interface{} `json:"params"`
}

type rpcResponse struct {
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// RPCNodeError is the node's own JSON-RPC error reply. RPCCall returns it (so
// errors.As can tell "the node answered no" from "the node never answered")
// and its text is the historical "RPC error <code>: <message>".
type RPCNodeError struct {
	Method  string
	Code    int
	Message string
}

func (e *RPCNodeError) Error() string {
	return fmt.Sprintf("RPC error %d: %s", e.Code, e.Message)
}

// RPCCall makes a JSON-RPC 1.0 call to the Bitcoin node.
func RPCCall(method string, params ...interface{}) (json.RawMessage, error) {
	if params == nil {
		params = []interface{}{}
	}
	reqBody, _ := json.Marshal(rpcRequest{
		JSONRPC: "1.0",
		ID:      atomic.AddUint64(&rpcID, 1),
		Method:  method,
		Params:  params,
	})

	req, err := http.NewRequest("POST", rpcURL(), bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(rpcUser(), rpcPass())
	req.Header.Set("Content-Type", "application/json")

	resp, err := rpcClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("RPC connection failed: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var rpcResp rpcResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return nil, fmt.Errorf("RPC response parse error: %w (body: %s)", err, string(body))
	}
	if rpcResp.Error != nil {
		return nil, &RPCNodeError{Method: method, Code: rpcResp.Error.Code, Message: rpcResp.Error.Message}
	}
	return rpcResp.Result, nil
}

// mineMu keeps one generate in flight. Parallel tests each mine when they
// finish, and SV Node answers overlapping calls by building competing blocks on
// one tip and discarding the losers, for the whole suite's single node.
var mineMu sync.Mutex

// Mine generates n blocks on the regtest node. Safe for parallel tests: calls
// run one at a time.
func Mine(n int) error {
	mineMu.Lock()
	defer mineMu.Unlock()
	if IsTeranode() {
		return mineTeranode(n)
	}
	return mineSVNode(n)
}

func mineSVNode(n int) error {
	// Try generate first (older nodes), then generatetoaddress
	_, err := RPCCall("generate", n)
	if err != nil {
		addrResult, err2 := RPCCall("getnewaddress")
		if err2 != nil {
			return fmt.Errorf("getnewaddress: %w", err2)
		}
		var addr string
		json.Unmarshal(addrResult, &addr)
		_, err = RPCCall("generatetoaddress", n, addr)
		if err != nil {
			return fmt.Errorf("generatetoaddress: %w", err)
		}
	}
	return nil
}

func mineTeranode(n int) error {
	addr := CoinbaseWallet().Address
	_, err := RPCCall("generatetoaddress", n, addr)
	if err != nil {
		return fmt.Errorf("generatetoaddress: %w", err)
	}
	return nil
}

// SendToAddress sends BTC from the wallet to the given address.
// Only works on SV Node (has built-in wallet). Panics on Teranode.
func SendToAddress(addr string, btcAmount float64) (string, error) {
	if err := checkRegtest(); err != nil {
		return "", err
	}
	result, err := RPCCall("sendtoaddress", addr, btcAmount)
	if err != nil {
		return "", err
	}
	var txid string
	json.Unmarshal(result, &txid)
	return txid, nil
}

// SendRawTransaction broadcasts a raw transaction hex.
func SendRawTransaction(txHex string) (string, error) {
	fmt.Fprintf(os.Stderr, "[runar-integration] tx broadcast: %d bytes\n", len(txHex)/2)
	result, err := RPCCall("sendrawtransaction", txHex)
	if err != nil {
		return "", err
	}
	var txid string
	json.Unmarshal(result, &txid)
	if IsTeranode() {
		// Teranode has no wallet to answer listunspent; RPCProvider.GetUtxos
		// reads this ledger instead. Recorded only after the node accepted it.
		if err := broadcastLedger.recordHex(txHex); err != nil {
			return txid, err
		}
	}
	return txid, nil
}

// ImportAddress asks the node wallet to watch addr so listunspent sees its
// coins. Teranode has no wallet (importaddress is "Method not found") and
// does not need one: its UTXOs come from the broadcast ledger.
func ImportAddress(addr string) error {
	if IsTeranode() {
		return nil
	}
	_, err := RPCCall("importaddress", addr, "", false)
	return err
}

// GetRawTransaction fetches a transaction by txid (verbose mode).
// Uses int 1 (not bool true) for verbose — Teranode requires int type.
func GetRawTransaction(txid string) (map[string]interface{}, error) {
	result, err := RPCCall("getrawtransaction", txid, 1)
	if err != nil {
		return nil, err
	}
	var tx map[string]interface{}
	json.Unmarshal(result, &tx)
	return tx, nil
}

// GetRawTransactionHex fetches a transaction's serialized hex (non-verbose).
func GetRawTransactionHex(txid string) (string, error) {
	result, err := RPCCall("getrawtransaction", txid, 0)
	if err != nil {
		return "", err
	}
	var rawHex string
	if err := json.Unmarshal(result, &rawHex); err != nil {
		return "", fmt.Errorf("getrawtransaction %s: parse hex: %w", txid, err)
	}
	return rawHex, nil
}

// GetTxOut returns UTXO info for a given (txid, vout) via the node's UTXO
// set, or nil if the output is spent (or its transaction was never mined).
// Unlike GetRawTransaction, this only reflects confirmed chain state, so it's
// the right check for "did this spend ever actually get mined" — SV Node
// accepts non-final transactions (future nLockTime + non-final nSequence)
// into the mempool for relay but excludes them from block templates, so
// sendrawtransaction succeeding is NOT evidence a spend is consensus-final.
func GetTxOut(txid string, vout int) (map[string]interface{}, error) {
	if IsTeranode() {
		return getTxOutTeranode(txid, vout)
	}
	result, err := RPCCall("gettxout", txid, vout)
	if err != nil {
		return nil, err
	}
	if string(result) == "null" {
		return nil, nil
	}
	var out map[string]interface{}
	if err := json.Unmarshal(result, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// EnsureRegtest verifies that the connected Bitcoin node is running on regtest.
// Calls log.Fatalf if the node is unreachable or reports a different network,
// preventing accidental transactions on mainnet or testnet.
func EnsureRegtest() {
	if err := checkRegtest(); err != nil {
		log.Fatal(err)
	}
}

// checkRegtest asks the node for its chain and errors unless it is regtest.
// The answer is not cached: RPC_URL can change between calls.
func checkRegtest() error {
	result, err := RPCCall("getblockchaininfo")
	if err != nil {
		return fmt.Errorf("SAFETY: cannot reach Bitcoin node: %w", err)
	}
	var info map[string]interface{}
	if err := json.Unmarshal(result, &info); err != nil {
		return fmt.Errorf("SAFETY: cannot parse getblockchaininfo: %w", err)
	}
	if chain, _ := info["chain"].(string); chain != "regtest" {
		return fmt.Errorf("SAFETY: Connected to %q network, not regtest! Refusing to run integration tests.", chain)
	}
	return nil
}

// IsNodeAvailable checks if the regtest node is reachable.
// Uses getblockchaininfo which works on both SV Node and Teranode.
func IsNodeAvailable() bool {
	_, err := RPCCall("getblockchaininfo")
	return err == nil
}

// GetBlockCount returns the current block height.
// Uses getblockchaininfo which works on both SV Node and Teranode
// (Teranode does not implement getblockcount).
func GetBlockCount() (int, error) {
	result, err := RPCCall("getblockchaininfo")
	if err != nil {
		return 0, err
	}
	var info map[string]interface{}
	if err := json.Unmarshal(result, &info); err != nil {
		return 0, err
	}
	blocks, ok := info["blocks"].(float64)
	if !ok {
		return 0, fmt.Errorf("getblockchaininfo: no 'blocks' field")
	}
	return int(blocks), nil
}

// GetBlockHash returns the block hash for a given height.
func GetBlockHash(height int) (string, error) {
	result, err := RPCCall("getblockhash", height)
	if err != nil {
		return "", err
	}
	var hash string
	json.Unmarshal(result, &hash)
	return hash, nil
}

// GetBlock returns block data for a given hash (verbosity 1 = JSON with tx list).
func GetBlock(hash string) (map[string]interface{}, error) {
	result, err := RPCCall("getblock", hash, 1)
	if err != nil {
		return nil, err
	}
	var block map[string]interface{}
	json.Unmarshal(result, &block)
	return block, nil
}
