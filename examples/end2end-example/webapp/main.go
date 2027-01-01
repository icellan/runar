// This demo is for test networks only. Never use mainnet coins with it. All
// private keys live in the memory of this process and are written nowhere: when
// it stops or restarts, the coins in open PriceBet contracts and in the demo
// wallets can never be spent.
package main

import (
	"embed"
	"io/fs"
	"net"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/icellan/runar/compilers/go/frontend"
)

const contractSats = 20000

// maxCompileBodyBytes caps the /api/compile request body. The endpoint is
// unauthenticated and hands caller-supplied bytes to the full compiler
// pipeline, so an unbounded body is a free amplification primitive: the cap
// is enforced while reading, not after buffering. 1 MiB is ~300x the largest
// bundled example contract.
//
// A variable rather than a constant so tests can shrink it.
var maxCompileBodyBytes int64 = 1 << 20 // 1 MiB

// compileTimeout bounds a single playground compile so no one request can
// occupy a handler goroutine indefinitely. Must stay below serverWriteTimeout
// or the connection is torn down before the error response is written.
var compileTimeout = 10 * time.Second

// Connection-level deadlines. Without these a bare http.ListenAndServe lets a
// slowloris client hold a connection (and its goroutine) open forever.
const (
	serverReadTimeout  = 15 * time.Second
	serverWriteTimeout = 30 * time.Second
	serverIdleTimeout  = 60 * time.Second
)

type RoundResult struct {
	Round     int    `json:"round"`
	Threshold int    `json:"threshold"`
	Oracle    int    `json:"oracle"`
	AliceBet  string `json:"aliceBet"`
	BobBet    string `json:"bobBet"`
	Winner    string `json:"winner"`
	DeployTx  string `json:"deployTx"`
	SpendTx   string `json:"spendTx"`
}

type GameState struct {
	mu sync.Mutex

	Alice   *Wallet `json:"-"`
	Bob     *Wallet `json:"-"`
	Inited  bool    `json:"inited"`
	Phase   string  `json:"phase"`
	Round   int     `json:"round"`
	History []RoundResult `json:"history"`

	Threshold     int    `json:"threshold"`
	AliceBet      string `json:"aliceBet"`
	BobBet        string `json:"bobBet"`
	LockingScript string `json:"-"`
	ContractTxid  string `json:"contractTxid"`
	ContractVout  uint32 `json:"-"`

	// pendingFundingTx is the signed funding tx of this round when its
	// broadcast got no answer from the node (F-0100): it may be in the
	// mempool, paying into a script only this game's keys can spend. While it
	// is set the bets are frozen and a retry only ever reconciles or resends
	// these exact bytes; rebuilding could orphan a contract the app has no
	// record of. Empty otherwise.
	pendingFundingTx string

	// pendingInit is a re-initialization that has not finished (F-0751): the
	// replacement wallets, the oracle key and the funding payments already made
	// to them. The live game fields are untouched until it completes. Nil
	// otherwise.
	pendingInit *pendingInit

	// pendingSettle is this round's settlement once it is committed: the
	// oracle price, the winner and the signed settle spend (F-0127). It is set
	// before the spend is broadcast and cleared only when the round completes,
	// or when the node proves nothing was sent. While it is set, a reveal never
	// rolls a new price: it adopts the spend by txid or resends these exact
	// bytes, so a spend the node may already hold is never contradicted by a
	// second one. Nil otherwise.
	pendingSettle *pendingSettle

	AlicePubKey string `json:"alicePubKey"`
	BobPubKey   string `json:"bobPubKey"`
	AliceAddr   string `json:"aliceAddr"`
	BobAddr     string `json:"bobAddr"`
	AliceBalance int64 `json:"aliceBalance"`
	BobBalance   int64 `json:"bobBalance"`

	// Lang selects which PriceBet source variant the backend compiles when
	// deploying the contract ("ts" (default), "sol", "move", "go", "rs",
	// "py", "rb", "zig", or "java"). The Go compiler dispatches to the
	// matching parser via the filename extension in compiler.go.
	Lang string `json:"lang"`

	// AliceUTXO / BobUTXO are the output each wallet funds the next contract
	// from (always the wallet's largest tracked output). AliceSpare /
	// BobSpare are every other output the wallet owns, such as a settlement
	// payout, so the displayed balance is what the wallet really holds
	// (F-0281).
	AliceUTXO  *UTXO   `json:"-"`
	BobUTXO    *UTXO   `json:"-"`
	AliceSpare []*UTXO `json:"-"`
	BobSpare   []*UTXO `json:"-"`

	// Oracle is the Rabin key whose signature on the price settles a round
	// (F-162). Its factors never leave this process.
	Oracle *RabinKey `json:"-"`

	Log []LogEntry `json:"log"`
}

// pendingInit holds a replacement wallet pair while /api/init is still funding
// it (F-0751). aliceTxid / bobTxid are the funding payments the node accepted.
type pendingInit struct {
	alice, bob         *Wallet
	oracle             *RabinKey
	lang               string
	aliceTxid, bobTxid string
	log                []LogEntry
}

// pendingSettle is a committed settlement of the current round (F-0127).
type pendingSettle struct {
	oracle      int
	winner      string
	winnerP2PKH string
	txHex       string
	// mayBeSent is set once a broadcast of txHex got any outcome other than
	// "nothing sent"; from then on a node refusal no longer proves the spend
	// is absent.
	mayBeSent bool
}

type LogEntry struct {
	Message string `json:"message"`
	Txid    string `json:"txid,omitempty"`
	Type    string `json:"type"`
}



func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	srv := newServer(port)

	log.Printf("PriceBet webapp listening on %s", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}

// staticFiles is the UI, built into the binary so it does not depend on the
// working directory (F-0861).
//
//go:embed static
var staticFiles embed.FS

func newServer(port string) *http.Server {
	staticDir, err := fs.Sub(staticFiles, "static")
	if err != nil {
		panic(err) // the directory is embedded above
	}
	mux := http.NewServeMux()

	mux.HandleFunc("/api/init", handleInit)
	mux.HandleFunc("/api/state", handleState)
	mux.HandleFunc("/api/round/new", handleNewRound)
	mux.HandleFunc("/api/round/bet", handleBet)
	mux.HandleFunc("/api/round/reveal", handleReveal)
	mux.HandleFunc("/api/compile", handleCompile)
	mux.HandleFunc("/api/lang", handleLang)
	mux.HandleFunc("/api/template", handleTemplate)

	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticDir))))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		http.ServeFileFS(w, r, staticFiles, "static/index.html")
	})

	return &http.Server{
		Addr:              ":" + port,
		Handler:           mux,
		ReadTimeout:       serverReadTimeout,
		ReadHeaderTimeout: serverReadTimeout,
		WriteTimeout:      serverWriteTimeout,
		IdleTimeout:       serverIdleTimeout,
	}
}

func jsonResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// maxGameBodyBytes caps the bodies of the game endpoints, which carry a few
// short strings (F-1744).
const maxGameBodyBytes = 1 << 16

func decodeCapped(w http.ResponseWriter, r *http.Request, v any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, maxGameBodyBytes)).Decode(v)
}

// tooLarge answers 413 when err says the body cap was hit.
func tooLarge(w http.ResponseWriter, err error) bool {
	var maxErr *http.MaxBytesError
	if !errors.As(err, &maxErr) {
		return false
	}
	jsonError(w, fmt.Sprintf("request body exceeds %d bytes", maxErr.Limit), http.StatusRequestEntityTooLarge)
	return true
}

func handleInit(w http.ResponseWriter, r *http.Request) {
	// R-152: resolve this visitor's game. The package-level singleton is gone,
	// so a handler that forgets this does not compile.
	if r.Method != "POST" {
		jsonError(w, "POST only", 405)
		return
	}
	game, release := acquireSession(w, r)
	defer release()
	if game == nil {
		return
	}

	// Optional JSON body: { "lang": "ts" | "sol" | ... | "java" }. Missing
	// or empty body falls through to the default (TypeScript).
	var req struct {
		Lang string `json:"lang"`
	}
	if tooLarge(w, decodeCapped(w, r, &req)) {
		return
	}

	game.mu.Lock()
	defer game.mu.Unlock()

	// F-056: a deployed PriceBet commits to the current Alice/Bob pubkeys and
	// only their private keys (held nowhere but here) can spend it. Replacing
	// them mid-round strands the contract UTXO for good, so re-init is allowed
	// only from the idle/settled phases. "funding" is no longer entered (F-0751
	// keeps a part-way init in pendingInit) but stays allowed: no contract can
	// exist in it.
	switch game.Phase {
	case "init", "funding", "ready", "complete":
	default:
		jsonError(w, "cannot re-initialize mid-round (phase: "+game.Phase+")", http.StatusConflict)
		return
	}

	// F-0751: the replacement game is built in pendingInit and only copied into
	// the live fields once it is complete, so a failure part-way never leaves
	// new addresses beside old balances or outpoints, and the existing ready
	// game stays usable. The wallets and the funding payments already made
	// stay in pendingInit, so a retry reuses and finishes them instead of
	// minting another pair and stranding what was already paid to the first.
	p := game.pendingInit
	if p == nil {
		alice, err := newWallet()
		if err != nil {
			jsonError(w, fmt.Sprintf("create alice wallet: %v", err), 500)
			return
		}

		bob, err := newWallet()
		if err != nil {
			jsonError(w, fmt.Sprintf("create bob wallet: %v", err), 500)
			return
		}

		oracle, err := newRabinKey()
		if err != nil {
			jsonError(w, fmt.Sprintf("create oracle key: %v", err), 500)
			return
		}
		p = &pendingInit{alice: alice, bob: bob, oracle: oracle}
		game.pendingInit = p
	}
	p.lang = normalizeLang(req.Lang)

	if p.aliceTxid == "" {
		txid, err := fundWallet(p.alice.Address, 10.0)
		if err != nil {
			jsonError(w, fmt.Sprintf("fund alice: %v", err), 500)
			return
		}
		p.aliceTxid = txid
		p.log = append(p.log, LogEntry{
			Message: "Alice funded: 10 BTC",
			Txid:    txid,
			Type:    "fund",
		})
	}

	if p.bobTxid == "" {
		txid, err := fundWallet(p.bob.Address, 10.0)
		if err != nil {
			jsonError(w, fmt.Sprintf("fund bob: %v", err), 500)
			return
		}
		p.bobTxid = txid
		p.log = append(p.log, LogEntry{
			Message: "Bob funded: 10 BTC",
			Txid:    txid,
			Type:    "fund",
		})
	}

	if err := mine(1); err != nil {
		jsonError(w, fmt.Sprintf("mine: %v", err), 500)
		return
	}

	aliceUTXO, err := findUTXO(p.aliceTxid, p.alice.P2PKH)
	if err != nil {
		jsonError(w, fmt.Sprintf("find alice utxo: %v", err), 500)
		return
	}

	bobUTXO, err := findUTXO(p.bobTxid, p.bob.P2PKH)
	if err != nil {
		jsonError(w, fmt.Sprintf("find bob utxo: %v", err), 500)
		return
	}

	// Everything the replacement needs is in hand: commit it in one step.
	game.Lang = p.lang
	game.Alice = p.alice
	game.Bob = p.bob
	game.Oracle = p.oracle
	game.AlicePubKey = p.alice.PubKeyHex
	game.BobPubKey = p.bob.PubKeyHex
	game.AliceAddr = p.alice.Address
	game.BobAddr = p.bob.Address
	game.History = nil
	game.Log = p.log
	game.Round = 0
	game.AliceUTXO = aliceUTXO
	game.AliceSpare = nil
	game.Alice.Balance = int64(aliceUTXO.Satoshis)
	game.BobUTXO = bobUTXO
	game.BobSpare = nil
	game.Bob.Balance = int64(bobUTXO.Satoshis)
	game.AliceBalance = game.Alice.Balance
	game.BobBalance = game.Bob.Balance
	game.Inited = true
	game.Phase = "ready"
	game.pendingInit = nil

	jsonResponse(w, game)
}

func handleState(w http.ResponseWriter, r *http.Request) {
	// R-152: resolve this visitor's game. The package-level singleton is gone,
	// so a handler that forgets this does not compile.
	game := readSessionFor(w, r)
	game.mu.Lock()
	defer game.mu.Unlock()
	jsonResponse(w, game)
}

func handleNewRound(w http.ResponseWriter, r *http.Request) {
	// R-152: resolve this visitor's game. The package-level singleton is gone,
	// so a handler that forgets this does not compile.
	if r.Method != "POST" {
		jsonError(w, "POST only", 405)
		return
	}
	game, release := acquireSession(w, r)
	defer release()
	if game == nil {
		return
	}

	game.mu.Lock()
	defer game.mu.Unlock()

	if !game.Inited {
		jsonError(w, "game not initialized", 400)
		return
	}

	if game.Phase != "ready" && game.Phase != "complete" {
		jsonError(w, "not ready for new round (phase: "+game.Phase+")", 400)
		return
	}

	game.Round++
	game.Threshold = rand.Intn(100) + 1
	game.AliceBet = ""
	game.BobBet = ""
	game.LockingScript = ""
	game.ContractTxid = ""
	game.Phase = "betting"

	game.Log = append(game.Log, LogEntry{
		Message: fmt.Sprintf("Round %d: Threshold = %d", game.Round, game.Threshold),
		Type:    "round",
	})

	jsonResponse(w, game)
}

func handleBet(w http.ResponseWriter, r *http.Request) {
	// R-152: resolve this visitor's game. The package-level singleton is gone,
	// so a handler that forgets this does not compile.
	if r.Method != "POST" {
		jsonError(w, "POST only", 405)
		return
	}
	game, release := acquireSession(w, r)
	defer release()
	if game == nil {
		return
	}

	var req struct {
		Player string `json:"player"`
		Choice string `json:"choice"`
	}
	if err := decodeCapped(w, r, &req); err != nil {
		if !tooLarge(w, err) {
			jsonError(w, "bad request", 400)
		}
		return
	}

	if req.Choice != "over" && req.Choice != "under" {
		jsonError(w, "choice must be 'over' or 'under'", 400)
		return
	}

	game.mu.Lock()
	defer game.mu.Unlock()

	if game.Phase != "betting" {
		jsonError(w, "not in betting phase", 400)
		return
	}

	// F-0100: both bets are set in "betting" only after deployContract failed
	// for this round. When nothing reached the node, no contract can exist and
	// the round's bets start over from this request. When a funding tx may
	// have been broadcast, the bets are frozen: a request restating a recorded
	// bet retries the deploy, any other is refused below as "already bet".
	if game.AliceBet != "" && game.BobBet != "" && game.pendingFundingTx == "" {
		game.AliceBet, game.BobBet = "", ""
	}
	retry := game.pendingFundingTx != ""

	switch req.Player {
	case "alice":
		if game.AliceBet != "" && !(retry && game.AliceBet == req.Choice) {
			jsonError(w, "alice already bet", 400)
			return
		}
		game.AliceBet = req.Choice
		if game.BobBet == "" {
			if req.Choice == "over" {
				game.BobBet = "under"
			} else {
				game.BobBet = "over"
			}
		}
	case "bob":
		if game.BobBet != "" && !(retry && game.BobBet == req.Choice) {
			jsonError(w, "bob already bet", 400)
			return
		}
		game.BobBet = req.Choice
		if game.AliceBet == "" {
			if req.Choice == "over" {
				game.AliceBet = "under"
			} else {
				game.AliceBet = "over"
			}
		}
	default:
		jsonError(w, "player must be 'alice' or 'bob'", 400)
		return
	}

	if game.AliceBet != "" && game.BobBet != "" {
		if err := deployContract(game); err != nil {
			jsonError(w, fmt.Sprintf("deploy contract: %v", err), 500)
			return
		}
	}

	jsonResponse(w, game)
}

// applyTx updates one wallet's tracked outputs for a transaction this app
// built: every outpoint tx spends is dropped, every output of tx paying
// p2pkhHex is added, and everything else stays. The largest remaining output
// becomes the funding output and the rest are the spares; the funding output
// is nil when the wallet holds nothing.
func applyTx(primary *UTXO, spare []*UTXO, tx *transaction.Transaction, p2pkhHex string) (*UTXO, []*UTXO) {
	spent := map[string]bool{}
	for _, in := range tx.Inputs {
		spent[fmt.Sprintf("%s:%d", in.SourceTXID.String(), in.SourceTxOutIndex)] = true
	}
	var all []*UTXO
	if primary != nil {
		all = append(all, primary)
	}
	all = append(all, spare...)
	var kept []*UTXO
	for _, u := range all {
		if !spent[fmt.Sprintf("%s:%d", u.Txid, u.Vout)] {
			kept = append(kept, u)
		}
	}
	txid := tx.TxID().String()
	for i, o := range tx.Outputs {
		if o.LockingScript != nil && o.LockingScript.String() == p2pkhHex {
			kept = append(kept, &UTXO{Txid: txid, Vout: uint32(i), Satoshis: o.Satoshis, Script: p2pkhHex})
		}
	}
	best := -1
	for i, u := range kept {
		if best < 0 || u.Satoshis > kept[best].Satoshis {
			best = i
		}
	}
	if best < 0 {
		return nil, nil
	}
	rest := make([]*UTXO, 0, len(kept)-1)
	rest = append(rest, kept[:best]...)
	rest = append(rest, kept[best+1:]...)
	return kept[best], rest
}

// holdingsSats is the total a wallet holds across its tracked outputs.
func holdingsSats(primary *UTXO, spare []*UTXO) int64 {
	var total int64
	if primary != nil {
		total += int64(primary.Satoshis)
	}
	for _, u := range spare {
		total += int64(u.Satoshis)
	}
	return total
}

// overUnder returns the wallets that bet "over" and "under".
func overUnder(game *GameState) (over, under *Wallet) {
	if game.AliceBet == "over" {
		return game.Alice, game.Bob
	}
	return game.Bob, game.Alice
}

// gameLockingScript compiles this round's PriceBet. The contract pays its
// alicePubKey slot when price > strikePrice, so that slot holds whoever bet
// "over" — not necessarily Alice (F-162: with Alice on "under", settle would
// otherwise pay the loser).
func gameLockingScript(game *GameState) (string, error) {
	over, under := overUnder(game)
	scriptHex, _, err := compilePriceBet(game.Lang, over.PubKeyHex, under.PubKeyHex, game.Oracle.N, game.Threshold)
	return scriptHex, err
}

// settleRound has the oracle sign price and builds the settle spend of the
// round's contract, signed by the winner alone (F-162). It used to spend via
// cancel, which needs both parties and never touched the oracle.
func settleRound(game *GameState, price int64) (txHex, winner, winnerP2PKH string, err error) {
	over, under := overUnder(game)
	payee, slot := under, bobSigSlot
	if price > int64(game.Threshold) {
		payee, slot = over, aliceSigSlot
	}
	winner = "bob"
	if payee == game.Alice {
		winner = "alice"
	}

	rabinSig, padding, err := game.Oracle.sign(priceMessage(price))
	if err != nil {
		return "", "", "", fmt.Errorf("oracle sign: %w", err)
	}

	contractUTXO := &UTXO{
		Txid:     game.ContractTxid,
		Vout:     game.ContractVout,
		Satoshis: contractSats,
		Script:   game.LockingScript,
	}
	txHex, err = buildSettleTx(contractUTXO, payee.P2PKH, contractSats, price, rabinSig, padding, payee, slot)
	if err != nil {
		return "", "", "", err
	}
	return txHex, winner, payee.P2PKH, nil
}

// deployContract builds and broadcasts the contract funding tx for ONE
// visitor's game (R-152: it used to reach for the package-level singleton).
//
// F-0100: a failure before the node accepted the tx leaves the game in
// "betting" with both bets set; handleBet then lets the visitor retry. A
// retry after an unknown broadcast outcome reuses pendingFundingTx instead of
// compiling and building again.
func deployContract(game *GameState) error {
	txHex := game.pendingFundingTx
	if txHex == "" {
		scriptHex, err := gameLockingScript(game)
		if err != nil {
			return fmt.Errorf("compile: %w", err)
		}
		game.LockingScript = scriptHex

		if game.AliceUTXO == nil || game.BobUTXO == nil {
			return fmt.Errorf("build funding tx: a wallet has no spendable output")
		}
		txHex, err = buildFundingTx(game.Alice, game.Bob, game.AliceUTXO, game.BobUTXO, scriptHex, contractSats)
		if err != nil {
			return fmt.Errorf("build funding tx: %w", err)
		}
	}

	txid, err := sendFundingTx(game, txHex)
	if err != nil {
		return err
	}
	game.pendingFundingTx = ""

	// F-0099: record the contract the moment the node accepts the funding tx.
	// From here the coins sit in a script only this game's keys can spend, so
	// the game must be "deployed" (protected from session eviction, and the
	// phase reveal settles from) even if mining the block below fails. The
	// wallet change lookups use getrawtransaction, which sees mempool txs.
	game.ContractTxid = txid
	game.ContractVout = 0

	// F-0282: what each wallet holds now comes from the funding tx this app
	// built and the node accepted, not from a lookup that can fail or come
	// back empty while the consumed inputs are still tracked as current.
	// F-0281: outputs the wallet owned and the tx did not spend stay tracked.
	fundingTx, err := transaction.NewTransactionFromHex(txHex)
	if err != nil {
		return fmt.Errorf("parse funding tx: %w", err)
	}
	game.AliceUTXO, game.AliceSpare = applyTx(game.AliceUTXO, game.AliceSpare, fundingTx, game.Alice.P2PKH)
	game.BobUTXO, game.BobSpare = applyTx(game.BobUTXO, game.BobSpare, fundingTx, game.Bob.P2PKH)

	game.Alice.Balance = holdingsSats(game.AliceUTXO, game.AliceSpare)
	game.Bob.Balance = holdingsSats(game.BobUTXO, game.BobSpare)
	game.AliceBalance = game.Alice.Balance
	game.BobBalance = game.Bob.Balance

	game.Phase = "deployed"

	game.Log = append(game.Log, LogEntry{
		Message: fmt.Sprintf("Round %d: Contract deployed (%d sats)", game.Round, contractSats),
		Txid:    txid,
		Type:    "deploy",
	})

	if err := mine(1); err != nil {
		return fmt.Errorf("mine: %w", err)
	}

	return nil
}

// sendFundingTx gets txHex into the node's mempool and returns its txid.
//
// It tells apart the two ways a broadcast can fail (F-0100):
//   - nothing sent: the node answered the send with a JSON-RPC error object AND
//     answered a lookup of the tx's txid with "not found" (-5). Only that pair
//     proves no contract exists, so only then may the caller build again. An
//     error object alone does not: a node or a gateway in front of it can
//     accept the tx and still reply with an error.
//   - outcome unknown: anything else (transport error, lost or unreadable
//     reply, a lookup that fails any other way). The tx may be in the mempool,
//     so the exact bytes are kept in game.pendingFundingTx and every later
//     attempt first asks the node for that txid and otherwise resends the same
//     bytes. Once pending, a node refusal does not clear it either: the node
//     may be refusing because it already has the tx (or a block does).
//
// Whenever the node has the txid, the tx is adopted as sent.
func sendFundingTx(game *GameState, txHex string) (string, error) {
	tx, err := transaction.NewTransactionFromHex(txHex)
	if err != nil {
		return "", fmt.Errorf("parse funding tx: %w", err)
	}
	txid, nothingSent, err := sendTxOnce(txHex, tx.TxID().String(), game.pendingFundingTx != "")
	if err == nil {
		return txid, nil
	}
	if nothingSent {
		return "", fmt.Errorf("broadcast funding tx (refused by the node, nothing sent; bet again to retry): %w", err)
	}
	game.pendingFundingTx = txHex
	return "", fmt.Errorf("broadcast funding tx (outcome unknown; bet the same choice again to retry the same transaction): %w", err)
}

// sendTxOnce broadcasts txHex (whose txid is localTxid) and returns the txid
// the node holds. mayBeSent says an earlier attempt may already have reached
// the node; the tx is then first looked up and adopted if the node has it.
//
// On failure, nothingSent is true only when this is a first attempt, the node
// answered the send with a typed JSON-RPC error, AND it answered a lookup of
// localTxid with a typed -5 "not found". Every other failure may have left the
// tx in the mempool, and the caller must keep the exact bytes (F-0100, F-0127).
func sendTxOnce(txHex, localTxid string, mayBeSent bool) (txid string, nothingSent bool, err error) {
	if mayBeSent && nodeHasTx(localTxid) == txKnown {
		return localTxid, false, nil
	}

	txid, err = broadcastTx(txHex)
	if err == nil {
		return txid, false, nil
	}
	var nodeErr *rpcError
	if !mayBeSent && errors.As(err, &nodeErr) {
		switch nodeHasTx(localTxid) {
		case txKnown:
			return localTxid, false, nil
		case txNotFound:
			return "", true, err
		}
	}
	return "", false, err
}

type txLookup int

const (
	txUnknown txLookup = iota
	txKnown
	txNotFound
)

// rpcNoSuchTx is bitcoind's RPC_INVALID_ADDRESS_OR_KEY, which
// getrawtransaction returns for "No such mempool or blockchain transaction".
const rpcNoSuchTx = -5

// nodeHasTx asks the node whether it holds txid. Only a node answer counts:
// a typed -5 error is txNotFound, any other failure is txUnknown.
func nodeHasTx(txid string) txLookup {
	result, err := rpcCall("getrawtransaction", txid, true)
	if err == nil {
		// F-0752: a null, empty or non-transaction answer is not the node
		// holding the tx; adopting it as sent would be a false positive.
		if _, derr := decodeTx("getrawtransaction", result); derr != nil {
			return txUnknown
		}
		return txKnown
	}
	var nodeErr *rpcError
	if errors.As(err, &nodeErr) && nodeErr.Code == rpcNoSuchTx {
		return txNotFound
	}
	return txUnknown
}

func handleReveal(w http.ResponseWriter, r *http.Request) {
	// R-152: resolve this visitor's game. The package-level singleton is gone,
	// so a handler that forgets this does not compile.
	if r.Method != "POST" {
		jsonError(w, "POST only", 405)
		return
	}
	game, release := acquireSession(w, r)
	defer release()
	if game == nil {
		return
	}

	game.mu.Lock()
	defer game.mu.Unlock()

	if game.Phase != "deployed" {
		jsonError(w, "contract not deployed", 400)
		return
	}

	// F-0127: the price, winner and settle spend are committed in the game
	// before the broadcast and survive every failure that may have reached the
	// node. A reveal with a committed settlement finishes that one; only a
	// settlement the node proved it never received may be rolled again.
	ps := game.pendingSettle
	if ps == nil {
		oracle := rand.Intn(100) + 1
		txHex, winner, winnerP2PKH, err := settleRound(game, int64(oracle))
		if err != nil {
			jsonError(w, fmt.Sprintf("build settle tx: %v", err), 500)
			return
		}
		ps = &pendingSettle{oracle: oracle, winner: winner, winnerP2PKH: winnerP2PKH, txHex: txHex}
		game.pendingSettle = ps
	}
	oracle, winner, winnerP2PKH := ps.oracle, ps.winner, ps.winnerP2PKH

	settleTx, err := transaction.NewTransactionFromHex(ps.txHex)
	if err != nil {
		if !ps.mayBeSent {
			game.pendingSettle = nil
		}
		jsonError(w, fmt.Sprintf("parse settle tx: %v", err), 500)
		return
	}
	spendTxid, nothingSent, err := sendTxOnce(ps.txHex, settleTx.TxID().String(), ps.mayBeSent)
	if err != nil {
		if nothingSent {
			game.pendingSettle = nil
			jsonError(w, fmt.Sprintf("broadcast spending tx (refused by the node, nothing sent; reveal again to retry): %v", err), 500)
			return
		}
		ps.mayBeSent = true
		jsonError(w, fmt.Sprintf("broadcast spending tx (outcome unknown; reveal again to retry the same transaction): %v", err), 500)
		return
	}
	ps.mayBeSent = true

	if err := mine(1); err != nil {
		jsonError(w, fmt.Sprintf("mine: %v (settle tx %s is broadcast; reveal again to finish this round)", err, spendTxid), 500)
		return
	}
	game.pendingSettle = nil

	// F-0281 / F-0282: the payout is read from the settle tx this app built,
	// and joins the winner's tracked outputs instead of only its balance.
	if winner == "alice" {
		game.AliceUTXO, game.AliceSpare = applyTx(game.AliceUTXO, game.AliceSpare, settleTx, winnerP2PKH)
		game.Alice.Balance = holdingsSats(game.AliceUTXO, game.AliceSpare)
	} else {
		game.BobUTXO, game.BobSpare = applyTx(game.BobUTXO, game.BobSpare, settleTx, winnerP2PKH)
		game.Bob.Balance = holdingsSats(game.BobUTXO, game.BobSpare)
	}
	game.AliceBalance = game.Alice.Balance
	game.BobBalance = game.Bob.Balance

	result := RoundResult{
		Round:     game.Round,
		Threshold: game.Threshold,
		Oracle:    oracle,
		AliceBet:  game.AliceBet,
		BobBet:    game.BobBet,
		Winner:    winner,
		DeployTx:  game.ContractTxid,
		SpendTx:   spendTxid,
	}
	game.History = append(game.History, result)
	game.Phase = "complete"

	comp := ">"
	if oracle <= game.Threshold {
		comp = "≤"
	}
	game.Log = append(game.Log, LogEntry{
		Message: fmt.Sprintf("Round %d: Oracle=%d %s %d → %s wins!", game.Round, oracle, comp, game.Threshold, strings.ToUpper(winner[:1])+winner[1:]),
		Txid:    spendTxid,
		Type:    "reveal",
	})

	jsonResponse(w, map[string]interface{}{
		"oracle":  oracle,
		"winner":  winner,
		"spendTx": spendTxid,
		"state":   game,
	})
}

// handleLang lets the frontend switch the active source language without
// reinitialising wallets or the regtest state. Accepts POST with body
// { "lang": "<key>" }. Also serves GET to report the current selection and
// the full set of supported languages (useful for populating the UI).
func handleLang(w http.ResponseWriter, r *http.Request) {
	// R-152: resolve this visitor's game. The package-level singleton is gone,
	// so a handler that forgets this does not compile.
	switch r.Method {
	case "GET":
		game := readSessionFor(w, r)
		game.mu.Lock()
		defer game.mu.Unlock()
		jsonResponse(w, map[string]interface{}{
			"lang":      normalizeLang(game.Lang),
			"supported": supportedLangs(),
		})
	case "POST":
		var req struct {
			Lang string `json:"lang"`
		}
		if err := decodeCapped(w, r, &req); err != nil {
			if tooLarge(w, err) {
				return
			}
			jsonError(w, "bad request", 400)
			return
		}
		game, release := acquireSession(w, r)
		defer release()
		if game == nil {
			return
		}
		game.mu.Lock()
		defer game.mu.Unlock()
		game.Lang = normalizeLang(req.Lang)
		jsonResponse(w, map[string]string{"lang": game.Lang})
	default:
		jsonError(w, "GET or POST only", 405)
	}
}

// maxConcurrentCompiles bounds the compiles running at once, and each client
// gets one of them (F-0865). A slot is freed when its compile ends, which
// compileInChild guarantees by compileTimeout.
const maxConcurrentCompiles = 2

var compileSlots = make(chan struct{}, maxConcurrentCompiles)

// compilingClients holds the addresses with a compile in flight.
var compilingClients sync.Map

// compileSourceFn is the compile entry point used by handleCompile. It is a
// variable so tests can substitute a stub.
var compileSourceFn = compileInChild

// handleCompile is the playground endpoint: it accepts arbitrary Rúnar
// source for any supported input format and returns the compiled locking
// script. The filename's extension drives parser dispatch (".runar.java"
// selects the Java parser, ".runar.ts" the TypeScript parser, and so on).
// No wallet state or regtest connectivity is required, so this path is
// usable as an end-to-end smoke test of the Java language tier.
func handleCompile(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		jsonError(w, "POST only", 405)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCompileBodyBytes)

	var req struct {
		Source   string `json:"source"`
		Filename string `json:"filename"`
		Lang     string `json:"lang"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			jsonError(w, fmt.Sprintf("request body exceeds %d bytes", maxCompileBodyBytes),
				http.StatusRequestEntityTooLarge)
			return
		}
		jsonError(w, "bad request: "+err.Error(), 400)
		return
	}
	if strings.TrimSpace(req.Source) == "" {
		jsonError(w, "source required", 400)
		return
	}

	// If the caller supplies an explicit filename we respect it (that's the
	// canonical way to select a parser). Otherwise we derive one from the
	// lang hint so a minimal client can just send { lang: "java", source }.
	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		spec, ok := sourceLangs[normalizeLang(req.Lang)]
		if !ok {
			jsonError(w, "unknown lang", 400)
			return
		}
		filename = spec.filename
	}

	// The handler stops waiting at the deadline; compileInChild kills the
	// compile then too, which frees its slot.
	ctx, cancel := context.WithTimeout(r.Context(), compileTimeout)
	defer cancel()

	type compileResult struct {
		scriptHex string
		scriptAsm string
		anf       json.RawMessage
		diags     []frontend.Diagnostic
		err       error
	}
	client, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		client = r.RemoteAddr
	}
	if _, busy := compilingClients.LoadOrStore(client, struct{}{}); busy {
		jsonError(w, "you already have a compile in progress", http.StatusTooManyRequests)
		return
	}
	select {
	case compileSlots <- struct{}{}:
	default:
		compilingClients.Delete(client)
		jsonError(w, "too many compiles in progress, try again shortly", http.StatusServiceUnavailable)
		return
	}
	resultCh := make(chan compileResult, 1)
	release := func() {
		compilingClients.Delete(client)
		<-compileSlots
	}
	go func() {
		// F-0725: net/http recovers a panic only on the handler goroutine, so
		// one unrecovered here would end the process and with it every
		// visitor's in-memory keys. Answer this request with an error instead.
		defer func() {
			if r := recover(); r != nil {
				resultCh <- compileResult{err: &compilerPanic{r}}
			}
		}()
		hex, asm, anf, diags, err := compileSourceFn([]byte(req.Source), filename)
		resultCh <- compileResult{hex, asm, anf, diags, err}
	}()

	select {
	case <-ctx.Done():
		go func() {
			<-resultCh
			release()
		}()
		jsonError(w, fmt.Sprintf("compile exceeded %s", compileTimeout),
			http.StatusServiceUnavailable)
		return
	case res := <-resultCh:
		// Held until the response is written: an unread result stays in this
		// process's memory. Deferred calls run before the last flush, so a
		// client that has a small answer can compile again at once.
		defer release()
		if errors.Is(res.err, errCompileTimeout) {
			jsonError(w, fmt.Sprintf("compile exceeded %s", compileTimeout), http.StatusServiceUnavailable)
			return
		}
		if res.err != nil {
			status := 400
			var cp *compilerPanic
			if errors.As(res.err, &cp) {
				status = http.StatusInternalServerError
			}
			if len(res.diags) == 0 {
				jsonError(w, res.err.Error(), status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(map[string]any{
				"error":       res.err.Error(),
				"diagnostics": diagnosticsJSON(res.diags),
			})
			return
		}
		payload := map[string]any{
			"scriptHex": res.scriptHex,
			"scriptAsm": res.scriptAsm,
			"filename":  filename,
			// F-1745: warnings (the DCE warning, for one) with their locations.
			"diagnostics": diagnosticsJSON(res.diags),
		}
		// R-214: the ANF IR is what makes this a playground rather than a hex
		// printer. Omitted entirely when the pipeline produced none, so a
		// client can tell "no IR" from "empty IR".
		if res.anf != nil {
			payload["anfIr"] = res.anf
		}
		jsonResponse(w, payload)
	}
}

// diagnostic is one compiler message as the playground renders it. Line is
// 1-based and column 0-based, as the compiler reports them; both are omitted
// when the message has no location.
type diagnostic struct {
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
}

func diagnosticsJSON(diags []frontend.Diagnostic) []diagnostic {
	out := make([]diagnostic, 0, len(diags))
	for _, d := range diags {
		item := diagnostic{Severity: "error", Message: d.Message}
		if d.Severity == frontend.SeverityWarning {
			item.Severity = "warning"
		}
		if d.Loc != nil {
			item.Line, item.Column = d.Loc.Line, d.Loc.Column
		}
		out = append(out, item)
	}
	return out
}

// compilerPanic is a panic recovered from the compile goroutine (F-0725),
// kept distinct from an ordinary compile error so it is answered as a server
// fault rather than as the visitor's mistake.
type compilerPanic struct{ value any }

func (p *compilerPanic) Error() string { return fmt.Sprintf("compiler panic: %v", p.value) }

// handleTemplate serves the starter contract for one language.
//
// R-154: the frontend used to carry its own templates and had exactly two of
// the nine — java and ts — with `|| PLAYGROUND_TEMPLATES.java` covering the
// rest. Choosing Ruby and clicking "Load Template" produced Java source, which
// was then sent for compilation as `P2PKH.runar.rb` and rejected. The failure
// looked like the user's mistake.
//
// Seven more string literals in app.js would be the same bug with a longer
// fuse. These bytes come off disk from the per-language PriceBet sources the
// webapp already resolves and compiles for every round, so a template that
// stops compiling is a broken example contract — something the rest of the
// suite already notices — rather than a stale copy nobody reads.
//
// Unlike /api/compile this does NOT fall back to TypeScript for an unknown
// language. `normalizeLang` maps anything unrecognised to "ts", which is a
// sensible default for compiling and would reinstate exactly this bug here:
// handing back a language the caller did not ask for, silently.
func handleTemplate(w http.ResponseWriter, r *http.Request) {
	if r.Method != "" && r.Method != http.MethodGet {
		jsonError(w, "GET only", 405)
		return
	}

	key := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("lang")))
	spec, ok := sourceLangs[key]
	if !ok {
		jsonError(w, fmt.Sprintf("unknown lang %q", key), 400)
		return
	}

	source, err := readContractSource(spec)
	if err != nil {
		jsonError(w, fmt.Sprintf("template unavailable for %s: %v", key, err), 500)
		return
	}

	jsonResponse(w, map[string]any{
		"lang":     key,
		"filename": spec.filename,
		"source":   string(source),
	})
}

// supportedLangs returns the language menu presented to the frontend. The
// order is the canonical presentation order (TS first because it is the
// default and the reference implementation for every fixture).
func supportedLangs() []map[string]string {
	order := []string{"ts", "sol", "move", "go", "rs", "py", "rb", "zig", "java"}
	labels := map[string]string{
		"ts":   "TypeScript",
		"sol":  "Solidity",
		"move": "Move",
		"go":   "Go",
		"rs":   "Rust",
		"py":   "Python",
		"rb":   "Ruby",
		"zig":  "Zig",
		"java": "Java",
	}
	out := make([]map[string]string, 0, len(order))
	for _, k := range order {
		spec, ok := sourceLangs[k]
		if !ok {
			continue
		}
		out = append(out, map[string]string{
			"key":      k,
			"label":    labels[k],
			"filename": spec.filename,
		})
	}
	return out
}
