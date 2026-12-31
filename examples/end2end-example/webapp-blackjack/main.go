// This demo is for test networks only. Never use mainnet coins with it. All
// private keys live in the memory of this process and are written nowhere: when
// it stops or restarts, the coins in open BlackjackBet contracts and in the demo
// wallets can never be spent.
package main

import (
	"errors"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

//go:embed static
var staticFS embed.FS

type PlayerSeat struct {
	Name         string   `json:"name"`
	Hand         []Card   `json:"hand"`
	HandValue    int      `json:"handValue"`
	Balance      int64    `json:"balance"`
	Outcome      string   `json:"outcome"`
	IsBlackjack  bool     `json:"isBlackjack"`
	IsBust       bool     `json:"isBust"`
	IsStanding   bool     `json:"isStanding"`
	PubKey       string   `json:"pubKey"`
	Address      string   `json:"address"`
	ContractTxid string   `json:"contractTxid,omitempty"`
	SettleTxid   string   `json:"settleTxid,omitempty"`
}

type DealerState struct {
	Hand       []Card `json:"hand"`
	HandValue  int    `json:"handValue"`
	ShowHidden bool   `json:"showHidden"`
}

func (d DealerState) VisibleHand() []Card {
	if d.ShowHidden || len(d.Hand) == 0 {
		return d.Hand
	}
	return d.Hand[:1]
}

func (d DealerState) VisibleValue() int {
	if d.ShowHidden {
		return d.HandValue
	}
	if len(d.Hand) == 0 {
		return 0
	}
	return CardValue(d.Hand[0].Rank)
}

type LogEntry struct {
	Message string `json:"message"`
	Txid    string `json:"txid,omitempty"`
	Type    string `json:"type"`
}

type AuditData struct {
	RoundId        int              `json:"roundId"`
	DeckCommitment string           `json:"deckCommitment"`
	DeckCommitTxid string           `json:"deckCommitTxid"`
	DeckSalt       string           `json:"deckSalt"`
	DeckOrder      []Card           `json:"deckOrder"`
	DealerHand     []Card           `json:"dealerHand"`
	Players        []AuditPlayer    `json:"players"`
	AuditTxid      string           `json:"auditTxid"`
}

type AuditPlayer struct {
	Name         string `json:"name"`
	Hand         []Card `json:"hand"`
	Outcome      string `json:"outcome"`
	ContractTxid string `json:"contractTxid"`
	SettleTxid   string `json:"settleTxid"`
	RabinSig     string `json:"rabinSig"`
	RabinPadding string `json:"rabinPadding"`
}

type GameState struct {
	mu sync.Mutex

	Phase        string       `json:"phase"`
	NumPlayers   int          `json:"numPlayers"`
	Round        int          `json:"round"`
	Players      []PlayerSeat `json:"players"`
	Dealer       DealerState  `json:"dealer"`
	ActivePlayer int          `json:"activePlayer"`

	House      *Wallet        `json:"-"`
	HouseAddr  string         `json:"houseAddr"`
	HouseBal   int64          `json:"houseBalance"`
	OracleKeys *RabinKeyPair  `json:"-"`
	OraclePub  string         `json:"oraclePubKey"`

	Deck         []Card          `json:"-"`
	DeckCommit   *DeckCommitment `json:"-"`
	DeckPosition int             `json:"-"`
	CommitTxid   string          `json:"deckCommitTxid,omitempty"`

	Contracts  []ContractState `json:"-"`
	PlayerWallets []*Wallet    `json:"-"`
	// PlayerUTXOs[i] is every UTXO seat i holds (funding change and settle
	// payouts); the seat's balance is their sum (F-0076).
	PlayerUTXOs   [][]*UTXO    `json:"-"`
	HouseUTXOs    []*UTXO      `json:"-"`

	Log       []LogEntry  `json:"log"`
	LastAudit *AuditData  `json:"-"`
	// AuditStatus says whether the round's audit reached the chain: empty
	// before settlement, then "published", "failed" or "unknown" (F-0512).
	AuditStatus string `json:"auditStatus"`
}

// maxBodyBytes caps every request body: they carry a few short fields.
const maxBodyBytes = 1 << 16

// newServer is the server main listens with: every route, with the body cap and
// the connection deadlines the PriceBet webapp has (F-1744). The write deadline
// is longer because one handler makes many node calls.
func newServer(port string) *http.Server {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/new-game", handleNewGame)
	mux.HandleFunc("/api/state", handleState)
	mux.HandleFunc("/api/deal", handleDeal)
	mux.HandleFunc("/api/action", handleAction)
	mux.HandleFunc("/api/dealer", handleDealer)
	mux.HandleFunc("/api/audit", handleAudit)
	mux.HandleFunc("/api/new-round", handleNewRound)
	mux.HandleFunc("/api/tx", handleTx)

	staticSub, _ := fs.Sub(staticFS, "static")
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticSub))))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		data, _ := staticFS.ReadFile("static/index.html")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(data)
	})

	return &http.Server{
		Addr:              ":" + port,
		Handler:           http.MaxBytesHandler(mux, maxBodyBytes),
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 15 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       time.Minute,
	}
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8081"
	}

	srv := newServer(port)

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Println("Shutting down...")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
	}()

	log.Printf("Script 21 — Blackjack webapp listening on :%s", port)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func jsonResponse(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// R-152: the caller passes the visitor's game rather than reaching for a
// package-level singleton.
func stateResponse(game *GameState) map[string]any {
	players := make([]map[string]any, len(game.Players))
	for i, p := range game.Players {
		players[i] = map[string]any{
			"name":         p.Name,
			"hand":         p.Hand,
			"handValue":    p.HandValue,
			"balance":      p.Balance,
			"outcome":      p.Outcome,
			"isBlackjack":  p.IsBlackjack,
			"isBust":       p.IsBust,
			"isStanding":   p.IsStanding,
			"pubKey":       p.PubKey,
			"address":      p.Address,
			"contractTxid": p.ContractTxid,
			"settleTxid":   p.SettleTxid,
		}
	}

	dealer := map[string]any{
		"hand":       game.Dealer.VisibleHand(),
		"handValue":  game.Dealer.VisibleValue(),
		"showHidden": game.Dealer.ShowHidden,
	}

	return map[string]any{
		"auditStatus":    game.AuditStatus,
		"phase":          game.Phase,
		"numPlayers":     game.NumPlayers,
		"round":          game.Round,
		"players":        players,
		"dealer":         dealer,
		"activePlayer":   game.ActivePlayer,
		"houseAddr":      game.HouseAddr,
		"houseBalance":   game.HouseBal,
		"oraclePubKey":   game.OraclePub,
		"deckCommitHash": commitHash(game),
		"deckCommitTxid": game.CommitTxid,
		"log":            game.Log,
	}
}

// publishAudit records the round's audit and broadcasts it as an OP_RETURN. The
// outcome is put in the game state and, unless published, in the log: the round
// stays settled either way (F-0512).
func publishAudit(game *GameState) {
	game.LastAudit = buildAuditData(game)
	game.AuditStatus = "failed"

	err := errors.New("the house has no spendable output")
	var auditTxid, auditTxHex string
	var auditInput *UTXO
	sent := false
	if len(game.HouseUTXOs) > 0 {
		auditJSON, _ := json.Marshal(game.LastAudit)
		auditInput, _ = takeFundingUTXO(game.HouseUTXOs, 0)
		auditTxHex, err = buildOpReturnTx(game.House, auditInput, auditJSON)
		if err == nil {
			sent = true
			auditTxid, err = broadcastTx(auditTxHex)
		}
	}
	if err != nil {
		outcome := "was NOT published on-chain"
		var refused *rpcError
		if sent && !errors.As(err, &refused) {
			game.AuditStatus = "unknown"
			outcome = "publication outcome unknown, the node may hold it"
		}
		game.Log = append(game.Log, LogEntry{
			Message: fmt.Sprintf("Round %d: audit data %s: %v", game.Round, outcome, err),
			Type:    "error",
		})
		return
	}

	game.AuditStatus = "published"
	game.LastAudit.AuditTxid = auditTxid
	game.Log = append(game.Log, LogEntry{
		Message: fmt.Sprintf("Round %d: Audit data published", game.Round),
		Txid:    auditTxid,
		Type:    "commit",
	})

	// F-0220: the audit tx spends only auditInput; every other house output
	// (settle payouts, extra funding) stays tracked. The change is read from
	// the tx built above, so a failed lookup cannot drop the spent bankroll
	// without replacing it.
	changeUTXOs, _ := outputsPaying(auditTxHex, game.House.P2PKH)
	game.HouseUTXOs = spendAndAppend(game.HouseUTXOs, auditInput, changeUTXOs...)
	game.House.Balance = sumUTXOs(game.HouseUTXOs)
	game.HouseBal = game.House.Balance

	if err := mine(1); err != nil {
		game.Log = append(game.Log, LogEntry{
			Message: fmt.Sprintf("Mine error: %v", err),
			Type:    "error",
		})
	}
}

// R-152: see stateResponse.
func commitHash(game *GameState) string {
	if game.DeckCommit != nil {
		return game.DeckCommit.Hash
	}
	return ""
}

// N-118: new-game and new-round must refuse while any contract this session
// deployed has not reached a recorded settle txid. game.Phase alone is not a
// reliable proxy for "nothing is stranded": a deal that fails partway leaves
// Phase "ready" with some players' contracts deployed but unsettled, and
// handleDealer sets Phase "settlement" unconditionally even when a settle
// call failed. A deployed contract's only key-free escape needs the current
// player and house keys (see F-056), so new-game must not replace them, and
// new-round must not drop game.Contracts, while one is still open.
func hasUnsettledContract(game *GameState) bool {
	for _, cs := range game.Contracts {
		if cs.ContractTxid != "" && cs.SettleTxid == "" {
			return true
		}
	}
	return false
}

func handleNewGame(w http.ResponseWriter, r *http.Request) {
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
		NumPlayers int `json:"numPlayers"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "bad request", 400)
		return
	}
	if req.NumPlayers < 1 || req.NumPlayers > 7 {
		jsonError(w, "numPlayers must be 1-7", 400)
		return
	}

	game.mu.Lock()
	defer game.mu.Unlock()

	// F-056: each deployed BlackjackBet bakes in the current oracle pubkey, and
	// its only key-free escape (cancel) needs the current player and house
	// keys, all held nowhere but here. Replacing them mid-round strands every
	// unsettled contract UTXO for good, so a new game is allowed only from the
	// idle/settled phases. "setup" is reachable only after a new-game that
	// failed part-way, before any contract exists.
	switch game.Phase {
	case "welcome", "setup", "ready", "settlement":
	default:
		jsonError(w, "cannot start a new game mid-round (phase: "+game.Phase+")", http.StatusConflict)
		return
	}
	// N-118: phase alone does not catch a partial deal (Phase stays "ready")
	// or a failed settle (Phase still advances to "settlement").
	if hasUnsettledContract(game) {
		jsonError(w, "cannot start a new game: a deployed contract has not settled", http.StatusConflict)
		return
	}

	game.Phase = "setup"
	game.NumPlayers = req.NumPlayers
	game.Round = 0
	game.Log = nil
	game.LastAudit = nil
	game.AuditStatus = ""

	house, err := newWallet()
	if err != nil {
		jsonError(w, fmt.Sprintf("create house wallet: %v", err), 500)
		return
	}
	game.House = house
	game.HouseAddr = house.Address

	houseTxid, err := fundWallet(house.Address, 0.01)
	if err != nil {
		jsonError(w, fmt.Sprintf("fund house: %v", err), 500)
		return
	}
	game.Log = append(game.Log, LogEntry{Message: "House funded: 1,000,000 sats", Txid: houseTxid, Type: "fund"})

	game.PlayerWallets = make([]*Wallet, req.NumPlayers)
	game.PlayerUTXOs = make([][]*UTXO, req.NumPlayers)
	game.Players = make([]PlayerSeat, req.NumPlayers)

	for i := 0; i < req.NumPlayers; i++ {
		pw, err := newWallet()
		if err != nil {
			jsonError(w, fmt.Sprintf("create player %d wallet: %v", i+1, err), 500)
			return
		}
		game.PlayerWallets[i] = pw

		txid, err := fundWallet(pw.Address, 0.001)
		if err != nil {
			jsonError(w, fmt.Sprintf("fund player %d: %v", i+1, err), 500)
			return
		}

		game.Players[i] = PlayerSeat{
			Name:    fmt.Sprintf("Player %d", i+1),
			PubKey:  pw.PubKeyHex,
			Address: pw.Address,
		}

		game.Log = append(game.Log, LogEntry{
			Message: fmt.Sprintf("%s funded: 100,000 sats", game.Players[i].Name),
			Txid:    txid,
			Type:    "fund",
		})
	}

	if err := mine(1); err != nil {
		jsonError(w, fmt.Sprintf("mine: %v", err), 500)
		return
	}

	houseUTXO, err := findUTXO(houseTxid, house.P2PKH)
	if err != nil {
		jsonError(w, fmt.Sprintf("find house utxo: %v", err), 500)
		return
	}
	game.House.Balance = int64(houseUTXO.Satoshis)
	game.HouseBal = game.House.Balance
	game.HouseUTXOs = []*UTXO{houseUTXO}

	for i := 0; i < req.NumPlayers; i++ {
		fundTxid := game.Log[i+1].Txid
		utxo, err := findUTXO(fundTxid, game.PlayerWallets[i].P2PKH)
		if err != nil {
			jsonError(w, fmt.Sprintf("find player %d utxo: %v", i+1, err), 500)
			return
		}
		game.PlayerUTXOs[i] = []*UTXO{utxo}
		game.PlayerWallets[i].Balance = int64(utxo.Satoshis)
		game.Players[i].Balance = game.PlayerWallets[i].Balance
	}

	oracleKeys, err := GenerateRabinKeyPair()
	if err != nil {
		jsonError(w, fmt.Sprintf("generate oracle keys: %v", err), 500)
		return
	}
	game.OracleKeys = oracleKeys
	game.OraclePub = oracleKeys.N.String()

	game.Phase = "ready"
	game.Log = append(game.Log, LogEntry{Message: "Game initialized. Ready to deal.", Type: "info"})

	jsonResponse(w, stateResponse(game))
}

func handleState(w http.ResponseWriter, r *http.Request) {
	// R-152: resolve this visitor's game. The package-level singleton is gone,
	// so a handler that forgets this does not compile.
	game := readSessionFor(w, r)
	game.mu.Lock()
	defer game.mu.Unlock()
	jsonResponse(w, stateResponse(game))
}

func handleDeal(w http.ResponseWriter, r *http.Request) {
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

	if game.Phase != "ready" {
		jsonError(w, "not ready to deal (phase: "+game.Phase+")", 400)
		return
	}
	// N-118: a deal that fails partway can return with Phase still "ready"
	// (see handleDeal's partial-failure returns below) while some players'
	// contracts are deployed but not settled. A retried deal must not run
	// `game.Contracts = make(...)` over that record — doing so would erase
	// it, and with it the only thing the new-game/new-round guards above
	// check for.
	if hasUnsettledContract(game) {
		jsonError(w, "cannot deal: a previously deployed contract has not settled", http.StatusConflict)
		return
	}

	game.Round++
	game.Deck = NewShuffledDeck()
	game.DeckPosition = 0

	commit, err := CommitDeck(game.Deck)
	if err != nil {
		jsonError(w, fmt.Sprintf("commit deck: %v", err), 500)
		return
	}
	game.DeckCommit = commit

	if len(game.HouseUTXOs) > 0 {
		// The commit tx returns its whole input as change, so spend the largest
		// house output; the others stay tracked (F-0220).
		commitInput, _ := takeFundingUTXO(game.HouseUTXOs, 0)
		commitTxHex, err := buildOpReturnTx(game.House, commitInput, []byte(commit.Hash))
		if err != nil {
			jsonError(w, fmt.Sprintf("build commit tx: %v", err), 500)
			return
		}
		commitTxid, err := broadcastTx(commitTxHex)
		if err != nil {
			jsonError(w, fmt.Sprintf("broadcast commit: %v", err), 500)
			return
		}
		game.CommitTxid = commitTxid
		game.Log = append(game.Log, LogEntry{
			Message: fmt.Sprintf("Round %d: Deck committed (SHA-256)", game.Round),
			Txid:    commitTxid,
			Type:    "commit",
		})

		// F-0220: only the commit input is spent; keep the rest. The change is
		// read from the tx built above, not looked up (a failed lookup left
		// the spent input tracked and the deal 500'd after the broadcast).
		changeUTXOs, err := outputsPaying(commitTxHex, game.House.P2PKH)
		if err != nil {
			jsonError(w, fmt.Sprintf("commit change: %v", err), 500)
			return
		}
		game.HouseUTXOs = spendAndAppend(game.HouseUTXOs, commitInput, changeUTXOs...)
		game.House.Balance = sumUTXOs(game.HouseUTXOs)
		game.HouseBal = game.House.Balance
	}

	game.Contracts = make([]ContractState, game.NumPlayers)
	baseThreshold := int64(game.Round * 1000)

	for i := 0; i < game.NumPlayers; i++ {
		fund, rest := takeFundingUTXO(game.PlayerUTXOs[i], betSats)
		houseInput, _ := takeFundingUTXO(game.HouseUTXOs, houseSats)
		if fund == nil || houseInput == nil {
			jsonError(w, fmt.Sprintf("no UTXO for player %d or house", i+1), 500)
			return
		}

		cs, newPlayerUTXO, newHouseUTXO, err := deployPlayerContract(
			game.PlayerWallets[i], fund,
			game.House, houseInput,
			game.OracleKeys.N, baseThreshold+int64(i),
		)
		if err != nil {
			jsonError(w, fmt.Sprintf("deploy contract for player %d: %v", i+1, err), 500)
			return
		}

		cs.PlayerIndex = i
		game.Contracts[i] = *cs

		// F-0076: the funding input is spent; the seat keeps its other UTXOs
		// plus the change (if any), and its balance is what it now holds.
		if newPlayerUTXO != nil {
			rest = append(rest, newPlayerUTXO)
		}
		game.PlayerUTXOs[i] = rest
		game.PlayerWallets[i].Balance = sumUTXOs(rest)
		game.Players[i].Balance = game.PlayerWallets[i].Balance
		game.Players[i].ContractTxid = cs.ContractTxid

		// F-0220: the deploy spends only houseInput; the house's other
		// outputs stay tracked and the balance is what it now holds.
		if newHouseUTXO != nil {
			game.HouseUTXOs = spendAndAppend(game.HouseUTXOs, houseInput, newHouseUTXO)
		} else {
			game.HouseUTXOs = spendAndAppend(game.HouseUTXOs, houseInput)
		}
		game.House.Balance = sumUTXOs(game.HouseUTXOs)
		game.HouseBal = game.House.Balance

		game.Log = append(game.Log, LogEntry{
			Message: fmt.Sprintf("Round %d: %s contract deployed (%d sats: %d player + %d house)", game.Round, game.Players[i].Name, contractSats, betSats, houseSats),
			Txid:    cs.ContractTxid,
			Type:    "deploy",
		})
	}

	if err := mine(1); err != nil {
		jsonError(w, fmt.Sprintf("mine: %v", err), 500)
		return
	}

	for i := 0; i < game.NumPlayers; i++ {
		game.Players[i].Hand = []Card{game.Deck[game.DeckPosition], game.Deck[game.DeckPosition+1]}
		game.DeckPosition += 2
		game.Players[i].HandValue = HandValue(game.Players[i].Hand)
		game.Players[i].IsBlackjack = IsBlackjack(game.Players[i].Hand)
		game.Players[i].Outcome = ""
		game.Players[i].IsBust = false
		game.Players[i].IsStanding = false
		game.Players[i].SettleTxid = ""
	}

	game.Dealer = DealerState{
		Hand:       []Card{game.Deck[game.DeckPosition], game.Deck[game.DeckPosition+1]},
		HandValue:  HandValue([]Card{game.Deck[game.DeckPosition], game.Deck[game.DeckPosition+1]}),
		ShowHidden: false,
	}
	game.DeckPosition += 2

	game.ActivePlayer = findNextActivePlayer(game, -1)
	if game.ActivePlayer == -1 {
		game.Phase = "dealer-turn"
	} else {
		game.Phase = "player-turns"
	}

	game.Log = append(game.Log, LogEntry{
		Message: fmt.Sprintf("Round %d: Cards dealt to %d player(s)", game.Round, game.NumPlayers),
		Type:    "deal",
	})

	jsonResponse(w, stateResponse(game))
}

// takeFundingUTXO picks the largest UTXO covering stake (so the change stays
// above dust as long as possible) and returns it with the remaining UTXOs. It
// returns nil when no single UTXO covers the stake.
func takeFundingUTXO(utxos []*UTXO, stake uint64) (*UTXO, []*UTXO) {
	best := -1
	for i, u := range utxos {
		if u.Satoshis >= stake && (best < 0 || u.Satoshis > utxos[best].Satoshis) {
			best = i
		}
	}
	if best < 0 {
		return nil, utxos
	}
	rest := make([]*UTXO, 0, len(utxos)-1)
	rest = append(rest, utxos[:best]...)
	rest = append(rest, utxos[best+1:]...)
	return utxos[best], rest
}

// spendAndAppend returns utxos with the spent outpoint removed and change
// appended. A transaction consumes exactly the outputs it names, so every other
// tracked output must survive it (F-0220); replacing the whole list orphaned
// them while they still sat at the owner's address on chain.
func spendAndAppend(utxos []*UTXO, spent *UTXO, change ...*UTXO) []*UTXO {
	out := make([]*UTXO, 0, len(utxos)+len(change))
	for _, u := range utxos {
		if spent != nil && u.Txid == spent.Txid && u.Vout == spent.Vout {
			continue
		}
		out = append(out, u)
	}
	return append(out, change...)
}

func sumUTXOs(utxos []*UTXO) int64 {
	var total int64
	for _, u := range utxos {
		total += int64(u.Satoshis)
	}
	return total
}

// R-152: see stateResponse.
func findNextActivePlayer(game *GameState, current int) int {
	for i := current + 1; i < game.NumPlayers; i++ {
		if !game.Players[i].IsBlackjack && !game.Players[i].IsBust && !game.Players[i].IsStanding {
			return i
		}
	}
	return -1
}

func handleAction(w http.ResponseWriter, r *http.Request) {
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
		Player int    `json:"player"`
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "bad request", 400)
		return
	}

	game.mu.Lock()
	defer game.mu.Unlock()

	if game.Phase != "player-turns" {
		jsonError(w, "not in player-turns phase", 400)
		return
	}

	if req.Player != game.ActivePlayer {
		jsonError(w, fmt.Sprintf("not player %d's turn (active: %d)", req.Player, game.ActivePlayer), 400)
		return
	}

	p := &game.Players[req.Player]

	switch req.Action {
	case "hit":
		if game.DeckPosition >= len(game.Deck) {
			jsonError(w, "deck exhausted", 500)
			return
		}
		p.Hand = append(p.Hand, game.Deck[game.DeckPosition])
		game.DeckPosition++
		p.HandValue = HandValue(p.Hand)
		p.IsBust = IsBust(p.Hand)

		if p.IsBust {
			game.Log = append(game.Log, LogEntry{
				Message: fmt.Sprintf("%s busts with %d", p.Name, p.HandValue),
				Type:    "action",
			})
		}

	case "stand":
		p.IsStanding = true
		game.Log = append(game.Log, LogEntry{
			Message: fmt.Sprintf("%s stands with %d", p.Name, p.HandValue),
			Type:    "action",
		})

	default:
		jsonError(w, "action must be 'hit' or 'stand'", 400)
		return
	}

	if p.IsBust || p.IsStanding {
		game.ActivePlayer = findNextActivePlayer(game, game.ActivePlayer)
		if game.ActivePlayer == -1 {
			game.Phase = "dealer-turn"
		}
	}

	jsonResponse(w, stateResponse(game))
}

func handleDealer(w http.ResponseWriter, r *http.Request) {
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

	if game.Phase != "dealer-turn" {
		jsonError(w, "not dealer's turn (phase: "+game.Phase+")", 400)
		return
	}

	allBusted := true
	for _, p := range game.Players {
		if !p.IsBust {
			allBusted = false
			break
		}
	}

	if !allBusted {
		for DealerShouldHit(game.Dealer.Hand) {
			if game.DeckPosition >= len(game.Deck) {
				break
			}
			game.Dealer.Hand = append(game.Dealer.Hand, game.Deck[game.DeckPosition])
			game.DeckPosition++
		}
	}

	game.Dealer.HandValue = HandValue(game.Dealer.Hand)
	game.Dealer.ShowHidden = true

	dealerBJ := IsBlackjack(game.Dealer.Hand)

	game.Log = append(game.Log, LogEntry{
		Message: fmt.Sprintf("Dealer reveals: %d", game.Dealer.HandValue),
		Type:    "dealer",
	})

	baseThreshold := int64(game.Round * 1000)

	for i := 0; i < game.NumPlayers; i++ {
		p := &game.Players[i]
		outcome := CompareHands(p.HandValue, game.Dealer.HandValue, p.IsBlackjack, dealerBJ)
		p.Outcome = outcome

		cs := &game.Contracts[i]
		oracleThreshold := baseThreshold + int64(i)

		// Map game result to oracle outcomeType: 0=loss, 1=win, 2=blackjack
		switch outcome {
		case "blackjack":
			nonce, rabinSig, err := RabinSignOutcome(2, oracleThreshold, game.OracleKeys)
			if err != nil {
				game.Log = append(game.Log, LogEntry{
					Message: fmt.Sprintf("%s: oracle signing failed: %v", p.Name, err),
					Type:    "error",
				})
				continue
			}

			txid, err := settleBlackjack(cs, game.PlayerWallets[i], int64(2), nonce, rabinSig)
			if err != nil {
				game.Log = append(game.Log, LogEntry{
					Message: fmt.Sprintf("%s: settle failed: %v", p.Name, err),
					Type:    "error",
				})
				continue
			}

			p.SettleTxid = txid
			cs.Outcome = outcome
			game.PlayerWallets[i].Balance += contractSats
			p.Balance = game.PlayerWallets[i].Balance

			game.Log = append(game.Log, LogEntry{
				Message: fmt.Sprintf("%s blackjack! +%d sats (3:2)", p.Name, contractSats),
				Txid:    txid,
				Type:    "settle",
			})

		case "win":
			nonce, rabinSig, err := RabinSignOutcome(1, oracleThreshold, game.OracleKeys)
			if err != nil {
				game.Log = append(game.Log, LogEntry{
					Message: fmt.Sprintf("%s: oracle signing failed: %v", p.Name, err),
					Type:    "error",
				})
				continue
			}

			txid, err := settleWin(cs, game.PlayerWallets[i], game.House, int64(1), nonce, rabinSig)
			if err != nil {
				game.Log = append(game.Log, LogEntry{
					Message: fmt.Sprintf("%s: settle failed: %v", p.Name, err),
					Type:    "error",
				})
				continue
			}

			p.SettleTxid = txid
			cs.Outcome = outcome
			game.PlayerWallets[i].Balance += betSats * 2
			p.Balance = game.PlayerWallets[i].Balance
			game.House.Balance += int64(contractSats - betSats*2)
			game.HouseBal = game.House.Balance

			game.Log = append(game.Log, LogEntry{
				Message: fmt.Sprintf("%s wins! +%d sats", p.Name, betSats*2),
				Txid:    txid,
				Type:    "settle",
			})

		case "lose":
			nonce, rabinSig, err := RabinSignOutcome(0, oracleThreshold, game.OracleKeys)
			if err != nil {
				game.Log = append(game.Log, LogEntry{
					Message: fmt.Sprintf("%s: oracle signing failed: %v", p.Name, err),
					Type:    "error",
				})
				continue
			}

			txid, err := settleLoss(cs, game.House, int64(0), nonce, rabinSig)
			if err != nil {
				game.Log = append(game.Log, LogEntry{
					Message: fmt.Sprintf("%s: settle failed: %v", p.Name, err),
					Type:    "error",
				})
				continue
			}

			p.SettleTxid = txid
			cs.Outcome = outcome
			game.House.Balance += contractSats
			game.HouseBal = game.House.Balance

			game.Log = append(game.Log, LogEntry{
				Message: fmt.Sprintf("%s loses. House takes %d sats", p.Name, contractSats),
				Txid:    txid,
				Type:    "settle",
			})

		case "push":
			txid, err := settlePush(cs, game.PlayerWallets[i], game.House)
			if err != nil {
				game.Log = append(game.Log, LogEntry{
					Message: fmt.Sprintf("%s: cancel failed: %v", p.Name, err),
					Type:    "error",
				})
				continue
			}

			p.SettleTxid = txid
			cs.Outcome = outcome
			game.PlayerWallets[i].Balance += betSats
			p.Balance = game.PlayerWallets[i].Balance
			game.House.Balance += houseSats
			game.HouseBal = game.House.Balance

			game.Log = append(game.Log, LogEntry{
				Message: fmt.Sprintf("%s pushes. Bets returned.", p.Name),
				Txid:    txid,
				Type:    "settle",
			})
		}
	}

	if err := mine(1); err != nil {
		game.Log = append(game.Log, LogEntry{
			Message: fmt.Sprintf("Mine error: %v", err),
			Type:    "error",
		})
	}

	for i := 0; i < game.NumPlayers; i++ {
		if game.Players[i].SettleTxid != "" {
			// F-0220: the payouts are the outputs of the settle tx this app
			// built, not the result of a lookup that can fail.
			settleHex := game.Contracts[i].SettleTxHex
			utxos, _ := outputsPaying(settleHex, game.PlayerWallets[i].P2PKH)
			if len(utxos) > 0 {
				// F-0076: the payout joins the seat's holdings. It used to
				// replace them, orphaning the funding change UTXO.
				game.PlayerUTXOs[i] = append(game.PlayerUTXOs[i], utxos...)
				game.PlayerWallets[i].Balance = sumUTXOs(game.PlayerUTXOs[i])
				game.Players[i].Balance = game.PlayerWallets[i].Balance
			}

			houseUtxos, _ := outputsPaying(settleHex, game.House.P2PKH)
			if len(houseUtxos) > 0 {
				game.HouseUTXOs = append(game.HouseUTXOs, houseUtxos...)
				total := int64(0)
				for _, u := range game.HouseUTXOs {
					total += int64(u.Satoshis)
				}
				game.House.Balance = total
				game.HouseBal = game.House.Balance
			}
		}
	}

	publishAudit(game)

	game.Phase = "settlement"

	jsonResponse(w, stateResponse(game))
}

// R-152: see stateResponse.
func buildAuditData(game *GameState) *AuditData {
	audit := &AuditData{
		RoundId:        game.Round,
		DealerHand:     game.Dealer.Hand,
	}

	if game.DeckCommit != nil {
		audit.DeckCommitment = game.DeckCommit.Hash
		audit.DeckSalt = game.DeckCommit.Salt
	}
	audit.DeckCommitTxid = game.CommitTxid
	audit.DeckOrder = game.Deck

	for i, p := range game.Players {
		cs := game.Contracts[i]
		audit.Players = append(audit.Players, AuditPlayer{
			Name:         p.Name,
			Hand:         p.Hand,
			Outcome:      p.Outcome,
			ContractTxid: cs.ContractTxid,
			SettleTxid:   cs.SettleTxid,
			RabinSig:     cs.RabinSigHex,
			RabinPadding: cs.RabinPadHex,
		})
	}

	return audit
}

func handleAudit(w http.ResponseWriter, r *http.Request) {
	// R-152: resolve this visitor's game. The package-level singleton is gone,
	// so a handler that forgets this does not compile.
	game := readSessionFor(w, r)
	game.mu.Lock()
	defer game.mu.Unlock()

	if game.LastAudit == nil {
		jsonError(w, "no audit data available", 404)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=round-%d-audit.json", game.LastAudit.RoundId))
	json.NewEncoder(w).Encode(game.LastAudit)
}

func handleTx(w http.ResponseWriter, r *http.Request) {
	txid := r.URL.Query().Get("txid")
	if txid == "" {
		jsonError(w, "missing txid query parameter", 400)
		return
	}

	result, err := rpcCallContext(r.Context(), "getrawtransaction", txid, true)
	if err != nil {
		jsonError(w, fmt.Sprintf("getrawtransaction: %v", err), 500)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write(result)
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

	if game.Phase != "settlement" {
		jsonError(w, "round not complete (phase: "+game.Phase+")", 400)
		return
	}
	// N-118: Phase == "settlement" does not mean every contract settled —
	// handleDealer reaches it even after a settle call failed. Wiping
	// game.Contracts here would discard the only record of that contract.
	if hasUnsettledContract(game) {
		jsonError(w, "cannot start a new round: a deployed contract has not settled", http.StatusConflict)
		return
	}

	for i := range game.Players {
		game.Players[i].Hand = nil
		game.Players[i].HandValue = 0
		game.Players[i].Outcome = ""
		game.Players[i].IsBlackjack = false
		game.Players[i].IsBust = false
		game.Players[i].IsStanding = false
		game.Players[i].ContractTxid = ""
		game.Players[i].SettleTxid = ""
	}

	game.Dealer = DealerState{}
	game.ActivePlayer = 0
	game.Contracts = nil
	game.DeckCommit = nil
	game.CommitTxid = ""
	game.Phase = "ready"

	game.Log = append(game.Log, LogEntry{
		Message: "New round ready.",
		Type:    "info",
	})

	jsonResponse(w, stateResponse(game))
}
