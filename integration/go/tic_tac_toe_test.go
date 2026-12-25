//go:build integration

package integration

import (
	"sync"
	"testing"

	"runar-integration/helpers"

	runar "github.com/icellan/runar/packages/runar-go"
)

var tttArtifact *runar.RunarArtifact
var tttOnce sync.Once

func getTTTArtifact(t *testing.T) *runar.RunarArtifact {
	tttOnce.Do(func() {
		var err error
		tttArtifact, err = helpers.CompileToSDKArtifact(
			"examples/ts/tic-tac-toe/TicTacToe.runar.ts",
			map[string]interface{}{},
		)
		if err != nil {
			t.Fatalf("compile TicTacToe: %v", err)
		}
	})
	return tttArtifact
}

func deployTicTacToe(t *testing.T, playerXWallet *helpers.Wallet, betAmount int64, provider *helpers.BatchRPCProvider) (*runar.RunarContract, *helpers.BatchRPCProvider, runar.Signer) {
	t.Helper()

	artifact := getTTTArtifact(t)
	t.Logf("TicTacToe script: %d bytes", len(artifact.Script)/2)

	// Constructor params: playerX (PubKey), betAmount (Bigint)
	contract := runar.NewRunarContract(artifact, []interface{}{
		playerXWallet.PubKeyHex(), int64(betAmount),
	})

	helpers.RPCCall("importaddress", playerXWallet.Address, "", false)
	_, err := helpers.FundWallet(playerXWallet, 1.0)
	if err != nil {
		t.Fatalf("fund: %v", err)
	}

	signer, err := helpers.SDKSignerFromWallet(playerXWallet)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	_, _, err = contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: betAmount})
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}

	return contract, provider, signer
}

func TestTicTacToe_Compile(t *testing.T) {
	artifact := getTTTArtifact(t)
	if artifact.ContractName != "TicTacToe" {
		t.Fatalf("expected contract name TicTacToe, got %s", artifact.ContractName)
	}
	t.Logf("TicTacToe compiled: %d bytes", len(artifact.Script)/2)
}

func TestTicTacToe_Deploy(t *testing.T) {
	playerX := helpers.NewWallet()
	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	contract, _, _ := deployTicTacToe(t, playerX, 5000, provider)
	utxo := contract.GetCurrentUtxo()
	if utxo == nil {
		t.Fatalf("no UTXO after deploy")
	}
	t.Logf("deployed TicTacToe with betAmount=5000")
}

func TestTicTacToe_Join(t *testing.T) {
	playerX := helpers.NewWallet()
	playerO := helpers.NewWallet()

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()

	contract, _, _ := deployTicTacToe(t, playerX, 5000, provider)

	// Fund playerO wallet so they can pay fees
	helpers.RPCCall("importaddress", playerO.Address, "", false)
	_, err := helpers.FundWallet(playerO, 1.0)
	if err != nil {
		t.Fatalf("fund playerO: %v", err)
	}
	playerOSigner, err := helpers.SDKSignerFromWallet(playerO)
	if err != nil {
		t.Fatalf("playerO signer: %v", err)
	}

	// join(opponentPK, sig) — method index 0
	// sig is nil (auto-computed), opponentPK is playerO's pubkey
	txid, _, err := contract.Call("join",
		[]interface{}{playerO.PubKeyHex(), nil},
		provider, playerOSigner, &runar.CallOptions{Satoshis: 10000}) // N-027: the join pays the 5000 bet
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	t.Logf("join TX: %s", txid)
}

func TestTicTacToe_Move(t *testing.T) {
	playerX := helpers.NewWallet()
	playerO := helpers.NewWallet()

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()

	contract, _, signerX := deployTicTacToe(t, playerX, 5000, provider)

	// Fund playerO
	helpers.RPCCall("importaddress", playerO.Address, "", false)
	_, err := helpers.FundWallet(playerO, 1.0)
	if err != nil {
		t.Fatalf("fund playerO: %v", err)
	}
	signerO, err := helpers.SDKSignerFromWallet(playerO)
	if err != nil {
		t.Fatalf("playerO signer: %v", err)
	}

	// Join
	_, _, err = contract.Call("join",
		[]interface{}{playerO.PubKeyHex(), nil},
		provider, signerO, &runar.CallOptions{Satoshis: 10000}) // N-027: the join pays the 5000 bet
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	// Move: player X plays position 4 (center)
	txid, _, err := contract.Call("move",
		[]interface{}{int64(4), playerX.PubKeyHex(), nil},
		provider, signerX, nil)
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	if len(txid) != 64 {
		t.Fatalf("expected 64-char txid, got %d", len(txid))
	}
	t.Logf("move TX: %s", txid)
}

func TestTicTacToe_FullGame(t *testing.T) {
	playerX := helpers.NewWallet()
	playerO := helpers.NewWallet()

	betAmount := int64(1000)
	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()

	contract, _, signerX := deployTicTacToe(t, playerX, betAmount, provider)

	// Fund playerO
	helpers.RPCCall("importaddress", playerO.Address, "", false)
	_, err := helpers.FundWallet(playerO, 1.0)
	if err != nil {
		t.Fatalf("fund playerO: %v", err)
	}
	signerO, err := helpers.SDKSignerFromWallet(playerO)
	if err != nil {
		t.Fatalf("playerO signer: %v", err)
	}

	px := playerX.PubKeyHex()
	po := playerO.PubKeyHex()

	// Join — doubles the pot (betAmount * 2)
	_, _, err = contract.Call("join",
		[]interface{}{po, nil},
		provider, signerO,
		&runar.CallOptions{Satoshis: betAmount * 2})
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	// X@0, O@3, X@1, O@4 — set up X to win with position 2 (top row)
	_, _, err = contract.Call("move",
		[]interface{}{int64(0), px, nil},
		provider, signerX, nil)
	if err != nil {
		t.Fatalf("move X@0: %v", err)
	}

	_, _, err = contract.Call("move",
		[]interface{}{int64(3), po, nil},
		provider, signerO, nil)
	if err != nil {
		t.Fatalf("move O@3: %v", err)
	}

	_, _, err = contract.Call("move",
		[]interface{}{int64(1), px, nil},
		provider, signerX, nil)
	if err != nil {
		t.Fatalf("move X@1: %v", err)
	}

	_, _, err = contract.Call("move",
		[]interface{}{int64(4), po, nil},
		provider, signerO, nil)
	if err != nil {
		t.Fatalf("move O@4: %v", err)
	}

	// Board: X X _ | O O _ | _ _ _ — X plays position 2 to win top row
	// moveAndWin(position, player, sig, changePKH, changeAmount)
	totalPayout := betAmount * 2
	winnerP2PKH := "76a914" + playerX.PubKeyHashHex() + "88ac"

	txid, _, err := contract.Call("moveAndWin",
		[]interface{}{int64(2), px, nil, "0000000000000000000000000000000000000000", int64(0)},
		provider, signerX,
		&runar.CallOptions{
			TerminalOutputs: []runar.TerminalOutput{
				{ScriptHex: winnerP2PKH, Satoshis: totalPayout},
			},
		})
	if err != nil {
		t.Fatalf("moveAndWin: %v", err)
	}
	if len(txid) != 64 {
		t.Fatalf("expected 64-char txid, got %d", len(txid))
	}
	t.Logf("moveAndWin TX: %s (payout %d sat to %s)", txid, totalPayout, playerX.Address)
}

func TestTicTacToe_WrongPlayerRejected(t *testing.T) {
	playerX := helpers.NewWallet()
	playerO := helpers.NewWallet()

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()

	contract, _, playerXSigner := deployTicTacToe(t, playerX, 5000, provider)

	// Fund playerO
	helpers.RPCCall("importaddress", playerO.Address, "", false)
	_, err := helpers.FundWallet(playerO, 1.0)
	if err != nil {
		t.Fatalf("fund playerO: %v", err)
	}
	playerOSigner, err := helpers.SDKSignerFromWallet(playerO)
	if err != nil {
		t.Fatalf("playerO signer: %v", err)
	}

	// Join
	_, _, err = contract.Call("join",
		[]interface{}{playerO.PubKeyHex(), nil},
		provider, playerOSigner, &runar.CallOptions{Satoshis: 10000}) // N-027: the join pays the 5000 bet
	if err != nil {
		t.Fatalf("join: %v", err)
	}

	// After join, turn=1 (X's turn). Try to move with O's key — should fail
	// because assertCorrectPlayer checks player == playerX when turn==1. Each
	// player passes their own pubkey and signs with it, so checkSig holds.
	type player struct {
		*helpers.Wallet
		signer runar.Signer
	}
	helpers.AssertOnlyChangeRejected(t, provider, player{playerO, playerOSigner}, player{playerX, playerXSigner}, func(p player) error {
		_, _, err := contract.Call("move",
			[]interface{}{int64(4), p.PubKeyHex(), nil},
			provider, p.signer, nil)
		return err
	})
}

func TestTicTacToe_JoinAfterPlayingRejected(t *testing.T) {
	playerX := helpers.NewWallet()
	playerO := helpers.NewWallet()

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()

	// Fund playerO
	helpers.RPCCall("importaddress", playerO.Address, "", false)
	_, err := helpers.FundWallet(playerO, 1.0)
	if err != nil {
		t.Fatalf("fund playerO: %v", err)
	}
	playerOSigner, err := helpers.SDKSignerFromWallet(playerO)
	if err != nil {
		t.Fatalf("playerO signer: %v", err)
	}

	// The one input is whether a player has already joined. status == 0 is the
	// guard that fires, but it cannot be isolated on chain: a joined game holds at
	// least 2 * bet, so assert(input == bet) (F-0097) refuses the second join too.
	// The control shows the join is otherwise valid.
	type game struct {
		contract *runar.RunarContract
		pot      int64
	}
	deploy := func(alreadyJoined bool) game {
		contract, _, _ := deployTicTacToe(t, playerX, 5000, provider)
		if !alreadyJoined {
			return game{contract, 5000}
		}
		if _, _, err := contract.Call("join",
			[]interface{}{playerO.PubKeyHex(), nil},
			provider, playerOSigner, &runar.CallOptions{Satoshis: 10000}); err != nil { // N-027: the join pays the 5000 bet
			t.Fatalf("join: %v", err)
		}
		return game{contract, 10000}
	}
	helpers.AssertOnlyChangeRejectedDeployed(t, provider, true, false, deploy, func(g game) error {
		_, _, err := g.contract.Call("join",
			[]interface{}{playerO.PubKeyHex(), nil},
			provider, playerOSigner, &runar.CallOptions{Satoshis: g.pot + 5000}) // N-027: the join pays the bet
		return err
	})
}

// tttGame is a TicTacToe contract with two funded players (F-0303).
type tttGame struct {
	contract         *runar.RunarContract
	provider         *helpers.BatchRPCProvider
	x, o             *helpers.Wallet
	signerX, signerO runar.Signer
}

const tttBet = int64(1000)
const tttNoChange = "0000000000000000000000000000000000000000"

func newTTTGame(t *testing.T) *tttGame {
	t.Helper()
	g := &tttGame{x: helpers.NewWallet(), o: helpers.NewWallet(), provider: helpers.NewBatchRPCProvider()}
	t.Cleanup(func() { g.provider.MineAll() })
	g.contract, _, g.signerX = deployTicTacToe(t, g.x, tttBet, g.provider)
	g.signerO = fundedSigner(t, g.o)
	return g
}

func (g *tttGame) join(t *testing.T) {
	t.Helper()
	if _, _, err := g.contract.Call("join", []interface{}{g.o.PubKeyHex(), nil},
		g.provider, g.signerO, &runar.CallOptions{Satoshis: 2 * tttBet}); err != nil {
		t.Fatalf("join: %v", err)
	}
}

// play makes the given moves, X first.
func (g *tttGame) play(t *testing.T, cells ...int64) {
	t.Helper()
	for i, cell := range cells {
		who, signer := g.x, g.signerX
		if i%2 == 1 {
			who, signer = g.o, g.signerO
		}
		if _, _, err := g.contract.Call("move", []interface{}{cell, who.PubKeyHex(), nil}, g.provider, signer, nil); err != nil {
			t.Fatalf("move %d at cell %d: %v", i, cell, err)
		}
	}
}

func payTo(outs ...runar.TerminalOutput) *runar.CallOptions {
	return &runar.CallOptions{TerminalOutputs: outs}
}

func out(w *helpers.Wallet, sats int64) runar.TerminalOutput {
	return runar.TerminalOutput{ScriptHex: w.P2PKHScript(), Satoshis: sats}
}

// xFinish is the argument list of X's terminal move at cell, with no change output.
func (g *tttGame) xFinish(cell int64) []interface{} {
	return []interface{}{cell, g.x.PubKeyHex(), nil, tttNoChange, int64(0)}
}

// TestTicTacToe_MoveAndWin_OutOfTurn_Rejected: after X@0, O@3, X@4 the diagonal
// 0-4-8 is one cell short for X, but it is O's turn. Two guards refuse this one:
// the turn check, and the win check, which looks for a line of O's. The turn
// check alone is TestTicTacToe_MoveAndWin_StealsOpponentsWin_Rejected.
func TestTicTacToe_MoveAndWin_OutOfTurn_Rejected(t *testing.T) {
	g := newTTTGame(t)
	g.join(t)
	g.play(t, 0, 3, 4)
	expectNodeRejects(t, "X wins out of turn", g.contract, g.provider, g.signerX,
		"moveAndWin", g.xFinish(8), payTo(out(g.x, 2*tttBet)))

	if _, _, err := g.contract.Call("move", []interface{}{int64(5), g.o.PubKeyHex(), nil}, g.provider, g.signerO, nil); err != nil {
		t.Fatalf("move O@5: %v", err)
	}

	// Payout guards of moveAndWin, on the board where X's win is real.
	expectNodeRejects(t, "win paid to the loser", g.contract, g.provider, g.signerX,
		"moveAndWin", g.xFinish(8), payTo(out(g.o, 2*tttBet)))
	expectNodeRejects(t, "win paid one satoshi short", g.contract, g.provider, g.signerX,
		"moveAndWin", g.xFinish(8), payTo(out(g.x, 2*tttBet-1)))
	expectNodeRejects(t, "a move that does not win", g.contract, g.provider, g.signerX,
		"moveAndWin", g.xFinish(7), payTo(out(g.x, 2*tttBet)))
	expectNodeRejects(t, "a win called a tie", g.contract, g.provider, g.signerX,
		"moveAndTie", g.xFinish(8), payTo(out(g.x, tttBet), out(g.o, tttBet)))

	if _, _, err := g.contract.Call("moveAndWin", g.xFinish(8), g.provider, g.signerX, payTo(out(g.x, 2*tttBet))); err != nil {
		t.Fatalf("X's winning move in turn must be accepted: %v", err)
	}
}

// TestTicTacToe_MoveAndWin_StealsOpponentsWin_Rejected isolates the turn guard.
// Cell 5 completes O's row 3-4-5 on O's turn, so when X plays it, pays X and
// signs as X, every other check in moveAndWin holds.
func TestTicTacToe_MoveAndWin_StealsOpponentsWin_Rejected(t *testing.T) {
	g := newTTTGame(t)
	g.join(t)
	g.play(t, 0, 3, 1, 4, 8)
	expectNodeRejects(t, "X takes O's win", g.contract, g.provider, g.signerX,
		"moveAndWin", g.xFinish(5), payTo(out(g.x, 2*tttBet)))
	if _, _, err := g.contract.Call("moveAndWin", []interface{}{int64(5), g.o.PubKeyHex(), nil, tttNoChange, int64(0)},
		g.provider, g.signerO, payTo(out(g.o, 2*tttBet))); err != nil {
		t.Fatalf("O's own win must be accepted: %v", err)
	}
}

// TestTicTacToe_MoveAndTie fills the board without a line and splits the pot.
//
//	X O X
//	X O O
//	O X .   (X plays the last cell, 8)
func TestTicTacToe_MoveAndTie(t *testing.T) {
	g := newTTTGame(t)
	g.join(t)
	g.play(t, 0, 1, 2, 4, 3, 5)
	split := payTo(out(g.x, tttBet), out(g.o, tttBet))

	// Six cells taken: not a tie yet, and cell 8 completes no line for X.
	expectNodeRejects(t, "tie with empty cells left", g.contract, g.provider, g.signerX, "moveAndTie", g.xFinish(8), split)

	g.play(t, 7, 6)
	expectNodeRejects(t, "tie paid to X alone", g.contract, g.provider, g.signerX,
		"moveAndTie", g.xFinish(8), payTo(out(g.x, 2*tttBet)))
	expectNodeRejects(t, "tie split unevenly", g.contract, g.provider, g.signerX,
		"moveAndTie", g.xFinish(8), payTo(out(g.x, tttBet+1), out(g.o, tttBet-1)))
	expectNodeRejects(t, "tie played on a taken cell", g.contract, g.provider, g.signerX, "moveAndTie", g.xFinish(1), split)
	expectNodeRejects(t, "tie called a win", g.contract, g.provider, g.signerX,
		"moveAndWin", g.xFinish(8), payTo(out(g.x, 2*tttBet)))

	if _, _, err := g.contract.Call("moveAndTie", g.xFinish(8), g.provider, g.signerX, split); err != nil {
		t.Fatalf("the tying move must be accepted: %v", err)
	}
}

// TestTicTacToe_MoveAndTie_WinningLastCell_Rejected: the ninth cell completes
// X's diagonal 0-4-8, so the full board is a win and cannot be split.
func TestTicTacToe_MoveAndTie_WinningLastCell_Rejected(t *testing.T) {
	g := newTTTGame(t)
	g.join(t)
	g.play(t, 0, 1, 2, 5, 3, 6, 4, 7)
	expectNodeRejects(t, "winning last cell called a tie", g.contract, g.provider, g.signerX,
		"moveAndTie", g.xFinish(8), payTo(out(g.x, tttBet), out(g.o, tttBet)))
	if _, _, err := g.contract.Call("moveAndWin", g.xFinish(8), g.provider, g.signerX, payTo(out(g.x, 2*tttBet))); err != nil {
		t.Fatalf("the same cell as a win must be accepted: %v", err)
	}
}

func TestTicTacToe_CancelBeforeJoin(t *testing.T) {
	g := newTTTGame(t)
	args := []interface{}{nil, tttNoChange, int64(0)}

	expectNodeRejects(t, "refund paid to someone else", g.contract, g.provider, g.signerX,
		"cancelBeforeJoin", args, payTo(out(g.o, tttBet)))
	expectNodeRejects(t, "refund one satoshi short", g.contract, g.provider, g.signerX,
		"cancelBeforeJoin", args, payTo(out(g.x, tttBet-1)))
	// O's signature is refused, then X's over the same transaction is accepted.
	assertOnlyOwnerSigSpends(t, g.contract, g.provider, "cancelBeforeJoin", args, payTo(out(g.x, tttBet)), g.x, g.o)
}

// TestTicTacToe_CancelBeforeJoin_AfterJoin_Rejected: once O has paid in, X
// cannot take the unilateral refund. Mutual cancel then spends the same UTXO.
func TestTicTacToe_CancelBeforeJoin_AfterJoin_Rejected(t *testing.T) {
	g := newTTTGame(t)
	g.join(t)
	expectNodeRejects(t, "unilateral cancel after join", g.contract, g.provider, g.signerX,
		"cancelBeforeJoin", []interface{}{nil, tttNoChange, int64(0)}, payTo(out(g.x, tttBet)))
	if err := g.cancel(t, g.x, g.o, out(g.x, tttBet), out(g.o, tttBet)); err != nil {
		t.Fatalf("mutual cancel must be accepted: %v", err)
	}
}

// cancel broadcasts cancel() paying outs, with the X slot signed by asX and the
// O slot by asO.
func (g *tttGame) cancel(t *testing.T, asX, asO *helpers.Wallet, outs ...runar.TerminalOutput) error {
	t.Helper()
	utxo := g.contract.GetCurrentUtxo()
	prepared, err := g.contract.PrepareCall("cancel", []interface{}{nil, nil, tttNoChange, int64(0)},
		g.provider, g.signerX, payTo(outs...))
	if err != nil {
		t.Fatalf("PrepareCall cancel: %v", err)
	}
	if len(prepared.SigIndices) != 2 {
		t.Fatalf("cancel: expected two Sig arguments, got %v", prepared.SigIndices)
	}
	codesep := recoverCodeSep(t, prepared.TxHex, utxo.Script, utxo.Satoshis, prepared.Preimage, methodSigHashType(g.contract.Artifact, "cancel"))
	subscript := utxo.Script
	if codesep >= 0 {
		subscript = subscript[(codesep+1)*2:]
	}
	sigs := map[int]string{}
	for i, w := range []*helpers.Wallet{asX, asO} {
		signer, err := helpers.SDKSignerFromWallet(w)
		if err != nil {
			t.Fatalf("signer: %v", err)
		}
		sig, err := signer.Sign(prepared.TxHex, 0, subscript, utxo.Satoshis, nil)
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		sigs[prepared.SigIndices[i]] = sig
	}
	_, _, err = g.contract.FinalizeCall(prepared, sigs, g.provider)
	return err
}

func TestTicTacToe_Cancel(t *testing.T) {
	g := newTTTGame(t)
	g.join(t)
	g.play(t, 4)

	fair := []runar.TerminalOutput{out(g.x, tttBet), out(g.o, tttBet)}
	for _, c := range []struct {
		what     string
		asX, asO *helpers.Wallet
		outs     []runar.TerminalOutput
	}{
		{"cancel signed by X in both slots", g.x, g.x, fair},
		{"cancel signed by O in both slots", g.o, g.o, fair},
		{"cancel paying X everything", g.x, g.o, []runar.TerminalOutput{out(g.x, 2*tttBet)}},
		{"cancel paying both refunds to X", g.x, g.o, []runar.TerminalOutput{out(g.x, tttBet), out(g.x, tttBet)}},
	} {
		before := g.provider.BroadcastAttempts
		err := g.cancel(t, c.asX, c.asO, c.outs...)
		if bad := helpers.CheckNodeRejected(g.provider, before, err, helpers.ScriptVerifyFailed); bad != nil {
			t.Fatalf("%s: not a node rejection: %v", c.what, bad)
		}
	}
	if err := g.cancel(t, g.x, g.o, fair...); err != nil {
		t.Fatalf("cancel signed by both players must be accepted: %v", err)
	}
}
