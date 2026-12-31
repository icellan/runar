package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

// F-0211 (CL-BUG-425) -- every settle spend the app built was rejected by the
// contract script (OP_CHECKSIGVERIFY failed), so no round could settle.
//
// What this test proves: for each outcome, the settle transaction the app
// broadcasts passes the deployed locking script in the go-sdk interpreter, with
// a clean stack, a push-only unlocking script and minimal pushes; it pays the
// amounts that outcome promises; and the script rejects the same spend once a
// payout is changed.
// What it does not prove: that a node relays it (the transactions pay no fee),
// or anything about the recovery of a failed deal or settlement.
func TestSettleSpendsAcceptedByScript(t *testing.T) {
	for _, tc := range []struct {
		outcome       string
		player, house uint64
	}{
		{"win", 2000, 500},
		{"lose", 0, 2500},
		{"blackjack", 2500, 0},
		{"push", 1000, 1500},
	} {
		t.Run(tc.outcome, func(t *testing.T) {
			newFakeNode(t)
			jar := &cookieJar{}
			if rec := jar.send(t, handleNewGame, http.MethodPost, "/api/new-game", []byte(`{"numPlayers":1}`)); rec.Code != 200 {
				t.Fatalf("new-game: %d %s", rec.Code, rec.Body.String())
			}
			game := sessionFor(httptest.NewRecorder(), jarRequest(jar))
			playRound(t, jar, game, tc.outcome)

			cs := game.Contracts[0]
			tx, err := transaction.NewTransactionFromHex(cs.SettleTxHex)
			if err != nil {
				t.Fatal(err)
			}
			if id := tx.TxID().String(); id != cs.SettleTxid {
				t.Fatalf("recorded settle txid %s, but the transaction is %s", cs.SettleTxid, id)
			}
			if in := tx.Inputs[0]; len(tx.Inputs) != 1 || in.SourceTXID.String() != cs.ContractTxid || in.SourceTxOutIndex != cs.ContractVout {
				t.Fatalf("settle tx does not spend exactly the contract output")
			}
			if err := runSettleSpend(tx, cs.LockingScript); err != nil {
				t.Fatalf("the contract script rejects the %s spend: %v", tc.outcome, err)
			}

			paid := map[string]uint64{}
			for _, o := range tx.Outputs {
				paid[o.LockingScript.String()] += o.Satoshis
			}
			if p, h := paid[game.PlayerWallets[0].P2PKH], paid[game.House.P2PKH]; p != tc.player || h != tc.house {
				t.Fatalf("pays player %d and house %d, want %d and %d", p, h, tc.player, tc.house)
			}

			tx.Outputs[0].Satoshis--
			if err := runSettleSpend(tx, cs.LockingScript); err == nil {
				t.Fatal("the contract script accepts the spend after its payout was changed")
			}
		})
	}
}

func runSettleSpend(tx *transaction.Transaction, lockingScript string) error {
	lock, err := script.NewFromHex(lockingScript)
	if err != nil {
		return err
	}
	return interpreter.NewEngine().Execute(
		interpreter.WithTx(tx, 0, &transaction.TransactionOutput{Satoshis: contractSats, LockingScript: lock}),
		interpreter.WithForkID(), interpreter.WithAfterGenesis(), interpreter.WithAfterChronicle(),
		interpreter.WithFlags(scriptflag.Bip16|scriptflag.VerifyCleanStack|scriptflag.VerifySigPushOnly|scriptflag.VerifyMinimalData),
	)
}
