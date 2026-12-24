package main

import (
	"strings"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"
)

// F-0750: buildFundingTx pooled both wallets' inputs, took the stake out of
// the pool and paid Alice change/2 and Bob the rest. With unequal inputs that
// moved value from the richer wallet to the poorer one before the bet
// settled, and a wallet whose own input was below its half of the stake was
// silently subsidised by the other.
//
// What these tests prove: for unequal inputs the transaction locks exactly
// contractSats in the contract and returns to each wallet's own P2PKH its own
// input minus its own half of the stake (Alice contractSats/2, Bob the
// remainder), with no other outputs; a wallet whose own input is below its
// stake is refused with an "insufficient funds" error even when the pooled
// total covers the contract. The fee share is zero: this builder has never
// deducted a fee (regtest relays it), the same as the blackjack example's
// buildDualFundingTx (F-0076).
// What they do not prove: that a node accepts the transaction, or anything
// about fee policy on a real network.

func outputsByScript(t *testing.T, txHex string) (map[string]uint64, int) {
	t.Helper()
	tx, err := transaction.NewTransactionFromHex(txHex)
	if err != nil {
		t.Fatalf("decode funding tx: %v", err)
	}
	got := map[string]uint64{}
	for _, o := range tx.Outputs {
		got[o.LockingScript.String()] += o.Satoshis
	}
	return got, len(tx.Outputs)
}

func TestF0750_BuildFundingTx_ChangeReturnsEachWalletsOwnSurplus(t *testing.T) {
	alice, err := newWallet()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := newWallet()
	if err != nil {
		t.Fatal(err)
	}
	const aliceIn, bobIn = 1_000_000, 100_000
	aliceUTXO := &UTXO{Txid: strings.Repeat("11", 32), Vout: 0, Satoshis: aliceIn, Script: alice.P2PKH}
	bobUTXO := &UTXO{Txid: strings.Repeat("22", 32), Vout: 1, Satoshis: bobIn, Script: bob.P2PKH}
	const lock = "51" // OP_1; the contract script's content is irrelevant here

	txHex, err := buildFundingTx(alice, bob, aliceUTXO, bobUTXO, lock, contractSats)
	if err != nil {
		t.Fatalf("buildFundingTx: %v", err)
	}
	got, n := outputsByScript(t, txHex)
	if n != 3 {
		t.Fatalf("want 3 outputs (contract, alice change, bob change), got %d: %v", n, got)
	}
	if got[lock] != contractSats {
		t.Errorf("contract output = %d, want %d", got[lock], contractSats)
	}
	aliceStake := uint64(contractSats / 2)
	bobStake := uint64(contractSats) - aliceStake
	if want := aliceIn - aliceStake; got[alice.P2PKH] != want {
		t.Errorf("alice change = %d, want %d (own input minus own stake)", got[alice.P2PKH], want)
	}
	if want := bobIn - bobStake; got[bob.P2PKH] != want {
		t.Errorf("bob change = %d, want %d (own input minus own stake)", got[bob.P2PKH], want)
	}
}

func TestF0750_BuildFundingTx_RefusesWalletBelowItsOwnStake(t *testing.T) {
	alice, _ := newWallet()
	bob, _ := newWallet()
	// The pooled total covers the contract many times over, but one wallet's
	// own input is below its half of the stake: the other must not subsidise it.
	for name, sats := range map[string][2]uint64{
		"alice short": {contractSats/2 - 1, 1_000_000},
		"bob short":   {1_000_000, contractSats/2 - 1},
		"bob empty":   {1_000_000, 0},
	} {
		t.Run(name, func(t *testing.T) {
			aliceUTXO := &UTXO{Txid: strings.Repeat("11", 32), Satoshis: sats[0], Script: alice.P2PKH}
			bobUTXO := &UTXO{Txid: strings.Repeat("22", 32), Satoshis: sats[1], Script: bob.P2PKH}
			txHex, err := buildFundingTx(alice, bob, aliceUTXO, bobUTXO, "51", contractSats)
			if err == nil {
				t.Fatalf("a wallet below its own stake produced a signed tx: %.60s...", txHex)
			}
			if !strings.Contains(err.Error(), "insufficient funds") {
				t.Fatalf("want an insufficient-funds error, got: %v", err)
			}
		})
	}
}
