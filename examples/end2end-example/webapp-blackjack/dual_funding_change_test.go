package main

import (
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"
)

// F-0076 — buildDualFundingTx pooled the player's and the house's inputs,
// took the contract amount out of the pool, and paid each side half of what
// was left. With the amounts the demo actually funds (house 1,000,000 sats,
// player 100,000 sats) the first deal paid each side 548,750 sats of change,
// moving ~450,000 sats from the house to the player on every seat and every
// round, while the log claimed "1000 player + 1500 house".
//
// What this test proves: for unequal inputs, the funding transaction locks
// exactly betSats + houseSats in the contract and returns to each party its
// OWN input minus its OWN stake (player 100,000 - 1,000 = 99,000; house
// 1,000,000 - 1,500 = 998,500), each to that party's P2PKH, with no other
// outputs. The transaction carries no fee, matching the single-funder
// buildFundingTx in this example (regtest relays it); a party input smaller
// than its stake is refused instead of underflowing.
// What it does not prove: that a regtest node accepts the transaction (no
// node in unit tests), or anything about fee policy on a real network.
func TestDualFundingTx_ChangeReturnsEachPartysOwnSurplus(t *testing.T) {
	player, err := newWallet()
	if err != nil {
		t.Fatal(err)
	}
	house, err := newWallet()
	if err != nil {
		t.Fatal(err)
	}
	const playerIn, houseIn = 100_000, 1_000_000
	playerUTXO := &UTXO{Txid: "11" + zeros62, Vout: 0, Satoshis: playerIn, Script: player.P2PKH}
	houseUTXO := &UTXO{Txid: "22" + zeros62, Vout: 1, Satoshis: houseIn, Script: house.P2PKH}
	const lock = "51" // OP_1; the contract script's content is irrelevant here

	txHex, err := buildDualFundingTx(player, house, playerUTXO, houseUTXO, lock, betSats, houseSats)
	if err != nil {
		t.Fatalf("buildDualFundingTx: %v", err)
	}
	tx, err := transaction.NewTransactionFromHex(txHex)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	got := map[string]uint64{}
	for _, o := range tx.Outputs {
		got[o.LockingScript.String()] += o.Satoshis
	}
	if len(tx.Outputs) != 3 {
		t.Fatalf("want 3 outputs (contract, player change, house change), got %d: %v", len(tx.Outputs), got)
	}
	if got[lock] != betSats+houseSats {
		t.Errorf("contract output = %d, want %d", got[lock], betSats+houseSats)
	}
	if want := uint64(playerIn - betSats); got[player.P2PKH] != want {
		t.Errorf("player change = %d, want %d (own input minus own stake)", got[player.P2PKH], want)
	}
	if want := uint64(houseIn - houseSats); got[house.P2PKH] != want {
		t.Errorf("house change = %d, want %d (own input minus own stake)", got[house.P2PKH], want)
	}
}

func TestDualFundingTx_RefusesInputBelowStake(t *testing.T) {
	player, _ := newWallet()
	house, _ := newWallet()
	// Pooled total covers the contract, but the player's own input does not
	// cover the player's stake: the house must not subsidise it.
	playerUTXO := &UTXO{Txid: "11" + zeros62, Satoshis: betSats - 1, Script: player.P2PKH}
	houseUTXO := &UTXO{Txid: "22" + zeros62, Satoshis: 1_000_000, Script: house.P2PKH}
	if _, err := buildDualFundingTx(player, house, playerUTXO, houseUTXO, "51", betSats, houseSats); err == nil {
		t.Fatal("want an error when the player's input is below the player's stake")
	}
}

func TestDualFundingTx_RefusesHouseInputBelowStake(t *testing.T) {
	player, _ := newWallet()
	house, _ := newWallet()
	// Mirror of the player-side test: the pooled total covers the contract,
	// but the house's own input does not cover the house stake, so the player
	// must not subsidise the house.
	playerUTXO := &UTXO{Txid: "11" + zeros62, Satoshis: 100_000, Script: player.P2PKH}
	houseUTXO := &UTXO{Txid: "22" + zeros62, Satoshis: houseSats - 1, Script: house.P2PKH}
	if _, err := buildDualFundingTx(player, house, playerUTXO, houseUTXO, "51", betSats, houseSats); err == nil {
		t.Fatal("want an error when the house's input is below the house stake")
	}
}

const zeros62 ="00000000000000000000000000000000000000000000000000000000000000"
