package main

import (
	"strings"
	"testing"
)

// F-0511 (review round 2): the single-funder buildFundingTx in this example
// computed funderUTXO.Satoshis - contractSats in unsigned arithmetic with no
// sufficiency check, the same defect fixed in the PriceBet webapp. It has no
// caller today (the deal path uses buildDualFundingTx, which already refuses a
// party input below its stake), so this guards a latent hazard.
//
// What this proves: an input below the stake is refused with "insufficient
// funds" instead of wrapping to ~2^64 change; an exactly-funded input builds.
// What it does not prove: anything about fees (the builder pays none) or a
// regtest node.
func TestF0511_BlackjackBuildFundingTx_UnderfundedRefused(t *testing.T) {
	funder, err := newWallet()
	if err != nil {
		t.Fatal(err)
	}
	for name, sats := range map[string]uint64{"zero": 0, "one below": 19_999, "tiny": 1} {
		t.Run(name, func(t *testing.T) {
			utxo := &UTXO{Txid: strings.Repeat("11", 32), Vout: 0, Satoshis: sats, Script: funder.P2PKH}
			txHex, err := buildFundingTx(funder, utxo, "51", 20_000)
			if err == nil {
				t.Fatalf("an input of %d sats funded a 20000 sat stake: %.60s...", sats, txHex)
			}
			if !strings.Contains(err.Error(), "insufficient funds") {
				t.Fatalf("want an insufficient-funds error, got: %v", err)
			}
		})
	}
	utxo := &UTXO{Txid: strings.Repeat("11", 32), Vout: 0, Satoshis: 20_000, Script: funder.P2PKH}
	if _, err := buildFundingTx(funder, utxo, "51", 20_000); err != nil {
		t.Fatalf("exactly funded input refused: %v", err)
	}
}
