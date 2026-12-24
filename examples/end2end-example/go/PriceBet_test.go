package contract

import (
	runar "github.com/icellan/runar/packages/runar-go"
	"testing"
)

func newPriceBet() *PriceBet {
	return &PriceBet{
		AlicePubKey:  runar.Alice.PubKey,
		BobPubKey:    runar.Bob.PubKey,
		OraclePubKey: runar.RabinTestKeyN,
		StrikePrice:  50000,
	}
}

func signPrice(price int64) (runar.RabinSig, runar.ByteString) {
	msg := runar.Num2Bin(price, 8)
	return runar.RabinSignToBytes([]byte(msg), runar.RabinTestP(), runar.RabinTestQ())
}

func TestPriceBet_Settle_AliceWins(t *testing.T) {
	rabinSig, pad := signPrice(60000)
	aliceSig := runar.SignTestMessage(runar.Alice.PrivKey)
	bobSig := runar.SignTestMessage(runar.Bob.PrivKey)
	newPriceBet().Settle(60000, rabinSig, pad, aliceSig, bobSig)
}

func TestPriceBet_Settle_BobWins(t *testing.T) {
	rabinSig, pad := signPrice(30000)
	aliceSig := runar.SignTestMessage(runar.Alice.PrivKey)
	bobSig := runar.SignTestMessage(runar.Bob.PrivKey)
	newPriceBet().Settle(30000, rabinSig, pad, aliceSig, bobSig)
}

func TestPriceBet_Settle_BobWinsAtStrike(t *testing.T) {
	rabinSig, pad := signPrice(50000)
	aliceSig := runar.SignTestMessage(runar.Alice.PrivKey)
	bobSig := runar.SignTestMessage(runar.Bob.PrivKey)
	newPriceBet().Settle(50000, rabinSig, pad, aliceSig, bobSig)
}

// settlePanics runs Settle and returns whatever it panicked with (nil when it
// returned normally). Only the Settle call itself is inside the recover, so a
// failure while preparing a fixture cannot be mistaken for a rejection.
func settlePanics(price int64, rabinSig runar.RabinSig, pad runar.ByteString, aliceSig, bobSig runar.Sig) (recovered any) {
	bet := newPriceBet()
	defer func() { recovered = recover() }()
	bet.Settle(price, rabinSig, pad, aliceSig, bobSig)
	return nil
}

// A zero price that the oracle really attested, with a valid signature from the
// party that wins at that price (0 <= strike, so Bob), must be rejected by the
// `price > 0` guard and by nothing else. Settle verifies the Rabin signature
// before it asserts positivity, so each earlier gate is first shown to pass on
// its own; the only assertion left that can fire is `price > 0`. Removing
// `runar.Assert(price > 0)` from PriceBet.runar.go makes this test fail.
func TestPriceBet_Settle_ZeroPriceRejected(t *testing.T) {
	rabinSig, pad := signPrice(0)
	aliceSig := runar.SignTestMessage(runar.Alice.PrivKey)
	bobSig := runar.SignTestMessage(runar.Bob.PrivKey)

	if !runar.VerifyRabinSig(runar.Num2Bin(0, 8), rabinSig, pad, runar.RabinTestKeyN) {
		t.Fatal("fixture error: oracle signature for price 0 does not verify")
	}
	if !runar.CheckSig(bobSig, runar.Bob.PubKey) {
		t.Fatal("fixture error: Bob's signature does not verify")
	}

	if recovered := settlePanics(0, rabinSig, pad, aliceSig, bobSig); recovered == nil {
		t.Fatal("expected the price > 0 assertion to reject a zero price")
	}
}

// The oracle signature for 60000 must not authorise a different price.
func TestPriceBet_Settle_ForgedOraclePriceRejected(t *testing.T) {
	rabinSig, pad := signPrice(60000)
	aliceSig := runar.SignTestMessage(runar.Alice.PrivKey)
	bobSig := runar.SignTestMessage(runar.Bob.PrivKey)
	if recovered := settlePanics(99999, rabinSig, pad, aliceSig, bobSig); recovered == nil {
		t.Fatal("expected a price the oracle did not sign to be rejected")
	}
}

// Only the winner signs: Alice wins above the strike, so Bob's signature in
// her slot must not settle the bet.
func TestPriceBet_Settle_WrongWinnerSignatureRejected(t *testing.T) {
	rabinSig, pad := signPrice(60000)
	bobSig := runar.SignTestMessage(runar.Bob.PrivKey)
	if recovered := settlePanics(60000, rabinSig, pad, bobSig, bobSig); recovered == nil {
		t.Fatal("expected Bob's signature to be rejected in Alice's winning branch")
	}
}

func TestPriceBet_Cancel(t *testing.T) {
	aliceSig := runar.SignTestMessage(runar.Alice.PrivKey)
	bobSig := runar.SignTestMessage(runar.Bob.PrivKey)
	newPriceBet().Cancel(aliceSig, bobSig)
}

func TestPriceBet_Compile(t *testing.T) {
	if err := runar.CompileCheck("PriceBet.runar.go"); err != nil {
		t.Fatalf("compile check failed: %v", err)
	}
}
