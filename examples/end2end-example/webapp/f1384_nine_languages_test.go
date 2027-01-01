package main

import (
	"math/big"
	"strings"
	"testing"
)

// F-1384: the page says all nine PriceBet variants compile to identical
// Bitcoin Script, and the game deploys whichever one the visitor picked. This
// compiles every variant through the deploy path with the same constructor
// arguments and compares the bytes.
func TestAllNineLanguagesDeployTheSameScript(t *testing.T) {
	alice := "02" + strings.Repeat("11", 32)
	bob := "03" + strings.Repeat("22", 32)
	oracle := new(big.Int).Lsh(big.NewInt(1), 270)

	langs := supportedLangs()
	if len(langs) != 9 {
		t.Fatalf("%d languages offered, want 9", len(langs))
	}
	var want string
	for _, l := range langs {
		hex, _, err := compilePriceBet(l["key"], alice, bob, oracle, 50000)
		if err != nil {
			t.Fatalf("%s: %v", l["key"], err)
		}
		if want == "" {
			want = hex
		}
		if hex != want {
			t.Errorf("%s deploys a different script than %s", l["key"], langs[0]["key"])
		}
	}
}
