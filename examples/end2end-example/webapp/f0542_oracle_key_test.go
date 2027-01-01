package main

import "testing"

// F-0542: the oracle modulus was about 272 bits, which can be factored; whoever
// factors it signs any price and takes the pot.
func TestOracleRabinModulusIsNotFactorable(t *testing.T) {
	key, err := newRabinKey()
	if err != nil {
		t.Fatal(err)
	}
	if got := key.N.BitLen(); got < 2047 {
		t.Fatalf("oracle modulus has %d bits, want at least 2047", got)
	}
}
