package runar

import (
	"fmt"
	"strings"
)

// publishedTestKeyHashes are the public key hashes of the test keys.
// The Rúnar SDKs ship these keys for tests, so anyone can spend coins paid to them
// (F-1693). Every SDK holds the union of the seven key lists; the Go list has
// another CHARLIE.
var publishedTestKeyHashes = map[string]bool{
	"9a1c78a507689f6f54b847ad1cef1e614ee23f1e": true, // ALICE
	"89b460e4e984ef496ff0b135712f3d9b9fc80482": true, // BOB
	"66c1d8577d77be82e3e0e6ac0e14402e3fc67ff3": true, // CHARLIE
	"d88306005f88e2f485f0b36cbbbc19a4690a6937": true, // DAVE
	"9fe66d04519c5bb39a5e458d817206e7e0eb80ec": true, // EVE
	"fc7250a211deddc70ee5a2738de5f07817351cef": true, // FRANK
	"531260aa2a199e228c537dfa42c82bea2c7c1f4d": true, // GRACE
	"3bc28d6d92d9073fb5e3adf481795eaf446bceed": true, // HEIDI
	"cc1b07838e387deacd0e5232e1e8b49f4c29e484": true, // IVAN
	"e1fae3324e28a4ef5ee01f14dd337ac6c85d1d90": true, // JUDY
	"ba7206de89300d9a565304c45154f567d96b3184": true, // CHARLIE (Go)
}

// assertNoPublishedTestKey refuses a deploy that pays from, or sends its change
// to, a published test key, unless the provider reports a test network. Any other
// name may be mainnet. The key hash is compared, because the same key also has a
// testnet address. Only a deploy: a call is how coins get out of a contract.
func assertNoPublishedTestKey(network, funding, change, context string) error {
	if network == "testnet" || network == "regtest" {
		return nil
	}
	for _, a := range [][2]string{{"funding", funding}, {"change", change}} {
		script, err := tryBuildP2PKHScript(a[1])
		// Not an address: the deploy itself reports that for the change.
		if err == nil && publishedTestKeyHashes[strings.ToLower(script[6:46])] {
			return fmt.Errorf("%s: the %s address %s belongs to a test key that the SDKs publish, "+
				"so anyone can spend its coins. Use a key of your own (provider network: %q)", context, a[0], a[1], network)
		}
	}
	return nil
}
