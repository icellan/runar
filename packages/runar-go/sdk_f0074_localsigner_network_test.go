package runar

// F-0074: LocalSigner derived every address with the mainnet 0x00 P2PKH
// version byte and had no network option, so a testnet/regtest caller got a
// `1...` address and listed funding UTXOs at the wrong address.
//
// Proves: NewLocalSignerWithNetwork yields the 0x6f address for
// "testnet"/"regtest", the 0x00 address for "mainnet", NewLocalSigner is
// unchanged (mainnet), an unknown network is refused, and both addresses
// build the same P2PKH script (same hash160).
// Does not prove: testnet (0xEF) WIF decoding (still refused by the [5KL]
// gate, tracked separately), or that the network matches the provider's.

import "testing"

const (
	f0074KeyOne   = "0000000000000000000000000000000000000000000000000000000000000001"
	f0074Mainnet  = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
	f0074Testnet  = "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r"
	f0074P2PKHHex = "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac"
)

func f0074Addr(t *testing.T, s *LocalSigner) string {
	t.Helper()
	a, err := s.GetAddress()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestF0074_LocalSignerNetwork(t *testing.T) {
	def, err := NewLocalSigner(f0074KeyOne)
	if err != nil {
		t.Fatal(err)
	}
	if got := f0074Addr(t, def); got != f0074Mainnet {
		t.Fatalf("default address = %s, want %s", got, f0074Mainnet)
	}
	for net, want := range map[string]string{"mainnet": f0074Mainnet, "testnet": f0074Testnet, "regtest": f0074Testnet} {
		s, err := NewLocalSignerWithNetwork(f0074KeyOne, net)
		if err != nil {
			t.Fatalf("%s: %v", net, err)
		}
		if got := f0074Addr(t, s); got != want {
			t.Fatalf("%s address = %s, want %s", net, got, want)
		}
	}
	if _, err := NewLocalSignerWithNetwork(f0074KeyOne, "stn"); err == nil {
		t.Fatal("unknown network accepted; want refusal")
	}
	if BuildP2PKHScript(f0074Mainnet) != f0074P2PKHHex || BuildP2PKHScript(f0074Testnet) != f0074P2PKHHex {
		t.Fatal("mainnet and testnet addresses must build the same P2PKH script")
	}
}
