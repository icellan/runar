package runar

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

// F-1693: the private keys of Alice, Bob and the other test keys are public, and
// nothing stopped a mainnet deploy that pays from, or sends its change to, one.
func TestF1693_DeployRefusesPublishedTestKeysOnMainnet(t *testing.T) {
	deploy := func(key, network, changeAddress, addressNetwork string) error {
		signer, err := NewLocalSignerWithNetwork(key, addressNetwork)
		if err != nil {
			t.Fatal(err)
		}
		address, err := signer.GetAddress()
		if err != nil {
			t.Fatal(err)
		}
		provider := NewMockProvider(network)
		provider.AddUtxo(address, UTXO{Txid: strings.Repeat("ab", 32), Satoshis: 100000, Script: BuildP2PKHScript(address)})
		contract := NewRunarContract(&RunarArtifact{ContractName: "Always", Script: "51"}, nil)
		_, _, err = contract.Deploy(provider, signer, DeployOptions{Satoshis: 1000, ChangeAddress: changeAddress})
		return err
	}
	refused := func(what string, err error, want string) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "test key") {
			t.Errorf("%s: err = %v", what, err)
		}
	}
	accepted := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}

	// The test keys of all seven SDKs.
	keys := []string{
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		strings.Repeat("a1b2c3d4e5f6", 5) + "a1b2", strings.Repeat("deadbeef", 8), strings.Repeat("cafebabe", 8),
		strings.Repeat("abcdef01", 8), strings.Repeat("11", 32), strings.Repeat("22", 32), strings.Repeat("33", 32),
		strings.Repeat("44", 32), strings.Repeat("55", 32), strings.Repeat("c3", 32),
	}
	for _, own := range []string{Alice.PrivKey, Bob.PrivKey, Charlie.PrivKey} {
		if !slices.Contains(keys, own) {
			t.Errorf("test key %s is not in the list", own)
		}
	}
	ordinary := strings.Repeat("0123456789abcdef", 4)
	const funding, change = "Always.Deploy: the funding address", "Always.Deploy: the change address"

	for _, key := range keys {
		refused(key+" on mainnet", deploy(key, "mainnet", "", "mainnet"), funding)
		refused(key+" with its testnet address", deploy(key, "mainnet", "", "testnet"), funding)
		accepted(key+" on testnet", deploy(key, "testnet", "", "mainnet"))

		pubKey := PubKeyFromPrivKey(key)
		pubKeyHex := hex.EncodeToString([]byte(pubKey))
		hash := BuildP2PKHScript(pubKeyHex)[6:46]
		for _, network := range []string{"mainnet", "testnet"} {
			signer, _ := NewLocalSignerWithNetwork(key, network)
			address, _ := signer.GetAddress()
			refused("change to "+address, deploy(ordinary, "mainnet", address, "mainnet"), change)
			accepted("testnet change to "+address, deploy(ordinary, "testnet", address, "mainnet"))
		}
		refused("change to public key "+pubKeyHex, deploy(ordinary, "mainnet", pubKeyHex, "mainnet"), change)
		refused("change to hash "+hash, deploy(ordinary, "mainnet", strings.ToUpper(hash), "mainnet"), change)
	}

	accepted("an ordinary key on mainnet", deploy(ordinary, "mainnet", "", "mainnet"))
	// A network name that is not a known test network may be mainnet.
	refused("a test key on network main", deploy(keys[0], "main", "", "mainnet"), funding)
	accepted("an ordinary key on network main", deploy(ordinary, "main", "", "mainnet"))
}
