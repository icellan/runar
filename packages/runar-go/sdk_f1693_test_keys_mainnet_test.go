package runar

import (
	"strings"
	"testing"
)

// F-1693: the private keys of Alice, Bob and the other test keys are public, and
// nothing stopped a mainnet deploy that one of them pays for.
func TestF1693_DeployRefusesPublishedTestKeysOnMainnet(t *testing.T) {
	deploy := func(key, network string) error {
		signer, err := NewLocalSigner(key)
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
		_, _, err = contract.Deploy(provider, signer, DeployOptions{Satoshis: 1000})
		return err
	}

	keys := []string{Alice.PrivKey, Bob.PrivKey, Charlie.PrivKey, strings.Repeat("deadbeef", 8), strings.Repeat("11", 32)}
	for _, key := range keys {
		if err := deploy(key, "mainnet"); err == nil || !strings.Contains(err.Error(), "test key") {
			t.Errorf("key %s on mainnet: err = %v", key, err)
		}
		if err := deploy(key, "testnet"); err != nil {
			t.Errorf("key %s on testnet: %v", key, err)
		}
	}
	if err := deploy(strings.Repeat("0123456789abcdef", 4), "mainnet"); err != nil {
		t.Errorf("an ordinary key on mainnet: %v", err)
	}
}
