//go:build integration

package integration

import (
	"encoding/hex"
	"testing"

	"runar-integration/helpers"

	crypto "github.com/bsv-blockchain/go-sdk/primitives/hash"
	runar "github.com/icellan/runar/packages/runar-go"
)

// The p256_/p384_wallet tests spend an inline contract with a baked-in message.
// These spend the shipped hybrid wallets, where the NIST signature covers the
// ECDSA signature of the spending transaction.

// assertOnlyChangeRejectedHybrid deploys a hybrid wallet and proves on the node
// that the second signature guards it. The refused spend carries a valid ECDSA
// signature the second key never authorised (its signature is genuine but covers
// other bytes); the honest spend of the same UTXO must then be accepted.
func assertOnlyChangeRejectedHybrid(t *testing.T, sourcePath string, secondPK []byte, sign func(msg []byte) []byte) {
	t.Helper()
	artifact, err := helpers.CompileToSDKArtifact(sourcePath, map[string]interface{}{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	wallet := helpers.NewWallet()
	helpers.RPCCall("importaddress", wallet.Address, "", false)
	if _, err := helpers.FundWallet(wallet, 1.0); err != nil {
		t.Fatalf("fund: %v", err)
	}
	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, err := helpers.SDKSignerFromWallet(wallet)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	contract := runar.NewRunarContract(artifact, []interface{}{
		wallet.PubKeyHashHex(),
		hex.EncodeToString(crypto.Hash160(secondPK)),
	})
	if _, _, err := contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 50000}); err != nil {
		t.Fatalf("deploy: %v", err)
	}

	utxo := helpers.SDKUtxoToHelper(contract.GetCurrentUtxo())
	receiverScript := wallet.P2PKHScript()
	tx, err := helpers.BuildSpendTx(utxo, receiverScript, 49000)
	if err != nil {
		t.Fatalf("build spend tx: %v", err)
	}
	ecdsaSigHex, err := helpers.SignInput(tx, 0, wallet.PrivKey)
	if err != nil {
		t.Fatalf("sign input: %v", err)
	}
	ecdsaSig, err := hex.DecodeString(ecdsaSigHex)
	if err != nil {
		t.Fatalf("signature hex: %v", err)
	}
	other := append([]byte(nil), ecdsaSig...)
	other[0] ^= 0xff

	helpers.AssertOnlyChangeTxRejected(t, other, ecdsaSig, func(msg []byte) string {
		unlockHex := helpers.EncodePushBytes(sign(msg)) +
			helpers.EncodePushBytes(secondPK) +
			helpers.EncodePushBytes(ecdsaSig) +
			helpers.EncodePushBytes(wallet.PubKeyBytes)
		spendHex, err := helpers.SpendContract(utxo, unlockHex, receiverScript, 49000)
		if err != nil {
			t.Fatalf("spend contract: %v", err)
		}
		return spendHex
	})
}

func TestP256Wallet_UnauthorisedECDSA_Rejected(t *testing.T) {
	kp := runar.P256Keygen()
	assertOnlyChangeRejectedHybrid(t, "examples/ts/p256-wallet/P256Wallet.runar.ts",
		[]byte(runar.P256EncodeCompressed(kp.PK)),
		func(msg []byte) []byte { return runar.P256Sign(msg, kp.SK) })
}

func TestP384Wallet_UnauthorisedECDSA_Rejected(t *testing.T) {
	kp := runar.P384Keygen()
	assertOnlyChangeRejectedHybrid(t, "examples/ts/p384-wallet/P384Wallet.runar.ts",
		[]byte(runar.P384EncodeCompressed(kp.PK)),
		func(msg []byte) []byte { return runar.P384Sign(msg, kp.SK) })
}
