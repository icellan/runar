package contract

import runar "github.com/icellan/runar/packages/runar-go"

// PostQuantumWOTSPlusWallet is a hybrid ECDSA + RFC 8391 WOTS+ wallet. ECDSA
// binds the spend to the transaction; WOTS+ (VerifyWOTSPlus, XMSS-leaf public
// key, 104 bytes) signs SHA-256 of the ECDSA signature. The key is committed
// by SHA-256. One UTXO and one signature per WOTS+ key; sign ECDSA with
// SIGHASH_ALL. See the .runar.ts twin.
type PostQuantumWOTSPlusWallet struct {
	runar.SmartContract
	EcdsaPubKeyHash runar.Addr         `runar:"readonly"`
	WotsPubKeyHash  runar.Sha256Digest `runar:"readonly"`
}

func (c *PostQuantumWOTSPlusWallet) Spend(wotsSig runar.ByteString, wotsPubKey runar.ByteString, sig runar.Sig, pubKey runar.PubKey) {
	runar.Assert(runar.Hash160(pubKey) == c.EcdsaPubKeyHash)
	runar.Assert(runar.CheckSig(sig, pubKey))
	runar.Assert(runar.Sha256(wotsPubKey) == c.WotsPubKeyHash)
	runar.Assert(runar.VerifyWOTSPlus(runar.Sha256(sig), wotsSig, wotsPubKey))
}
