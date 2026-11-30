//go:build ignore

// F-0016: an unterminated `/*` comment in .runar.go. The comment opened after
// the hash check is never closed, so it runs to end of file and takes the
// checkSig assert and every closing brace with it. The Rust tier used to scan
// it silently and accept end of file where `}` is required, compiling this to
// OP_HASH160 <pkh> OP_EQUAL with no signature check (anyone who knows the
// public key could spend). Every tier must refuse: Rust reports "unterminated
// block comment", the Go tier (go/parser) "comment not terminated", and the
// other hand-written Go surfaces the missing `}` at end of file.
package contract

import runar "github.com/icellan/runar/packages/runar-go"

type P2PKH struct {
	runar.SmartContract
	PubKeyHash runar.Addr `runar:"readonly"`
}

func (c *P2PKH) Unlock(sig runar.Sig, pubKey runar.PubKey) {
	runar.Assert(runar.Hash160(pubKey) == c.PubKeyHash) /* note
	runar.Assert(runar.CheckSig(sig, pubKey))
}
