// verifyWOTSPlus: RFC 8391 WOTS+ (WOTSP-SHA2_256) verification with the XMSS
// L-tree, for the Rúnar Go stack lowerer. Op-for-op port of the TS reference
// packages/runar-compiler/src/passes/wots-plus-codegen.ts — see that file for
// the scheme, the stack layout and the size notes.
//
// Entry stack: [..., msg(32), sig(2144), pubkey(104)] (pubkey on top), where
// pubkey = pubSeed(32) || otsAddress(20) || ltreeAddress(20) || leaf(32).
// Exit stack:  [..., bool].
package codegen

const (
	wotsPlusN            = 32
	wotsPlusLen          = 67
	wotsPlusLen1         = 64
	wotsPlusSigBytes     = wotsPlusLen * wotsPlusN // 2144
	wotsPlusAddressBytes = 20
)

func wpOp(code string) StackOp   { return StackOp{Op: "opcode", Code: code} }
func wpInt(n int64) StackOp      { return StackOp{Op: "push", Value: bigIntPush(n)} }
func wpBytes(b []byte) StackOp   { return StackOp{Op: "push", Value: PushValue{Kind: "bytes", Bytes: b}} }
func wpBe4(x int) []byte         { return []byte{byte(x >> 24), byte(x >> 16), byte(x >> 8), byte(x)} }
func wpAdrsTail(a, b int) []byte { return append(append(wpBe4(a), wpBe4(b)...), 0, 0, 0) }
func wpStepTail(step int) []byte { return append(wpBe4(step), 0, 0, 0) }

var (
	wpSwap = StackOp{Op: "swap"}
	wpDrop = StackOp{Op: "drop"}
)

// emitWOTSPlusChain: one WOTS+ chain.
// Entry: Z P sig csum endpts digit   Exit: Z P sigRest csum' endpts'
func emitWOTSPlusChain(e func(StackOp), chainIndex int) {
	e(wpOp("OP_DUP"))
	e(wpInt(15))
	e(wpSwap)
	e(wpOp("OP_SUB"))
	e(wpOp("OP_TOALTSTACK"))
	e(wpSwap)
	e(wpOp("OP_TOALTSTACK"))
	e(wpSwap)
	e(wpOp("OP_TOALTSTACK"))
	e(wpSwap)
	e(wpInt(wotsPlusN))
	e(wpOp("OP_SPLIT"))
	e(wpOp("OP_TOALTSTACK"))
	e(wpInt(2))
	e(wpOp("OP_PICK"))
	e(wpBytes(wpBe4(chainIndex)))
	e(wpOp("OP_CAT"))
	e(wpSwap)
	for step := 0; step < 15; step++ {
		e(wpInt(2))
		e(wpOp("OP_PICK"))
		if step == 0 {
			e(wpOp("OP_NOT"))
		} else {
			e(wpInt(int64(step)))
			e(wpOp("OP_LESSTHANOREQUAL"))
		}
		e(StackOp{Op: "if", Then: []StackOp{
			wpOp("OP_OVER"), wpBytes(wpStepTail(step)), wpOp("OP_CAT"),
			wpOp("OP_DUP"), wpBytes([]byte{0}), wpOp("OP_CAT"), wpOp("OP_SHA256"),
			wpSwap, wpBytes([]byte{1}), wpOp("OP_CAT"), wpOp("OP_SHA256"),
			wpOp("OP_ROT"), wpOp("OP_XOR"), wpOp("OP_CAT"),
			wpInt(4), wpOp("OP_PICK"), wpSwap, wpOp("OP_CAT"), wpOp("OP_SHA256"),
		}})
	}
	e(wpOp("OP_NIP"))
	e(wpOp("OP_NIP"))
	for k := 0; k < 4; k++ {
		e(wpOp("OP_FROMALTSTACK"))
	}
	e(wpOp("OP_ROT"))
	e(wpOp("OP_ADD"))
	e(wpSwap)
	e(wpInt(3))
	e(wpOp("OP_ROLL"))
	e(wpOp("OP_CAT"))
}

// emitWOTSPlusLtree: XMSS L-tree over the 67 chain ends.
// Entry: PL "" buf   Exit: PL "" root
func emitWOTSPlusLtree(e func(StackOp)) {
	n := wotsPlusLen
	for height := 0; n > 1; height++ {
		for index := 0; index < n/2; index++ {
			e(wpInt(64))
			e(wpOp("OP_SPLIT"))
			e(wpOp("OP_TOALTSTACK"))
			e(wpInt(2))
			e(wpOp("OP_PICK"))
			e(wpBytes(wpAdrsTail(height, index)))
			e(wpOp("OP_CAT"))
			e(wpOp("OP_DUP"))
			e(wpBytes([]byte{1}))
			e(wpOp("OP_CAT"))
			e(wpOp("OP_SHA256"))
			e(wpSwap)
			e(wpOp("OP_DUP"))
			e(wpBytes([]byte{2}))
			e(wpOp("OP_CAT"))
			e(wpOp("OP_SHA256"))
			e(wpSwap)
			e(wpBytes([]byte{0}))
			e(wpOp("OP_CAT"))
			e(wpOp("OP_SHA256"))
			e(wpOp("OP_TOALTSTACK"))
			e(wpOp("OP_CAT"))
			e(wpOp("OP_XOR"))
			e(wpOp("OP_FROMALTSTACK"))
			e(wpSwap)
			e(wpOp("OP_CAT"))
			e(wpInt(0))
			e(wpInt(31))
			e(wpOp("OP_NUM2BIN"))
			e(wpInt(1))
			e(wpOp("OP_CAT"))
			e(wpSwap)
			e(wpOp("OP_CAT"))
			e(wpOp("OP_SHA256"))
			e(wpOp("OP_CAT"))
			e(wpOp("OP_FROMALTSTACK"))
		}
		if n%2 == 1 {
			e(wpOp("OP_CAT"))
		} else {
			e(wpDrop)
		}
		e(wpOp("OP_0"))
		e(wpSwap)
		n = (n + 1) / 2
	}
}

// EmitVerifyWOTSPlus emits verifyWOTSPlus(msg, sig, pubkey) -> bool.
func EmitVerifyWOTSPlus(e func(StackOp)) {
	// No pubkey gate: the bytes after offset 72 are the leaf, compared at the
	// end against a 32-byte root, so any other length already fails.
	e(wpOp("OP_ROT"))
	e(wpOp("OP_SIZE"))
	e(wpInt(wotsPlusN))
	e(wpOp("OP_EQUALVERIFY"))
	e(wpOp("OP_ROT"))
	e(wpOp("OP_ROT"))
	e(wpInt(wotsPlusN))
	e(wpOp("OP_SPLIT"))
	e(wpInt(wotsPlusAddressBytes))
	e(wpOp("OP_SPLIT"))
	e(wpInt(wotsPlusAddressBytes))
	e(wpOp("OP_SPLIT"))
	e(wpOp("OP_TOALTSTACK"))
	e(wpInt(0))
	e(wpInt(32))
	e(wpOp("OP_NUM2BIN"))
	e(wpInt(3))
	e(wpOp("OP_ROLL"))
	e(wpInt(0))
	e(wpInt(31))
	e(wpOp("OP_NUM2BIN"))
	e(wpInt(3))
	e(wpOp("OP_CAT"))
	e(wpSwap)
	e(wpOp("OP_CAT"))
	e(wpOp("OP_ROT"))
	e(wpOp("OP_OVER"))
	e(wpSwap)
	e(wpOp("OP_CAT"))
	e(wpOp("OP_TOALTSTACK"))
	e(wpOp("OP_ROT"))
	e(wpOp("OP_CAT"))
	e(wpOp("OP_2SWAP"))
	e(wpOp("OP_SIZE"))
	e(wpInt(wotsPlusSigBytes))
	e(wpOp("OP_EQUALVERIFY"))

	e(wpInt(0))
	e(wpOp("OP_0"))
	e(wpInt(3))
	e(wpOp("OP_ROLL"))
	for b := 0; b < wotsPlusN; b++ {
		last := b == wotsPlusN-1
		if !last {
			e(wpInt(1))
			e(wpOp("OP_SPLIT"))
			e(wpSwap)
		}
		e(wpInt(0))
		e(wpInt(1))
		e(wpOp("OP_NUM2BIN"))
		e(wpOp("OP_CAT"))
		e(wpOp("OP_BIN2NUM"))
		e(wpOp("OP_DUP"))
		e(wpInt(16))
		e(wpOp("OP_DIV"))
		e(wpSwap)
		e(wpInt(16))
		e(wpOp("OP_MOD"))
		if !last {
			e(wpOp("OP_TOALTSTACK"))
			e(wpSwap)
			e(wpOp("OP_TOALTSTACK"))
		} else {
			e(wpOp("OP_TOALTSTACK"))
		}
		emitWOTSPlusChain(e, 2*b)
		if !last {
			e(wpOp("OP_FROMALTSTACK"))
			e(wpOp("OP_FROMALTSTACK"))
			e(wpSwap)
			e(wpOp("OP_TOALTSTACK"))
		} else {
			e(wpOp("OP_FROMALTSTACK"))
		}
		emitWOTSPlusChain(e, 2*b+1)
		if !last {
			e(wpOp("OP_FROMALTSTACK"))
		}
	}

	e(wpSwap)
	e(wpOp("OP_DUP"))
	e(wpInt(16))
	e(wpOp("OP_MOD"))
	e(wpOp("OP_TOALTSTACK"))
	e(wpOp("OP_DUP"))
	e(wpInt(16))
	e(wpOp("OP_DIV"))
	e(wpInt(16))
	e(wpOp("OP_MOD"))
	e(wpOp("OP_TOALTSTACK"))
	e(wpInt(256))
	e(wpOp("OP_DIV"))
	e(wpInt(16))
	e(wpOp("OP_MOD"))
	e(wpOp("OP_TOALTSTACK"))
	for c := 0; c < 3; c++ {
		e(wpOp("OP_TOALTSTACK"))
		e(wpInt(0))
		e(wpOp("OP_FROMALTSTACK"))
		e(wpOp("OP_FROMALTSTACK"))
		emitWOTSPlusChain(e, wotsPlusLen1+c)
		e(wpSwap)
		e(wpDrop)
	}
	e(wpSwap)
	e(wpDrop)
	e(wpOp("OP_ROT"))
	e(wpOp("OP_ROT"))
	e(wpOp("OP_2DROP"))

	e(wpOp("OP_FROMALTSTACK"))
	e(wpSwap)
	e(wpOp("OP_0"))
	e(wpSwap)
	emitWOTSPlusLtree(e)
	e(wpOp("OP_FROMALTSTACK"))
	e(wpOp("OP_EQUAL"))
	e(wpOp("OP_NIP"))
	e(wpOp("OP_NIP"))
}
