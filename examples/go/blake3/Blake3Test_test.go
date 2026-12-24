package contract

import (
	"encoding/hex"
	"testing"
	runar "github.com/icellan/runar/packages/runar-go"
)

// Cross-language reference vectors for the Rúnar BLAKE3 single-block
// primitives, counter=0, flags=11 — the same values pinned in the seven runtime
// crates. expectedCompressZeroCvZeroBlock is blake3Compress, whose blockLen is
// always 64. expectedHashZero32 is blake3Hash of 32 zero bytes, which uses the
// message's ACTUAL length (32) as blockLen: it is the standard BLAKE3 digest
// (independently reproduced with lukechampine.com/blake3) and is NOT the
// digest of the zero-padded 64-byte block (4d006976...6ab6a55, blockLen 64).
const (
	expectedCompressZeroCvZeroBlock = "3c523e448860d92eefcfadcebd1873a4c2b22bd0acb7276b78e5ff58fcbd43f2"
	expectedHashZero32              = "2ada83c1819a5372dae1238fc1ded123c8104fdaa15862aaee69428a1820fcda"
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func TestBlake3Test_VerifyCompress(t *testing.T) {
	c := &Blake3Test{Expected: runar.ByteString(mustHex(expectedCompressZeroCvZeroBlock))}
	chainingValue := runar.ByteString(make([]byte, 32))
	block := runar.ByteString(make([]byte, 64))
	c.VerifyCompress(chainingValue, block)
}

func TestBlake3Test_VerifyHash(t *testing.T) {
	c := &Blake3Test{Expected: runar.ByteString(mustHex(expectedHashZero32))}
	message := runar.ByteString(make([]byte, 32))
	c.VerifyHash(message)
}

func TestBlake3Test_Compile(t *testing.T) {
	if err := runar.CompileCheck("Blake3Test.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}
