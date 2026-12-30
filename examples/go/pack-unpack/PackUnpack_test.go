package contract

import (
	"testing"

	runar "github.com/icellan/runar/packages/runar-go"
)

func refuses(fn func()) (refused bool) {
	defer func() { refused = recover() != nil }()
	fn()
	return
}

func TestPackUnpack(t *testing.T) {
	c := &PackUnpack{Suffix: "\xaa"}
	c.CheckPack(5, "\x05\xaa")
	c.CheckPack(0, "\xaa")
	c.CheckPack(-128, "\x80\x80\xaa")
	c.CheckUnpack("\x05\x00", 5)
	if !refuses(func() { c.CheckPack(5, "\x05\x00\xaa") }) {
		t.Error("CheckPack accepted the padded encoding of 5")
	}
	if !refuses(func() { c.CheckUnpack("\x85", 5) }) {
		t.Error("CheckUnpack read -5 as 5")
	}
}

func TestPackUnpack_Compile(t *testing.T) {
	if err := runar.CompileCheck("PackUnpack.runar.go"); err != nil {
		t.Fatalf("Rúnar compile check failed: %v", err)
	}
}
