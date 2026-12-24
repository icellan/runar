package codegen

import (
	"strings"
	"testing"
)

// TestEmit_UnknownPushKindReturnsErrorNotPanic pins F-0327: Emit (and
// EmitMethod) used to let the emitter's fail-closed panics escape (an
// unknown push Kind from encodePushValue, or the getHex/getAsm
// applyCodePartLenFixups failure). compiler.CompileFromProgram calls Emit
// with no recover, so the CLI would have died with a Go stack trace. Both
// entry points now convert those panics into an error, as LowerToStack does.
//
// Proves: a zero-valued PushValue reaching Emit/EmitMethod yields a non-nil
// error naming the push kind, and no result. Does not prove: that the
// getHex/getAsm fixup-failure panic is recovered by the same path (it is
// unreachable from valid input today; the recover is the same defer), nor
// that valid input still emits unchanged bytes (the conformance goldens
// cover that).
func TestEmit_UnknownPushKindReturnsErrorNotPanic(t *testing.T) {
	bad := []StackOp{{Op: "push", Value: PushValue{}}}

	t.Run("Emit", func(t *testing.T) {
		res, err := Emit([]StackMethod{{Name: "m", Ops: bad}})
		if err == nil {
			t.Fatalf("expected an error for a push op with Kind \"\", got result %+v", res)
		}
		if res != nil {
			t.Fatalf("expected a nil result alongside the error, got %+v", res)
		}
		if !strings.Contains(err.Error(), "push kind") {
			t.Fatalf("error should name the unknown push kind, got: %v", err)
		}
	})

	t.Run("EmitMethod", func(t *testing.T) {
		res, err := EmitMethod(&StackMethod{Name: "m", Ops: bad})
		if err == nil {
			t.Fatalf("expected an error for a push op with Kind \"\", got result %+v", res)
		}
		if res != nil {
			t.Fatalf("expected a nil result alongside the error, got %+v", res)
		}
	})
}
