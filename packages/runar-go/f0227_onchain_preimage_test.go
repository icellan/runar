package runar

// F-0227: ExecuteOnChainAuthoritative over compiled stateful methods, from the
// cross-SDK vectors in conformance/sdk-preimage (made and validated with
// @bsv/sdk Spend by the TypeScript suite).
//
// Proves: the preimage of a real terminal spend is accepted, with the state
// unchanged; one that hashes to the given sighash but carries another state,
// sighash type, field or script is refused, and so is any preimage without the
// artifact; a method with a continuation is refused.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var f0227IntegerRe = regexp.MustCompile(`^-?\d+n$`)

func f0227Revive(v interface{}) interface{} {
	switch x := v.(type) {
	case string:
		if f0227IntegerRe.MatchString(x) {
			n, _ := new(big.Int).SetString(strings.TrimSuffix(x, "n"), 10)
			return n
		}
	case []interface{}:
		out := make([]interface{}, len(x))
		for i, e := range x {
			out[i] = f0227Revive(e)
		}
		return out
	case map[string]interface{}:
		out := make(map[string]interface{}, len(x))
		for k, e := range x {
			out[k] = f0227Revive(e)
		}
		return out
	}
	return v
}

func TestF0227_OnChainPreimageVectors(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/sdk-preimage/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	type program struct {
		ConstructorArgs []interface{} `json:"constructorArgs"`
		ANF             ANFProgram    `json:"anf"`
		Artifact        RunarArtifact `json:"artifact"`
		Cases           []struct {
			Name    string                 `json:"name"`
			Method  string                 `json:"method"`
			State   map[string]interface{} `json:"state"`
			Args    map[string]interface{} `json:"args"`
			Sighash string                 `json:"sighash"`
			Refused *string                `json:"refused"`
			// Replaces the field of the artifact.
			ScriptCodeParams *[]ScriptCodeParam `json:"scriptCodeParams"`
		} `json:"cases"`
	}
	var vectors struct {
		program
		Stateless program `json:"stateless"`
		Asm       program `json:"asm"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, f := range []program{vectors.program, vectors.Stateless, vectors.Asm} {
		t.Run(f.ANF.ContractName, func(t *testing.T) {
			if len(f.Cases) == 0 {
				t.Fatal("no cases")
			}
			want := map[string]string{
				"assert": "assert failed", "abort": "abort",
				"state": "does not carry the state", "continuation": "cannot be rebuilt off-chain",
				"script": "is not the script of this contract", "build": "script cannot be built", "argument": "is not a SigHashPreimage argument of the method",
				"recompile": "compile the contract again with a current compiler",
				"digest":    "covers another digest than the supplied sighash", "version": "needs a transaction with nVersion greater than 1", "asm": "asm() span of the method cannot be checked off-chain",
			}
			for _, c := range f.Cases {
				t.Run(c.Method+"/"+c.Name, func(t *testing.T) {
					ctx, err := NewRealCryptoCtxFromHex(c.Sighash)
					if err != nil {
						t.Fatal(err)
					}
					artifact := f.Artifact
					if c.ScriptCodeParams != nil {
						artifact.ScriptCodeParams = *c.ScriptCodeParams
					}
					ctx.Artifact = &artifact
					state := f0227Revive(c.State).(map[string]interface{})
					args := f0227Revive(c.Args).(map[string]interface{})
					ctorArgs := f0227Revive(f.ConstructorArgs).([]interface{})
					got, _, _, err := ExecuteOnChainAuthoritative(&f.ANF, c.Method, state, args, ctorArgs, ctx)
					if c.Refused == nil {
						if err != nil {
							t.Fatalf("refused: %v", err)
						}
						if !reflect.DeepEqual(got, state) {
							t.Fatalf("state = %v, want %v", got, state)
						}
						for _, name := range []string{"txPreimage", "preimage"} {
							if s, ok := args[name].(string); ok {
								args[name], _ = hex.DecodeString(s)
							}
						}
						if _, _, _, err := ExecuteOnChainAuthoritative(&f.ANF, c.Method, state, args, ctorArgs, ctx); err != nil {
							t.Fatalf("the preimage as bytes is refused: %v", err)
						}
						ctx.Artifact = nil
						if _, _, _, err := ExecuteOnChainAuthoritative(&f.ANF, c.Method, state, args, ctorArgs, ctx); err == nil || !strings.Contains(err.Error(), "the artifact is needed") {
							t.Fatalf("err = %v without the artifact", err)
						}
						return
					}
					if err == nil {
						t.Fatalf("accepted, want a refusal (%s)", *c.Refused)
					}
					if !strings.Contains(err.Error(), want[*c.Refused]) {
						t.Fatalf("err = %v, want %q", err, want[*c.Refused])
					}
					var af *AssertionFailureError
					if isAssertion := errors.As(err, &af); isAssertion != (*c.Refused != "abort") {
						t.Fatalf("errors.As(*AssertionFailureError) = %v for %v", isAssertion, err)
					}
				})
			}
		})
	}
}
