package runar

// F-0162 (CL-BUG-019 / sdk-b-003 / crypto-070): a constructor or method arg
// for a numeric (bigint / int / RabinSig / RabinPubKey) or boolean param must
// be a native Go number / bool. encodeArg dispatched on the runtime value and
// treated every string as hex, so string "800001" for a deadline baked the
// push 03 80 00 01 (65664) instead of 03 01 35 0c, uint32/uint64/float64 were
// formatted with %v and hex-pushed (uint32(800001) -> 0380000 1, uint64(12345)
// -> odd-length "021234555"), and nil became the text "<nil>".
//
// PROVES: NewRunarContract refuses a string / ByteString / []byte / nil /
// non-integral float / struct for those params (scalar and FixedArray leaf)
// with *InvalidConstructorArgError; every Go integer kind, *big.Int and an
// integral float64 encode as the script number (800001 -> 0301350c); Call
// refuses a string / nil numeric method arg; FromUtxo still restores.
// DOES NOT PROVE: ByteString-family method-arg hex validation (out of scope),
// bool/int cross-typing (byte-identical, left alone), on-chain execution.

import (
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
)

const f0162PK = "02" + "1111111111111111111111111111111111111111111111111111111111111111"

func f0162Artifact(typ, methodType string) *RunarArtifact {
	return &RunarArtifact{
		ContractName: "Price",
		Script:       "00006d7551",
		ABI: ABI{
			Constructor: ABIConstructor{Params: []ABIParam{
				{Name: "deadline", Type: typ}, {Name: "owner", Type: "PubKey"},
			}},
			Methods: []ABIMethod{{Name: "unlock", IsPublic: true, Params: []ABIParam{{Name: "x", Type: methodType}}}},
		},
		ConstructorSlots: []ConstructorSlot{{ParamIndex: 0, ByteOffset: 0}, {ParamIndex: 1, ByteOffset: 1}},
	}
}

func f0162Construct(a *RunarArtifact, args ...interface{}) (c *RunarContract, err error) {
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(error)
			if !ok {
				panic(r)
			}
			err = e
		}
	}()
	return NewRunarContract(a, args), nil
}

// The item's testable assertion: "800001" either throws or bakes 0301350c,
// never 03800001. This tier throws.
func TestF0162_DecimalStringDeadlineNeverBakes03800001(t *testing.T) {
	c, err := f0162Construct(f0162Artifact("bigint", "bigint"), "800001", f0162PK)
	if err == nil {
		s := c.GetLockingScript()
		if strings.Contains(s, "03800001") || !strings.HasPrefix(s, "0301350c") {
			t.Fatalf("baked the wrong deadline: %s", s)
		}
		t.Fatalf("want refusal, got script %s", s)
	}
	var bad *InvalidConstructorArgError
	if !errors.As(err, &bad) || !strings.Contains(err.Error(), "constructor arg 'deadline' (bigint) of Price must be an integer") {
		t.Fatalf("want *InvalidConstructorArgError naming deadline, got %v", err)
	}
}

func TestF0162_NonNativeNumericCtorArgIsRefused(t *testing.T) {
	for _, typ := range []string{"bigint", "RabinPubKey", "RabinSig"} {
		for name, arg := range map[string]interface{}{
			"decimal string":     "800001",
			"hex string":         "0c3501",
			"ByteString":         ByteString("0c3501"),
			"[]byte":             []byte{0x0c, 0x35, 0x01},
			"nil":                nil,
			"non-integral float": 1.5,
			"struct":             struct{ A int }{1},
			"nil *big.Int":       (*big.Int)(nil),
		} {
			t.Run(typ+"/"+name, func(t *testing.T) {
				_, err := f0162Construct(f0162Artifact(typ, "bigint"), arg, f0162PK)
				var bad *InvalidConstructorArgError
				if !errors.As(err, &bad) || !strings.Contains(err.Error(), "constructor arg 'deadline' ("+typ+") of Price must be an integer") {
					t.Fatalf("want *InvalidConstructorArgError, got %v", err)
				}
			})
		}
	}
	for name, arg := range map[string]interface{}{"string true": "true", "hex 01": "01", "nil": nil} {
		t.Run("boolean/"+name, func(t *testing.T) {
			_, err := f0162Construct(f0162Artifact("boolean", "bigint"), arg, f0162PK)
			if err == nil || !strings.Contains(err.Error(), "constructor arg 'deadline' (boolean) of Price must be a boolean") {
				t.Fatalf("want boolean refusal, got %v", err)
			}
		})
	}
}

func TestF0162_FixedArrayStringLeafIsRefused(t *testing.T) {
	a := &RunarArtifact{
		ContractName: "Fa",
		Script:       "00006d51",
		ABI: ABI{Constructor: ABIConstructor{Params: []ABIParam{{
			Name: "xs", Type: "FixedArray<bigint, 2>", FixedArray: &ABIFixedArray{ElementType: "bigint", Length: 2},
		}}}},
		ConstructorSlots: []ConstructorSlot{{ParamIndex: 0, ByteOffset: 0}, {ParamIndex: 1, ByteOffset: 1}},
	}
	if _, err := f0162Construct(a, []interface{}{int64(1), "2"}); err == nil ||
		!strings.Contains(err.Error(), "constructor arg 'xs' (FixedArray<bigint, 2>) of Fa must be an integer") {
		t.Fatalf("want refusal, got %v", err)
	}
	c, err := f0162Construct(a, []interface{}{int64(1), int64(2)})
	if err != nil || c.GetLockingScript() != "51526d51" {
		t.Fatalf("native FixedArray: err=%v", err)
	}
	// A typed Go slice is a valid native FixedArray too.
	c, err = f0162Construct(a, []int64{1, 2})
	if err != nil || c.GetLockingScript() != "51526d51" {
		t.Fatalf("native []int64 FixedArray: err=%v", err)
	}
	if _, err := f0162Construct(a, []string{"1", "2"}); err == nil {
		t.Fatal("[]string FixedArray<bigint, 2> must be refused")
	}
}

func TestF0162_NativeNumericKindsEncodeAsScriptNumber(t *testing.T) {
	want := "0301350c" + "21" + f0162PK + "6d7551"
	for name, arg := range map[string]interface{}{
		"int64":   int64(800001),
		"int":     800001,
		"int32":   int32(800001),
		"uint32":  uint32(800001),
		"uint64":  uint64(800001),
		"uint":    uint(800001),
		"float64": float64(800001),
		"big.Int": big.NewInt(800001),
	} {
		t.Run(name, func(t *testing.T) {
			for _, typ := range []string{"bigint", "RabinPubKey"} {
				c, err := f0162Construct(f0162Artifact(typ, "bigint"), arg, f0162PK)
				if err != nil {
					t.Fatalf("%s: unexpected refusal: %v", typ, err)
				}
				if got := c.GetLockingScript(); got != want {
					t.Fatalf("%s: got %s want %s", typ, got, want)
				}
			}
		})
	}
	// uint64(12345) used to give the odd-length "021234555a0"-style push.
	c, _ := f0162Construct(f0162Artifact("bigint", "bigint"), uint64(12345), f0162PK)
	if got := c.GetLockingScript(); !strings.HasPrefix(got, "023930") {
		t.Fatalf("uint64(12345): got %s", got)
	}
	// uint64 beyond int64 range still encodes exactly.
	c, _ = f0162Construct(f0162Artifact("bigint", "bigint"), uint64(1)<<63, f0162PK)
	if got := c.GetLockingScript(); !strings.HasPrefix(got, "09000000000000008000") {
		t.Fatalf("uint64(1<<63): got %s", got)
	}
	c, _ = f0162Construct(f0162Artifact("boolean", "bigint"), true, f0162PK)
	if got := c.GetLockingScript(); !strings.HasPrefix(got, "5121") {
		t.Fatalf("bool true: got %s", got)
	}
}

func TestF0162_FromUtxoStillRestores(t *testing.T) {
	c, err := f0162Construct(f0162Artifact("RabinPubKey", "bigint"), big.NewInt(800001), f0162PK)
	if err != nil {
		t.Fatal(err)
	}
	script := c.GetLockingScript()
	r, err := FromUtxo(f0162Artifact("RabinPubKey", "bigint"), UTXO{Txid: strings.Repeat("bb", 32), Satoshis: 1000, Script: script})
	if err != nil {
		t.Fatalf("FromUtxo: %v", err)
	}
	if r.GetLockingScript() != script {
		t.Fatalf("restored %s != %s", r.GetLockingScript(), script)
	}
}

func f0162Deployed(t *testing.T, methodType string) (*RunarContract, Provider, Signer) {
	t.Helper()
	signer, err := NewLocalSigner("0000000000000000000000000000000000000000000000000000000000000001")
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := signer.GetAddress()
	provider := NewMockProvider("testnet")
	provider.AddUtxo(addr, UTXO{Txid: strings.Repeat("aa", 32), Satoshis: 100000, Script: BuildP2PKHScript(addr)})
	c := NewRunarContract(f0162Artifact("bigint", methodType), []interface{}{int64(800001), f0162PK})
	if _, _, err := c.Deploy(provider, signer, DeployOptions{Satoshis: 50000}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	return c, provider, signer
}

func TestF0162_NonNativeNumericMethodArgIsRefused(t *testing.T) {
	for name, arg := range map[string]interface{}{
		"decimal string": "1000",
		"nil":            nil,
	} {
		t.Run(name, func(t *testing.T) {
			c, p, s := f0162Deployed(t, "bigint")
			_, _, err := c.Call("unlock", []interface{}{arg}, p, s, nil)
			if err == nil || !strings.Contains(err.Error(), "method 'unlock' arg 'x' (bigint) must be an integer") {
				t.Fatalf("want refusal, got %v", err)
			}
		})
	}
	c, p, s := f0162Deployed(t, "boolean")
	if _, _, err := c.Call("unlock", []interface{}{"01"}, p, s, nil); err == nil ||
		!strings.Contains(err.Error(), "method 'unlock' arg 'x' (boolean) must be a boolean") {
		t.Fatalf("want boolean refusal, got %v", err)
	}
	c, p, s = f0162Deployed(t, "bigint")
	if _, _, err := c.Call("unlock", []interface{}{uint32(1000)}, p, s, nil); err != nil {
		t.Fatalf("native uint32 method arg: %v", err)
	}
}

// F-0162 review R1: a float64 above 2^53 is no longer the integer the caller
// meant. json.Unmarshal into interface{} turns a Rabin modulus into exactly
// such a float, and the integral-float arm accepted it, baking
// `21 0000…0010` instead of `21 950b36f0…10`. A float is accepted only when it
// is a safe integer (|f| <= 2^53 - 1, the same bound as the TS tier); anything
// larger must be an integer kind or *big.Int.
func TestF0162_FloatAboveSafeIntegerIsRefused(t *testing.T) {
	const modulus = "1852673427797059126777135760139020137744618460251467317973768694675137031965589"
	var decoded []interface{}
	if err := json.Unmarshal([]byte("["+modulus+"]"), &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded[0].(float64); !ok {
		t.Fatalf("precondition: json gave %T", decoded[0])
	}
	if _, err := f0162Construct(f0162Artifact("RabinPubKey", "bigint"), decoded[0], f0162PK); err == nil ||
		!strings.Contains(err.Error(), "constructor arg 'deadline' (RabinPubKey) of Price must be an integer") {
		t.Fatalf("JSON float modulus: want refusal, got %v", err)
	}
	if _, err := f0162Construct(f0162Artifact("bigint", "bigint"), float64(1<<53), f0162PK); err == nil {
		t.Fatal("float64(2^53) must be refused")
	}
	// Control: the largest safe integer as a float still encodes like the int64.
	viaFloat, err := f0162Construct(f0162Artifact("bigint", "bigint"), float64(1<<53-1), f0162PK)
	if err != nil {
		t.Fatalf("float64(2^53-1): %v", err)
	}
	viaInt, _ := f0162Construct(f0162Artifact("bigint", "bigint"), int64(1<<53-1), f0162PK)
	if viaFloat.GetLockingScript() != viaInt.GetLockingScript() {
		t.Fatalf("float64(2^53-1) %s != int64 %s", viaFloat.GetLockingScript(), viaInt.GetLockingScript())
	}
	// The *big.Int form of the modulus bakes the right push.
	n, _ := new(big.Int).SetString(modulus, 10)
	c, err := f0162Construct(f0162Artifact("RabinPubKey", "bigint"), n, f0162PK)
	if err != nil || !strings.HasPrefix(c.GetLockingScript(), "21950b36f00000000000000000000000002863620200000000000000000000000010") {
		t.Fatalf("big.Int modulus: err=%v", err)
	}
	// Method-arg path: the same float is refused by Call.
	ct, p, s := f0162Deployed(t, "bigint")
	if _, _, err := ct.Call("unlock", []interface{}{decoded[0]}, p, s, nil); err == nil ||
		!strings.Contains(err.Error(), "method 'unlock' arg 'x' (bigint) must be an integer") {
		t.Fatalf("Call with JSON float: want refusal, got %v", err)
	}
}
