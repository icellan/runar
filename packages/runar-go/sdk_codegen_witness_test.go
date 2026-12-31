package runar

// ---------------------------------------------------------------------------
// sdk_codegen_witness_test.go
//
// F-245 — the typed wrapper GenerateGo emits must not forward the
// intent-intrinsic witness params (`_prevOutScript_<i>`, `_serialisedOutputs`)
// as call args. PrepareCall supplies them from SetPrevOutScript /
// SetSerialisedOutputs and excludes them from its arity check.
//
// Proves: an args slice shaped exactly like the codegen's SDK-arg list
// (getSdkArgParams, which builds the wrapper's args expression) is accepted by
// Call(), both for a continuing method (with `_changePKH` / `_changeAmount`) and
// for a terminal one with the serialised-outputs witness. The spends of the
// compiled contract pass the validating MockProvider, which runs every known
// input on the go-sdk interpreter.
// Does NOT prove: anything about the rendered wrapper text: GenerateGo's mustache
// renderer currently resolves nested method sections against the root context
// and emits empty method bodies for every artifact (separate pre-existing
// defect, out of scope here).
// ---------------------------------------------------------------------------

import (
	"encoding/hex"
	"strings"
	"testing"

	crypto "github.com/bsv-blockchain/go-sdk/primitives/hash"
)

const codegenWitnessSrc = `import { StatefulSmartContract, ByteString, assert, extractAmount, extractPrevOutputScript, requireOutputP2PKH } from 'runar-lang';
class IntentWitness extends StatefulSmartContract {
  readonly hash0: ByteString;
  readonly hash1: ByteString;
  readonly payee: ByteString;
  count: bigint;
  constructor(hash0: ByteString, hash1: ByteString, payee: ByteString, count: bigint) {
    super(hash0, hash1, payee, count);
    this.hash0 = hash0;
    this.hash1 = hash1;
    this.payee = payee;
    this.count = count;
  }
  public step(amount: bigint) {
    const a = extractPrevOutputScript(0n, this.hash0);
    assert(a !== this.hash0);
    this.addOutput(extractAmount(this.txPreimage), this.count + amount);
  }
  public move(amount: bigint) {
    const a = extractPrevOutputScript(0n, this.hash0);
    const b = extractPrevOutputScript(1n, this.hash1);
    assert(a !== b);
    requireOutputP2PKH(0n, this.payee, amount);
  }
}`

func TestCodegenWitness_SdkArgParamsMatchPrepareCallArity(t *testing.T) {
	art := d12Compile(t, "IntentWitness", codegenWitnessSrc)
	// One value per codegen SDK arg, exactly as the generated wrapper builds it.
	codegenArgs := func(method string, value int64) []interface{} {
		m := d25MethodABI(t, art, method)
		args := make([]interface{}, len(getSdkArgParams(m.Params, isStatefulArtifact(art))))
		if len(args) != 1 {
			t.Fatalf("%s: %d SDK args from ABI params %s, want 1", method, len(args), d25ParamNames(m))
		}
		args[0] = value
		return args
	}
	if got := d25ParamNames(d25MethodABI(t, art, "step")); !strings.Contains(got, "_changePKH,_changeAmount") {
		t.Fatalf("step must be a continuing method with change params, got %s", got)
	}

	provider, signer := d25Funded(t)
	addr, err := signer.GetAddress()
	if err != nil {
		t.Fatal(err)
	}
	payScript := BuildP2PKHScript(addr)
	payee := payScript[6:46] // 76a914 <20-byte hash> 88ac
	hashOf := func(b byte) string { return hex.EncodeToString(crypto.Sha256d([]byte{b})) }

	contract := NewRunarContract(art, []interface{}{hashOf(0xaa), hashOf(0xbb), payee, int64(0)})
	if _, _, err := contract.Deploy(provider, signer, DeployOptions{Satoshis: 50_000}); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	if err := contract.SetPrevOutScript(0, "aa"); err != nil {
		t.Fatal(err)
	}
	if err := contract.SetPrevOutScript(1, "bb"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := contract.Call("step", codegenArgs("step", 3), provider, signer, nil); err != nil {
		t.Fatalf("Call step with codegen-shaped args rejected: %v", err)
	}
	if provider.LastValidatedInputCount() == 0 {
		t.Fatal("step: the validating provider executed no input")
	}

	const pay = int64(49_000)
	if err := contract.SetSerialisedOutputs(toLittleEndian64(pay) + "19" + payScript); err != nil {
		t.Fatal(err)
	}
	if _, _, err := contract.Call("move", codegenArgs("move", pay), provider, signer, &CallOptions{
		TerminalOutputs: []TerminalOutput{{ScriptHex: payScript, Satoshis: pay}},
	}); err != nil {
		t.Fatalf("Call move with codegen-shaped args rejected: %v", err)
	}
	if provider.LastValidatedInputCount() == 0 {
		t.Fatal("move: the validating provider executed no input")
	}
}
