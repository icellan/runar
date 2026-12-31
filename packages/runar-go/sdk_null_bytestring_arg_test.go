package runar

// ---------------------------------------------------------------------------
// sdk_null_bytestring_arg_test.go
//
// G6 — a nil arg for a ByteString param is only meaningful for the
// auto-computed `allPrevouts` slot. For any other ByteString param it is a
// caller mistake, and silently substituting the 36*n-zero-byte prevouts stub
// hands the contract prevouts bytes where it expected its own value — the tx
// broadcasts and then fails at script execution with an opaque error.
//
// nil for a Sig param (auto-sign) must keep working untouched.
// ---------------------------------------------------------------------------

import (
	"strings"
	"testing"
)

const nullByteStringArgSrc = `import { StatefulSmartContract, assert, checkSig, hash256, extractAmount, extractHashPrevouts } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';
class NullByteStringArg extends StatefulSmartContract {
  count: bigint;
  readonly owner: PubKey;
  constructor(count: bigint, owner: PubKey) { super(count, owner); this.count = count; this.owner = owner; }
  public move(sig: Sig, memo: ByteString) {
    assert(checkSig(sig, this.owner));
    assert(memo === 'deadbeef');
    this.count++;
  }
  public merge(sig: Sig, memo: ByteString) {
    assert(checkSig(sig, this.owner));
    assert(memo === 'deadbeef');
    this.addOutput(extractAmount(this.txPreimage), this.count + 1n);
  }
  public sweep(sig: Sig, allPrevouts: ByteString) {
    assert(checkSig(sig, this.owner));
    assert(hash256(allPrevouts) === extractHashPrevouts(this.txPreimage));
    this.count++;
  }
}`

// deployNullByteStringArg deploys the compiled contract through the validating
// MockProvider, so a call that succeeds is a spend its script accepts.
func deployNullByteStringArg(t *testing.T) (*RunarContract, *MockProvider, Signer) {
	t.Helper()
	art := d12Compile(t, "NullByteStringArg", nullByteStringArgSrc)
	provider, signer := d25Funded(t)
	pubKey, err := signer.GetPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	contract := NewRunarContract(art, []interface{}{int64(0), pubKey})
	if _, _, err := contract.Deploy(provider, signer, DeployOptions{Satoshis: 50_000}); err != nil {
		t.Fatalf("Deploy: %v", err)
	}
	return contract, provider, signer
}

// A nil ByteString arg for an ordinary user param must fail loudly at build
// time, naming the parameter — not silently become the prevouts stub.
func TestNilByteStringArg_RejectedForNonPrevoutsParam(t *testing.T) {
	contract, provider, signer := deployNullByteStringArg(t)

	_, err := contract.PrepareCall("move", []interface{}{nil, nil}, provider, signer, nil)
	if err == nil {
		t.Fatal("expected PrepareCall to reject a nil ByteString arg for param 'memo'")
	}
	if !strings.Contains(err.Error(), "memo") {
		t.Errorf("error must name the offending parameter, got: %v", err)
	}
}

// The documented `allPrevouts` auto-compute path must keep working: nil there
// is the SDK's own sentinel, not a caller mistake.
func TestNilByteStringArg_AllPrevoutsStillAutoResolves(t *testing.T) {
	contract, provider, signer := deployNullByteStringArg(t)

	if _, _, err := contract.Call("sweep", []interface{}{nil, nil}, provider, signer, nil); err != nil {
		t.Fatalf("nil allPrevouts must still auto-resolve, got: %v", err)
	}
}

// nil for a Sig param is the auto-sign sentinel and must stay accepted.
func TestNilSigArg_StillAutoSigns(t *testing.T) {
	contract, provider, signer := deployNullByteStringArg(t)

	if _, _, err := contract.Call("move", []interface{}{nil, "deadbeef"}, provider, signer, nil); err != nil {
		t.Fatalf("nil Sig arg must still auto-sign, got: %v", err)
	}
}

// The same rule applies to the per-input args of additional contract inputs.
func TestNilByteStringArg_RejectedForAdditionalContractInputArgs(t *testing.T) {
	contract, provider, signer := deployNullByteStringArg(t)

	extra := UTXO{
		Txid:        strings.Repeat("cc", 32),
		OutputIndex: 0,
		Satoshis:    5000,
		Script:      contract.currentUtxo.Script,
	}
	opts := &CallOptions{
		AdditionalContractInputs:    []*UTXO{&extra},
		AdditionalContractInputArgs: [][]interface{}{{nil, nil}},
	}
	_, err := contract.PrepareCall("merge", []interface{}{nil, "deadbeef"}, provider, signer, opts)
	if err == nil {
		t.Fatal("expected a nil ByteString arg in AdditionalContractInputArgs to be rejected")
	}
	if !strings.Contains(err.Error(), "memo") {
		t.Errorf("error must name the offending parameter, got: %v", err)
	}
}
