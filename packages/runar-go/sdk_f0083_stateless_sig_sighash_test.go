package runar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	bsvscript "github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
)

// F-0083: PrepareCall returned an EMPTY Sighash for a stateless method with
// Sig params and no checkPreimage (P2PKH unlock, multisig), so an external
// signer driving PrepareCall/FinalizeCall had nothing to sign.
//
// Proves: PreparedCall.Sighash is the BIP-143 ALL|FORKID digest of input 0
// over the FULL locking script (computed here with go-sdk's
// CalcInputPreimage, not the SDK helper); a signHash-style wallet signing it
// directly yields a tx the go-sdk interpreter accepts and that is
// byte-identical to what Call() broadcasts with the same key (RFC 6979);
// both Sigs of a two-key method sign the one digest; and the Sig-only method
// of a contract whose OTHER method uses checkPreimage (and so carries an
// OP_CODESEPARATOR) still signs the full script.
// The terminal-output prepare path is covered too.
// Does not prove: the stateless WITH-checkPreimage digest (unchanged here).

const f0083P2PKHSrc = `import { SmartContract, assert, checkSig, hash160 } from 'runar-lang';
import type { PubKey, Sig, Addr } from 'runar-lang';
class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;
  constructor(pubKeyHash: Addr) { super(pubKeyHash); this.pubKeyHash = pubKeyHash; }
  public unlock(sig: Sig, pubKey: PubKey): void {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}`

const f0083TwoSigSrc = `import { SmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig } from 'runar-lang';
class TwoSig extends SmartContract {
  readonly a: PubKey;
  readonly b: PubKey;
  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }
  public unlock(sigA: Sig, sigB: Sig): void {
    assert(checkSig(sigA, this.a));
    assert(checkSig(sigB, this.b));
  }
}`

const f0083MixedSrc = `import { SmartContract, assert, checkSig, checkPreimage } from 'runar-lang';
import type { PubKey, Sig, SigHashPreimage } from 'runar-lang';
class Mixed extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public cov(txPreimage: SigHashPreimage): void {
    assert(checkPreimage(txPreimage));
  }
  public a(sig: Sig): void {
    assert(checkSig(sig, this.owner));
  }
}`

const (
	f0083KeyA = "0000000000000000000000000000000000000000000000000000000000000007"
	f0083KeyB = "0000000000000000000000000000000000000000000000000000000000000009"
)

func f0083Compile(t *testing.T, name, src string) *RunarArtifact {
	t.Helper()
	tmp := t.TempDir() + "/" + name + ".runar.ts"
	if err := os.WriteFile(tmp, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("go", "run", "../../compilers/go", "--source", tmp).Output()
	if err != nil {
		t.Fatalf("compile %s: %v", name, err)
	}
	var art RunarArtifact
	if err := json.Unmarshal(out, &art); err != nil {
		t.Fatalf("unmarshal artifact: %v", err)
	}
	return &art
}

func f0083PubKey(t *testing.T, key string) string {
	t.Helper()
	s, err := NewLocalSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := s.GetPublicKey()
	return pk
}

func f0083Deploy(t *testing.T, art *RunarArtifact, ctorArgs []interface{}) (*RunarContract, *MockProvider, *LocalSigner) {
	t.Helper()
	signer, err := NewLocalSigner(f0083KeyA)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := signer.GetAddress()
	provider := NewMockProvider("testnet")
	provider.AddUtxo(addr, UTXO{Txid: strings.Repeat("ab", 32), OutputIndex: 0, Satoshis: 500000, Script: BuildP2PKHScript(addr)})
	c := NewRunarContract(art, ctorArgs)
	if _, _, err := c.Deploy(provider, signer, DeployOptions{Satoshis: 50000}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	return c, provider, signer
}

// f0083ExpectedDigest: independent ALL|FORKID digest of input 0, full script.
func f0083ExpectedDigest(t *testing.T, txHex string, utxo *UTXO) string {
	t.Helper()
	tx, err := transaction.NewTransactionFromHex(txHex)
	if err != nil {
		t.Fatal(err)
	}
	ls, err := bsvscript.NewFromHex(utxo.Script)
	if err != nil {
		t.Fatal(err)
	}
	tx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{Satoshis: uint64(utxo.Satoshis), LockingScript: ls})
	pre, err := tx.CalcInputPreimage(0, sighash.AllForkID)
	if err != nil {
		t.Fatal(err)
	}
	a := sha256.Sum256(pre)
	b := sha256.Sum256(a[:])
	return hex.EncodeToString(b[:])
}

func f0083SignDirect(t *testing.T, key, digestHex string) string {
	t.Helper()
	priv, err := ec.PrivateKeyFromHex(key)
	if err != nil {
		t.Fatal(err)
	}
	d, err := hex.DecodeString(digestHex)
	if err != nil || len(d) != 32 {
		t.Fatalf("sighash %q is not a 32-byte digest", digestHex)
	}
	sig, err := priv.Sign(d)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(append(sig.Serialize(), 0x41))
}

func f0083PrepareSignFinalize(t *testing.T, c *RunarContract, provider *MockProvider, signer *LocalSigner, method string, args []interface{}, keys []string) string {
	t.Helper()
	utxo := c.GetCurrentUtxo()
	prepared, err := c.PrepareCall(method, args, provider, signer, nil)
	if err != nil {
		t.Fatalf("PrepareCall: %v", err)
	}
	if len(prepared.SigIndices) != len(keys) {
		t.Fatalf("SigIndices = %v, want %d", prepared.SigIndices, len(keys))
	}
	if want := f0083ExpectedDigest(t, prepared.TxHex, utxo); prepared.Sighash != want {
		t.Fatalf("PreparedCall.Sighash = %q, want input-0 ALL|FORKID digest %s", prepared.Sighash, want)
	}
	sigs := map[int]string{}
	for i, idx := range prepared.SigIndices {
		sigs[idx] = f0083SignDirect(t, keys[i], prepared.Sighash)
	}
	if _, _, err := c.FinalizeCall(prepared, sigs, provider); err != nil {
		t.Fatalf("FinalizeCall: %v", err)
	}
	if err := c19ExecuteSpend(t, provider); err != nil {
		t.Fatalf("externally signed spend rejected by the go-sdk interpreter: %v", err)
	}
	return provider.GetBroadcastedTxs()[1]
}

func TestF0083_P2PKH_PreparedSighash(t *testing.T) {
	art := f0083Compile(t, "P2PKH", f0083P2PKHSrc)
	pk := f0083PubKey(t, f0083KeyA)
	pkBytes, _ := hex.DecodeString(pk)
	pkh := hex.EncodeToString([]byte(Hash160(PubKey(pkBytes))))

	c, provider, signer := f0083Deploy(t, art, []interface{}{pkh})
	extTx := f0083PrepareSignFinalize(t, c, provider, signer, "unlock", []interface{}{nil, nil}, []string{f0083KeyA})

	c2, provider2, signer2 := f0083Deploy(t, art, []interface{}{pkh})
	if _, _, err := c2.Call("unlock", []interface{}{nil, nil}, provider2, signer2, nil); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if got := provider2.GetBroadcastedTxs()[1]; got != extTx {
		t.Fatalf("PrepareCall+FinalizeCall tx differs from Call() tx\n ext  %s\n call %s", extTx, got)
	}
}

func TestF0083_TwoSig_PreparedSighash(t *testing.T) {
	art := f0083Compile(t, "TwoSig", f0083TwoSigSrc)
	c, provider, signer := f0083Deploy(t, art, []interface{}{f0083PubKey(t, f0083KeyA), f0083PubKey(t, f0083KeyB)})
	f0083PrepareSignFinalize(t, c, provider, signer, "unlock", []interface{}{nil, nil}, []string{f0083KeyA, f0083KeyB})
}

func TestF0083_Mixed_SigOnlyMethod_PreparedSighash(t *testing.T) {
	art := f0083Compile(t, "Mixed", f0083MixedSrc)
	c, provider, signer := f0083Deploy(t, art, []interface{}{f0083PubKey(t, f0083KeyA)})
	f0083PrepareSignFinalize(t, c, provider, signer, "a", []interface{}{nil}, []string{f0083KeyA})
}

// Terminal prepare path (CallOptions.TerminalOutputs): same digest, and the
// externally signed tx equals the one Call() broadcasts.
func TestF0083_P2PKH_Terminal_PreparedSighash(t *testing.T) {
	art := f0083Compile(t, "P2PKH", f0083P2PKHSrc)
	pk := f0083PubKey(t, f0083KeyA)
	pkBytes, _ := hex.DecodeString(pk)
	pkh := hex.EncodeToString([]byte(Hash160(PubKey(pkBytes))))
	signerA, _ := NewLocalSigner(f0083KeyA)
	addr, _ := signerA.GetAddress()
	opts := &CallOptions{TerminalOutputs: []TerminalOutput{{ScriptHex: BuildP2PKHScript(addr), Satoshis: 40000}}}

	c, provider, signer := f0083Deploy(t, art, []interface{}{pkh})
	utxo := c.GetCurrentUtxo()
	prepared, err := c.PrepareCall("unlock", []interface{}{nil, nil}, provider, signer, opts)
	if err != nil {
		t.Fatalf("PrepareCall: %v", err)
	}
	if want := f0083ExpectedDigest(t, prepared.TxHex, utxo); prepared.Sighash != want {
		t.Fatalf("terminal PreparedCall.Sighash = %q, want %s", prepared.Sighash, want)
	}
	sigs := map[int]string{prepared.SigIndices[0]: f0083SignDirect(t, f0083KeyA, prepared.Sighash)}
	if _, _, err := c.FinalizeCall(prepared, sigs, provider); err != nil {
		t.Fatalf("FinalizeCall: %v", err)
	}
	if err := c19ExecuteSpend(t, provider); err != nil {
		t.Fatalf("externally signed terminal spend rejected: %v", err)
	}
	c2, provider2, signer2 := f0083Deploy(t, art, []interface{}{pkh})
	if _, _, err := c2.Call("unlock", []interface{}{nil, nil}, provider2, signer2, opts); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if provider2.GetBroadcastedTxs()[1] != provider.GetBroadcastedTxs()[1] {
		t.Fatal("terminal PrepareCall+FinalizeCall tx differs from Call() tx")
	}
}

// F1 (review r1): a stateless method with no SigHashPreimage param that still
// EXECUTES an OP_CODESEPARATOR (checkPreimage on a ByteString) needs the
// post-separator subscript, which the SDK cannot determine without a covenant
// preimage. PrepareCall must leave Sighash EMPTY (fail closed) on both prepare
// paths. Only the CALLED method's separators count: Sig-only methods before,
// between and after other methods' separators (behind a constructor-arg push)
// keep their digest and the interpreter accepts their spends.
// Does not prove: the parentStateful arm of the helper (unreachable here).
const f0083F1Src = `import { SmartContract, assert, checkSig, checkPreimage } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';
class F1 extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public a(pre: ByteString, sig: Sig): void {
    assert(checkPreimage(pre));
    assert(checkSig(sig, this.owner));
  }
}`

const f0083OrderSrc = `import { SmartContract, assert, checkSig, checkPreimage } from 'runar-lang';
import type { PubKey, Sig, SigHashPreimage, ByteString } from 'runar-lang';
class Order extends SmartContract {
  readonly owner: PubKey;
  constructor(owner: PubKey) { super(owner); this.owner = owner; }
  public first(sig: Sig): void { assert(checkSig(sig, this.owner)); }
  public cov(txPreimage: SigHashPreimage): void { assert(checkPreimage(txPreimage)); }
  public mid(sig: Sig): void { assert(checkSig(sig, this.owner)); }
  public f1(pre: ByteString, sig: Sig): void {
    assert(checkPreimage(pre));
    assert(checkSig(sig, this.owner));
  }
  public last(sig: Sig): void { assert(checkSig(sig, this.owner)); }
}`

func f0083AssertEmptyBothPaths(t *testing.T, c *RunarContract, provider *MockProvider, signer *LocalSigner, method string) {
	t.Helper()
	args := []interface{}{"00", nil}
	prepared, err := c.PrepareCall(method, args, provider, signer, nil)
	if err != nil {
		t.Fatalf("PrepareCall %s: %v", method, err)
	}
	if len(prepared.SigIndices) != 1 || prepared.SigIndices[0] != 1 {
		t.Fatalf("SigIndices = %v, want [1]", prepared.SigIndices)
	}
	if prepared.Sighash != "" {
		t.Fatalf("%s: PreparedCall.Sighash = %q, want \"\" (method executes an OP_CODESEPARATOR, no covenant preimage)", method, prepared.Sighash)
	}
	addr, _ := signer.GetAddress()
	opts := &CallOptions{TerminalOutputs: []TerminalOutput{{ScriptHex: BuildP2PKHScript(addr), Satoshis: 40000}}}
	term, err := c.PrepareCall(method, args, provider, signer, opts)
	if err != nil {
		t.Fatalf("terminal PrepareCall %s: %v", method, err)
	}
	if term.Sighash != "" {
		t.Fatalf("%s: terminal PreparedCall.Sighash = %q, want \"\"", method, term.Sighash)
	}
}

func TestF0083_F1_SingleMethodCodeSeparator_FailsClosed(t *testing.T) {
	art := f0083Compile(t, "F1", f0083F1Src)
	if len(art.CodeSeparatorIndices) != 1 {
		t.Fatalf("fixture: CodeSeparatorIndices = %v, want one", art.CodeSeparatorIndices)
	}
	c, provider, signer := f0083Deploy(t, art, []interface{}{f0083PubKey(t, f0083KeyA)})
	f0083AssertEmptyBothPaths(t, c, provider, signer, "a")
}

func TestF0083_Order_OnlyCalledMethodSeparatorsCount(t *testing.T) {
	art := f0083Compile(t, "Order", f0083OrderSrc)
	if len(art.CodeSeparatorIndices) != 2 {
		t.Fatalf("fixture: CodeSeparatorIndices = %v, want two", art.CodeSeparatorIndices)
	}
	pk := f0083PubKey(t, f0083KeyA)
	for _, m := range []string{"first", "mid", "last"} {
		c, provider, signer := f0083Deploy(t, art, []interface{}{pk})
		f0083PrepareSignFinalize(t, c, provider, signer, m, []interface{}{nil}, []string{f0083KeyA})
	}
	c, provider, signer := f0083Deploy(t, art, []interface{}{pk})
	f0083AssertEmptyBothPaths(t, c, provider, signer, "f1")
}
