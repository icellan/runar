package runar

// F-0182 (CL-BUG-125): a mutable state field's deploy-time value must come
// from the constructor argument the compiler declares in
// stateFields[].ctorParamIndex.
//
// stateFields[].index is the declaration position among ALL properties
// (initialized ones included), so it is not a constructor-argument position
// once an initialized property precedes the field. Before the fix this SDK
// read constructorArgs[index]: `readonly fee = 10n; count; readonly limit`
// deployed with (1, 99) put count = 99 on chain, and the Own contract below
// put the BACKUP key in the `owner` state slot, so the backup key could spend
// and the owner could not.
//
// What this proves: the Go SDK seeds state (and the deployed locking script)
// from ctorParamIndex for the four reviewer shapes plus an initializer
// overridden by a constructor parameter and a FixedArray field preceding the
// seeded field; the owner/backup spend is executed through MockProvider's
// go-sdk interpreter (owner accepted, backup rejected); and an artifact whose
// field carries neither initialValue nor a valid ctorParamIndex is refused,
// while FromUtxo still restores it. What it does not prove: the other six
// SDKs, or a real node.

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	gocompiler "github.com/icellan/runar/compilers/go/compiler"
)

const f0182Header = "import { StatefulSmartContract, assert, checkSig, PubKey, Sig, FixedArray } from 'runar-lang';\n"

var f0182Sources = map[string]string{
	"Idx": `export class Idx extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}`,
	"Own": `export class Own extends StatefulSmartContract {
  readonly tag: bigint = 7n;
  owner: PubKey;
  readonly backup: PubKey;
  n: bigint = 0n;
  constructor(owner: PubKey, backup: PubKey) { super(owner, backup); this.owner = owner; this.backup = backup; }
  public take(sig: Sig) { assert(checkSig(sig, this.owner)); this.n = this.n + 1n; }
}`,
	"Ren": `export class Ren extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint;
  readonly limit: bigint;
  constructor(c: bigint, l: bigint) { super(c, l); this.count = c; this.limit = l; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}`,
	"Crs": `export class Crs extends StatefulSmartContract {
  readonly limit: bigint;
  count: bigint;
  constructor(count: bigint, x: bigint) { super(count, x); this.limit = count; this.count = x; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}`,
	"Dflt": `export class Dflt extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint = 5n;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}`,
	"Arr": `export class Arr extends StatefulSmartContract {
  slots: FixedArray<bigint, 2> = [0n, 0n];
  count: bigint;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + 1n; this.slots[0] = this.count; assert(this.count <= this.limit); }
}`,
}

func f0182Artifact(t *testing.T, name string) *RunarArtifact {
	t.Helper()
	res := gocompiler.CompileFromSourceStrWithResult(f0182Header+f0182Sources[name], name+".runar.ts")
	if res.Artifact == nil {
		var msgs []string
		for _, d := range res.Diagnostics {
			msgs = append(msgs, d.FormatMessage())
		}
		t.Fatalf("compile %s: %s", name, strings.Join(msgs, "; "))
	}
	raw, err := json.Marshal(res.Artifact)
	if err != nil {
		t.Fatal(err)
	}
	var art RunarArtifact
	if err := json.Unmarshal(raw, &art); err != nil {
		t.Fatal(err)
	}
	return &art
}

// zeroOutpointHash is the hidden `_spentOutpointHash` state field as deployed.
var zeroOutpointHash = strings.Repeat("00", 32)

const (
	f0182CountOneTail = "6a0100000000000000"
	f0182KeyA         = "02" + "1111111111111111111111111111111111111111111111111111111111111111"
	f0182KeyB         = "03" + "2222222222222222222222222222222222222222222222222222222222222222"
)

func TestF0182_CompilerDeclaresCtorParamIndex(t *testing.T) {
	want := map[string]map[string][2]int{ // name -> field -> {index, ctorParamIndex (-1 = absent)}
		"Idx":  {"count": {1, 0}, "_spentOutpointHash": {3, -1}},
		"Own":  {"owner": {1, 0}, "n": {3, -1}, "_spentOutpointHash": {4, -1}},
		"Ren":  {"count": {1, 0}, "_spentOutpointHash": {3, -1}},
		"Crs":  {"count": {1, 1}, "_spentOutpointHash": {2, -1}},
		"Dflt": {"count": {1, 0}, "_spentOutpointHash": {3, -1}},
		"Arr":  {"slots": {0, -1}, "count": {2, 0}, "_spentOutpointHash": {4, -1}},
	}
	for name, fields := range want {
		art := f0182Artifact(t, name)
		if len(art.StateFields) != len(fields) {
			t.Fatalf("%s: %d state fields, want %d", name, len(art.StateFields), len(fields))
		}
		for _, f := range art.StateFields {
			w := fields[f.Name]
			got := -1
			if f.CtorParamIndex != nil {
				got = *f.CtorParamIndex
			}
			if f.Index != w[0] || got != w[1] {
				t.Errorf("%s.%s: index=%d ctorParamIndex=%d, want %d/%d", name, f.Name, f.Index, got, w[0], w[1])
			}
		}
	}
}

func TestF0182_SeedsFromCtorParamIndex(t *testing.T) {
	cases := []struct {
		name string
		args []interface{}
		tail string
	}{
		{"Idx", []interface{}{int64(1), int64(99)}, f0182CountOneTail},
		{"Ren", []interface{}{int64(1), int64(99)}, f0182CountOneTail},
		// Crossed: parameter "count" seeds limit, parameter "x" seeds count.
		{"Crs", []interface{}{int64(99), int64(1)}, f0182CountOneTail},
		{"Dflt", []interface{}{int64(1), int64(99)}, f0182CountOneTail},
		// State order: slots[0], slots[1], count.
		{"Arr", []interface{}{int64(1), int64(99)}, "6a" + strings.Repeat("00", 16) + "0100000000000000"},
		// PubKey state is serialized raw; n = 0 follows it.
		{"Own", []interface{}{f0182KeyA, f0182KeyB}, "6a" + f0182KeyA + "0000000000000000"},
	}
	for _, tc := range cases {
		tc.tail += zeroOutpointHash // every one ends with the hidden field
		c := NewRunarContract(f0182Artifact(t, tc.name), tc.args)
		if ls := c.GetLockingScript(); !strings.HasSuffix(ls, tc.tail) {
			t.Errorf("%s: locking script tail ...%s, want suffix %s", tc.name, ls[max(0, len(ls)-len(tc.tail)):], tc.tail)
		}
	}
}

func f0182MustPanic(t *testing.T, want string, fn func()) {
	t.Helper()
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("expected panic containing %q, got none", want)
		}
		if msg, _ := r.(string); !strings.Contains(msg, want) {
			t.Fatalf("panic %v, want it to contain %q", r, want)
		}
	}()
	fn()
}

func TestF0182_RefusesUndeclaredArgument(t *testing.T) {
	args := []interface{}{int64(1), int64(99)}
	legacy := f0182Artifact(t, "Idx")
	legacy.StateFields[0].CtorParamIndex = nil
	f0182MustPanic(t, "state field 'count' of Idx has neither initialValue nor ctorParamIndex", func() {
		NewRunarContract(legacy, args)
	})

	for _, bad := range []int{-1, 2} {
		a := f0182Artifact(t, "Idx")
		v := bad
		a.StateFields[0].CtorParamIndex = &v
		f0182MustPanic(t, "not a constructor argument position", func() { NewRunarContract(a, args) })
	}

	both := f0182Artifact(t, "Idx")
	both.StateFields[0].InitialValue = float64(0)
	f0182MustPanic(t, "carries both initialValue and ctorParamIndex", func() { NewRunarContract(both, args) })

	arrBoth := f0182Artifact(t, "Arr")
	zero := 0
	arrBoth.StateFields[0].CtorParamIndex = &zero
	f0182MustPanic(t, "state field 'slots' of Arr carries both initialValue and ctorParamIndex", func() {
		NewRunarContract(arrBoth, args)
	})

	arr := f0182Artifact(t, "Arr")
	arr.StateFields[0].InitialValue = nil
	f0182MustPanic(t, "FixedArray state field 'slots' of Arr has no array initialValue", func() {
		NewRunarContract(arr, args)
	})

	// A non-integer ctorParamIndex cannot even be loaded.
	var hostile RunarArtifact
	if err := json.Unmarshal([]byte(`{"stateFields":[{"name":"count","type":"bigint","index":1,"ctorParamIndex":1.5}]}`), &hostile); err == nil {
		t.Fatalf("artifact with ctorParamIndex 1.5 loaded without error")
	}
}

func TestF0182_FromUtxoRestoresLegacyArtifact(t *testing.T) {
	deployed := NewRunarContract(f0182Artifact(t, "Idx"), []interface{}{int64(1), int64(99)}).GetLockingScript()
	legacy := f0182Artifact(t, "Idx")
	legacy.StateFields[0].CtorParamIndex = nil
	c, err := FromUtxo(legacy, UTXO{Txid: strings.Repeat("00", 32), OutputIndex: 0, Satoshis: 1000, Script: deployed})
	if err != nil {
		t.Fatalf("FromUtxo: %v", err)
	}
	if got := anfToBigInt(c.state["count"]).Int64(); got != 1 {
		t.Fatalf("restored count = %d, want 1", got)
	}
}

// The fund consequence, executed: with the owner key in the owner slot, the
// owner's signature spends and the backup key's is rejected by MockProvider's
// go-sdk interpreter.
func TestF0182_OwnerSpendsBackupRejected(t *testing.T) {
	ownerSigner, err := NewLocalSigner("0000000000000000000000000000000000000000000000000000000000000003")
	if err != nil {
		t.Fatal(err)
	}
	backupSigner, err := NewLocalSigner("0000000000000000000000000000000000000000000000000000000000000004")
	if err != nil {
		t.Fatal(err)
	}
	ownerPub, _ := ownerSigner.GetPublicKey()
	backupPub, _ := backupSigner.GetPublicKey()

	run := func(spender *LocalSigner) error {
		provider := NewMockProvider("testnet")
		for i, s := range []*LocalSigner{ownerSigner, backupSigner} {
			addr, _ := s.GetAddress()
			provider.AddUtxo(addr, UTXO{
				Txid:        strings.Repeat(string("ab"[i]), 64),
				OutputIndex: 0,
				Satoshis:    500000,
				Script:      BuildP2PKHScript(addr),
			})
		}
		c := NewRunarContract(f0182Artifact(t, "Own"), []interface{}{ownerPub, backupPub})
		if got := c.state["owner"]; got != ownerPub {
			t.Fatalf("seeded owner = %v, want the owner key %s", got, ownerPub)
		}
		if _, _, err := c.Deploy(provider, ownerSigner, DeployOptions{Satoshis: 1000}); err != nil {
			t.Fatalf("deploy: %v", err)
		}
		_, _, err := c.Call("take", []interface{}{nil}, provider, spender, nil)
		return err
	}

	if err := run(ownerSigner); err != nil {
		t.Fatalf("owner-signed take REJECTED: %v", err)
	}
	if err := run(backupSigner); err == nil {
		t.Fatalf("backup-signed take ACCEPTED: the backup key controls the UTXO")
	} else if !strings.Contains(err.Error(), "OP_CHECKSIGVERIFY") {
		t.Fatalf("backup-signed take failed for an unexpected reason: %v", err)
	}
}

// A FixedArray property can only be deploy-time (no initializer) in a
// hand-built IR: every source frontend refuses a FixedArray constructor
// parameter. Its expanded leaves are ONE grouped abi.constructor.params entry,
// so a later field's ctorParamIndex must count them once. Counting the leaves
// would point `count` at argument 2 (`limit`) instead of argument 1.
func TestF0182_CtorParamIndexCountsDeployTimeFixedArrayOnce(t *testing.T) {
	src := `import { StatefulSmartContract, assert, FixedArray } from 'runar-lang';
export class ArrRo extends StatefulSmartContract {
  readonly slots: FixedArray<bigint, 2> = [3n, 4n];
  count: bigint;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + this.slots[0] + this.slots[1]; assert(this.count <= this.limit); }
}`
	path := t.TempDir() + "/ArrRo.runar.ts"
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	program, err := gocompiler.CompileSourceToIR(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := range program.Properties {
		if strings.HasPrefix(program.Properties[i].Name, "slots__") {
			program.Properties[i].InitialValue = nil
		}
	}
	art, err := gocompiler.CompileFromProgram(program)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range art.ABI.Constructor.Params {
		names = append(names, p.Name)
	}
	if strings.Join(names, ",") != "slots,count,limit" {
		t.Fatalf("ctor params %v, want [slots count limit]", names)
	}
	if len(art.StateFields) != 2 || art.StateFields[0].CtorParamIndex == nil || *art.StateFields[0].CtorParamIndex != 1 {
		t.Fatalf("count ctorParamIndex = %v, want 1 (the grouped `count` param)", art.StateFields[0].CtorParamIndex)
	}
}
