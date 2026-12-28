package helpers

import (
	"strings"
	"testing"

	"github.com/icellan/runar/compilers/go/compiler"
	runar "github.com/icellan/runar/packages/runar-go"
)

// F-0182: the integration suite assembles its SDK artifacts by hand (both
// CompileToSDKArtifact paths), not through the compiler's assembler. After the
// SDKs started refusing a constructor-seeded state field without
// ctorParamIndex, every stateful contract built here was refused at
// construction, so no stateful regtest test could deploy. The helper now takes
// ctorParamIndex from the compiler's own rule (compiler.CtorParamIndexFor).
//
// What this proves, without a node: for the initializer-before-field shape the
// hand-assembled artifact carries the same stateFields (name, index,
// ctorParamIndex) as the compiler's assembler, the SDK seeds count = 1 from
// args (1, 99), and a deploy plus two calls replay through MockProvider's
// go-sdk interpreter. What it does not prove: the regtest suite itself.

const f0182HelperSrc = `import { StatefulSmartContract, assert } from 'runar-lang';
class Idx extends StatefulSmartContract {
  readonly fee: bigint = 10n;
  count: bigint;
  readonly limit: bigint;
  constructor(count: bigint, limit: bigint) { super(count, limit); this.count = count; this.limit = limit; }
  public inc() { this.count = this.count + 1n; assert(this.count <= this.limit); }
}`

func TestF0182Helper_StateFieldsMatchCompilerAndDeploy(t *testing.T) {
	art, err := CompileSourceStringToSDKArtifact(f0182HelperSrc, "Idx.runar.ts", nil)
	if err != nil {
		t.Fatal(err)
	}
	res := compiler.CompileFromSourceStrWithResult(f0182HelperSrc, "Idx.runar.ts")
	if res.Artifact == nil {
		t.Fatalf("compiler: %v", res.Diagnostics)
	}
	if len(art.StateFields) != len(res.Artifact.StateFields) {
		t.Fatalf("helper has %d state fields, compiler %d", len(art.StateFields), len(res.Artifact.StateFields))
	}
	for i, got := range art.StateFields {
		want := res.Artifact.StateFields[i]
		if got.Name != want.Name || got.Index != want.Index || (got.CtorParamIndex == nil) != (want.CtorParamIndex == nil) ||
			(got.CtorParamIndex != nil && *got.CtorParamIndex != *want.CtorParamIndex) {
			t.Fatalf("state field %d: helper %+v, compiler %+v", i, got, want)
		}
	}
	if cpi := art.StateFields[0].CtorParamIndex; cpi == nil || *cpi != 0 {
		t.Fatalf("count ctorParamIndex = %v, want 0", cpi)
	}

	provider := runar.NewMockProvider("testnet")
	w := NewWallet()
	signer, err := SDKSignerFromWallet(w)
	if err != nil {
		t.Fatal(err)
	}
	provider.AddUtxo(w.Address, runar.UTXO{Txid: strings.Repeat("aa", 32), OutputIndex: 0, Satoshis: 1_000_000, Script: w.P2PKHScript()})
	c := runar.NewRunarContract(art, []interface{}{int64(1), int64(99)})
	// count = 1, then the hidden `_spentOutpointHash`, zero at deploy.
	if ls := c.GetLockingScript(); !strings.HasSuffix(ls, "6a0100000000000000"+strings.Repeat("00", 32)) {
		t.Fatalf("deployed state tail ...%s, want count = 1", ls[len(ls)-82:])
	}
	if _, _, err := c.Deploy(provider, signer, runar.DeployOptions{Satoshis: 10_000}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	for i := 0; i < 2; i++ {
		if _, _, err := c.Call("inc", nil, provider, signer, nil); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
}

// The file-based path (CompileToSDKArtifact) builds its state fields at a
// second hand-assembly site; it must carry ctorParamIndex too, or every
// stateful regtest contract is refused at construction (review F-1).
func TestF0182Helper_FilePathCarriesCtorParamIndex(t *testing.T) {
	art, err := CompileToSDKArtifact("examples/ts/stateful-counter/Counter.runar.ts", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(art.StateFields) == 0 || art.StateFields[0].CtorParamIndex == nil || *art.StateFields[0].CtorParamIndex != 0 {
		t.Fatalf("Counter count ctorParamIndex = %+v, want 0", art.StateFields)
	}
	c := runar.NewRunarContract(art, []interface{}{int64(7)})
	if got := c.GetState()["count"]; got != int64(7) {
		t.Fatalf("seeded count = %v, want 7", got)
	}
}
