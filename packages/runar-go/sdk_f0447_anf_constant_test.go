package runar

import (
	"fmt"
	"strings"
	"testing"
)

// F-0447: the Go compiler writes a readonly constant into the ANF as a bare
// JSON number. The interpreter must read it exactly, or the continuation is
// computed from a rounded value (or refused). Each row deploys and spends on
// the validating MockProvider, which runs the compiled script.
func TestF0447_DeployAndCallWithLargeReadonlyConstant(t *testing.T) {
	for _, c := range []struct{ k, expr, want string }{
		{"1152921504606846976", "this.k", "0000000000000010"},   // 2^60
		{"9007199254740993", "this.k", "0100000000002000"},      // 2^53+1
		{"9007199254740993", "this.k + 1n", "0200000000002000"}, // 2^53+1, then +1
	} {
		c := c
		t.Run(c.k+" "+c.expr, func(t *testing.T) {
			art := d12Compile(t, "K", fmt.Sprintf(`import { StatefulSmartContract } from 'runar-lang';
class K extends StatefulSmartContract {
  readonly k: bigint = %sn;
  a: bigint = 1n;
  constructor() { super(); }
  public spend() { this.a = %s; }
}`, c.k, c.expr))
			provider := NewMockProvider("testnet")
			signer, err := NewLocalSigner(strings.Repeat("11", 32))
			if err != nil {
				t.Fatal(err)
			}
			addr, _ := signer.GetAddress()
			provider.AddUtxo(addr, UTXO{Txid: strings.Repeat("aa", 32), OutputIndex: 0, Satoshis: 5_000_000, Script: BuildP2PKHScript(addr)})
			contract := NewRunarContract(art, nil)
			if _, _, err := contract.Deploy(provider, signer, DeployOptions{Satoshis: 50_000}); err != nil {
				t.Fatalf("deploy: %v", err)
			}
			if _, _, err := contract.Call("spend", nil, provider, signer, nil); err != nil {
				t.Fatalf("spend: %v", err)
			}
			want := "6a" + c.want + contract.GetState()["_spentOutpointHash"].(string)
			if script := contract.GetCurrentUtxo().Script; !strings.HasSuffix(script, want) {
				t.Fatalf("continuation script ends %s, want %s", script[len(script)-len(want):], want)
			}
		})
	}
}
