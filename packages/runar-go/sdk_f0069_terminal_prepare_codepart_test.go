package runar

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	sdkscript "github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

// F-0069 (CL-BUG-290): prepareCallTerminal built the stateful terminal unlock
// with buildStatefulPrefix("", false), so PreparedCall.TxHex for a terminal
// method that reads variable-length state (ABI usesCodePart=true, issue #100)
// carried no _codePart push. FinalizeCall rebuilds input 0 with
// prepared.methodUsesCodePart, so the broadcast tx was correct, but the tx
// handed to external signers / callers via PreparedCall.TxHex was a different,
// non-spendable tx. The TS reference passes methodUsesCodePart on the same
// path (packages/runar-sdk/src/contract.ts, terminal buildUnlock).
//
// What this proves: for a real compiled stateful contract whose terminal
// method has usesCodePart=true, PreparedCall.TxHex (a) begins input 0 with
// the PUSHDATA2 codePart push, (b) validates input 0 against the live
// contract locking script on the real go-sdk script interpreter, and (c) is
// byte-identical to the tx FinalizeCall broadcasts (the method takes no Sig,
// so there is nothing for FinalizeCall to splice).
//
// What it does not prove: Sig-carrying terminal methods (their prepared tx
// holds 72-byte placeholders by design), the stateless OP_PUSH_TX terminal
// path, or the Rust/Python/Java terminal prepare paths (follow-ups).
func TestF0069_PrepareCallTerminal_StatefulVarLenIncludesCodePart(t *testing.T) {
	src := `import { StatefulSmartContract, assert, substr } from 'runar-lang';
import type { ByteString } from 'runar-lang';
class StateRead extends StatefulSmartContract {
  s: ByteString;
  constructor(s: ByteString) { super(s); this.s = s; }
  public update(ns: ByteString): void { this.s = ns; }
  public termCheck(expected: ByteString): void { assert(substr(this.s, 8n, 20n) === expected); }
}`
	tmp := t.TempDir() + "/StateRead.runar.ts"
	if err := os.WriteFile(tmp, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("go", "run", "../../compilers/go", "--source", tmp).Output()
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	var art RunarArtifact
	if err := json.Unmarshal(out, &art); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	m := (&RunarContract{Artifact: &art}).findMethod("termCheck")
	if m == nil || m.UsesCodePart == nil || !*m.UsesCodePart || m.IsTerminal == nil || !*m.IsTerminal {
		t.Fatalf("precondition: termCheck must be terminal with usesCodePart=true; got %+v", m)
	}

	signer, _ := NewLocalSigner("0000000000000000000000000000000000000000000000000000000000000003")
	addr, _ := signer.GetAddress()
	provider := NewMockProvider("testnet")
	provider.AddUtxo(addr, UTXO{Txid: strings.Repeat("aa", 32), OutputIndex: 0, Satoshis: 500000, Script: BuildP2PKHScript(addr)})

	init := strings.Repeat("00", 8) + strings.Repeat("cc", 20)
	live := strings.Repeat("11", 8) + strings.Repeat("dd", 20)
	c := NewRunarContract(&art, []interface{}{init})
	if _, _, err := c.Deploy(provider, signer, DeployOptions{}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if _, _, err := c.Call("update", []interface{}{live}, provider, signer, nil); err != nil {
		t.Fatalf("update: %v", err)
	}
	cu := c.GetCurrentUtxo()
	if cu == nil {
		t.Fatal("no current utxo after update")
	}
	contractOut := cu.Script
	contractSats := cu.Satoshis

	opts := &CallOptions{TerminalOutputs: []TerminalOutput{{ScriptHex: BuildP2PKHScript(addr), Satoshis: contractSats}}}
	prepared, err := c.PrepareCall("termCheck", []interface{}{strings.Repeat("dd", 20)}, provider, signer, opts)
	if err != nil {
		t.Fatalf("PrepareCall termCheck: %v", err)
	}

	ptx, err := transaction.NewTransactionFromHex(prepared.TxHex)
	if err != nil {
		t.Fatalf("parse prepared tx: %v", err)
	}
	unlock := strings.ToLower(ptx.Inputs[0].UnlockingScript.String())
	if !strings.HasPrefix(unlock, "4d") {
		t.Errorf("PreparedCall.TxHex input 0 unlock does not begin with the PUSHDATA2 codePart push; got prefix %.6s", unlock)
	}

	lockLS, err := sdkscript.NewFromHex(contractOut)
	if err != nil {
		t.Fatalf("parse contract locking script: %v", err)
	}
	execErr := interpreter.NewEngine().Execute(
		interpreter.WithTx(ptx, 0, &transaction.TransactionOutput{Satoshis: uint64(contractSats), LockingScript: lockLS}),
		interpreter.WithAfterGenesis(),
		interpreter.WithAfterChronicle(),
		interpreter.WithForkID(),
	)
	if execErr != nil {
		t.Errorf("PreparedCall.TxHex input 0 REJECTED by the go-sdk script interpreter: %v", execErr)
	}

	if _, _, err := c.FinalizeCall(prepared, map[int]string{}, provider); err != nil {
		t.Fatalf("FinalizeCall: %v", err)
	}
	txs := provider.GetBroadcastedTxs()
	if got := txs[len(txs)-1]; got != prepared.TxHex {
		t.Errorf("broadcast tx differs from PreparedCall.TxHex:\nprepared:  %.120s...\nbroadcast: %.120s...", prepared.TxHex, got)
	}
}
