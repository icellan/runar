package runar

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// FinalizeCallWithLateArgs on a STATEFUL call. Finalize assembles the stateful
// unlocking script on its own path (stateful prefix, OP_PUSH_TX preimage,
// method selector), so the late value has to reach that path too. MockProvider
// executes every known input with the go-sdk interpreter, so "rejected" and
// "accepted" below are the script's verdict. Mirrors the TS describe block
// "finalizeCall late arguments on a stateful call".

const lateStateSrc = `import { StatefulSmartContract, assert, checkSig, sha256 } from 'runar-lang';
import type { ByteString, PubKey, Sig, Sha256 } from 'runar-lang';

class LateState extends StatefulSmartContract {
  readonly commit: Sha256;
  readonly owner: PubKey;
  count: bigint;
  constructor(commit: Sha256, owner: PubKey, count: bigint) {
    super(commit, owner, count);
    this.commit = commit;
    this.owner = owner;
    this.count = count;
  }
  public bump(data: ByteString, sig: Sig): void {
    assert(sha256(data) == this.commit);
    assert(checkSig(sig, this.owner));
    this.count = this.count + 1n;
  }
}`

const lateStateKey = "0000000000000000000000000000000000000000000000000000000000000007"

func lateStateArtifact(t *testing.T) *RunarArtifact {
	t.Helper()
	tmp := t.TempDir() + "/LateState.runar.ts"
	if err := os.WriteFile(tmp, []byte(lateStateSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("go", "run", "../../compilers/go", "--source", tmp).Output()
	if err != nil {
		t.Fatalf("compile LateState: %v", err)
	}
	var art RunarArtifact
	if err := json.Unmarshal(out, &art); err != nil {
		t.Fatalf("unmarshal artifact: %v", err)
	}
	return &art
}

// lateStateSetup deploys LateState(count 0), prepares bump with a zero
// placeholder for data, and signs input 0 by ECDSA-signing PreparedCall.Sighash
// (hash256 of the ALL|FORKID preimage over the OP_CODESEPARATOR-trimmed
// subscript) — the documented external-signer path.
func lateStateSetup(t *testing.T, art *RunarArtifact) wpwLateSetup {
	t.Helper()
	signer, err := NewLocalSigner(lateStateKey)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := signer.GetAddress()
	pub, _ := signer.GetPublicKey()
	provider := NewMockProvider("testnet")
	provider.AddUtxo(addr, UTXO{Txid: strings.Repeat("33", 32), OutputIndex: 0, Satoshis: 500_000, Script: BuildP2PKHScript(addr)})
	contract := NewRunarContract(art, []interface{}{wpwSha256Hex(wpwLateData), pub, int64(0)})
	contract.Connect(provider, signer)
	if _, _, err := contract.Deploy(provider, signer, DeployOptions{Satoshis: 10_000}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	prepared, err := contract.PrepareCall("bump", []interface{}{wpwLatePlaceholder, nil}, nil, nil, nil)
	if err != nil {
		t.Fatalf("PrepareCall: %v", err)
	}
	if len(prepared.SigIndices) != 1 || prepared.SigIndices[0] != 1 {
		t.Fatalf("SigIndices = %v, want [1]", prepared.SigIndices)
	}
	digest, err := hex.DecodeString(prepared.Sighash)
	if err != nil || len(digest) != 32 {
		t.Fatalf("PreparedCall.Sighash %q is not a 32-byte digest", prepared.Sighash)
	}
	priv, err := ec.PrivateKeyFromHex(lateStateKey)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := priv.Sign(digest)
	if err != nil {
		t.Fatal(err)
	}
	sigHex := hex.EncodeToString(append(sig.Serialize(), 0x41)) // ALL|FORKID
	return wpwLateSetup{contract, prepared, sigHex, provider}
}

func lateStateCount(t *testing.T, c *RunarContract) int64 {
	t.Helper()
	switch v := c.GetState()["count"].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	default:
		if b, ok := v.(interface{ Int64() int64 }); ok {
			return b.Int64()
		}
		t.Fatalf("state count has unexpected type %T (%v)", v, v)
		return 0
	}
}

func TestFinalizeCallLateArgs_Stateful(t *testing.T) {
	art := lateStateArtifact(t)

	t.Run("without the late value the placeholder is broadcast and the script rejects it", func(t *testing.T) {
		s := lateStateSetup(t, art)
		_, _, err := s.contract.FinalizeCall(s.prepared, map[int]string{1: s.sig}, nil)
		if err == nil {
			t.Fatal("the zero placeholder was accepted on the stateful path")
		}
		if !strings.Contains(err.Error(), "script REJECTED") {
			t.Fatalf("want a script-execution rejection, got %v", err)
		}
		if got := lateStateCount(t, s.contract); got != 0 {
			t.Fatalf("count after a rejected finalize = %d, want 0", got)
		}
	})

	t.Run("the late value reaches the stateful unlocking script: accepted, and the state advances", func(t *testing.T) {
		s := lateStateSetup(t, art)
		txid, tx, err := s.contract.FinalizeCallWithLateArgs(s.prepared, map[int]string{1: s.sig}, map[int]string{0: wpwLateData}, nil)
		if err != nil {
			t.Fatalf("FinalizeCallWithLateArgs: %v", err)
		}
		if len(txid) != 64 || !strings.Contains(tx.Raw, wpwLateData) {
			t.Fatalf("late value not in the broadcast tx (txid %q)", txid)
		}
		if n := s.provider.LastValidatedInputCount(); n != s.provider.LastBroadcastInputCount() || n == 0 {
			t.Fatalf("not every input executed: %d of %d", n, s.provider.LastBroadcastInputCount())
		}
		if got := lateStateCount(t, s.contract); got != 1 {
			t.Fatalf("count after the accepted call = %d, want 1", got)
		}
	})

	t.Run("still refuses a length change on the stateful path", func(t *testing.T) {
		s := lateStateSetup(t, art)
		before := s.provider.LastBroadcastInputCount()
		_, _, err := s.contract.FinalizeCallWithLateArgs(s.prepared, map[int]string{1: s.sig}, map[int]string{0: wpwLateData + "ab"}, nil)
		if err == nil || !strings.Contains(err.Error(), "same byte length") {
			t.Fatalf("want a same-byte-length refusal, got %v", err)
		}
		if s.provider.LastBroadcastInputCount() != before {
			t.Fatal("a refused late argument still reached Broadcast")
		}
		if got := lateStateCount(t, s.contract); got != 0 {
			t.Fatalf("count after a refused finalize = %d, want 0", got)
		}
	})
}
