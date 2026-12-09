package runar

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// The Go port of the SDK's WOTS+ hybrid wallet helper
// (packages/runar-sdk/src/wots-plus-wallet.ts), graded against:
//   - the cross-SDK fixture conformance/sdk-wots-plus-wallet/fixture.json,
//     which every SDK must reproduce byte for byte;
//   - the RFC 8391 reference implementation's xmss-leaf-7 vector;
//   - spends through MockProvider, which executes every known input with the
//     go-sdk script interpreter, so "accepted" means the compiled
//     verifyWOTSPlus script ran and returned true.

type wpwFixtureCase struct {
	Name  string `json:"name"`
	Input struct {
		SkSeed          string `json:"skSeed"`
		PubSeed         string `json:"pubSeed"`
		Index           uint32 `json:"index"`
		Layer           uint32 `json:"layer"`
		Tree            string `json:"tree"`
		EcdsaPubKeyHash string `json:"ecdsaPubKeyHash"`
		EcdsaSig        string `json:"ecdsaSig"`
		EcdsaPubKey     string `json:"ecdsaPubKey"`
	} `json:"input"`
	Expected struct {
		OtsAddress          string `json:"otsAddress"`
		LtreeAddress        string `json:"ltreeAddress"`
		PublicKey           string `json:"publicKey"`
		PublicKeyHash       string `json:"publicKeyHash"`
		LockingScriptSha256 string `json:"lockingScriptSha256"`
		Digest              string `json:"digest"`
		WotsSig             string `json:"wotsSig"`
		UnlockingScript     string `json:"unlockingScript"`
	} `json:"expected"`
}

func wpwSha256Hex(hexStr string) string {
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		panic(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func TestWotsPlusWallet_CrossSDKFixture(t *testing.T) {
	raw, err := os.ReadFile("../../conformance/sdk-wots-plus-wallet/fixture.json")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var fx struct {
		Cases []wpwFixtureCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	if len(fx.Cases) != 4 {
		t.Fatalf("expected 4 fixture cases, got %d", len(fx.Cases))
	}
	for _, tc := range fx.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			in, want := tc.Input, tc.Expected
			tree, err := strconv.ParseUint(in.Tree, 10, 64)
			if err != nil {
				t.Fatalf("tree: %v", err)
			}
			key, err := NewWotsPlusWalletKey(WotsPlusWalletKeyParams{
				SkSeed: in.SkSeed, PubSeed: in.PubSeed, Index: in.Index, Layer: in.Layer, Tree: tree,
			})
			if err != nil {
				t.Fatalf("NewWotsPlusWalletKey: %v", err)
			}
			eq := func(what, got, exp string) {
				t.Helper()
				if got != exp {
					t.Errorf("%s mismatch:\n got  %s\n want %s", what, got, exp)
				}
			}
			eq("otsAddress", key.OtsAddress, want.OtsAddress)
			eq("ltreeAddress", key.LtreeAddress, want.LtreeAddress)
			eq("publicKey", key.PublicKey, want.PublicKey)
			eq("publicKeyHash", key.PublicKeyHash, want.PublicKeyHash)

			contract, err := NewWotsPlusWalletContract(in.EcdsaPubKeyHash, key)
			if err != nil {
				t.Fatalf("NewWotsPlusWalletContract: %v", err)
			}
			eq("lockingScriptSha256", wpwSha256Hex(contract.GetLockingScript()), want.LockingScriptSha256)

			eq("digest", wpwSha256Hex(in.EcdsaSig), want.Digest)
			wotsSig, err := key.Sign(want.Digest)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			eq("wotsSig", wotsSig, want.WotsSig)

			unlock := contract.BuildUnlockingScript("spend", []interface{}{wotsSig, key.PublicKey, in.EcdsaSig, in.EcdsaPubKey})
			eq("unlockingScript", unlock, want.UnlockingScript)
		})
	}
}

func TestWotsPlusWallet_ReferenceXmssLeaf7(t *testing.T) {
	raw, err := os.ReadFile("../../tests/vectors/wots-rfc8391/xmss-reference-vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vs []struct {
		Name, SkSeed, PubSeed, OtsAddr, LtreeAddr, Leaf string
	}
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	for _, v := range vs {
		if !strings.HasPrefix(v.Name, "xmss-leaf-7") {
			continue
		}
		key, err := NewWotsPlusWalletKey(WotsPlusWalletKeyParams{SkSeed: v.SkSeed, PubSeed: v.PubSeed, Index: 7})
		if err != nil {
			t.Fatal(err)
		}
		want := v.PubSeed + v.OtsAddr[:40] + v.LtreeAddr[:40] + v.Leaf
		if key.PublicKey != want {
			t.Fatalf("publicKey mismatch:\n got  %s\n want %s", key.PublicKey, want)
		}
		if key.PublicKeyHash != wpwSha256Hex(want) {
			t.Fatalf("publicKeyHash is not sha256(publicKey)")
		}
		return
	}
	t.Fatal("xmss-leaf-7 vector not found")
}

func TestWotsPlusWallet_RejectsInvalidParams(t *testing.T) {
	sk, ps := strings.Repeat("42", 32), strings.Repeat("13", 32)
	if _, err := NewWotsPlusWalletKey(WotsPlusWalletKeyParams{SkSeed: sk[2:], PubSeed: ps}); err == nil ||
		!strings.Contains(err.Error(), "32 bytes") {
		t.Fatalf("short skSeed: want a 32-bytes error, got %v", err)
	}
	if _, err := NewWotsPlusWalletKey(WotsPlusWalletKeyParams{SkSeed: sk, PubSeed: "zz" + ps[2:]}); err == nil ||
		!strings.Contains(err.Error(), "32 bytes") {
		t.Fatalf("non-hex pubSeed: want a 32-bytes error, got %v", err)
	}
	key, err := NewWotsPlusWalletKey(WotsPlusWalletKeyParams{SkSeed: sk, PubSeed: ps})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewWotsPlusWalletContract(strings.Repeat("00", 19), key); err == nil ||
		!strings.Contains(err.Error(), "20 bytes") {
		t.Fatalf("19-byte ecdsaPubKeyHash: want a 20-bytes error, got %v", err)
	}
}

// --- spends through the validating MockProvider -----------------------------

const wpwSignerKey = "0000000000000000000000000000000000000000000000000000000000000009"

func wpwDeployed(t *testing.T, index uint32, signer Signer) (*RunarContract, *WotsPlusWalletKey, *MockProvider) {
	t.Helper()
	provider := NewMockProvider("testnet")
	addr, _ := signer.GetAddress()
	pub, _ := signer.GetPublicKey()
	provider.AddUtxo(addr, UTXO{
		Txid: strings.Repeat("22", 32), OutputIndex: 0, Satoshis: 1_000_000, Script: BuildP2PKHScript(addr),
	})
	key, err := NewWotsPlusWalletKey(WotsPlusWalletKeyParams{
		SkSeed: strings.Repeat("42", 32), PubSeed: strings.Repeat("13", 32), Index: index,
	})
	if err != nil {
		t.Fatal(err)
	}
	pubBytes, _ := hex.DecodeString(pub)
	contract, err := NewWotsPlusWalletContract(hex.EncodeToString([]byte(Hash160(PubKey(pubBytes)))), key)
	if err != nil {
		t.Fatal(err)
	}
	contract.Connect(provider, signer)
	if _, _, err := contract.Deploy(provider, signer, DeployOptions{Satoshis: 50_000}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	return contract, key, provider
}

func wpwLocalSigner(t *testing.T) *LocalSigner {
	t.Helper()
	s, err := NewLocalSigner(wpwSignerKey)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestWotsPlusWallet_SpendAcceptedByScript(t *testing.T) {
	signer := wpwLocalSigner(t)
	contract, key, provider := wpwDeployed(t, 3, signer)
	txid, _, err := SpendWotsPlusWallet(contract, key, signer, nil)
	if err != nil {
		t.Fatalf("SpendWotsPlusWallet: %v", err)
	}
	if len(txid) != 64 {
		t.Fatalf("bad txid %q", txid)
	}
	if n, total := provider.LastValidatedInputCount(), provider.LastBroadcastInputCount(); n == 0 || n != total {
		t.Fatalf("spend accepted without executing every input: validated %d of %d", n, total)
	}
}

func TestWotsPlusWallet_UncommittedKeyRejectedByScript(t *testing.T) {
	signer := wpwLocalSigner(t)
	contract, _, _ := wpwDeployed(t, 3, signer)
	other, err := NewWotsPlusWalletKey(WotsPlusWalletKeyParams{
		SkSeed: strings.Repeat("42", 32), PubSeed: strings.Repeat("13", 32), Index: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = SpendWotsPlusWallet(contract, other, signer, nil)
	if err == nil {
		t.Fatal("a WOTS+ key the output does not commit to was accepted")
	}
	if !strings.Contains(err.Error(), "broadcasting") || !strings.Contains(err.Error(), "input 0") {
		t.Fatalf("want a broadcast-validation rejection of input 0, got: %v", err)
	}
}

// wpwScopedSigner signs with a fixed sighash type whatever it is asked for.
type wpwScopedSigner struct {
	*LocalSigner
	scope int
}

func (s wpwScopedSigner) Sign(txHex string, inputIndex int, subscript string, satoshis int64, _ *int) (string, error) {
	scope := s.scope
	return s.LocalSigner.Sign(txHex, inputIndex, subscript, satoshis, &scope)
}

func TestWotsPlusWallet_RefusesNonAllForkidSighash(t *testing.T) {
	wrong := wpwScopedSigner{LocalSigner: wpwLocalSigner(t), scope: 0xc3}
	contract, key, _ := wpwDeployed(t, 5, wrong)
	_, _, err := SpendWotsPlusWallet(contract, key, wrong, nil)
	if err == nil || !strings.Contains(err.Error(), "SIGHASH_ALL|FORKID") {
		t.Fatalf("want a SIGHASH_ALL|FORKID refusal, got %v", err)
	}
}

// --- FinalizeCallWithLateArgs -------------------------------------------------

const wpwLateArgSrc = `import { SmartContract, assert, checkSig, sha256 } from 'runar-lang';
import type { ByteString, PubKey, Sig, Sha256 } from 'runar-lang';

class LateArg extends SmartContract {
  readonly commit: Sha256;
  constructor(commit: Sha256) {
    super(commit);
    this.commit = commit;
  }
  public spend(data: ByteString, sig: Sig, pubKey: PubKey, n: bigint): void {
    assert(sha256(data) == this.commit);
    assert(checkSig(sig, pubKey));
    assert(n == 5n);
  }
}`

var (
	wpwLateData        = strings.Repeat("ab", 40)
	wpwLatePlaceholder = strings.Repeat("00", 40)
)

func wpwLateArgArtifact(t *testing.T) *RunarArtifact {
	t.Helper()
	tmp := t.TempDir() + "/LateArg.runar.ts"
	if err := os.WriteFile(tmp, []byte(wpwLateArgSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("go", "run", "../../compilers/go", "--source", tmp).Output()
	if err != nil {
		t.Fatalf("compile LateArg: %v", err)
	}
	var art RunarArtifact
	if err := json.Unmarshal(out, &art); err != nil {
		t.Fatalf("unmarshal artifact: %v", err)
	}
	return &art
}

type wpwLateSetup struct {
	contract *RunarContract
	prepared *PreparedCall
	sig      string
	provider *MockProvider
}

func wpwLateArgSetup(t *testing.T, art *RunarArtifact) wpwLateSetup {
	t.Helper()
	signer, err := NewLocalSigner("0000000000000000000000000000000000000000000000000000000000000007")
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := signer.GetAddress()
	pub, _ := signer.GetPublicKey()
	provider := NewMockProvider("testnet")
	provider.AddUtxo(addr, UTXO{Txid: strings.Repeat("11", 32), OutputIndex: 0, Satoshis: 500_000, Script: BuildP2PKHScript(addr)})
	contract := NewRunarContract(art, []interface{}{wpwSha256Hex(wpwLateData)})
	contract.Connect(provider, signer)
	if _, _, err := contract.Deploy(provider, signer, DeployOptions{Satoshis: 10_000}); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	prepared, err := contract.PrepareCall("spend", []interface{}{wpwLatePlaceholder, nil, pub, int64(5)}, nil, nil, nil)
	if err != nil {
		t.Fatalf("PrepareCall: %v", err)
	}
	utxo := contract.GetCurrentUtxo()
	sig, err := signer.Sign(prepared.TxHex, 0, utxo.Script, utxo.Satoshis, nil)
	if err != nil {
		t.Fatal(err)
	}
	return wpwLateSetup{contract, prepared, sig, provider}
}

func TestFinalizeCallLateArgs(t *testing.T) {
	art := wpwLateArgArtifact(t)

	t.Run("without the late value the placeholder is broadcast and the script rejects it", func(t *testing.T) {
		s := wpwLateArgSetup(t, art)
		if _, _, err := s.contract.FinalizeCall(s.prepared, map[int]string{1: s.sig}, nil); err == nil {
			t.Fatal("the zero placeholder was accepted")
		}
	})

	t.Run("a same-length late value replaces the placeholder and the spend is accepted", func(t *testing.T) {
		s := wpwLateArgSetup(t, art)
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
	})

	refusals := []struct {
		name string
		late map[int]string
		want string
	}{
		{"different length", map[int]string{0: wpwLateData + "ab"}, "same byte length"},
		{"Sig slot", map[int]string{1: strings.Repeat("00", 72)}, "Sig"},
		{"non-byte-string param", map[int]string{3: "05"}, "bigint"},
		{"index out of range", map[int]string{9: wpwLateData}, "no argument"},
		{"negative index", map[int]string{-1: wpwLateData}, "no argument"},
		{"not hex", map[int]string{0: strings.Repeat("zz", 40)}, "hex"},
	}
	for _, r := range refusals {
		t.Run("refuses "+r.name+" before anything is consumed", func(t *testing.T) {
			s := wpwLateArgSetup(t, art)
			before := s.provider.LastBroadcastInputCount()
			_, _, err := s.contract.FinalizeCallWithLateArgs(s.prepared, map[int]string{1: s.sig}, r.late, nil)
			if err == nil || !strings.Contains(err.Error(), r.want) {
				t.Fatalf("want a refusal mentioning %q, got %v", r.want, err)
			}
			if s.provider.LastBroadcastInputCount() != before {
				t.Fatal("a refused late argument still reached Broadcast")
			}
			// Nothing was consumed: the same PreparedCall finalizes correctly.
			if _, _, err := s.contract.FinalizeCallWithLateArgs(s.prepared, map[int]string{1: s.sig}, map[int]string{0: wpwLateData}, nil); err != nil {
				t.Fatalf("retry after refusal failed: %v", err)
			}
		})
	}
}
