//go:build integration

package integration

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"runar-integration/helpers"

	runar "github.com/icellan/runar/packages/runar-go"
)

// ---------------------------------------------------------------------------
// JSON vector types for Poseidon2 KoalaBear
// ---------------------------------------------------------------------------

type p2KBVectorFile struct {
	Vectors []p2KBVector `json:"vectors"`
}

type p2KBVector struct {
	Op       string  `json:"op"`
	Input    []int64 `json:"input,omitempty"`
	Left     []int64 `json:"left,omitempty"`
	Right    []int64 `json:"right,omitempty"`
	Expected []int64 `json:"expected"`
	Desc     string  `json:"description"`
}

func loadP2KBVectors(t *testing.T) p2KBVectorFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorsDir(), "poseidon2_koalabear.json"))
	if err != nil {
		t.Fatalf("load vectors: %v", err)
	}
	var vf p2KBVectorFile
	if err := json.Unmarshal(data, &vf); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	return vf
}

// ---------------------------------------------------------------------------
// Poseidon2 Merkle contract — depth-1 verification on-chain
// ---------------------------------------------------------------------------

// This contract verifies a depth-1 Poseidon2 Merkle proof. The constructor
// stores the expected root as ONE packed integer; the verify method takes 8
// leaf elements + 8 sibling elements + index, computes the Merkle root with
// merkleRootPoseidon2KB and asserts it equals that packed value.
//
// merkleRootPoseidon2KB returns the base-2^32 packing of all EIGHT KoalaBear
// root elements (root_7 most significant) — see codegen EmitPoseidon2RootPack.
// The packing is injective, so this single equality authenticates the whole
// root. Before CL-BUG-099 was fixed the builtin returned root[7] alone and
// this contract compared against a single ~31-bit field element.
const p2kbMerkleDepth1Source = `
import { SmartContract, assert, merkleRootPoseidon2KB } from 'runar-lang';

class P2KBMerkleD1 extends SmartContract {
  readonly packedRoot: bigint;
  constructor(packedRoot: bigint) {
    super(packedRoot);
    this.packedRoot = packedRoot;
  }
  public verify(l0: bigint, l1: bigint, l2: bigint, l3: bigint,
                l4: bigint, l5: bigint, l6: bigint, l7: bigint,
                s0: bigint, s1: bigint, s2: bigint, s3: bigint,
                s4: bigint, s5: bigint, s6: bigint, s7: bigint,
                idx: bigint) {
    const root = merkleRootPoseidon2KB(l0, l1, l2, l3, l4, l5, l6, l7,
                                        s0, s1, s2, s3, s4, s5, s6, s7,
                                        idx, 1n);
    assert(root === this.packedRoot);
  }
}
`

// packPoseidon2KBRoot mirrors codegen EmitPoseidon2RootPack: base-2^32
// positional packing of the 8 KoalaBear root elements, root[7] most
// significant. Every element is < p = 2^31-2^24+1 < 2^32, so the packing is
// injective — two roots pack equal iff all eight elements are equal.
func packPoseidon2KBRoot(root []int64) *big.Int {
	shift := new(big.Int).Lsh(big.NewInt(1), 32)
	acc := big.NewInt(0)
	for i := 7; i >= 0; i-- {
		acc.Mul(acc, shift)
		acc.Add(acc, big.NewInt(root[i]))
	}
	return acc
}

// koalaBearP is the KoalaBear prime, 2^31 - 2^24 + 1.
const koalaBearP = int64(2130706433)

// TestP2KB_MerkleDepth1_OnChain deploys a Poseidon2 Merkle verification contract
// on regtest and verifies compress vectors by running them as depth-1 Merkle proofs.
// This exercises the ACTUAL compiled Poseidon2 Bitcoin Script on a real node.
var p2kbArtifact *runar.RunarArtifact
var p2kbOnce sync.Once

func getP2KBArtifact(t *testing.T) *runar.RunarArtifact {
	p2kbOnce.Do(func() {
		var err error
		p2kbArtifact, err = helpers.CompileSourceStringToSDKArtifact(
			p2kbMerkleDepth1Source, "P2KBMerkleD1.runar.ts", map[string]interface{}{})
		if err != nil {
			t.Fatalf("compile P2KBMerkleD1: %v", err)
		}
	})
	return p2kbArtifact
}

func TestP2KB_MerkleDepth1_OnChain(t *testing.T) {
	vf := loadP2KBVectors(t)

	artifact := getP2KBArtifact(t)
	t.Logf("compiled P2KBMerkleD1: %d bytes script", len(artifact.Script)/2)

	wallet := helpers.NewWallet()
	helpers.RPCCall("importaddress", wallet.Address, "", false)
	utxos, err := helpers.SplitFund(wallet, 40, 500000)
	if err != nil {
		t.Fatalf("split fund: %v", err)
	}
	t.Logf("split-funded %d UTXOs", len(utxos))

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, errS := helpers.SDKSignerFromWallet(wallet)
	if errS != nil {
		t.Fatalf("signer: %v", errS)
	}

	tested := 0
	for _, v := range vf.Vectors {
		if v.Op != "compress" {
			continue
		}
		v := v
		t.Run(fmt.Sprintf("merkle_d1_%s", v.Desc), func(t *testing.T) {
			// For a depth-1 Merkle tree with index=0: root = compress(leaf=left, sibling=right)
			// The expected root is v.Expected (from the Plonky3 reference)
			contract := runar.NewRunarContract(artifact, []interface{}{
				packPoseidon2KBRoot(v.Expected),
			})

			_, _, err := contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 100000})
			if err != nil {
				t.Fatalf("deploy: %v", err)
			}

			// Call verify with leaf=left, sibling=right, index=0
			args := make([]interface{}, 17)
			for i := 0; i < 8; i++ {
				args[i] = big.NewInt(v.Left[i])
			}
			for i := 0; i < 8; i++ {
				args[8+i] = big.NewInt(v.Right[i])
			}
			args[16] = big.NewInt(0) // index=0

			txid, _, err := contract.Call("verify", args, provider, signer, nil)
			if err != nil {
				t.Fatalf("FAIL: %s — %v", v.Desc, err)
			}
			t.Logf("PASS: %s → tx %s", v.Desc, txid)
		})
		tested++
	}

	if err := provider.MineAll(); err != nil {
		t.Fatalf("mine: %v", err)
	}
	t.Logf("tested %d Poseidon2 compress vectors on-chain", tested)
}

// TestP2KB_MerkleDepth1_WrongRoot_Rejected verifies that a wrong expected root
// is rejected by the on-chain Poseidon2 Merkle verification — for EVERY ONE of
// the eight KoalaBear limbs of the root, individually.
//
// R-056 / CL-BUG-099: this test used to perturb root[7] and nothing else —
// which happened to be the single limb the truncated codegen actually looked
// at. It passed while leaving the other seven limbs completely unexercised, so
// it proved nothing about the 7-of-8 gap. Perturbing each limb in turn is what
// makes the test load-bearing: a future change that re-narrows the check to any
// subset of the root fails at least one of the eight sub-cases.
func TestP2KB_MerkleDepth1_WrongRoot_Rejected(t *testing.T) {
	vf := loadP2KBVectors(t)

	artifact := getP2KBArtifact(t)

	wallet := helpers.NewWallet()
	helpers.RPCCall("importaddress", wallet.Address, "", false)
	utxos, err := helpers.SplitFund(wallet, 10, 500000)
	if err != nil {
		t.Fatalf("split fund: %v", err)
	}
	t.Logf("split-funded %d UTXOs", len(utxos))

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, errS := helpers.SDKSignerFromWallet(wallet)
	if errS != nil {
		t.Fatalf("signer: %v", errS)
	}

	// First compress vector: root = compress(left, right) at depth 1, index 0.
	var vec *p2KBVector
	for i := range vf.Vectors {
		if vf.Vectors[i].Op == "compress" {
			vec = &vf.Vectors[i]
			break
		}
	}
	if vec == nil {
		t.Fatal("no compress vectors found")
	}

	spendArgs := func() []interface{} {
		args := make([]interface{}, 17)
		for i := 0; i < 8; i++ {
			args[i] = big.NewInt(vec.Left[i])
		}
		for i := 0; i < 8; i++ {
			args[8+i] = big.NewInt(vec.Right[i])
		}
		args[16] = big.NewInt(0) // index=0
		return args
	}

	for limb := 0; limb < 8; limb++ {
		limb := limb
		t.Run(fmt.Sprintf("tampered_limb_%d", limb), func(t *testing.T) {
			// The honest root with exactly ONE limb perturbed. Under the packed
			// encoding this changes the single value the contract compares, and
			// the spend must be rejected by the node.
			tampered := append([]int64(nil), vec.Expected...)
			tampered[limb] = (tampered[limb] + 1) % koalaBearP

			contract := runar.NewRunarContract(artifact, []interface{}{
				packPoseidon2KBRoot(tampered),
			})

			if _, _, err := contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 100000}); err != nil {
				t.Fatalf("deploy: %v", err)
			}

			before := provider.BroadcastAttempts
			_, _, err := contract.Call("verify", spendArgs(), provider, signer, nil)
			if err == nil {
				t.Fatalf("SECURITY FAILURE: an expected root differing from the true root "+
					"ONLY in limb %d was ACCEPTED on-chain — limb %d is not authenticated "+
					"(root truncation, CL-BUG-099)", limb, limb)
			}
			if bad := helpers.CheckNodeRejected(provider, before, err, helpers.ScriptVerifyFailed); bad != nil {
				t.Fatalf("not a node rejection: %v", bad)
			}
			t.Logf("limb %d perturbation correctly rejected: %v", limb, err)
		})
	}

	// Control: the honest root, with the same arguments, is accepted.
	contract := runar.NewRunarContract(artifact, []interface{}{packPoseidon2KBRoot(vec.Expected)})
	if _, _, err := contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 100000}); err != nil {
		t.Fatalf("control deploy: %v", err)
	}
	if _, _, err := contract.Call("verify", spendArgs(), provider, signer, nil); err != nil {
		t.Fatalf("control: the honest root must be accepted: %v", err)
	}
}
