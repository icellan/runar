//go:build integration

package integration

import (
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"runar-integration/helpers"

	runar "github.com/icellan/runar/packages/runar-go"
	"github.com/icellan/runar/packages/runar-go/bn254witness"
)

// readTrimmed reads a file and returns its contents with surrounding
// whitespace stripped.
func readTrimmed(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// TestRollupGroth16WAMSM_AdvanceState exercises the MSM-binding preamble
// end-to-end. A stateful RollupGroth16WAMSM contract is compiled with a
// real SP1 v6.0.0 vk.json baked into Groth16Config.IC, deployed to
// regtest, and advanced once with a real SP1 proof + 5 public-input
// scalars pushed as part of the witness bundle.
//
// The positive case is here; the negative-tamper coverage lives in
// TestRollupGroth16WAMSM_AdvanceState_NegativeTamper below.
func TestRollupGroth16WAMSM_AdvanceState(t *testing.T) {
	vkPath := sp1V6FixturePath(t, "vk.json")

	contract, wallet := deployRollupGroth16WAMSM(t, vkPath)

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, err := helpers.SDKSignerFromWallet(wallet)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	witness := loadSP1V6MSMWitness(t)

	args := []interface{}{
		hexStateRoot(1), // newStateRoot
		int64(1),        // newBlockNumber
	}
	txid, _, err := contract.Call("advanceState", args, provider, signer, &runar.CallOptions{
		Groth16WAWitness: witness,
	})
	if err != nil {
		t.Fatalf("advanceState: %v", err)
	}
	t.Logf("advance TX: %s", txid)
}

// TestRollupGroth16WAMSM_AdvanceState_NegativeTamper proves the on-chain
// MSM-binding preamble actually checks every one of the 5 SP1 public-input
// scalars by tampering one slot at a time and asserting the spend is rejected.
//
// On-chain semantics: the verifier preamble computes
//
//	IC[0] + sum_{i=0..4}(pub_i * IC[i+1])
//
// and asserts byte-equality against the prover-supplied prepared_inputs G1
// point. Mutating any pub_i changes the on-chain accumulator and fails the
// equality check, aborting the script. The positive
// TestRollupGroth16WAMSM_AdvanceState above proves the gate accepts the right
// inputs; this test proves it doesn't accept the wrong ones, which is the
// only way to know the MSM is real coverage and not a no-op.
//
// Deploys a fresh contract per slot rather than reusing one across attempts:
// a failed broadcast leaves the regtest mempool / UTXO set in an
// SDK-implementation-defined state, so isolating each tamper attempt to its
// own contract keeps the negative coverage independent.
func TestRollupGroth16WAMSM_AdvanceState_NegativeTamper(t *testing.T) {
	vkPath := sp1V6FixturePath(t, "vk.json")

	for i := 0; i < 5; i++ {
		i := i
		t.Run(fmt.Sprintf("tamper_pub_%d", i), func(t *testing.T) {
			contract, wallet := deployRollupGroth16WAMSM(t, vkPath)

			provider := helpers.NewBatchRPCProvider()
			defer provider.MineAll()
			signer, err := helpers.SDKSignerFromWallet(wallet)
			if err != nil {
				t.Fatalf("signer: %v", err)
			}

			witness := loadSP1V6MSMWitness(t)
			// Any nonzero delta on PublicInputs[i] suffices — IC[i+1] is
			// nonzero (it's a G1 generator scalar-multiple from the SP1 vk),
			// so adding 1 changes pub_i * IC[i+1] and therefore changes the
			// on-chain MSM accumulator. We don't reduce mod r here: the
			// witness consumer accepts arbitrary big.Int and the on-chain
			// preamble does its own modular handling.
			witness.PublicInputs[i] = new(big.Int).Add(witness.PublicInputs[i], big.NewInt(1))

			args := []interface{}{
				hexStateRoot(1),
				int64(1),
			}
			before := provider.BroadcastAttempts
			_, _, err = contract.Call("advanceState", args, provider, signer, &runar.CallOptions{
				Groth16WAWitness: witness,
			})
			if err == nil {
				t.Fatalf("tampering PublicInputs[%d] should fail the MSM check, got nil error", i)
			}
			if bad := helpers.CheckNodeRejected(provider, before, err, helpers.ScriptVerifyFailed); bad != nil {
				t.Fatalf("not a node rejection: %v", bad)
			}
			t.Logf("tamper PublicInputs[%d] rejected as expected: %v", i, err)

			// Control: the untampered witness advances the same contract.
			if _, _, err := contract.Call("advanceState", args, provider, signer, &runar.CallOptions{
				Groth16WAWitness: loadSP1V6MSMWitness(t),
			}); err != nil {
				t.Fatalf("control: the untampered witness must be accepted: %v", err)
			}
		})
	}
}

// sp1V6ProgramVKeyHash returns public input 0 of the SP1 v6.0.0 fixture, the
// program verifying-key hash RollupGroth16WAMSM checks in its body.
func sp1V6ProgramVKeyHash(t *testing.T) *big.Int {
	t.Helper()
	pubs, err := bn254witness.LoadSP1PublicInputs(sp1V6FixturePath(t, "groth16_public_inputs.txt"))
	if err != nil {
		t.Fatalf("LoadSP1PublicInputs: %v", err)
	}
	return new(big.Int).Set(pubs[0])
}

// sp1V6VKRoot is public input 3 every SP1 v6.0.0 proof must carry: VK_ROOT() in
// contracts/src/v6.0.0/SP1VerifierGroth16.sol of succinctlabs/sp1-contracts.
func sp1V6VKRoot() *big.Int {
	root, _ := new(big.Int).SetString("008cd56e10c2fe24795cff1e1d1f40d3a324528d315674da45d26afb376e8670", 16)
	return root
}

// deployRollupGroth16WAMSM compiles the RollupGroth16WAMSM stateful
// contract with the SP1 vkey baked into the MSM-binding preamble,
// deploys it to regtest bound to the fixture's program verifying-key hash
// and the SP1 v6.0.0 vk root,
// and returns the contract handle and funding wallet.
func deployRollupGroth16WAMSM(t *testing.T, vkPath string) (*runar.RunarContract, *helpers.Wallet) {
	t.Helper()

	artifact, err := helpers.CompileToSDKArtifactWithGroth16WAVKey(
		"integration/go/contracts/RollupGroth16WAMSM.runar.go",
		vkPath,
	)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("RollupGroth16WAMSM script: %d bytes (%d KB)", len(artifact.Script)/2, len(artifact.Script)/2/1024)

	contract := runar.NewRunarContract(artifact, []interface{}{
		sp1V6ProgramVKeyHash(t), // ProgramVKeyHash: public input 0 every proof must carry
		sp1V6VKRoot(),           // VkRoot: public input 3 every proof must carry
		hexZeros32(),            // initial StateRoot
		int64(0),                // initial BlockNumber
	})

	wallet := helpers.NewWallet()
	helpers.RPCCall("importaddress", wallet.Address, "", false)
	if _, err := helpers.FundWallet(wallet, 1.0); err != nil {
		t.Fatalf("fund: %v", err)
	}

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	sdkSigner, err := helpers.SDKSignerFromWallet(wallet)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	txid, _, err := contract.Deploy(provider, sdkSigner, runar.DeployOptions{Satoshis: 100000})
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	t.Logf("deployed: %s", txid)
	return contract, wallet
}

// loadSP1V6MSMWitness is the MSM-variant counterpart of loadSP1V6Witness.
// It populates Witness.PublicInputs with the 5 SP1 public-input scalars
// so ToStackOps emits them between the residue witness and
// prepared_inputs — matching the MSM preamble's initNames layout.
func loadSP1V6MSMWitness(t *testing.T) *bn254witness.Witness {
	t.Helper()

	vkPath := sp1V6FixturePath(t, "vk.json")
	rawProofPath := sp1V6FixturePath(t, "groth16_raw_proof.hex")
	pubInputsPath := sp1V6FixturePath(t, "groth16_public_inputs.txt")

	vk, err := bn254witness.LoadSP1VKFromFile(vkPath)
	if err != nil {
		t.Fatalf("LoadSP1VKFromFile: %v", err)
	}

	rawHex, err := readTrimmed(rawProofPath)
	if err != nil {
		t.Fatalf("read raw proof: %v", err)
	}
	proof, err := bn254witness.ParseSP1RawProof(rawHex)
	if err != nil {
		t.Fatalf("ParseSP1RawProof: %v", err)
	}

	publicInputs, err := bn254witness.LoadSP1PublicInputs(pubInputsPath)
	if err != nil {
		t.Fatalf("LoadSP1PublicInputs: %v", err)
	}
	if len(publicInputs) != 5 {
		t.Fatalf("expected 5 SP1 public inputs, got %d", len(publicInputs))
	}

	witness, err := bn254witness.BuildFromProofWithInputs(vk, proof, publicInputs)
	if err != nil {
		t.Fatalf("BuildFromProofWithInputs: %v", err)
	}

	// Sanity checks.
	if witness.Q == nil || witness.Q.Sign() == 0 {
		t.Fatal("witness Q is nil or zero")
	}
	if len(witness.MillerGradients) == 0 {
		t.Fatal("witness has no Miller gradients")
	}
	for i := 0; i < 5; i++ {
		if witness.PublicInputs[i] == nil {
			t.Fatalf("witness PublicInputs[%d] is nil", i)
		}
	}
	_ = big.NewInt(0)

	return witness
}
