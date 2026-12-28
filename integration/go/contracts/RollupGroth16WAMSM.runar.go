package contracts

import runar "github.com/icellan/runar/packages/runar-go"

// RollupGroth16WAMSM — stateful contract that embeds the MSM-binding
// witness-assisted BN254 Groth16 verifier preamble and fixes the proved
// statement in its method body.
//
// The preamble recomputes the SP1 public-inputs multi-scalar multiplication
// on-chain and asserts it matches the prover-supplied prepared_inputs, so the
// five witness scalars are bound to the proof. On their own they are still
// the PROVER's choice: the body pins public input 0, the SP1 program
// verifying-key hash, to ProgramVKeyHash (a readonly constructor arg), so a
// proof of some other program cannot advance the state. It also requires exit
// code 0 (public input 2) and SP1's own vk root (public input 3), as SP1's
// verifier does; without the root a proof can be forged for any program
// (F-0043). RollupGroth16WA does the same through vk.json pinnedPublicInputs
// instead.
//
// A real rollup must also tie the committed-values digest (pub_1) to the
// state transition; this contract only exercises the Mode 3 wiring.
type RollupGroth16WAMSM struct {
	runar.StatefulSmartContract

	// ProgramVKeyHash is the SP1 program verifying-key hash (public input
	// 0) every accepted proof must be about.
	ProgramVKeyHash runar.Bigint `runar:"readonly"`

	// StateRoot and BlockNumber mirror the RollupGroth16WA shape so the
	// same deployment / advance flow is exercised.
	StateRoot   runar.ByteString
	BlockNumber runar.Bigint
}

// AdvanceState verifies a witness-assisted + MSM-binding Groth16 proof
// and updates the state root.
//
// AssertGroth16WitnessAssistedWithMSM MUST be the first statement so the
// codegen recognises the method as needing the MSM-binding preamble.
func (c *RollupGroth16WAMSM) AdvanceState(newStateRoot runar.ByteString, newBlockNumber runar.Bigint) {
	runar.AssertGroth16WitnessAssistedWithMSM()
	runar.Assert(runar.Groth16PublicInput(0) == c.ProgramVKeyHash)
	runar.Assert(runar.Groth16PublicInput(2) == 0)
	// The vk root of SP1 v6.0.0, VK_ROOT() in contracts/src/v6.0.0/SP1VerifierGroth16.sol
	// of succinctlabs/sp1-contracts, least significant byte first:
	// 0x008cd56e10c2fe24795cff1e1d1f40d3a324528d315674da45d26afb376e8670.
	// It belongs to the vk.json: another SP1 version needs another constant.
	// A byte string, because a number this large does not fit runar.Bigint.
	runar.Assert(runar.Groth16PublicInput(3) == runar.Bin2Num(runar.ByteString("\x70\x86\x6e\x37\xfb\x6a\xd2\x45\xda\x74\x56\x31\x8d\x52\x24\xa3\xd3\x40\x1f\x1d\x1e\xff\x5c\x79\x24\xfe\xc2\x10\x6e\xd5\x8c\x00")))

	runar.Assert(newBlockNumber == c.BlockNumber+1)

	c.StateRoot = newStateRoot
	c.BlockNumber = newBlockNumber
}
