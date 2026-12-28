package contracts

import runar "github.com/icellan/runar/packages/runar-go"

// StatelessGroth16WA is the simplest possible stateless contract that
// embeds the witness-assisted Groth16 verifier as a method preamble.
// It has no state fields and no continuation logic — two readonly
// constructor args and a single Verify() method.
//
// The preamble is the MSM-binding verifier
// (AssertGroth16WitnessAssistedWithMSM), which recomputes prepared_inputs
// from the five public-input scalars on-chain. The body then fixes three of
// them, as SP1's own verifier does (F-0043):
//
//   - public input 0, the SP1 program verifying-key hash, is ProgramVKeyHash,
//     so a proof that names another program cannot spend;
//   - public input 2, the exit code, is 0, so a run that failed cannot spend;
//   - public input 3, the vk root, is VkRoot, so a proof built with recursion
//     programs that are not SP1's cannot spend. Without this check such a
//     proof can name any program and any output.
//
// Public input 1, the digest of the values the program committed, is not
// checked: ANY successful run of the program can spend. The raw
// AssertGroth16WitnessAssisted this contract used to call never saw the
// public inputs at all and is a compile error since GK-BUG-006.
//
// Used to isolate Mode 3 preamble bugs from anything in the stateful
// continuation path.
type StatelessGroth16WA struct {
	runar.SmartContract

	ProgramVKeyHash runar.Bigint `runar:"readonly"`

	// VkRoot is the constant VK_ROOT() of the SP1VerifierGroth16.sol that
	// belongs to the vk.json this contract is compiled with. For SP1 v6.0.0:
	// 0x008cd56e10c2fe24795cff1e1d1f40d3a324528d315674da45d26afb376e8670
	// (succinctlabs/sp1-contracts, contracts/src/v6.0.0).
	VkRoot runar.Bigint `runar:"readonly"`
}

func (c *StatelessGroth16WA) Verify() {
	runar.AssertGroth16WitnessAssistedWithMSM()
	runar.Assert(runar.Groth16PublicInput(2) == 0)
	runar.Assert(runar.Groth16PublicInput(3) == c.VkRoot)
	runar.Assert(runar.Groth16PublicInput(0) == c.ProgramVKeyHash)
}
