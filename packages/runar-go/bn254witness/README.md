# bn254witness

Off-chain witness generator for the Rúnar witness-assisted BN254 Groth16
verifier. This is the Go-side companion to the on-chain verifier that
`runarc groth16-wa` / `compiler.CompileGroth16WA` builds (the MSM-binding
`codegen.EmitGroth16VerifierWitnessAssistedWithMSM`, with the public inputs
pinned and the spend bound to an owner key): it takes a verifying key, a
proof, and a list of public input scalars, and produces the exact stack
initialization sequence the emitted script expects.

## Purpose

Groth16 verification on BN254 is dominated by two costly operations —
field inversions inside the Miller loop gradients and the final
exponentiation — neither of which fits comfortably inside a Bitcoin Script
budget. Witness-assisted verification moves both operations off-chain: the
prover supplies the per-iteration Miller loop gradients and a **residue
witness** — `c`, `c⁻¹` in Fp12 and an index `s ∈ {0, 1, 2}` with
`f · ω^s == c^λ`, `λ = 6x + 2 + p − p² + p³`, `ω` a fixed primitive 27th
root of unity (Novakovic & Eagen, "On Proving Pairings", eprint 2024/640) —
alongside the proof. Such a `c` exists exactly when the pairing product is
one, so the script never computes a final exponentiation: it checks the
gradients locally, folds `c` into the Miller loop's squarings, and requires
the folded product to be one. (GK-BUG-005: this replaced a witness-assisted
final exponentiation whose witnesses `f2^x, f2^(x²), f2^(x³)` were never
checked, so a forged one made a false statement verify.)

The residue witness is not unique: `c·κ` for any `κ` with `κ^λ = 1` verifies
too, and the Miller-loop gradients and other Fp limbs are only checked
through arithmetic reduced mod p, so another encoding of the same residue
verifies as well. The unlocking script, and so the txid of an unconfirmed
spend, is therefore third-party malleable (this does not affect soundness:
the proof and public inputs are the same). `s` is unique. The prepared
public-input accumulator (`IC[0] + Σ pubⱼ · IC[j+1]`) is also computed
off-chain and pushed by the prover. The MSM-binding verifier that
`runarc groth16-wa` emits does not take that point on trust: it recomputes
the accumulator on chain (variable-base G1 scalar multiplication for each
public input that is not pinned; a pinned input is folded in when the script
is generated) and requires the result to equal the pushed point. That
binding is what ties the proof to the pinned statement. A verifier without
the binding (the raw test verifier) would only check that the pushed point is
on the curve.

This package is the off-chain half of that protocol.

## Use cases

- **SP1 proof verification on BSV.** SP1's Groth16 BN254 prover produces
  a `raw_proof` blob and a `vk.json` with the β/γ/δ points pre-negated to
  match the SP1 Solidity verifier convention. This package loads both
  verbatim and generates a witness that plugs directly into the Rúnar
  verifier script.
- **Custom Groth16 circuits via gnark.** If you are producing proofs from
  a gnark circuit (and not going through SP1), use
  `NewVerifyingKeyFromPositive` with the raw α/β/γ/δ affine points from
  gnark's Groth16 verifying key — it negates β/γ/δ internally — and
  `GnarkProofToWitnessInputs` with the `Ar`, `Bs`, `Krs` fields of the
  gnark proof. The converters do not check the key. `GenerateWitness` and
  `BuildFromProofWithInputs` run `VerifyingKey.Validate` on it, but a
  `codegen.Groth16Config` that you fill in yourself is not checked: call
  `Validate` on the key first.
- **Synthetic/test Groth16 instances.** The same gnark path is used by
  the trivial-proof script tests in this package, which build VKs from
  small generator multiples and use them as a fast regression gate for
  the verifier math.

## Quick start — SP1 path

A deployable Groth16 verifier pins two things into the locking script: the
verifying key and the public inputs of the one statement it accepts. It
also opens with `<ownerPubKey> OP_CHECKSIGVERIFY`, so a spend must be signed
by the owner key fixed at deploy time. Build it with `runarc groth16-wa`
(or `compiler.CompileGroth16WA` from Go) and drive it with
`runar.Groth16WAContract`:

```
runar-compiler-go groth16-wa --vk <vk.json> --out <artifact.json> --pub <scalar> [--pub <scalar> ...] [--name <ContractName>] [--modulo-threshold <int>]
```

The same flow from Go, against the checked-in SP1 v6.0.0 fixtures:

```go
package main

import (
    "encoding/json"
    "os"
    "path/filepath"
    "strings"

    "github.com/icellan/runar/compilers/go/compiler"
    runar "github.com/icellan/runar/packages/runar-go"
    "github.com/icellan/runar/packages/runar-go/bn254witness"
)

func deployAndSpend(provider runar.Provider, signer runar.Signer, changeAddress string) error {
    fixDir := filepath.Join("tests", "vectors", "sp1", "v6.0.0")
    vkPath := filepath.Join(fixDir, "vk.json")

    // 1. Load the VK. β/γ/δ are already negated in the file.
    vk, err := bn254witness.LoadSP1VKFromFile(vkPath)
    if err != nil {
        return err
    }

    // 2. Parse the raw Groth16 proof bytes. The gnark-native G2 byte
    //    layout is imag-first; this helper swaps to Rúnar (real, imag).
    rawHex, err := os.ReadFile(filepath.Join(fixDir, "groth16_raw_proof.hex"))
    if err != nil {
        return err
    }
    proof, err := bn254witness.ParseSP1RawProof(strings.TrimSpace(string(rawHex)))
    if err != nil {
        return err
    }

    // 3. Load the public inputs (one decimal scalar per line). These are
    //    the statement the verifier will accept, and nothing else.
    publicInputs, err := bn254witness.LoadSP1PublicInputs(
        filepath.Join(fixDir, "groth16_public_inputs.txt"),
    )
    if err != nil {
        return err
    }

    // 4. Compile the verifier with the VK and the public inputs pinned.
    //    PublicInputs is required: CompileGroth16WA refuses without it.
    //    Round-trip through the artifact JSON to get the SDK's artifact
    //    type, exactly as loading a `runarc groth16-wa` output file does.
    compiled, err := compiler.CompileGroth16WA(vkPath, compiler.Groth16WAOpts{PublicInputs: publicInputs})
    if err != nil {
        return err
    }
    artifactJSON, err := compiler.ArtifactToJSON(compiled)
    if err != nil {
        return err
    }
    var artifact runar.RunarArtifact
    if err := json.Unmarshal(artifactJSON, &artifact); err != nil {
        return err
    }

    // 5. Deploy, binding the output to the owner key. Every spend must
    //    carry this key's signature.
    g := runar.NewGroth16WAContract(&artifact)
    ownerPub, err := signer.GetPublicKey()
    if err != nil {
        return err
    }
    if _, _, err := g.Deploy(provider, signer, ownerPub, runar.DeployOptions{Satoshis: 50000}); err != nil {
        return err
    }

    // 6. Build the witness in the MSM-binding layout the compiled
    //    verifier consumes (gradients, residue witness, the public-input
    //    scalars, prepared inputs, proof.B subgroup gradients, proof).
    w, err := bn254witness.BuildFromProofWithInputs(vk, proof, publicInputs)
    if err != nil {
        return err
    }

    // 7. Spend. The unlock is the witness followed by the owner's
    //    signature over the spending transaction.
    _, _, err = g.CallWithWitness(provider, signer, w, changeAddress, "")
    return err
}
```

`integration/go/groth16_wa_sdk_test.go` runs this flow against a regtest
node. `compilers/go/compiler/groth16_wa_binding_test.go`
(`TestCompileGroth16WA_RejectsProofOfAnUnpinnedStatement`) checks that the
compiled script rejects an honest proof of a different statement under the
same verifying key.

## Raw verifier — unbound statement, tests only

`codegen.EmitGroth16VerifierWitnessAssisted` emits the raw verifier that the
`GenerateWitness` layout feeds. It does NOT bind public inputs: the prover
supplies the prepared-inputs accumulator `IC[0] + Σ pubⱼ · IC[j+1]` and the
script only checks that it is on the curve. The script therefore attests
that SOME statement was proven under the verifying key, not a specific one.
A prover picks a public-input vector they can satisfy, mints an honest proof
for it, and spends. The raw script also has no owner signature, so anyone
who sees a broadcast witness can re-attach it to a transaction paying
themselves. Never use it to lock funds. The DSL and `--ir` paths refuse it
(GK-BUG-006), and `integration/go/helpers` no longer exports the
`BuildGroth16WALockingScript` builder that used to deploy it (F-0104).

This package's script tests and `integration/go/groth16_wa_test.go` use the
raw verifier to exercise the pairing math in isolation. The test-only
builder in that file is `buildRawUnboundGroth16WAVerifierScriptForTest`;
the unlocking script is `helpers.BuildGroth16WAUnlockingScript(w)` over a
`GenerateWitness` bundle. The raw verifier needs a `codegen.Groth16Config`
built from `PrecomputeAlphaNegBeta(vk.AlphaG1, vk.BetaNegG2)`, `vk.GammaNegG2`
and `vk.DeltaNegG2`.

## Conventions

### Fp2 ordering

Rúnar stores Fp2 elements as `(real, imaginary)` — real part first. This
matches gnark-crypto's in-memory `E2` type (`A0 = real`, `A1 = imag`) and
the `_0` / `_1` naming used by SP1's Solidity verifier. It does NOT match
the byte layout gnark-crypto uses when writing G2 points to disk (that
format is imag-first). The converters in this package do the right thing
for each source:

| Source                           | Swap needed? | Converter                                              |
| -------------------------------- | ------------ | ------------------------------------------------------ |
| gnark-crypto in-memory affine    | no           | `GnarkVKToWitnessInputs` / `GnarkProofToWitnessInputs` |
| gnark-crypto `WriteRawTo` bytes  | yes          | `ParseSP1RawProof` (handles SP1 raw proof layout)      |
| Rúnar SP1 `vk.json`              | no (schema)  | `LoadSP1VKFromFile`                                    |

### Negation convention

The emitted verifier uses the SP1 rearrangement of Groth's 2016 equation:

    e(A, B) · e(L, -γ) · e(C, -δ) · e(α, -β) = 1

so β, γ, and δ are stored PRE-NEGATED in `VerifyingKey.BetaNegG2`,
`GammaNegG2`, `DeltaNegG2`. α is positive. If you are starting from
positive β/γ/δ (e.g. a gnark-built VK), use `NewVerifyingKeyFromPositive`
which applies the negation for you. For SP1 inputs the `vk.json` already
stores the negated values verbatim and `LoadSP1VKFromFile` is a pure
deserializer.

### Precomputed Miller loop vs. final pairing value

`PrecomputeAlphaNegBeta` returns the **pre-final-exponentiation** Miller
loop value for the pair `(α, -β)`, not the post-final-exp GT element. The
verifier multiplies this constant into its own Miller loop accumulator
*before* the residue check that stands in for the final exponentiation, so
feeding it a GT element would require `FinalExp(pre · post) == 1`, which
generally fails.
Always use `PrecomputeAlphaNegBeta` — never call `gnark.Pair` and pass
its result.

### Stack layout

`Witness.ToStackOps` emits pushes in the following order (bottom of stack
first, top of stack last):

1. `q` — the BN254 field prime, as a safety sentinel the verifier checks.
2. Miller loop gradients — interleaved per iteration as `(d1, d2, d3, a1?, a2?, a3?)`
   where `dₖ` are the doubling gradients for pair `k` and `aₖ` are the
   addition gradients (present only for non-zero NAF digits).
3. Residue witness — `c` (12 Fp values), `c⁻¹` (12 Fp values) and the
   scaling index `s ∈ {0, 1, 2}`.
4. Public-input scalars — 5 values, only for the MSM-binding verifier
   (`BuildFromProofWithInputs`).
5. Prepared inputs — 2 Fp values for the accumulator G1 point `(x, y)`.
6. proof.B subgroup-check gradients — 390 Fp values.
7. Proof points — A `(x, y)`, B `(x0, x1, y0, y1)`, C `(x, y)`.

The emitted verifier expects this layout exactly. Do not rearrange.

## Performance notes

### ModuloThreshold

The `codegen.Groth16Config.ModuloThreshold` field controls which bignum
arithmetic strategy the emitted script uses:

- **`ModuloThreshold: 0`** — use Bitcoin Script's native `OP_MOD` /
  `OP_MUL` / `OP_DIV` for Fp reductions. This produces a large script
  (~700K ops) but executes fast on the BSV node's production interpreter.
  **This is the right choice for real execution.**
- **`ModuloThreshold: 2048`** — fall back to a schoolbook bignum
  multiply-then-reduce routine for large intermediate values. This
  produces a smaller script but is dramatically slower on the go-sdk
  interpreter (minutes instead of seconds) because the interpreter's
  bignum ops are O(n²). **Do not use this for anything timing-sensitive
  or for interpreter runs.**

All tests in this package and in `integration/go/` use
`ModuloThreshold: 0`.

### Witness generation cost

The off-chain witness generator itself is cheap — tens of milliseconds
per proof, dominated by gnark-crypto's Fp12 exponentiations in the
residue-witness computation (a few ~3000-bit exponents). Regenerating
witnesses on every spend is entirely practical.

## Known limitations

- **SP1 raw proof format assumes commitment-free proofs.** `ParseSP1RawProof`
  decodes the 324-byte `raw_proof` output of gnark-crypto's
  `groth16_bn254.Proof.WriteRawTo` and asserts that the Pedersen
  commitment count is zero. All SP1 v6 proofs are commitment-free, so
  this holds in practice, but proofs produced by other gnark users that
  carry commitments will be rejected by the parser.
- **No compressed-point support.** The raw proof parser accepts only the
  uncompressed G1/G2 encoding. A point whose gnark compression flag bits
  (the top two bits of the first limb) are non-zero, or whose coordinate is
  >= p, is refused. SP1 emits uncompressed, so this is a
  non-issue for SP1, but downstream users of gnark who write out
  compressed proofs will need to decompress before calling `ParseSP1RawProof`.
- **Witness size.** For SP1 v6 proofs the witness adds ~470 Fp values to
  the stack (≈15 KB of push data). The verifier script itself is
  ~500 KB. The resulting spending transaction is large but well under
  the BSV node's policy limits on regtest/mainnet.

## Reference fixtures

A complete SP1 v6.0.0 Groth16 fixture suitable for drop-in testing is
checked in at `tests/vectors/sp1/v6.0.0/`:

- `vk.json` — the verifying key, with β/γ/δ pre-negated.
- `groth16_raw_proof.hex` — the 324-byte `raw_proof` blob.
- `groth16_public_inputs.txt` — five decimal public input scalars.
- `groth16_encoded_proof.hex` — the full Solidity-calldata proof for
  cross-checking against SP1's on-chain verifier.

See `tests/vectors/sp1/v6.0.0/README.md` for provenance and regeneration
instructions. The `example_test.go` in this package uses these fixtures
as the canonical runnable example.

## Related packages

- `compilers/go/compiler` — `CompileGroth16WA`, the `runarc groth16-wa`
  backend that builds the deployable, statement- and owner-bound verifier
  artifact.
- `compilers/go/codegen` — emits the on-chain verifier script
  (`EmitGroth16VerifierWitnessAssistedWithMSM`) and exposes the NAF / field
  prime constants this package must stay aligned with
  (`Bn254SixXPlus2NAF`, `Bn254FieldPrime`).
- `packages/runar-go` — `Groth16WAContract` (`NewGroth16WAContract`,
  `Deploy`, `CallWithWitness`) deploys and spends that artifact.
- `integration/go/groth16_wa_sdk_test.go` — end-to-end regtest test of
  the bound flow: compile, deploy with an owner key, spend with an SP1 v6
  proof.
- `integration/go/helpers/groth16.go` — wraps `ToStackOps` to build
  unlocking scripts with the raw Bitcoin Script push-data encoder. It
  builds no locking scripts.

## API summary

Types:

- `Witness` — the complete push sequence the verifier expects.
- `VerifyingKey` — α, β⁻, γ⁻, δ⁻, IC.
- `Proof` — A, B, C.
- `SP1VKFile` — the `vk.json` schema (exposed so downstream tools that
  need to generate or inspect the file can share the types).

Core:

- `GenerateWitness(vk, proof, publicInputs) (*Witness, error)` — raw-variant
  layout (internal/test verifier; contracts use the MSM variant).
- `BuildFromProofWithInputs(vk, proof, publicInputs) (*Witness, error)` —
  MSM-binding layout (what `runarc groth16-wa` and
  `AssertGroth16WitnessAssistedWithMSM` verify).
- `(*Witness).ToStackOps() []codegen.StackOp`
- `MillerLoopProduct(vk, proof, publicInputs) ([12]*big.Int, error)` — the
  exact Fp12 value the verifier's residue check is applied to (for
  adversarial tests).
- `ResidueLambda() *big.Int` — `λ = 6x + 2 + p − p² + p³`.

A witness for a FALSE statement is still returned (so callers can show the
verifier rejects it): no residue `c` exists for it, and the one returned
fails the on-chain check.

Precompute:

- `PrecomputeAlphaNegBeta(alphaG1, betaNegG2) ([12]*big.Int, error)`

Gnark converters:

- `GnarkVKToWitnessInputs(alpha, betaNeg, gammaNeg, deltaNeg, ic) VerifyingKey`
- `NewVerifyingKeyFromPositive(alpha, beta, gamma, delta, ic) VerifyingKey`
- `GnarkProofToWitnessInputs(ar, bs, krs) Proof`
- `G1AffineToBig(p) [2]*big.Int`
- `G2AffineToBig(p) [4]*big.Int`

SP1 loaders:

- `LoadSP1VKFromFile(path) (VerifyingKey, error)`
- `ParseSP1RawProof(hex) (Proof, error)`
- `LoadSP1PublicInputs(path) ([]*big.Int, error)`

Everything else in the package is internal (lowercase) and subject to
change without notice.
