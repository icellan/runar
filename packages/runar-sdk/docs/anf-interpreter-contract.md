# ANF Interpreter Behavior Contract

This document captures the **current behaviour** of all seven SDK ANF
interpreters: TypeScript (`packages/runar-sdk`), Java (`packages/runar-java`),
Zig (`packages/runar-zig`), Go (`packages/runar-go`), Rust (`packages/runar-rs`),
Python (`packages/runar-py`), and Ruby (`packages/runar-rb`). It is descriptive,
not normative — each row cites a `file:line` so the document fails loudly when
an implementation drifts.

The Lean Eval workstream (`runar-verification/`) is the future canonical
reference for ANF semantics. Until that lands, the seven interpreters listed
here are the working ground truth for off-chain state simulation. They share
intentional gaps; this document records them so future code changes do not
silently widen the divergence.

The `conformance/anf-interpreter/` parity test asserts that all seven
interpreters produce byte-identical `{state, dataOutputs}` for a curated set
of ANF goldens (lenient mode), so any drift is caught immediately. Each
non-TS SDK is exercised through a small CLI driver under
`conformance/anf-interpreter/drivers/<lang>/`; see
`conformance/anf-interpreter/drivers/PROTOCOL.md` for the wire spec.

---

## Interpreters

| Interpreter | Entry point | IR consumed |
|---|---|---|
| TS SDK   | `packages/runar-sdk/src/anf-interpreter.ts` — three modes: `computeNewState` / `computeNewStateAndDataOutputs` (lenient), `executeStrict` (throws `AssertionFailureError`), and `executeOnChainAuthoritative(..., { sighash })` (strict + real ECDSA + real preimage) | ANF JSON loaded as `ANFProgram` |
| Java SDK | `packages/runar-java/src/main/java/runar/lang/sdk/AnfInterpreter.java` — three modes: `computeNewState`, `executeStrict` (throws `AssertionFailureException`), and `executeOnChainAuthoritative(..., new OnChainCryptoContext(sighash))` (strict + real ECDSA + real preimage) | ANF JSON loaded as `Map<String, Object>` |
| Zig SDK  | `packages/runar-zig/src/sdk_anf_interpreter.zig` — three modes: `computeNewState` / `computeNewStateAndDataOutputs` (lenient), `executeStrict` (returns `error.AssertionFailure`), and `executeOnChainAuthoritative(..., .{ .sighash = digest })` (strict + real ECDSA + real preimage) | ANF JSON loaded as `ANFProgram` |
| Go SDK   | `packages/runar-go/anf_interpreter.go` — three modes: `ComputeNewState` / `ComputeNewStateAndDataOutputs` (lenient) and `ExecuteStrict` (strict — returns `*AssertionFailureError`), plus `ExecuteOnChainAuthoritative` (strict + real ECDSA + real preimage) | ANF JSON loaded as `*ANFProgram` |
| Rust SDK | `packages/runar-rs/src/sdk/anf_interpreter.rs` — three modes: `compute_new_state` / `compute_new_state_and_data_outputs` (lenient) and `execute_strict` (strict — returns `Result<_, AssertionFailureError>`), plus `execute_on_chain_authoritative` (strict + real ECDSA + real preimage) | ANF JSON loaded as `ANFProgram` |
| Python SDK | `packages/runar-py/runar/sdk/anf_interpreter.py` — three modes: `compute_new_state` / `compute_new_state_and_data_outputs` (lenient) and `execute_strict` (strict — raises `AssertionFailureError`), plus `execute_on_chain_authoritative` (strict + real ECDSA + real preimage) | ANF JSON loaded as `dict` |
| Ruby SDK | `packages/runar-rb/lib/runar/sdk/anf_interpreter.rb` — three modes: `Runar::SDK::ANFInterpreter.compute_new_state` / `compute_new_state_and_data_outputs` (lenient) and `execute_strict` (strict — raises `Runar::SDK::AssertionFailureError`), plus `execute_on_chain_authoritative` (strict + real ECDSA + real preimage) | ANF JSON loaded as `Hash` |

A fourth interpreter, `packages/runar-testing/src/interpreter/interpreter.ts`,
operates on the **AST** (pre-ANF) and has stricter coverage (real ECDSA, real
WOTS+/SLH-DSA verification). It is not part of this contract — it predates ANF
and serves test-driven contract development.

### Modes — lenient and strict in all seven SDKs, on-chain authoritative

All seven SDKs ship the three modes:

- **Lenient** (`computeNewState` / `computeNewStateAndDataOutputs`):
  state-transition simulator. Asserts skipped; crypto built-ins
  mocked. Cross-tier parity:
  `conformance/anf-interpreter/cross-interpreter.test.ts`.
- **Strict** (`executeStrict`): asserts enforced (raises
  `AssertionFailureError` on first falsy predicate); crypto built-ins
  still mocked. Cross-tier parity:
  `conformance/anf-interpreter/cross-interpreter-strict.test.ts`.
- **On-chain authoritative** (`executeOnChainAuthoritative`): asserts
  enforced AND crypto built-ins perform real verification against the
  supplied 32-byte BIP-143 sighash:
  - `checkSig(sig, pk)` → ECDSA-verify(sighash, sig, pk) using SEC1
    secp256k1. The signature is in checksig format, DER followed by one
    sighash type byte (stripped); bare DER with no sighash byte aborts, as in
    `Spend` (N-255). Verification is against the raw 32-byte sighash (no extra
    SHA-256), matching the on-chain `OP_CHECKSIG` semantic. A malformed
    encoding (a non-empty signature that is not strict DER or has a high S,
    or a public key that is not 0x02/0x03 + 33 / 0x04 + 65 bytes on the
    curve) ABORTS the run, as `OP_CHECKSIG` does, instead of yielding
    `false` (N-197; `conformance/anf-interpreter/checksig-encoding-abort.test.ts`).
    So does a NON-EMPTY, well-formed signature that does not verify: a node
    rejects it under NULLFAIL (BIP146), so an OR-CHECKSIG arm that must fail
    takes an empty signature (`EMPTY_SIG`), which yields `false` (N-198).
  - `checkMultiSig(sigs, pks)` → `OP_CHECKMULTISIG` as `Spend` runs it
    (N-259): the last signature against the last key first, walking both
    lists toward the first; a verifying signature consumes its key, a key is
    consumed either way, and the check fails once fewer keys remain than
    signatures. Each EXAMINED pair passes the `checkSig` encoding gates and
    aborts on a malformed one (a key never reached is never checked); N > M
    aborts; a failing check with any non-empty signature aborts under
    NULLFAIL. Only an all-empty failing check yields `false`
    (`conformance/anf-interpreter/checkmultisig-onchain.test.ts`).
  - `checkPreimage(preimage)` → `hash256(preimage) == sighash`
    byte-equal.

  Cross-tier parity:
  `conformance/anf-interpreter/cross-interpreter-real-crypto.test.ts`
  (drivers invoked with `--mode=on-chain`; sighash supplied via the
  fixture's `sighash` field).

### `add_raw_output` simulation — supported (pass-through only)

`this.addRawOutput(satoshis, scriptBytes)` emits a Bitcoin output whose
locking script is supplied by the caller as raw bytes. All seven ANF
interpreters now surface these outputs in the result envelope under a
new `rawOutputs` field, **without** introspecting the script bytes — the
simulator cannot, in general, recompute or validate caller-supplied
locking scripts. The rawOutputs entries are pass-through `{satoshis,
script}` records that an off-chain transaction builder splices into the
broadcast tx at the correct position so the compiled
`OP_PUSH_TX`/`extractOutputHash` checks pass.

The result envelope shape is
`{ state, dataOutputs, rawOutputs }` across all seven SDKs, all three
modes (lenient / strict / on-chain authoritative), and all per-driver
output protocols (`conformance/anf-interpreter/drivers/PROTOCOL.md`).
Cross-interpreter parity for `add_raw_output` is exercised by
`conformance/anf-interpreter/inputs/add-raw-output-publish.json` plus
its `expected/` and `expected-strict/` goldens — every SDK driver must
emit byte-equal envelopes.

What is NOT in scope: real-script *validation* of raw-output bytes. The
simulator forwards the bytes as-is; if the caller passed an invalid
locking script, only the on-chain VM catches it.

### When to use which mode

- **Lenient** (`computeNewState` / `computeNewStateAndDataOutputs`) — fast
  iteration on state-transition logic. The canonical pre-call helper used
  by `RunarContract.call(...)` to derive the next state. Skips asserts so
  that a method's post-state is always computable, even when the supplied
  args wouldn't actually pass the on-chain script. **Crypto built-ins are
  mocked.**
- **Strict** (`executeStrict`) — pre-broadcast smoke check that explicit
  `assert(...)` predicates hold. Faster than the on-chain VM and surfaces
  assertion failures with a binding name + method name so the developer
  can pinpoint the failing guard. **Crypto built-ins are still mocked** —
  use this when you trust the signing path but want to validate the
  business-logic guards.
- **On-chain authoritative** (`executeOnChainAuthoritative`) — the
  authoritative pre-broadcast check. Strict assert enforcement PLUS real
  ECDSA verification of `checkSig` / `checkMultiSig` against the supplied
  sighash, PLUS real `SHA256(SHA256(preimage)) == sighash` enforcement of
  `checkPreimage`. Requires a `sighash` parameter, so it is impossible to
  call by accident without supplying the cryptographic inputs the
  verification needs. Use this to validate the exact transaction the
  caller intends to broadcast. A passing run is a strong pre-broadcast check,
  not a guarantee that a node will accept the call: builtins this layer does
  not model (EC ops, WOTS+ / SLH-DSA verifiers; see the per-kind matrix) are
  refused or evaluate to nothing, and consensus and relay-policy limits are not
  checked.

  For a compiled stateful method, pass the transaction's BIP-143 preimage as
  the `txPreimage` argument, its hash256 as `sighash`, and the compiled artifact
  in the context (F-0227). A stateless method that calls `checkPreimage` needs the
  artifact too. In this mode:

  - every `extract*` builtin reads its field from that preimage, at the offsets
    the compiled script splits at. There are no placeholder values, and a
    preimage too short for a field aborts;
  - the call is refused unless the state section of the preimage's scriptCode
    (everything after the first OP_RETURN at an opcode boundary) is exactly the
    serialization of `currentState`. The script reads its state from there, so a
    matching hash alone says nothing about the state you passed;
  - the call is refused unless the rest of the scriptCode is the code of the
    artifact with `constructorArgs`, from after the OP_CODESEPARATOR the method
    checks the preimage at. Otherwise the preimage of another output, with other
    code or another owner, would pass. An inscription in the script is taken over
    from the preimage: it is data, not code. Without the artifact there is
    nothing to compare with, so the call is refused. So is a call where the
    artifact does not say which separator the method checks the preimage at. An
    artifact of an earlier compiler can lack that: compile the contract again. The
    new artifact serves an output already on chain only when the script is the same;
  - every `SigHashPreimage` argument with that hash is compared, each from the
    separator the method checks it at. An argument of another type with the same
    bytes is not;
  - a readonly property takes its initial value or its constructor argument.
    `currentState` cannot set it, because it is part of the script. It is read
    from there only when `constructorArgs` does not reach it;
  - `checkPreimage` is false when the sighash type of the preimage is not the one
    the method uses (`@sighash`, default `ALL|FORKID`). For a method with
    `@bindingVariant all` the call is refused unless the preimage has an `nVersion`
    greater than 1;
  - the mode has one digest, that of the preimage at the point where the method
    checks it. A non-empty signature that covers another one cannot be verified,
    so `checkSig` and `checkMultiSig` refuse the call: when the last byte of the
    signature is not the sighash type of the preimage, and when the method checks
    the signature before the preimage. In a method without a preimage argument,
    such as P2PKH, the type of the digest is unknown and the byte is not checked;
  - a method that reaches an `asm()` span is refused, because the span is not
    interpreted;
  - a parameter and a property of the same name are two values, in every mode;
  - the operand of every `checkPreimage` must be such an argument, directly or
    through a local, a branch or a private helper. Another value with the same
    bytes, such as one built in the method body, is refused: that check may cover
    another part of the script;
  - a method that creates a continuation is refused at the compiler's final
    hashOutputs check. The interpreter cannot rebuild the continuation scripts,
    and it does not skip the check. Terminal methods run to the end.

  The refusals throw `OnChainUnverifiableError`, a subclass of
  `AssertionFailureError` (`OnChainUnverifiableException` in Java; an
  `AssertionFailureError` with a `Reason` in Go, and with the reason in
  `binding_name` in Rust; `error.AssertionFailure` with
  `AssertionFailureInfo.reason` in Zig). Shared vectors:
  `conformance/sdk-preimage/`.

---

## Per-kind behaviour matrix

The 18 ANF value kinds defined in `packages/runar-ir-schema/src/anf-ir.ts` and
how each interpreter handles them. Cells cite the most relevant `file:line` in
each implementation.

| ANF kind | TS SDK | Zig SDK | Java SDK |
|---|---|---|---|
| `load_param` | env lookup (`anf-interpreter.ts:145`) | env lookup (`sdk_anf_interpreter.zig:145`+) | env lookup (`AnfInterpreter.java:259`) |
| `load_prop` | env lookup (`anf-interpreter.ts:148`) | env lookup | env lookup (`AnfInterpreter.java:260`) |
| `load_const` | returns value, resolves `@ref:` aliases (`anf-interpreter.ts:151-158`) | returns value | returns value (`AnfInterpreter.java:263-269`) |
| `bin_op` | concrete (`anf-interpreter.ts:160-166` → `evalBinOp:270`) | concrete | concrete (`AnfInterpreter.java:270-276` → `evalBinOp:429`) |
| `unary_op` | concrete (`anf-interpreter.ts:168-169`) | concrete | concrete (`AnfInterpreter.java:277-282`) |
| `call` | dispatched to `evalCall` (`anf-interpreter.ts:171-172` → `:348`) | dispatched | dispatched to `evalCall` (`AnfInterpreter.java:283-289` → `:486`) |
| `method_call` | concrete with private-method body inline (`anf-interpreter.ts:174-182`) | concrete | concrete (`AnfInterpreter.java:290-296` → `evalMethodCall:376`) |
| `if` | concrete branch eval (`anf-interpreter.ts:184-197`) | concrete | concrete (`AnfInterpreter.java:297-309`) |
| `loop` | concrete bounded loop with iterVar binding (`anf-interpreter.ts:199-213`) | concrete | concrete (`AnfInterpreter.java:310-325`) |
| `assert` | **skipped by default**; in `executeStrict` mode throws `AssertionFailureError` on the first falsy predicate (`anf-interpreter.ts:298-307`) | **skipped by default**; in `executeStrict` mode returns `error.AssertionFailure` on the first falsy predicate (`sdk_anf_interpreter.zig:444-456`) | **skipped by default**; throws `AssertionFailureException` in `executeStrict` mode (`AnfInterpreter.java:326-337`) |
| `update_prop` | mutates `env` + `stateDelta` (`anf-interpreter.ts:220-225`) | mutates state map | mutates `env` + `stateDelta` (`AnfInterpreter.java:338-344`) |
| `add_output` | extracts state values into `stateDelta` (`anf-interpreter.ts:227-241`) | extracts | extracts (`AnfInterpreter.java:345-360`) |
| `add_data_output` | records to `dataOutputs[]` (`anf-interpreter.ts:243-252`) | records | records (`AnfInterpreter.java:361-369`) |
| `add_raw_output` | **recorded** — pushed to `rawOutputs[]` and to the ordered state-class `outputs[]` (`anf-interpreter.ts:577+`) | **recorded** (`sdk_anf_interpreter.zig:1012+`) | **recorded** — pushed to `rawOutputs` and `outputs` (`AnfInterpreter.java:961+`) |
| `check_preimage` | answers `true`; in on-chain mode compares hash256(preimage) with the sighash | the same | the same |
| `deserialize_state` | **skipped**; on-chain mode has compared the state in the preimage before the first binding (F-0227) | as TS | as TS |
| `get_state_script` | **skipped** (`anf-interpreter.ts:257`) | **skipped** | **skipped** (`AnfInterpreter.java:57`) |
| `array_literal` | **handled** — the env-resolved `elements` values, in order (`anf-interpreter.ts`, `case 'array_literal'`, N-259); enables real-crypto `checkMultiSig` | **handled** — collects the env-resolved values for each `elements` ref into an `ANFValue.array` (`sdk_anf_interpreter.zig:550+`); enables real-crypto `checkMultiSig` | **handled** — a `List` of the env-resolved `elements` values (`AnfInterpreter.java`, `case "array_literal"`, N-259) |

### Raw stack bytes must follow the value across an ALIAS (NEW-006)

All seven interpreters carry each numeric byte-array op's (`& | ^ << >> ~`)
REAL stack bytes in a per-binding side map, so a chained length-sensitive op
sees the operand's true — possibly NON-minimal — width instead of re-deriving
it from the numeric value. `2 << 8` leaves a 1-byte `0x00` on the stack; the
minimal encoding of `0` is zero bytes, and `OP_AND`/`OP_OR`/`OP_XOR` abort on a
width mismatch.

In on-chain mode the map also holds an entry for each preimage argument that was
compared with the contract's script. `checkPreimage` accepts an operand only if
it has an entry. The numeric operand gate skips ByteStrings.

Five ANF kinds produce a name whose value IS another binding's stack slot. The
side-map entry MUST follow the value across each of them, and MUST be CLEARED
when the source has no entry (the slot then holds a freshly pushed, minimal
value, and a stale entry from an earlier binding of the same name would be read
as this slot's width — a silently wrong value rather than an abort):

| alias | source of the bytes |
|---|---|
| `load_const` with value `"@ref:<name>"` — what every local rebind lowers to | `<name>` |
| `if` | the LAST binding of the TAKEN branch |
| `loop` | the LAST binding of the body |
| `update_prop` | the binding it writes, stored under the property name (F-0488) |
| `load_prop` | the property name (F-0488) |

The bytes of every property also cross a `method_call` boundary, into the helper
and back out.

`packages/runar-compiler/src/passes/05-stack-lower.ts` renames or copies the
stack slot in all five cases and emits no `OP_BIN2NUM`. So
`this.v = x >> n; this.v = this.v + 1n;` with `x = 1`, `n = 1` aborts on chain:
`OP_1ADD` refuses the one-byte `0x00`. An earlier version of this document said
the property slot holds the minimal encoding. That was wrong; the spends in
`src/__tests__/f0488-property-raw-bytes.test.ts` show it on the real engine.

A width ends with the call. The continuation serializes each number at a fixed
width and the next call reads it back through `OP_BIN2NUM`.

### Per-kind behaviour for the four ANF-only SDKs

The Go, Rust, Python, and Ruby SDKs implement the lenient AND strict modes
of the contract with the same per-kind contract as the TS / Zig / Java
reference: `assert` (the dedicated kind) and `call(assert, ...)` (the call
lowering) both raise `AssertionFailureError` on a falsy predicate when the
strict entry point is invoked. Cross-tier strict parity is enforced by
`conformance/anf-interpreter/cross-interpreter-strict.test.ts`; each
non-TS SDK ships a strict-mode driver under
`conformance/anf-interpreter/drivers/<lang>/` that the harness invokes with
`--mode=strict`. Real-crypto mode (`executeOnChainAuthoritative`) is still
TS-, Java-, and Zig-only; cross-tier real-crypto parity is exercised
per-SDK in unit tests, not in the cross-interpreter golden suite.

| Kind | Go (`anf_interpreter.go`) | Rust (`anf_interpreter.rs`) | Python (`anf_interpreter.py`) | Ruby (`anf_interpreter.rb`) |
|---|---|---|---|---|
| `load_param` / `load_prop` | 186 / 190 | 293 / 298 | 145 / 148 | 143 (combined) |
| `load_const` | 194 | 303 | 151 | 146 |
| `bin_op` | 202 | 314 | 158 | 151 |
| `unary_op` | 209 | 324 | 166 | 159 |
| `call` | 215 | 332 | 173 | 166 |
| `method_call` | 224 | 341 | 177 | 170 |
| `if` | 268 | 380 | 181 | 174 |
| `loop` | 293 | 406 | 191 | 182 |
| `assert` (skipped lenient) | 314 | 431 | 205 | 201 |
| `update_prop` | 318 | 433 | 208 | 204 |
| `add_output` | 326 | 442 | 215 | 210 |
| `add_data_output` | 350 | 460 | 230 | 228 |
| on-chain-only kinds (skipped) | 367 | 471 | 241 | 239 |
| `array_literal` | handled (N-259) | handled (N-259) | handled (N-259) | handled (N-259) |

These four SDKs ship both lenient and strict modes; the strict entry
point (`ExecuteStrict` / `execute_strict`) raises `AssertionFailureError`
on the first falsy `assert(...)` predicate (carrying `methodName` plus the
ANF binding name). Real-crypto mode (`executeOnChainAuthoritative`) is
still TS / Java / Zig only; when it lands, this matrix should grow
`checkSig` / `checkMultiSig` / `checkPreimage` real-crypto rows for each.

### Summary of intentional skips

- **On-chain-only kinds** (`check_preimage`, `deserialize_state`, `get_state_script`): in lenient and strict mode `check_preimage` answers `true` and the other two are skipped. In real-crypto mode `check_preimage` compares `hash256(preimage)` with the sighash, like the `checkPreimage(preimage)` call. The state and the code in the preimage are checked once, before the first binding (F-0227, see "When to use which mode"), so the other two are skipped there too. **`add_raw_output` is NOT among them** — R-198: this list, the per-kind table and the "out of scope" note below all said it was skipped, while the section above them ("`add_raw_output` simulation — supported (pass-through only)") and every implementation said otherwise. The implementations win: TS, Zig and Java each record the output and append it to the ordered state-class list so a transaction builder can emit it at the right index (finding G1).
- **`assert`**: all three SDKs skip by default and enforce in `executeStrict` / `executeOnChainAuthoritative` — TS throws `AssertionFailureError`, Zig returns `error.AssertionFailure`, Java throws `AssertionFailureException`. The two strict modes both enforce explicit `assert(...)` predicates; only `executeOnChainAuthoritative` additionally verifies `checkSig` / `checkMultiSig` / `checkPreimage` against the caller-supplied sighash.
- **`array_literal`**: every SDK materializes the binding's `elements` values as a list (N-259; Zig did first), so a contract that builds its multisig sigs/pks lists in the body via `array_literal` works under real-crypto in all seven. Before N-259 six SDKs left it undefined and on-chain `checkMultiSig` answered false for every input.

## Builtin function call behaviour

`evalCall` handles ~110 user-callable built-ins. Highlights that are part of the contract:

| Function | TS SDK | Java SDK | Zig SDK |
|---|---|---|---|
| `checkSig` (lenient + strict) | mocked → `true` | mocked → `true` | mocked → `true` |
| `checkSig` (real-crypto) | real ECDSA via `@bsv/sdk` `PublicKey.verify(sighash, sig)` (`anf-interpreter.ts` → `verifyEcdsa`) | real ECDSA via BouncyCastle `ECDSASigner.verifySignature(sighash, r, s)` (`AnfInterpreter.java` → `verifyEcdsaReal`) | real ECDSA via `bsvz.crypto.verifyDigest256RelaxedSec1(pk, sighash, der)` (`sdk_anf_interpreter.zig` → `verifyEcdsaReal`) |
| `checkMultiSig` (lenient + strict) | mocked → `true` | mocked → `true` | mocked → `true` |
| `checkMultiSig` (real-crypto) | `OP_CHECKMULTISIG` order + encoding gates + NULLFAIL (`verifyMultiSig`, N-259) | same (`verifyMultiSigReal`) | same, over `ANFValue.array` of `bytes` (`verifyMultiSigReal` in `sdk_anf_interpreter.zig`) |
| `checkPreimage` (lenient + strict) | mocked → `true` | mocked → `true` | mocked → `true` |
| `checkPreimage` (real-crypto) | `hash256(preimage) == sighash` byte-eq (`verifyPreimage`) | `hash256(preimage) == sighash` byte-eq (`verifyPreimageReal`) | `hash256(preimage) == sighash` byte-eq (`verifyPreimageReal`) |
| `sha256`, `hash256`, `hash160`, `ripemd160` | real, deterministic (`hashFn`) | real, deterministic via `MockCrypto` | real, deterministic via `bsvz.crypto.hash` |
| `sha256Finalize` (D11, all seven SDKs) | real FIPS 180-4 padding + 1-2 compressions; refuses (throws) a non-32-byte state, more than 119 remaining bytes, msgBitLen outside [0, 2^64), or msgBitLen that is not 8 * remaining length plus a multiple of 512, with the shared `sha256Finalize: ...` diagnostics | same (throws `IllegalArgumentException`) | same; refusal is `error.ScriptNumberError` (no message channel) |
| `sha256Compress` (D16, all seven SDKs) | real FIPS 180-4 single-block compression; refuses (throws) a state that is not 32 bytes or a block that is not 64, with the shared `sha256Compress: ...` diagnostics | same (throws `IllegalArgumentException`) | same; refusal is `error.ScriptNumberError` (no message channel) |
| `assert` (as a `call.func`) | skipped lenient; enforced strict + real-crypto | skipped lenient; enforced strict + real-crypto | skipped lenient; enforced strict + real-crypto |
| EC ops (`ecAdd`, `ecMul`, …) | not implemented in this layer | not implemented | not implemented |
| WOTS+ / SLH-DSA verifiers | not implemented | not implemented | not implemented |
| Math/byte ops (`abs`, `min`, `max`, `cat`, `substr`, `len`, …) | concrete | concrete | concrete |

A built-in that `evalCall` does not model is handled differently per tier. The TS interpreter throws `ANF interpreter does not model the builtin '<name>'` (fail closed, A-3 / NEW-006), the Ruby interpreter raises the same message, the Rust interpreter returns a "not modelled" error and the Zig interpreter returns `error.NotModelled`: a state field or data output derived from the builtin cannot silently be wrong. The Go, Java and Python interpreters instead return nil / null / None for it, so a value that reaches a state field gives a continuation the covenant refuses at broadcast. This is a known divergence, not an agreed default. Cross-implementation parity is asserted by `conformance/anf-interpreter/cross-interpreter.test.ts` over the curated case list — every fixture is run through TS in-process plus the Java / Zig / Go / Rust / Python / Ruby driver subprocesses (see `conformance/anf-interpreter/drivers/`), and every output must equal the TS-pinned golden byte-for-byte. Strict + real-crypto modes are exercised by per-SDK unit tests in `packages/runar-sdk/src/__tests__/anf-interpreter-{strict,real-crypto}.spec.ts`, the Zig `executeOnChainAuthoritative — *` tests in `packages/runar-zig/src/sdk_anf_interpreter.zig`, and `AnfInterpreterRealCryptoTest` in `packages/runar-java/src/test/java/runar/lang/sdk/`.

## Output contract

All three interpreters produce a tuple of:

1. **`state` / `newState`** — a map of property name → resolved value, accumulating every `update_prop` and `add_output` `stateValues` extraction in evaluation order.
2. **`dataOutputs`** — an ordered list of `{satoshis: bigint, script: string}` records, one per `add_data_output` binding executed.

3. **`rawOutputs`** — an ordered list of `{satoshis, script}` records, one per `add_raw_output` binding executed, mirrored into the ordered state-class `outputs` list so a builder can place it at the correct source-order index (finding G1).

`add_raw_output` IS recorded, in every interpreter that implements the kind. This paragraph previously said the opposite and called it "a documented gap" (R-198); the code it describes — `anf-interpreter.ts:577`, `AnfInterpreter.java:961`, `sdk_anf_interpreter.zig:1012` — has recorded it since finding G1. What the interpreters do NOT do is introspect the caller-supplied script bytes; they forward them verbatim.

`get_state_script` returns nothing — simulation does not synthesize the
continuation locking script. The on-chain runtime handles that via
`OP_CODESEPARATOR` and the stateful continuation pattern.

## Known divergences (caught by the parity test)

- **`assert` strictness**: all three SDKs default to lenient (asserts skipped) and opt in to strict via a separate entry point — TS `executeStrict` (throws `AssertionFailureError`), Zig `executeStrict` (returns `error.AssertionFailure`), Java `executeStrict` (throws `AssertionFailureException`). The parity test runs all three in lenient mode by default so they behave identically; strict-mode parity is exercised by per-SDK unit tests rather than the cross-interpreter golden suite.
- **Real-crypto coverage parity**: `executeOnChainAuthoritative` lands real ECDSA + real preimage verification on TS / Zig / Java with matching shapes. Every SDK's `checkMultiSig` runs `OP_CHECKMULTISIG` in `Spend`'s order with the encoding gates and NULLFAIL (N-259); real-crypto multisig parity across all seven, against `Spend`, is pinned by `conformance/anf-interpreter/checkmultisig-onchain.test.ts`.
- **`array_literal`**: every SDK materializes the list (N-259). ANF goldens that exercise `array_literal` bindings produce identical `{state, dataOutputs}` outputs because the array's only consumer is `call(checkMultiSig)`, which returns `true` in lenient mode regardless.

## Future directions

- The Lean Eval reference (`runar-verification/`) will define the canonical
  semantics. When it lands, this document should be re-derived from Lean
  rather than from the seven implementations.
- All seven SDKs ship lenient + strict modes; both are exercised by
  `cross-interpreter.test.ts` and `cross-interpreter-strict.test.ts` (each
  is 7 SDKs × 6 fixtures = 42 tests). Real-crypto mode is available in the
  TS / Java / Zig SDKs only — see the Interpreters table above. Go / Rust /
  Python / Ruby have no real-crypto entry point; it is exercised by per-SDK
  unit tests on the TS / Java / Zig stacks, and a production pre-broadcast
  check on the other four has to rely on `executeStrict` plus on-chain
  verification.
- `add_raw_output` simulation is IMPLEMENTED as pass-through recording, not out
  of scope — see the per-kind matrix (R-198 corrected this line, which
  contradicted both the code and the section above it).
- (`array_literal` element resolution has landed in every SDK — N-259; see
  the per-kind matrix.)
