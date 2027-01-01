# Changelog

All notable changes to Rúnar are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security and byte-breaking compiler changes since 1.0.0-rc.1

All seven compilers. Scripts compiled by 1.0.0-rc.1 or earlier do not have these fixes, and an output already on chain
keeps the script it was created with. This list is not complete.

- **Security, BREAKING (BUG-100):** `checkPreimage` did not bind the pushed preimage to the spending transaction, so a
  spender could supply a preimage of their own choosing and get past a covenant. The script now derives the OP_PUSH_TX
  signature from the preimage itself. Unlocking scripts no longer carry that signature.
- **BREAKING (bytes):** the binding block is 422 bytes by default. Every script that calls `checkPreimage` changed, more
  than once: 760 bytes, then 428, then 422. A new `/** @bindingVariant all */` marker on a public `.runar.ts` method
  picks a 376-byte block that needs a spending transaction with `nVersion` greater than 1. See `@bindingVariant` in
  `docs/language-reference.md`. SDKs up to 1.0.0-rc.1 build `nVersion` 1 transactions, so in most cases an output of an
  `all` method cannot be spent through them. The current SDKs build version 2 when the artifact has the
  `bindingVariant` field (F-0901, below); compile an older artifact again to get it.
- **Security, BREAKING (BUG-101):** `blake3Compress` and `blake3Hash` computed a non-standard BLAKE3: both read words
  big-endian, and `blake3Hash` also used a fixed `block_len` of 64. Both are little-endian now. `blake3Hash` uses the
  real message length, so it gives the standard digest for messages of 0 to 64 bytes. `blake3Compress` still uses
  `block_len` 64, so it gives the standard digest only for a full 64-byte block with the BLAKE3 IV as chaining value.
- **Security, BREAKING (bytes):** `ecAdd(P, P)` returned a wrong point, so a contract that doubled a point this way
  could not be spent as intended.
- **Security, BREAKING (SLH-DSA):** the verifiers for 128f, 192s, 192f, 256s and 256f rejected valid signatures.
  Verification later changed again for all six sets (the signer and the script together): a signature from the
  1.0.0-rc.1 TypeScript, Go or Rust signer does not verify in a new script, and a new signature does not verify in an
  rc.1 script. An rc.1 128s output needs its rc.1 key and one of those rc.1 signers; the rc.1 Python signer never
  matched the rc.1 script.
- **Security, BREAKING (D25):** two UTXOs of one stateful contract, spent in one transaction and reaching the same next
  state, could share one continuation output, leaving the second input's value as change for anyone. Every default
  continuation is now bound to its input. Some contracts now default to `SIGHASH_SINGLE` and some carry an extra
  `_spentOutpointHash` state field. See "One continuation per input (D25)" in `docs/language-reference.md`, and the
  `SIGHASH_SINGLE` entry below.
- **Security, BREAKING (D26):** a height gate such as `extractLocktime(p) >= deadline` was passed at once by any
  `nLockTime` of 500000000 or more. A lower-bound compare on a locktime is now a compile error unless the same path
  asserts the domain, for example `extractLocktime(p) < 500000000n`. A bound that is a timestamp literal
  (`>= 1700000000n`) needs no separate assertion.
- **Security, BREAKING (F-0459):** the locktime rule above read only lower-bound compares, so the same height gate in
  another spelling still compiled with no domain assertion, and any past timestamp passed it. `assert(!(lt < H))`,
  `within(lt, H, max)`, `max(lt, H) === lt`, `-lt <= -H`, `if (lt < H) { assert(false); }` and their variants through
  locals, helpers, ternaries, `&&` and `||` are now the same compile error in all seven compilers, from source and from
  `--ir`. `--ir` input also refuses a gate on a method parameter that was reassigned to a locktime. Where the compiler
  cannot tell, it refuses: assert `lt < 500000000n` (or `lt >= 500000000n`) directly on the same path. That covers
  these shapes, which were accepted before and now need the assertion even when nothing in them is a lock: storing a
  locktime in a property or committing it in an output; `if (lt < deadline) {...}` and `lt < deadline ? a : b`;
  `assert(lt === w)` in a method that also gives `w` a lower bound, encodes it or stores it; an equality with an
  encoding of a number computed from the locktime; a locktime, or a number computed from it, as an operand of `&`, `|`,
  `^`, `~` or on the left of `<<`, `>>` (the script aborts when `&`, `|`, `^` get numbers of unequal byte length); and a
  boolean local such as `const ok = lt < deadline && checkSig(...)`, whose right side can abort. In a contract that uses
  `&`, `|`, `^`, `~`, `<<` or `>>` anywhere, every operator and builtin in such a right side, or in a ternary or `if` arm,
  counts as able to abort: these operators can leave a number that is not minimally encoded. A locktime read by
  slicing the raw preimage instead of `extractLocktime` is still not recognised. Contracts that still compile keep their
  bytes.
- **BREAKING (D27):** in a method that declares its own outputs, a state write after the path's last `addOutput` never
  reached the chain. It is now a compile error.
- **Security, BREAKING (F-007):** `verifySP1FRI` is refused at compile time. The verifier it compiled to never checked the
  per-query openings, folding or final polynomial, so it accepted a garbage proof. The 0.5.0 entry presents it as shipped.

### Native contract tests: the runtimes refuse more of what the script refuses

- Fixed: the hash, `bin2num` and `reverse_bytes` builtins of the Ruby runtime refuse a String that is not hex or has an
  odd number of digits. They returned a digest or number for other bytes. `sha256_finalize` in the Python runtime names its
  limit of 119 remaining bytes (F-0519).
- **F-1191 (all six native packages): the compile check runs fixed-array
  expansion and ANF lowering.** `CompileCheck` / `compile_check` stopped after
  the type check (Rust and Java also expanded fixed arrays), so a contract that
  only ANF lowering refuses, such as one with a loop that counts the wrong way,
  passed its compile-check test and then did not compile. The check now goes
  through the compiler's own passes. Stack lowering still does not run, so the
  few refusals there (a stack deeper than the limit, for example) show only in a
  full compile. In Zig, `CompileCheckStage` has a new member, `lower`.
- **F-0896 (Rust, Python, Ruby, Zig, Java, runar-lang): the Merkle root builtins
  refuse what the script refuses.** `merkleRootSha256` / `merkleRootHash256` took
  any depth, index and proof length: a proof for leaf 2 of a depth-2 tree was also
  a proof for index 6, and surplus proof bytes were ignored. They now refuse a
  depth outside 1 to 64, an index outside `[0, 2^depth)`, and a proof that is not
  `32 * depth` bytes, as the Go runtime already did. The Java builtin also hashes
  a leaf that is not 32 bytes whole, as the script does.
- **F-0395 (Go, Java, Python): curve builtins refuse more of what the script
  refuses.** Go: `Bn254G1Add` and `Bn254G1Negate` panic on a point that is not 64
  bytes with both coordinates below p, `Bn254G1OnCurve` is false for one, the
  `Bn254Field*` functions panic on an operand outside `[0, p)`, and the
  `Bn254MultiPairing*` functions are false for a G2 limb outside `[0, p)`. Java and
  Python: the P-256 and P-384 verifiers are false for a public key with x >= p.
  Java: `new Point(0, 0)` and `ecMakePoint(0, 0)` are the point at infinity, as the
  script's 64 zero bytes are.
- **F-1197 (Python): every builtin the compiler accepts has a native definition.**
  New in `runar`: `p256_*` and `p384_*` `add`, `mul`, `mul_gen`, `negate`,
  `on_curve` and `encode_compressed`; `split`, `left`, `right`, `to_byte_string`,
  `build_change_output` and `exit`; `extract_hash_sequence`,
  `extract_input_index`, `extract_outputs` and `extract_sig_hash_type`. A contract
  that used one of them failed at import under pytest. The `bn254G1*` builtins stay
  Go only.
- **F-0721 (Python, Ruby): every example contract loads and runs natively.**
  Python gains `Bool`. Ruby gains `FixedArray`, `split`, `int2str`,
  `requireOutputP2PKH` and the `p256_*` / `p384_*` point builtins, and an array
  initializer is copied for each instance: a write used to change the default of
  the class. In both, an index outside a FixedArray now raises, as the script
  fails; `-1` used to select the last element. The Python `R1K1Wallet` example
  compared bytes with a `str`, which is never equal; it uses a bytes literal now
  and compiles to the same script. A load test in `examples/python` and
  `examples/ruby` covers every example. Not covered: the Ruby runtime still has no
  `bb_ext4_*` (Baby Bear extension field, a Go-tier family).
- **F-0977: a native test no longer passes on preimage data that nobody supplied.**
  Java: every `extract*(SigHashPreimage)` builtin throws `IllegalStateException`
  when the simulator call has no preimage; it used to answer amount 10000,
  nLockTime 0, nSequence 0xfffffffe and so on. Go, Rust, Python, Ruby and Java:
  `extractPrevOutputScript`, `requireOutputP2PKH` and `currentBlockHeight` make the
  assertion of the compiled script on a witness the test sets, as Zig already did,
  and fail without one. They used to return an empty value, do nothing, or return
  0. The other extractors in Go, Rust, Python, Ruby and Zig still return their
  documented fixed test values; the documentation now calls amount, nLockTime and
  nSequence placeholders. Go `ResetMocks` and Python `reset_mocks` undo every mock setter.
- **F-1190: nLockTime and nSequence can be set in native tests.** Go
  `SetMockLocktime` / `SetMockSequence`, Rust and Python `set_mock_locktime` /
  `set_mock_sequence`, Ruby `Runar::Builtins.mock_locktime` / `mock_sequence`, Zig
  `setMockSequence`. The Go, Rust, Java and Zig Auction tests now refuse a close
  with a final input and one with a timestamp nLockTime.

### All SDKs: a mainnet deploy from a published test key is refused (F-1693)

- **F-1693: a mainnet deploy can no longer pay from, or send its change to, a published
  test key.** `RunarContract.deploy` in all seven SDKs refuses, before it looks for
  coins, when the funding address or the change address belongs to one of the test keys
  that the SDKs ship (Alice, Bob and the others). Anyone can spend from those addresses.
  The key hash is compared, so the testnet address, the public key and the hash of such a
  key are refused too. The check applies unless the provider reports `testnet` or
  `regtest`; any other name counts as mainnet. A call is not refused, so coins can still
  be moved out. The Java `Provider` interface gains `getNetwork()`. Its default is empty,
  which counts as mainnet, so a custom test provider overrides it. In Python, Ruby and
  TypeScript, a custom provider must implement its network method (`get_network` or
  `getNetwork`): `deploy` calls it now, and fails without it.

### Examples and preimage-binding suite (F-0851, F-0950)

- Fixed: the Auction examples said that bidding ends at a block height. It does not: a bid is possible until the auctioneer
  closes, and `deadline` is the first height at which `close` can confirm. Comments only, no script changes (F-0851).
- Tests: the preimage-binding proof covers every sighash flag the compiler accepts. `0xC1` (`ALL|ANYONECANPAY|FORKID`),
  `0x42` and `0xC2` (`NONE`) were emitted without one; all reject a forged preimage. A compiled contract is now spent with
  a genuine and a forged preimage too, and every tier must emit that same script (F-0950).

### All SDKs: spends of `@bindingVariant all` methods use nVersion 2 (F-0901)

- Fixed: every SDK built an `nVersion` 1 transaction for a call to an `@bindingVariant all` method. Nodes do not relay
  about half of those spends and refuse about half as invalid, so an output of such a method could not be spent through
  an SDK in most cases. The SDKs now build version 2 for these methods, and a state derived from `extractVersion` uses
  that version. Every other transaction stays at version 1, with the same bytes.
- Added: all seven compilers write `bindingVariant: "all"` to `abi.methods[]` for a method that uses this construction.
  No other artifact changes. An older artifact does not have the field, and the SDKs still build version 1 for it:
  compile the contract again. That also works for an output already on chain, if the script is still the same.
- Changed: `buildContractUnlock` and `assembleMultiContractCall` in the TypeScript SDK. The first refuses an `all`
  input in a transaction at version 1 or lower. The second builds version 2 when an input needs it.
- Fixed: the Go SDK could not call a method that stores `extractVersion` in its state. It panicked.
- Fixed: `finalizeCall` in the Go, Rust, Python and Ruby SDKs reports that version too when the provider cannot return the
  broadcast transaction. It always reported 1.
- **BREAKING (Rust source):** the public structs `AbiMethod` (`binding_variant`), `CallTxOptions` (`version`) and
  `TxFields` (`version`) have a new field, so a struct literal that lists every field must add it.

### All SDKs: a parameter with the name of a property

- Fixed: when a public method did not reassign a parameter that has the name of a property, the interpreter in every SDK
  kept one value for the two. `add(count)` with `this.count = this.count + count`, state 10 and argument 3 gave 6, not
  13. A call then built a continuation that the script refuses. `executeOnChainAuthoritative` refused the honest call
  and could accept another one. The parameter and the property are now two values, as in the script.

### All compilers: source map positions after a raw byte span (F-0197)

- Fixed: `opcodeIndex` in the source map counted a raw byte span as one opcode. The span can be the `checkPreimage`
  binding block, which holds 318 opcodes, or the body of an `asm()` call. Every mapping after such a span pointed too
  early, so `runar debug` showed the wrong source line and stopped at breakpoints in the wrong method. All seven
  compilers now count each opcode in the span. Script bytes do not change.
- Recompile a stateful contract to get a correct source map. An artifact from an earlier compiler keeps its old map.

### Native contract tests: Script semantics for operators (F-0199)

- **BREAKING (tests):** in Python, Ruby and Java (`Bigint`), the operators `<< >> & | ^ ~ / %` in a contract that runs
  as native code follow the compiled script. They used the host language's integer rules, so a native test could pass
  where the script fails. A test that expected the host result, or a pass where the script aborts, now fails. Contract
  source and compiled scripts do not change.
- Python and Ruby read the contract's source to do this. Python refuses any contract class whose source is not readable;
  Ruby refuses one that uses these operators.
- At the end of a public method the state holds minimal numbers again, as the next spend reads them. In Java this needs
  `ContractSimulator`.
- Java: `Bigint.value()`, `equals` and the comparisons throw `ArithmeticException` when a byte operator left bytes that
  are not a minimal script number. `Bigint.mod` of a negative dividend is negative, as `OP_MOD` gives.
- **BREAKING (tests):** Go, Rust and Zig contracts, and TypeScript contract classes run natively, get the same semantics
  by rewriting the contract when the test is built. Each needs a setup, and a contract run without it is refused:
  - Go: `func TestMain(m *testing.M) { runar.TestMain(m) }` in the contract's package. `go test -cover` is refused there,
    and so is a `go test -c` binary run outside that directory.
  - Rust: `runar::native_contract! { #[path = "X.runar.rs"] mod contract; }` instead of the bare `mod`.
  - TypeScript: `scriptOperators()` from `runar-lang/vitest` in the vitest `plugins`. `TestContract` needs nothing.
  - Zig: build the test from `scriptOperators()` in `runar-zig`'s `build.zig`.
  The limits are in "Native operators are not Script operators" in `docs/testing-guide.md`.
- `runar-lang` (Rust) needs Rust 1.88 or newer; it was 1.87.
- `num2bin` in Python, Ruby, TypeScript (`runar-lang/runtime`) and Zig fails on a negative size, and in the first three
  on a size too small for the number, as `OP_NUM2BIN` does. It truncated or returned an empty string.
- Go `Safediv` and `Divmod` panic on the smallest int64 divided by -1 instead of wrapping. Rust and Zig `safemod` return
  0 there instead of overflowing.

### Release and packaging (F-0213, F-0285, F-0287, F-0295)

- `runar init` (TypeScript) depends on the `runar-*` release line of the CLI that wrote the project, not `^0.5.0`, and
  takes the CLI's own `vitest` range.
- `scripts/bump-version.sh` and `scripts/release.sh` run under GNU `sed` and `mktemp` as well as BSD.
- The repository needs Node.js 22.12 or newer (`engines.node` said 20). The READMEs and `CONTRIBUTING.md` say the same.
- A version bump now moves the `compilers/go` requirement in `packages/runar-go/go.mod` and `integration/go/go.mod`.
  It stayed at the previous version. `go get` of the Go modules is still not supported.
- `runar-zig` is installed as a path dependency on a checkout. The documented release archive URL named a tag that no
  release creates, and the repository root is not a Zig package.

### All compilers: a string literal with an escape is refused (F-0426)

- **BREAKING:** a `\` in a string literal of a `.runar.rs`, `.runar.rb` or `.runar.zig` source is refused. Several
  compilers dropped the backslash and kept the next character, so `"a\bcd"` compiled to the bytes `ab cd`. The Rust
  compiler also refuses an escape in a `.runar.ts` source now, as the other six compilers did; it compiled `'8\8ac'` to
  the bytes `88 ac`. `.runar.go` and `.runar.py` still decode an escape as their language does.
- **BREAKING:** the TypeScript, Go, Rust, Zig and Ruby compilers refuse a bare string in a `.runar.java` source, as the
  Python and Java compilers did. `"0000"` compiled to the two bytes `00 00`; in Java it is four characters. Write
  `ByteString.fromHex("0000")`.

### All compilers: a loop in one arm of an `if` / `else` compiles (#280)

- An `if` with an `else` was refused when an arm assigned an outer local only inside a `for` loop and neither arm
  assigned a local or a property outside one, as in `if (c) { } else { for (...) { x = 2n; } }`. All seven compilers
  now compile it. No in-repo contract compiles to different bytes.

### All compilers: `data[i]` on a ByteString is defined (F-1420)

- `data[i]` on a `ByteString` (or `PubKey`, `Sha256`, ...) is the unsigned value, 0 to 255, of the byte at index `i`,
  typed `bigint`. The script fails when there is no byte at `i`. All seven compilers emit the same script. Before, the
  Ruby, Java and Zig compilers refused it, and the other four gave it no type, so `data[0n] === 1n` did not compile.
  A script that compiled before does not change.
- **BREAKING (source):** these compiled in the TypeScript, Go, Rust and Python compilers and are now refused, because a
  byte is a number: `const b: ByteString = data[i]`, `assert(data[i])`, `!data[i]`. Write `substr(data, i, 1n)` for the
  first and `data[i] !== 0n` for the others. Indexing a value that is neither a `ByteString` nor a `FixedArray` is
  refused too, for example `cells[0n][1n]` on a `FixedArray<bigint, 2>`.
- Fixed: the SDKs' ANF interpreters evaluate `data[i]`. The Go, Python and Java ones left the state field empty; the
  TypeScript, Rust, Ruby and Zig ones refused the call.
- Fixed (native tests): `data[i]` in a contract run as native code is the byte the script reads. In TypeScript and Ruby
  it was one hex digit, and in Python `data[-1]` was the last byte, where the script fails.
- The conformance fixture `bytestring-index` pins the script, and `pnpm run conformance:anf-parity` runs the read in all
  seven SDK interpreters.

### All compilers: source map covers a statement after a helper call (F-0622)

- After a call to a private helper that adds an output, the rest of the statement had no line in the source map of the
  TypeScript, Go, Rust, Python, Ruby and Java compilers. It has the line of the statement now. No script changes.

### All compilers: warning for a repeated key in `checkMultiSig` (F-0935)

- A key listed twice in one `checkMultiSig` list counts as two keys, so its holder can supply two of the required
  signatures. The seven compilers print a warning for it now. It is not an error, because a repeated key is a valid way
  to give a signer more weight. No script changes. The language reference says so too.

### `runar-ir-schema`: README and types match the wire format (F-1573, F-1574, F-1634)

- The README lists every ANF kind, Stack IR operation and artifact field, and says that no compiler and no SDK calls the
  schema validators. `StackMethod` declares `usesCodePart` and `needsCodeSeparator`, which the compiler sets.

### `TestContract` runs the compiled script too (F-0214)

- **BREAKING (`runar-testing`):** `TestContract.call` used to run the contract in the interpreter only, so a test could
  pass while the deployed script did the opposite. It now also spends the compiled locking script on `@bsv/sdk`'s
  `Spend` and throws `ScriptDisagreementError` when the verdicts differ, in either direction.
- It throws `ScriptNotExecutedError` when the script cannot be run for a call: a contract that hashes or verifies the
  bytes of its own `Sig` or `SigHashPreimage` argument, a mock `scriptCode` that is not the contract's, a mock version
  other than 1, a value no transaction can hold, a missing argument or an unknown method. It also throws it when the
  interpreter rejects a call and the script refused only the outputs, because that rejection proves nothing.
- The interpreter now refuses a public PubKey, Addr, Ripemd160, Sha256, Point, P256Point or P384Point argument of the
  wrong width, as the compiled script does.
- `result.script` holds the script's verdict. `call(name, args, { interpreterOnly: '<reason>' })` skips the script for one
  call.

### `runar-testing`: oracle and input checks (C15, C16)

- The differential, tri-modal and fold oracles no longer count a case that the interpreter leg could not run as
  agreement (a fault inside the script engine still reads as a rejection). The
  result carries `inconclusive` and `agrees: false`, `runFoldEquivalence` reports it as a divergence and refuses an
  empty witness list, and `TestContract.call` results carry `notModelled` (F-0995).
- `TestContract` and the Rabin, ECDSA and mock-preimage helpers refuse invalid hex. They used to read a bad pair as
  `0x00` and drop an odd nibble (F-0656).
- **BREAKING:** `TestContract` rejects a call that would commit a state number of magnitude 2^63 or more, which the
  contract's 8-byte state word cannot hold. A call that runs the script used to throw `ScriptNotExecutedError`; it now
  returns `success: false` with `script.accepted: false`. An `interpreterOnly` call used to succeed and now returns
  `success: false` (F-1683).
- **Fuzzer renderers spell the same contract in every format.** Property initializers are no longer passed to `super(...)` or dropped (Go and Rust get a private `init()`, Python and Ruby property defaults), byte-string literals use the hex form each frontend accepts, leaf types come from their declarations in the Java and Zig renderers, and the Go, Rust and Zig renderers now throw on a ternary instead of emitting source their frontends cannot parse (F-1766).
- **Solidity-like and Move-style fuzzer renderers.** `renderSolidity` and `renderMove` join `RENDERERS` (`sol`, `move`), so both frontends can be compiled differentially, and `--ir --render native` compiles both on all seven tiers; each matches the TypeScript rendering byte for byte on seeded samples. Move has no ternary, so `renderMove` refuses one (F-1763).

### End-to-end examples: PriceBet and Blackjack apps and demos

- Both webapps now use a 2048-bit Rabin oracle key (F-0542), and so do the TypeScript and Ruby regtest demos.
- The TypeScript PriceBet regtest demos check the funding outputs and the oracle attestation before they spend
  (F-0574, F-1382, F-1845).
- PriceBet playground: diagnostics with locations and warnings (F-1745); each compile runs in a child process that is
  killed after 10 seconds, two at once and one per client address (F-0865); the UI is built into the binary and there
  is a README (F-0861).
- Both webapps cap request bodies (F-1744) and no longer put the node's raw HTTP reply in errors (F-1746). The
  PriceBet app bounds each node call (F-1383), and the Blackjack server has connection timeouts.
- Blackjack: the game state reports whether the round's audit was published (F-0512).

### Blackjack demo webapp: the contract script accepts the settle spends (F-0211)

- The contract script rejected every settle and cancel spend the demo built, so no round could settle. The preimage and
  the signatures covered the whole locking script instead of the part after the method's `OP_CODESEPARATOR`. The app now
  builds these spends with the `runar-go` SDK. Checked with the go-sdk interpreter, not on a live node.
- `regtest.sh` sets `chronicleactivationheight=1` in a new `bitcoin.conf`, because the script uses opcodes that Chronicle
  re-enabled. With an existing file that lacks it, `start` prints a warning. Delete `regtest/n1` to start a new chain.

### Examples: token merge and block-height gate fixed, companion scripts checked further (F-0229, F-0258, F-0917)

- **BREAKING (bytes):** `FungibleToken` (`token-ft`, all nine formats, and `runar-lang/tokens`),
  `IntentCurrentBlockHeight` (all nine formats) and `CompanionVerifier` compile to new scripts. An output already
  deployed keeps its old script, and an old token cannot be merged with a new one.
- `merge` refused every token that a `send`, `transfer` or `merge` had made, because it accepted only parent
  transactions with unlocking scripts under 253 bytes, and only output 0. It now reads unlocking scripts of up to 65535
  bytes and accepts output 0 or 1, so both outputs of a `transfer` can merge. A companion in output 1 needs an output 0
  with a script of 253 bytes or more, as every token has. `CompanionVerifier` has the same change.
- Each merge puts a parent transaction in its unlocking script, so repeated merges of merged tokens reach the
  65535-byte limit. `send` the token to yourself first; the new output has a short parent.
- `merge` now checks the first two bytes of the companion script, which its code comparison left out. A companion must
  run the whole token script, including the `OP_CODESEPARATOR` prologue. This does not limit supply: anyone can deploy
  the script with any balance, and `merge` does not check where a token came from.
- **Security:** `IntentCurrentBlockHeight` asserted `currentBlockHeight() <= deadline`, which stops nobody: the spender
  writes an old `nLockTime`. Script cannot enforce "not after". The example now teaches the direction that works:
  `currentBlockHeight() >= deadline`, with a check that the sequence number is not final.

### Examples: the covenant and proof examples need the owner's signature (F-0200, F-0201)

- **BREAKING:** `StateCovenant`, `StateCovenantMechanics`, `CrossCovenantRef` and `ConvergenceProof` have a new last
  constructor argument `owner: PubKey`, and every public method has a new first argument `sig: Sig`, in all nine formats.
- They checked public data only. Anyone could write an arbitrary state root into the two covenants, and anyone who knew
  the published values could spend the other two to an address of their own.
- The signature binds the outputs only when it is made with `ALL|FORKID`, which the SDKs use for these methods. The
  contracts do not pin the sighash flag; the header of each source says so.
- In `StateCovenant` the proof is still not tied to the new state root: the owner vouches for the root.
- An output already deployed keeps its old script and stays spendable by anyone. Move its funds.

### TypeScript SDK, `runar-cli` and `runar-lang` (F-1736 and others)

- **`assembleMultiContractCall` refuses outputs that add up to more than the inputs hold** (F-1736), before it signs
  anything and also with `dryRun: false`. It used to return the signed transaction. A fee that is too large is still
  not reported.
- **`runar init` refuses a directory that is not empty** (F-0478). It used to overwrite `package.json`, `README.md` and
  every other file it creates.
- **`call()` warns about `checkMultiSig(...) || checkSig(...)`** (F-0396) when more than one `Sig` argument is `null`.
  The one signer signs every slot, and a node refuses the failing arm unless its signatures are `EMPTY_SIG`.
  `MockProvider` already refuses that transaction (F-0148).
- **`MockProvider` accepts a correct spend whose input carries only `sourceTransaction`** (F-0627). It validated the
  signature with no source txid and refused it.
- **`runar codegen` writes every wrapper or none** (F-1748). An artifact with no ABI ended the command with an uncaught
  `TypeError` after the wrappers before it had been written. There is still no Ruby or Java generator.
- **`executeStrict` and `computeNewState` answer the declared sighash type for `extractSigHashType`** (F-0625). It was
  undefined, which a comparison read as 0, so strict mode refused a correct `=== 65n` assert and accepted `=== 0n`.
  Strict mode refuses the call in a stateless method, whose sighash type it cannot know.
- **`runar deploy`, `codegen`, `decompile` and `compile` check the size of a file before they read it** (F-1747), as
  `verify`, `verify-deployed`, `analyze` and `debug` do. `debug` also skips a source file above 4 MiB, with a warning.
- **The CLI reads artifacts up to 256 MiB and hex files up to 32 MiB** (F-1747). `verify`, `verify-deployed`, `analyze`
  and `debug` stopped at 16 MiB and `analyze` at 8 MiB of hex, below what `runar compile` writes for a P-256 or P-384
  wallet (25 MB and 46 MB). `compile --from-ir` still stops at 16 MiB of IR.
- **`runar-lang` declares `asm<T>()`** (F-1637) for `bigint`, `boolean` and `ByteString`. The compiler already accepted
  it, but the contract source failed `tsc`.
- **`runar-lang` declares `exit`** (F-1638), a documented builtin that a contract could not import. `pack` and `unpack`
  stay internal to the compiler.

### SDKs: `finalizeCall` refuses a malformed signature

- **BREAKING:** `finalizeCall` takes strict DER (BIP66) plus one sighash byte, or an empty signature for a check that
  must fail. It refuses anything else before the broadcast, and the prepared call can be finalized again. `OP_CHECKSIG`
  aborts on such a signature, so it used to fail only at broadcast. The Java SDK takes the signature without the sighash
  byte, as before, and now takes an empty one too. The Zig SDK returns `error.SignatureNotStrictDer`.
- `call()` does not check what the connected signer returns, so `MockSigner` placeholders still work there. The hash
  type and a high S are not checked.
- The verdicts are shared vectors in `conformance/sdk-der/finalize-vectors.json`.

### SDKs: `executeOnChainAuthoritative` runs a compiled stateful method (F-0227)

- Fixed (TypeScript, Go, Rust, Ruby, Java, Zig): it refused every compiled stateful method, even with the correct preimage.
  Pass the BIP-143 preimage as the `txPreimage` argument. Its hash256 must be the given sighash, the state in its
  scriptCode must be the current state, and every `extract*` builtin reads it. A method that creates a continuation is
  still refused, with a reason: its output scripts cannot be rebuilt off chain.
- Fixed (Python): the state check accepted a preimage whose state only ends with the given state, which can happen with
  a variable-length field. The whole state section must match.
- **BREAKING:** the preimage must carry the contract's own script. A preimage with the right state but other code or
  other constructor args, such as the spend of another owner's output, was accepted. Pass the compiled artifact in the
  context (TypeScript and Zig `artifact`, Go `Artifact`, Rust and Java `with_artifact` / `withArtifact`, Python and Ruby
  `artifact` argument). Without it, a method that calls `checkPreimage` is refused. Methods that do not call it, such as
  P2PKH, need no artifact. A preimage that is no `SigHashPreimage` argument of the method is refused too,
  and so is one where the artifact does not say which part of the script the method checks it against. In Rust,
  `OnChainCryptoContext` has a new public field, so a struct literal needs `artifact: None`.
- Fixed: `checkSig` and `checkMultiSig` accepted a signature whose sighash byte differs from the sighash type of the
  preimage. The mode now refuses the call. In a method without a preimage argument, such as P2PKH, the type is unknown
  and the byte is still not checked.
- Fixed: in a stateless method, `checkPreimage` accepted a preimage whose sighash type is not the one the method uses
  (`@sighash`, default `ALL|FORKID`). It is now false, as in the script. A preimage with `nVersion` 1 or lower is refused
  for a method with `@bindingVariant all`.
- Fixed: a method that checks a signature before the preimage was accepted with a signature that a node refuses, and
  refused with the right one. The two checks cover different parts of the script, and the mode has only one digest, so
  it now refuses the call unless the signature is empty.
- Changed: a method that reaches an `asm()` span is refused. The span was skipped, with any check in it.
- Changed: when the artifact does not say which part of the script the preimage is checked against, the message says to
  compile the contract again.
- Fixed: `checkPreimage` accepted any value with the bytes of a checked preimage argument, such as one built in the method
  body. A second check covers another part of the script, so each one must now take a checked argument.
- Fixed: a readonly property took its value from the given state when it was there, so an assert or `checkSig` could pass
  with a value the script does not have. In this mode the initial value or constructor argument wins.
- The shared vectors in `conformance/sdk-preimage/` come from transactions that `@bsv/sdk` `Spend` accepts.

### Java SDK (F-0598 and others)

- **BREAKING:** `TransactionBuilder.buildCallTransaction` and its `CallResult` record are removed. With a new contract
  output it added no change, so the surplus was paid to the miner with no error; without one it added the change after the
  unlocking script was signed. Use `RunarContract.call` or `prepareCall` (F-0598).
- The JSON reader refuses input nested deeper than 512 levels. A hostile provider response raised a
  `StackOverflowError` that no `RuntimeException` handler catches; it is a `ProviderException` now (F-0659).
- HTTP providers refuse a response body above 128 MiB while they read it, and the 10-minute limit now covers the body.
  Before, there was no size limit, and a server that sent its headers and then stalled held the call for ever (F-1711).
- `GorillaPoolProvider` and `WhatsOnChainProvider` refuse an address that is not ASCII letters and digits. It went into
  the request path as it was, so `/`, `?` or `..` in it changed the request (F-1712).
- `MockBRC100Wallet` is safe to use from several threads, as `BRC100Wallet` requires: concurrent `sign` calls lost
  counts. `signers()` returns a copy, not a live view (F-1758).
- `RunarContract.fromUtxo` and `fromTxId` read back the inscription of the deployed script, as the other six SDKs do.
  `inscription()` was null after a restore, and `lockingScript()` left the inscription out (F-1710).
- **BREAKING:** `RabinPubKey.fromHex`, `RabinSig.fromHex` and both `toHex` methods are removed. No other SDK has them,
  and `toHex` could give an odd number of digits that `fromHex` refused. For the same big-endian hex, use
  `new RabinPubKey(new BigInteger(hex, 16))` and `value().toString(16)` (F-0564).

### Zig SDK (F-0991 and others)

- Fixed: `prepareCall` builds the continuation at the amount of `this.addOutput(N, ...)`, as `call` does. It used the
  spent output's value, so the node rejected the transaction (F-0991).
- Fixed: `call` and `prepareCall` with `options.new_state` or `options.outputs` read the real input amount, `nLockTime`
  and `nSequence` when the method computes an output from them, as in `this.addOutput(extractAmount(this.txPreimage), ...)`.
  They took 10000 satoshis, so the continuation had the wrong value and the node rejected the transaction (F-0991).
- Changed: `prepareCall` with `options.new_state` runs the method in the interpreter, as `call` does. A method whose
  arithmetic leaves the `i64` range returns `error.ScriptNumberError`; before, `prepareCall` did not look (F-0991).
- Changed: `prepareCall` refuses what it cannot build. It returns `error.PrepareCallExtraOutputsUnsupported` for
  `options.outputs`, for `options.data_outputs`, and, also with `options.new_state`, for a method that emits data
  outputs, raw outputs or a second continuation. Each of these gave a transaction that the node rejects. Use `call` for
  them (F-0991).
- Fixed: `prepareCall` fills an `allPrevouts` argument given as `.{ .int = 0 }` with the outpoints of every input, as
  `call` does and as the TypeScript, Go, Rust and Python SDKs do. It pushed an empty value, which the script rejects. A
  stateless method refuses the marker with `error.InvalidMethodArg` (F-0991).
- Changed: `call` and `prepareCall` refuse a `.bytes` argument that is not even-length hex (`error.InvalidMethodArg`), and
  `finalizeCall` such a signature (`error.SignatureNotHex`). Before, only the broadcast failed (F-1743).
- **BREAKING:** the native `StatefulSmartContract` writes its state in the on-chain encoding instead of a test format, so
  `getStateScript`, `addOutput` continuations and `hashOutputs` can match a deployed contract. Call
  `runtime.setStateTypes(&.{ "PubKey", "bigint" })` first if the state has a byte property; without it `addOutput` leaves
  the scripts empty and `hashOutputs` returns `error.StateTypesNotSet`. `serializeTestStateValues` and
  `wrapTestContinuationScript` take the types as a new argument before the values (F-1742).
- Fixed: `StatefulSmartContract.setTxPreimage` leaked the earlier preimage (F-1742).
- Fixed: two threads that sign at the same time no longer race on the counter `sdk_oppushtx.sign_count`. It counts the
  signatures of its own thread now (F-0568).
- Fixed: `WhatsOnChainProvider.buildTxPath` returns the path that the provider requests, `/tx/{txid}/hex`. It returned
  `/tx/hash/{txid}`, which the provider no longer uses (F-1605).
- Fixed: a refusal text in `sdk_errors` that is longer than its buffer is cut and ends in `...`. It was empty (F-1730).
- Changed: `buildLeanDeployedVerifySpecJson` returns `error.InvalidIrJson` when `ir_json` is not exactly one JSON object
  without repeated keys. It copied the text into the spec unchecked, so text after the object could add or repeat
  fields of the spec, such as `templateHex`.

### SDKs: `fromUtxo` and `fromTxId` refuse a script of another contract (F-0308)

- **BREAKING:** `RunarContract.fromUtxo` and `fromTxId` refuse a locking script that the artifact did not produce, in all
  seven SDKs, with the malformed-script error each SDK already uses there. They took any code part, so reconnecting to an
  output of an attacker gave a contract whose next call paid the state into the attacker's script.
- Still accepted: what `matchesArtifact` accepts, the same bytes in uppercase hex, and a contract with an inscription
  (`withInscription`), as one envelope at the end of the code part. `matchesArtifact` itself is unchanged.
- An output deployed from another version of the contract, or compiled by another compiler version with a different script,
  is refused too. Reconnect with the artifact it was deployed from.

### SDKs: funding listings hold bare P2PKH outputs only (F-0198)

- **BREAKING:** `getUtxos` of the WhatsOnChain, RPC and GorillaPool providers returns only outputs whose script is exactly
  a 25-byte P2PKH, in all seven SDKs. They returned every output the service listed for the address, and `deploy` and
  `call` take their fee inputs from that list.
- On GorillaPool this closes a real case: an inscription around a P2PKH without an `origin` could be spent for fees, which
  destroys it. For WhatsOnChain and RPC it is a precaution; they are not known to list such outputs for an address.
- An address that holds only other outputs now has no funds: `deploy` and `call` refuse instead of spending them.
- **Not covered:** an ordinal in a bare P2PKH output, where a transferred 1-sat ordinal normally sits. Its script is that
  of a plain coin, so WhatsOnChain and RPC still list it and it can still be spent for fees. Keep ordinals on a separate
  address. A provider of your own has to filter its own listing.

### Ruby SDK: `LocalSigner` loads no `bsv-sdk` gem (F-0261)

- **Security:** `LocalSigner` loaded any installed gem named `bsv-sdk` and gave it the private key. A gem of that name
  exists on RubyGems; it is not from this project or the BSV Association. With version 0.19.1 on Ruby 4.0,
  `LocalSigner.new` failed with `NameError`. `LocalSigner` now always signs with the bundled code, as it did when the gem was absent; keys,
  addresses and signatures are the same.
- The Ruby README told users to install that gem. Remove `gem 'bsv-sdk'` from your Gemfile if you added it for Rúnar.
- The constants `LocalSigner::BSV_SDK_AVAILABLE` and `LocalSigner::FALLBACK_AVAILABLE` are gone.

### Ruby SDK: `canonical_json` refuses two keys with the same JSON form (F-0248)

- **BREAKING:** `Runar::SDK::Envelope.canonical_json` and `sign_envelope` raise `ArgumentError` for a Hash that holds
  both `"amount"` and `:amount`, or one key text in two encodings, at any depth. The first case dropped the Symbol
  entry (or, at the top level of `sign_envelope`, the earlier one) and signed the rest; the second wrote the key twice.
- A Hash without such a pair gives the same bytes as before.

### Zig, Python and Ruby compilers: the `anf` of an artifact is complete (F-0207)

- The SDKs replay an artifact's `anf` to compute the next state. Zig left out a loop's `start` and `step`, so an SDK
  replayed `for (let i = 10n; i > 7n; i--)` as 0, 1, 2 and built a continuation the script refuses. Zig also left out
  `isAutoInjectedStateCheck`, `parentClass`, `sigHashType`, `syntheticArrayChain`, `object`, `results`, `preimage` and
  the `elements` of an array literal. Python left out `elements`.
- Ruby writes a small loop `start` in the artifact as a number, as its `--emit-ir` does.
- The `--emit-ir` of all three writes a loop `start` past 2^53 - 1 as an `"<n>n"` string, as the Go, Rust and TypeScript
  compilers do.
- Scripts do not change. Recompile a stateful contract with a loop that was built with Zig to get a complete `anf`.

### Zig compiler: `FixedArray` nested three or more levels (F-0210)

- A `FixedArray` property nested three or more levels now compiles to the same script as in the other six compilers. The
  Zig compiler recorded two levels and dropped element writes to a deeper one. A three-level property with an
  initializer that fits two levels compiled to a method without a state continuation, which **anyone could spend**; it is
  now refused, as in the other compilers. Recompile and compare any contract with such a property that was built with Zig.
- Wrongly typed values and `SigHashPreimage` elements are refused at every depth.
- A nested `FixedArray` with an element type Rúnar does not know is refused. It compiled as `bigint`.

### Zig compiler (`compile-ir`): the constructor ABI follows the properties (F-0209)

- `abi.constructor.params` and `pqPubKeyParams` of an artifact compiled from an ANF IR list the properties without an
  initial value, as in the other compilers. Zig copied the params of the IR's `constructor` method, so an IR with those
  swapped, cut short or missing published an ABI that put deploy arguments into the wrong constructor slots. A
  contract source whose constructor params have other names than the properties also gets the property names in the ABI,
  as in the Go, Rust, Python, Ruby and Java compilers; positions, types and slots stay the same.
- An IR with a FixedArray element property that has no initial value is refused. `constructorSlots[].paramIndex` counts
  every element, and an ABI with the array as one parameter would not. No source frontend emits such an IR.

### Compilers: conditionals in a row inside an arm that ends in `addOutput`

- `if (g) { if (e) { x = x * x; } if (f) { x = y + 2n; } this.addOutput(1000n, x, x); } else { ... }`, where both inner
  conditionals reassign the same local, now compiles in all seven compilers. They refused it with
  "Internal codegen error: the conditional's arms inherit different parent slots". Contracts that compiled before keep
  their bytes.

### Compilers: a chain of EC fusions leaves no dead constant (F-0225)

- `ecMul`, `ecMulGen` and `ecAdd` calls with constant scalars that took more than one rewrite left the scalars of the earlier
  rewrites in the script, 2 to 8 dead bytes in the cases measured: inside an `if` arm or a loop body, and at the top level
  when a rewrite made an intermediate `ecMul` redundant. All seven compilers now remove them. The old scripts accept and
  reject the same spends.

### Compilers: an `asm()` span pops the operand the source put there (F-0253)

- **BREAKING:** a method with an `asm()` span whose `in_arity` is above 0, every method that reaches one through a private
  call, and every private method those call are compiled as written: no constant folding, no EC rewrites, no dead-code
  elimination, in all seven compilers. Spans with `in_arity: 0`, and methods that share no private method with such a one,
  compile to the same bytes as before.
- The span names no operands, so the optimizers took the value it pops for dead code. In
  `const v = x - 1n; asm({ body: '61', in_arity: 1, out_arity: 1 })` an EC rewrite anywhere in the contract deleted `v`, and
  the script accepted `x = 1` and rejected `x = 0`, the reverse of the source. The constant folder did the same to
  `const d = 2n; asm(...); const e = d * 3n`. Recompile a contract that has such a span; a deployed script keeps its bytes.
- **BREAKING:** a local read again after the span that popped it is refused with folding ON too. Folding OFF always refused it.
- An EC expression in such a method is not reduced and costs its full size. Move it to another public method.

### Compilers: a call to a private method leaves no extra stack slots for an `asm()` span

- **BREAKING:** an `asm()` span that pops two or more slots after a call to a private method finds one slot per local, in all
  seven compilers. After such a call each later local of the caller was a copy with its original left under it, and what the
  called method did not read stayed on the stack. `const v = this.k(x); const u = x + 3n; asm({ body: '93', in_arity: 2,
  out_arity: 1 })` with `k(q) = q * 2n` computed `u + u`: the script accepted `x = -1`, which the source rejects. Recompile
  a contract that has such a span; a deployed script keeps its bytes.
- **BREAKING:** in a method with such a span, an arm of an `if` that leaves a span output below a later value is refused. The
  output was dropped without a word, and the later span popped other values. Let the arm end with the span.
- **BREAKING:** in such a method, a call or an `if` whose value nothing reads is refused: `this.k(x);` with a returned value,
  or a private method or an arm that ends with an unread local. The span could pop that value as an operand. To pass a
  returned value to the span, assign it: `const v = this.k(x);`.
- **BREAKING:** in such a method, an `if` whose arms have spans with different effects on the enclosing slots is refused: one
  arm leaves an output and the other does not, or the arms pop different slots. A missing `else` counts as an arm without a
  span. In `if (x > 3n) { const a = x + 0n; asm({ body: '8b', in_arity: 1, out_arity: 1 }); }` followed by a span that
  pops two slots, the path with `x <= 3n` got a made-up 0 as operand. Where one arm popped an enclosing slot, the other
  path lost it too. Give both arms spans with the same effect, or move the span out of the `if`.
  A slot of a called method does not count as an enclosing slot, whatever its name and however deep the span is called.
- In such a method, a parameter or local of a private method called in an arm of an `if` no longer keeps its slot when it has
  the name of a local that the caller reads after the `if`. The next span popped that slot.
- Contracts without `asm()` get smaller when a local is copied after a private call, and mean the same. In the examples,
  TicTacToe goes from 8,231 to 8,016 bytes and FunctionPatterns from 2,836 to 2,823, without constant folding. A script
  compiled again no longer matches one deployed before.
- An `if` with a private call in one arm compiles when the called method ends with a local that nothing reads. All seven
  compilers refused most of these with "conditional needs 1 placeholder push(es)" or "branch result depth mismatch"; slots
  left by an earlier private call could hide it, so some contracts compiled before this release only by that luck.

### Compilers (`.runar.sol`): a function with two visibility keywords is refused (F-0483)

- **BREAKING: `function f(bigint x) public private { ... }` no longer compiles.** The order and the pair do not matter, and
  a repeated `public` is refused too. Six tiers used to make such a function public, so a function the author also marked
  `private` became a spending path; the Rust tier used the last keyword, so it could emit another script for the same source.

### Compilers (`.runar.sol`): `require` with a second argument is refused (F-0484)

- **BREAKING: `require(cond, x)` no longer compiles.** The Go, Python, Ruby, Zig and Java tiers parsed the second argument and
  dropped it, so `require(a == 7, checkSig(sig, pk))` compiled to a script without the signature check. The TypeScript and
  Rust tiers already refused it; all seven tiers now report the same error. Write one `require` for each condition.

### Compilers (`.runar.move`): one rule for a stateful contract (F-0455)

- **BREAKING: `&mut` on a parameter that is not the contract receiver is refused.** All tiers dropped it, although a method
  gets a copy and its writes do not reach the caller. The TypeScript and Go tiers also made the contract stateful for it, so
  the same source had two scripts. `&` on a value parameter still has no effect.
- A contract is stateful in all seven tiers when its struct is `resource`, has a `&mut` field, or is taken as
  `contract: &mut Name`. The Rust tier ignored the last one, and the Zig tier ignored the last two: such a contract compiled
  without the state checks there. The Go tier refused a `&mut` field without a `&mut` receiver; it now accepts it.
- **BREAKING: `struct C has StatefulSmartContract` makes the contract stateful in all seven tiers.** Only the Rust tier read
  it as the base class. The other six ignored it, so a contract without another stateful marker compiled there without the
  state checks, and now compiles to a different script.
- The Rust tier accepts a list after `has`, as in `has key, store`. Abilities have no effect.

### All compilers: the second argument of `assert` must be a literal (F-0484)

- **BREAKING: `assert(x == y, checkSig(sig, pk))` no longer compiles.** The second argument is a message that is not
  compiled, so the signature check was missing from the script, on every surface whose parser accepts a second argument
  (`.ts`, `.sol`, `.go`, `.zig`, `.java`, and `.py` in three tiers). It must now be a string literal.
- **BREAKING: the error code of a `.runar.move` `assert!` must be an integer literal**, for the same reason.
- **BREAKING: `assert_eq!` in `.runar.move` takes two arguments only.** The Go, Python, Zig and Java tiers accepted and
  dropped an error code, `assert_eq!(a, b, 0)`; the TypeScript, Rust and Ruby tiers already refused it. All seven now report
  the same error.

### Go SDK (`bn254witness`): the witness generator checks the verifying key (F-1669)

- `GenerateWitness` and `BuildFromProofWithInputs` refuse a key that fails `VerifyingKey.Validate`, and
  `PrecomputeAlphaNegBeta` refuses a non-canonical, identity or off-subgroup point. Only `LoadSP1VKFromFile` ran these
  checks, so a key built with the gnark converters was not checked.

### Zig compiler: a constructor starts with `super(...)` (F-0776)

- **BREAKING: the Zig compiler refuses a `.runar.ts`, `.py`, `.rb` or `.java` constructor whose first statement is not
  `super(...)`,** also when the constructor has no parameters. The other six compilers already did.

### Compilers (`.runar.zig`): builtins the script cannot honour are refused (F-0548)

- **BREAKING: `@truncate`, `@shlExact`, `@shrExact` and `@embedFile` are a compile error in `.runar.zig`.** `@truncate`
  kept the high bits it should drop, and the `Exact` shifts lost their check for dropped bits. Use `<<`, `>>` or `%`.
  The Zig compiler no longer accepts `@divFloor` and `@rem` either; the other six already refused them.

### Compilers (`.runar.rs`, `.runar.zig`): unsigned integer types are refused (F-1450)

- **BREAKING: `u8`, `u64`, `usize` and every other `uN` are a compile error in `.runar.rs` and `.runar.zig`.**
  Script integers are signed, so `a: u64` accepted `-1`. Use `i64` or `Bigint` and assert the range, for example
  `assert!(a >= 0);`. A Rust literal suffix (`5u64`) still compiles.
- `.runar.move` and `.runar.sol` still accept `u64`, `uint` and `uint256`. They are signed and unbounded there too, and
  the format guides now say so.

### Compilers (`.runar.zig`): `@mod` is floored (F-0548)

- **`@mod(a, b)` compiles to a different script.** It is now `((a % b) + b) % b`, so the result has the sign of `b`, as in
  Zig. It was `OP_MOD`, which gives the sign of `a`: `@mod(-7, 3)` was `-1` and is `2`. A contract that uses `@mod` gets
  a new script hash. Use `%` to keep the old script. In a contract's native Zig tests `@mod` gives the same values.
- **BREAKING: a call or another `@mod` in the divisor of `@mod` is a compile error.** Assign it to a `const` first.

### Compilers (`.runar.py`): lowercase `true` and `false` are refused (F-0775)

- **BREAKING: `true` or `false` as a value in `.runar.py` is a compile error;** write `True` or `False`. The Go, Python,
  Zig and Java compilers accepted them. TypeScript, Rust and Ruby failed later, with an error about the stack.
- The Zig compiler no longer reads `nil` in `.runar.go` as `false`. It is an undefined name, as in the other six.

### Compilers: type arguments that were dropped are refused (F-0723)

- **BREAKING: `vector<T>` in `.runar.move` is a compile error in all seven compilers.** TypeScript read it as `T`, five
  others as `ByteString` for any `T`, and Rust refused it. Use `ByteString`, or `FixedArray<T, N>` for an array.
- **BREAKING: type arguments on a type that takes none are a compile error.** `Bigint[3]` in `.runar.py`, `Bigint[]` and
  `Bigint<T>` in `.runar.java`, `u64<T>` in `.runar.move` and `Vec<u8>` in `.runar.rs` compiled in some compilers as the
  type without its arguments, so an array became one scalar.

### Compilers: dropped conditions and syntax that the compilers read differently are refused (F-0717)

- **BREAKING: a comparison used as a statement is a compile error in every format:** `a == b;`, `a < b;`, `!(a == b);`,
  `ok && a == b;`. The error is `comparison has no effect; did you mean assert(a == b)?`. The compilers dropped the
  result, so a forgotten assertion compiled without the check. The last expression of a Rust or Move helper with a declared
  return type, and of a Ruby helper, is its return value and still compiles.
- **BREAKING (`.runar.rs`, `.runar.move`): a value at the end of a helper with no declared return type is a statement,**
  so it is refused, as rustc and Move refuse it. For `fn h(&self, x: Bigint) { ...; x == self.k }` write `-> bool`, or
  assert the comparison.
- **BREAKING: a dropped comparison is refused in two more places.** A call used as a statement to a helper that returns
  a comparison: `result of 'h' has no effect; did you mean assert(h(...))?`. This holds even when the helper also asserts,
  writes state or adds outputs. Assert the result, or bind it: `const ok: boolean = this.step(a);`. And an explicit discard:
  `_ = a == b` in `.runar.go`, `let _ = a == b;` in `.runar.rs` and `.runar.move`. Any other discarded value still
  compiles there.
- **BREAKING: any other statement that only computes a value is a compile error in every format:** `!ok;`, `a && b;`,
  `ok;`, `a + 1;`, `c ? x : y;`. The error is `expression value has no effect; assert it or remove it`. Calls,
  assignments, `++` and `--` still compile as statements, except the calls below.
- **BREAKING: `checkSig(sig, pk);` without `assert` is a compile error in every format.** It compiled to a script that
  ignored the signature check, so anyone could spend the output. The same holds for every built-in that returns a boolean,
  for a helper that returns one, and for `_ = runar.CheckSig(s, p)` and `let _ = check_sig(s, p);`. The error is
  `result of 'checkSig' has no effect; did you mean assert(checkSig(...))?`.
- **BREAKING: a statement that calls another built-in only for its value is a compile error,** such as `hash160(pk);`:
  `result of 'hash160' has no effect; use it or remove it`. Built-ins that fail the script for some arguments, such as
  `safediv`, `sqrt` and `ecAdd`, still compile as statements. `docs/language-reference.md` lists them.
- **BREAKING: a call behind `&&`, `||` or `? :` is not a statement.** For `a > 1n && this.check(a);` write an `if`.
- `if c { x } else { }` at the end of a `.runar.rs` or `.runar.move` helper with a return type gives the same error in all
  seven compilers.
- These rules also refuse valid host code: `_ = a == b;` and `_ = a + 1;` in Zig and `a.eq(b);` in Java. Zig's
  `_ = a;`, for an unused name, still compiles.
- **BREAKING (Zig compiler): a loop variable whose type is not an integer is refused,** as in the six other compilers:
  `for (bool i = 0; ...)` in `.runar.sol`, and the same in `.runar.ts`, `.runar.java`, `.runar.zig` and `.runar.move`.
  The Zig compiler ignored the type. It also ignored `int` and `long` in `.runar.java`; write `Bigint`.
- The Zig compiler accepts `i8`, `i16`, `i32`, `i128`, `isize`, `comptime_int`, `Bigint` and `BigintBig` in `.runar.zig`,
  as the six other compilers do. It knew only `i64`.
- **BREAKING (`.runar.go`): a line cannot start with an operator, `(`, `[` or `.` that continues the line above.** Go
  ends the statement at the line break. For `b := a` with `- 1` below it, TypeScript, Rust, Ruby and Zig compiled `a - 1`
  and Go, Python and Java compiled `a`. `~a` is refused (Go spells it `^a`).
- **BREAKING (`.runar.go`): two statements on one line need a `;`,** also after a `}`: `if a > 0 { x = 2 } b := 1`. The
  same holds for two methods on one line. The Go compiler already refused these after a `}`.
- **BREAKING (`.runar.go`): the value of a `return` must start on the same line.** Go ends the statement there.
  TypeScript, Rust, Zig and Ruby compiled the value on the next line.

  and Go, Python and Java compiled `a`. Two statements on one line need a `;`, and `~a` is refused (Go spells it `^a`).
  This includes `++` and `--` on the next line. The Rust compiler also refuses the prefix form, `++x`, which Go lacks.
- **BREAKING (`.runar.zig`): `/* */` comments and a missing `;` are refused.** Zig has neither.
- `.runar.sol` and `.runar.move` need the `;` after a declaration, an assignment and an assertion. `.runar.sol`,
  `.runar.move` and `.runar.rs` need the `,` between arguments, parameters and array elements.
  In `.runar.move` this includes an `assert!` at the end of a block, where Move itself accepts it without the `;`.
- **BREAKING (`.runar.sol`): a trailing comma is refused,** as in `min(a, k,)`. Solidity refuses it too.
- An unterminated `/*` is refused in every format. `?:` in `.runar.move` and `===` in `.runar.sol` are refused.

### Compilers: constant locals (F-0793)

- **BREAKING (Rust compiler, `.runar.sol`): `const x = 1;`, `let x = 1;` and `let x: int = 1;` are refused,** as in the
  six other compilers. The Rust compiler let a `const` be assigned again. Write `int x = 1;`.
- **BREAKING (`.runar.sol`): `for (let i = 0; ...)` and `for (let int i = 0; ...)` are refused.** Write
  `for (int i = 0; ...)`. The Zig compiler accepted the first form, and the Rust and Ruby compilers the second.
- **BREAKING (`.runar.go`): a `const` inside a method is refused.** Write `x := 1`. The Go, Rust, Python and Java compilers
  accepted it, and the three others refused it with an error that did not mention `const`. `var ( ... )` inside a method,
  which only the Go compiler accepted, is refused as well.
- `var x = a` in a `.runar.go` method compiles in the TypeScript and Ruby compilers too.
- **BREAKING (Java compiler, `.runar.java`): a `final` local is refused,** as in the six other compilers.

### Compilers: parse errors name the token (F-0944)

- The Go, Python, Ruby and Java compilers reported `line 5: expected token kind 7, got 10 (';')`. They now report
  `C.runar.sol:5:57: Expected ')', got ';'`, with the file, line and column, as the TypeScript compiler does.
- A `.runar.zig` slice type or a named array length gave a raw Python or Java number-parsing error. It now names the
  missing array length.

### Example `P2Blake3PKH.runar.move` is stateless (F-0820)

- **It compiles to a different script.** The example declared `resource struct`, so it compiled to a stateful contract that
  can only be spent into itself. It now declares `struct` and gives the script of the `.runar.ts` example. The stateless
  examples in the README and `docs/formats/move.md` had the same fault, and the Counter there now has a `&mut` field.

### npm packages: `engines` declares Node 22.12 (F-1964)

- All seven published npm packages now declare `"node": ">=22.12.0"`, the floor of the repository. `@bsv/sdk` needs Node 22,
  so an older Node was already unsupported. npm warns about it; pnpm and yarn with strict engines refuse the install.

### Compilers (`.runar.go`): a contract struct embeds nothing but its base (F-0273)

- **BREAKING:** all seven compilers refuse every embedded field of a contract struct that is not exactly
  `runar.SmartContract`, `runar.StatefulSmartContract` or `runar.UnsafeSmartContract` by value: a base under a second import
  name (`r.StatefulSmartContract`), through a type alias or a dot import, a helper struct, `runar.Bigint`. A stateful base
  embedded that way beside `runar.SmartContract` compiled as a stateless contract without a diagnostic, for a second import
  name in Go, Rust, Python and Java, and for an alias or a dot import in Go only.
- **BREAKING:** the Rust compiler no longer reads `(runar.StatefulSmartContract)` and `*(runar.StatefulSmartContract)` as
  the base. Rust, Python, Zig and Java no longer skip a token that starts no field, such as `42` or the `&` of
  `&runar.SmartContract`. Go refuses all of these.

### Compilers (`.runar.rs`): `++` and `--` are refused (F-0215)

- **BREAKING:** all seven compilers refuse `++` and `--` anywhere in a `.runar.rs` file: `--x`, `a--b`, `x++`, `x--`.
  Write `x += 1`, `x -= 1` or `-(-x)`. `- -x` and `a - -b`, with a gap between the signs, still compile to the same bytes
  as before.
- Go, Rust, Python and Java read `--x` as a double negation, as rustc does, so the statement `--x;` compiled and did
  nothing. TypeScript and Ruby read `x++;` and `x--;` as an increment and a decrement, which Rust does not have.

### Compilers (`.runar.go`): a pointer embedding of a base contract is refused (F-0273)

- **BREAKING:** all seven compilers refuse `*runar.SmartContract`, `*runar.StatefulSmartContract` and
  `*runar.UnsafeSmartContract` in a struct. Embed the base by value. Rust, Python, Zig and Java compiled the struct as if
  the `*` were not there; TypeScript, Go and Ruby refused it.
- The Go compiler skipped the pointer, so `*runar.StatefulSmartContract` beside `runar.SmartContract` compiled as a
  stateless contract without a diagnostic. It also read a named field (`Base runar.SmartContract`) as the base. Such a
  struct was refused later, and is now refused with "no Rúnar contract struct found", as in the other compilers.

### Compilers (`.runar.go`): a lone carriage return is refused (F-0263)

- **BREAKING:** all seven compilers refuse a `\r` without a `\n` after it in a `.runar.go` file, as they do on the other
  surfaces except `.runar.py`. The Python, Ruby and Java compilers ended a `//` comment at it, so
  `// note\rfunc (c *A) Free() { ... }` compiled `Free` as a public method anyone could spend; the other four, like Go,
  read a comment.
- **BREAKING:** this includes a backtick string, where Go discards the `\r`. Use `\n` or `\r\n` line endings; a file with
  either compiles to the same bytes as before.

### Compilers (`.runar.go`): an array literal must match its declared type (F-0271, F-0278, F-0280)

- **BREAKING:** all seven compilers refuse a `[N]T{...}` literal that does not list exactly `N` elements, at every nesting
  level. The length was dropped, so `runar.CheckMultiSig([2]runar.Sig{s1}, ...)` compiled to a one-signature check, where
  Go passes a second, empty signature. List every element.
- **BREAKING:** braces nested deeper or shallower than the type, and an element type Rúnar does not have
  (`[1]string{...}`, `[1]runar.Bogus{...}`) or does not spell the Go way (`[1]bigint{...}`), are refused.
- **BREAKING (Go compiler):** a length that is not an integer literal (`[1+1]T{...}`) is refused, as in the other compilers.
- Accepted literals compile to the same bytes.

### Ruby compiler (`.runar.rs`): `++` and `--` inside an expression are refused (F-0215)

- **BREAKING:** the Ruby compiler read `--b` as a decrement and `++b` as an increment. Rust has neither: `--b` is `-(-b)`
  there, which Go, Rust, Python and Java compile, and `++b` is an error. The Ruby compiler now refuses both, and postfix
  `b--` inside an expression, as the TypeScript and Zig compilers do.

### Compilers (`.runar.py`): a chained comparison is refused (F-0916)

- **BREAKING:** `a == b == c`, `1 < n < 3` and every other second comparison in one unparenthesised comparison are refused.
  Python reads `a == b and b == c`. All seven compilers read `(a == b) == c`, so a script could accept a spend that the
  Python contract rejects. Write the `and`, or add parentheses.
- No contract in this repository uses a chain, and accepted programs compile to the same bytes.

### Compilers (`.runar.rb`, `.runar.zig`): bitwise mixes that the host language groups differently are refused (F-0296, F-0909)

- **BREAKING:** `a | b ^ c` is refused in `.runar.rb`, and `a | b ^ c`, `a | b & c` and `a ^ b & c` in `.runar.zig`. All
  seven compilers grouped them by the shared precedence, `a | (b ^ c)`. Ruby and Zig read `(a | b) ^ c`, so a contract's
  native tests and its script could disagree.
- **BREAKING:** `~a ** b` is refused in `.runar.rb`: Ruby reads `(~a) ** b`, the compilers read `~(a ** b)`.
- Add parentheses to choose a grouping. Mixes that group the same way in both keep compiling to the same bytes, and no
  contract in this repository uses the refused ones.
- `spec/grammar.md` section 10 now states the precedence that all seven compilers use.

### Compilers (`.runar.rb`): a statement ends at its line break (F-0217)

- **BREAKING:** all seven compilers refuse a second statement or a modifier on the same line: `x = 0 if false`,
  `@v = a unless b`, `x = 1 assert y`. They read the modifier as the start of an `if` block. If a later `end` closed that
  block, the statements in between became its body, and a script could skip its signature check. Write `if ... end`.
- **BREAKING:** a statement that starts with a Ruby keyword Rúnar does not have (`begin`, `while`, `break`, ...) is refused.
  With a property or method of that name it compiled as a plain expression.
- No contract in this repository uses these shapes, and accepted programs compile to the same bytes.

### Compilers (`.runar.py`): an escaped quote no longer ends a docstring (F-0216)

- **BREAKING:** in a triple-quoted string a backslash escapes the next character, as in Python. All seven compilers ended
  the string at `\"""`. A later docstring could then swallow the statements in between without an error, a
  `check_sig` among them, and the compiled script did not check the signature.
- A source whose only closing quotes are escaped is now refused as an unterminated string.
- No contract in this repository uses these shapes, and other programs compile to the same bytes.

### SDK (Go, Python, Ruby): the loopback check for RPC credentials matches ASCII only

- `http://localho\u017ft` (U+017F, long s) passed as `localhost` through Unicode case folding, so `RPCProvider` did not
  refuse it. TypeScript, Rust, Zig and Java already did. `conformance/sdk-rpc/url-vectors.json` has the case.

### `scripts/lean-verify.sh` mirrors CI's elan install step

- With `RUNAR_LEAN_INSTALL=1` it runs `.github/scripts/install-elan.sh` when there is no elan, as the CI
  `runar-verification` job does. Without the variable, or with elan present, it installs nothing.

### TypeScript compiler: `compileFromANF` applies the IR loader's rules (F-0090)

- **BREAKING:** `compileFromANF` refuses an `ANFProgram` object that `loadANFFromJSON` refuses as a file, with the same
  diagnostic: too deep nesting, reserved names, malformed fields, wrong built-in argument counts, `addOutput` arity, unsatisfiable sighash
  flags, Rabin key provenance. Before, such an object compiled to a script.
- **BREAKING:** a constant left in its JSON form (`7`, `"100n"`) is refused; pass a `bigint`, or read the JSON with
  `loadANFFromJSON`. `"100n"` was read as hex.
- Programs from the compiler's own frontend and from the loader compile to the same bytes.

### Compilers (`.runar.rb`): shapes that Ruby answers with a SyntaxError are refused (X-0030)

- **BREAKING:** all seven compilers refuse three shapes that they compiled and that Ruby does not parse:
  - `or` / `and` directly in call parentheses, in `[...]` or in a `return` value: `assert(b or d)`, `return b or d`. The
    spaced `assert (b or d)` is Ruby and stays, as does `assert((b or d))`.
  - `not` right after `||`, `&&`, `?`, `:` or `,`, or first in an array literal: `b || not d`. `b || not(d)` stays.
  - A second `==` or `!=` in one comparison: `b == d == e`. Use parentheses.
- **BREAKING:** an operator after a `not(...)` is refused: `assert not(x) == y`, `b || not(x) == y`. Ruby reads it as
  `(!x) == y`; the compilers read it as `!(x == y)`, and on Bigints the script accepted spends that Ruby rejects. Write
  `assert((not(x)) == y)` or `assert not (x == y)`.
- No contract in this repository uses these shapes, and accepted programs compile to the same bytes.

### SDK (TypeScript, Go, Python, Zig, Ruby, Java): RPC credentials do not go over plain http to a remote node (F-0073, X-0001)

- **BREAKING:** `RPCProvider` refuses an `http://` node URL (or a URL without a scheme) when a user or password is set and
  the host is not `localhost`, `127.0.0.0/8` or `[::1]`. HTTP Basic is not encrypted, so anyone on the path could read the
  password. Use an `https://` URL, or tunnel the RPC port to localhost. There is no opt-in. Rust already did this.
- **BREAKING:** a URL with `user:pass@` in it and a scheme other than http or https are refused, and a redirect is an error.
- Ruby's `RPCProvider` takes `use_ssl: true` for a node behind https, and verifies the certificate. It could speak plain
  http only.
- Python no longer sends a plain http request with credentials through `http_proxy`. Zig's curl transport does the same.
- `conformance/sdk-rpc/url-vectors.json` pins the accepted and refused URLs.

### Off-chain `checkSig` (TypeScript, Go, Python, Zig): a high-S signature is refused (F-0137)

- **BREAKING:** the off-chain `checkSig` and `checkMultiSig` answer false for a secp256k1 signature with S above (n-1)/2,
  as `OP_CHECKSIG` on a node does. A contract test could pass with a signature that no node accepts. Rust and Ruby already
  refused it; the Java simulator does not verify signatures. Every Rúnar signer gives a low S.
- **BREAKING (Python):** `ecdsa_verify` refuses a high S unless `low_s=False` is passed.
- The signed envelope still accepts a high S in all seven SDKs. P-256 and P-384 have no such rule.

### Tests: ten cross-tier tests in `tests/` honour `RUNAR_REQUIRE_ALL_COMPILERS` (F-0294)

- With `RUNAR_REQUIRE_ALL_COMPILERS=1`, which the CI job that runs them sets, a missing compiler now fails the test file.
  These files used to skip the tier. Without the variable nothing changes.

### CLI: `runar deploy` refuses a key of the other network and an unclear amount (F-0649)

- **BREAKING:** a mainnet WIF with `--network testnet`, or the reverse, is an error. It used to be accepted.
- **BREAKING:** `--satoshis` takes decimal digits only. `--satoshis 1e8` used to lock 1 satoshi while the output said
  `Satoshis: 1e8`. An amount above 2^53 - 1 is refused too.
- On testnet the CLI now looks for coins at the testnet address of the key and links to the testnet explorer. It used the
  mainnet address and the mainnet explorer.

### SDK (Java): a testnet WIF gives a testnet address (F-0074)

- **BREAKING (Java):** `LocalSigner.fromWIF` keeps the network of the WIF. A testnet key (version byte `0xef`) used to
  give a signer with a mainnet `1...` address, so its funding coins were looked up at the wrong address and a user could
  be told to pay a mainnet address. It now gives the `m...`/`n...` address. Mainnet keys are unchanged.

### Compilers and off-chain code (all seven): `sha256Finalize` checks `msgBitLen` against the tail (F-0389)

- **BREAKING:** `sha256Finalize(state, remaining, msgBitLen)` fails the script unless `msgBitLen` is `8 * len(remaining)`
  plus a multiple of 512. A SHA-256 state exists only after a whole number of 64-byte blocks, so no message has another
  length. The script used to accept any value in [0, 2^64), and a spender who chose it also chose the digest: 4 remaining
  bytes with 0, 8 or 31 bits all gave one.
- Honest calls are not affected: one-block and two-block tails, an empty tail, and tails after `sha256Compress`.
- Not checked: how many blocks are behind `state`. The script cannot see that. If the spender chooses `state` or
  `msgBitLen` and the count matters, check it in the contract. The length of a Merkle leaf is not checked either.
- The Go, Rust, Python, Zig, Ruby and Java runtimes, the `TestContract` interpreter and the seven SDK state interpreters
  refuse the same values.
- Each `sha256Finalize` call compiles to 22 more bytes, so contracts that use it get a new script.

### Examples: TicTacToe `move` cannot fill the board (AG-BUG-055)

- `move` in all nine source formats, v1 and v2, now refuses the ninth mark. It leads to another round, so a ninth `move`
  left a full board with no legal move, and only a `cancel` signed by both players could free the pot. The ninth mark
  must go through `moveAndWin` or `moveAndTie`, and one of them always accepts it. The script grows from 7988 to 8106 bytes.
- The sources now say that the contract has no timeout. If a player stops playing, the pot stays locked until both sign
  `cancel`.
- A game already on chain keeps its old script. Do not play the ninth mark there with `move`.

### Compilers (all seven): a local reassigned only in a nested `if` keeps its value

- A local that an `if` reassigns only inside a nested `if`, and that is read after the outer one, is now carried out of
  the outer `if` like any other reassigned local. Releases up to 1.0.0-rc.1 could compile this shape to a script that
  checked an older value of the local. Later it was refused ("conditional reassigns local ... only inside a nested
  conditional"); it compiles now.
- Two `if`s that reassign the same local, with a reassignment between them, compile too. They were refused with "while an
  earlier copy of it is still on the stack".
- The first message remains for a local that nothing reads after the `if`. Assign it directly in the arm, or remove the
  dead assignment.
- Scripts with this shape change, also where they were correct, and nearly all grow. Two examples change:
  `if-without-else-multi-temp` grows by 40 bytes and `nested-if-multi-reassign` by 10. A deployed contract keeps its
  script; use the artifact it was deployed with.

### Compilers (all seven): a SIGHASH_SINGLE continuation names the UTXO it spends

- **BREAKING:** a `StatefulSmartContract` whose continuations run under `SIGHASH_SINGLE` now carries the hidden last state
  field `_spentOutpointHash`, and every continuation sets it to the sha256 of the spent outpoint. This covers every
  contract with only default continuations (`Counter`, for example) and every contract with an `addOutput` method under
  `@sighash SINGLE`. Before, another contract that paid exactly the next-state script could share that one output, and
  anyone could take the difference.
- The locking script and the state of these contracts change. `Counter` grows by 88 bytes, 32 of them state. The ABI
  does not change; the SDKs fill the field. A caller that builds the continuation by hand must set it.
- **BREAKING:** `this.getStateScript()` includes the field in these contracts, so its result is 32 bytes longer
  (`Counter`: 40 bytes, was 8). A contract that compares its length or its hash must change.
- `runar-testing`: `buildStatefulPreimage` sets the field in the new state. `buildContinuationOutput` throws when the
  state it gets has no value for it.
- UTXOs that are already deployed keep the old script and stay exposed. Spend them with the artifact they were deployed
  with; the SDKs still accept it.
- To tell an exposed artifact from a fixed one, look for `_spentOutpointHash` in its `stateFields`. An artifact of a
  contract named in the first point is exposed when the field is missing. `compilerVersion` does not tell: it is
  `1.0.0-rc.1` in both. A contract that makes every continuation with `addOutput`, none of them under `SINGLE`, does not
  get the field.
- **BREAKING:** `--ir` input that needs the field and lacks it is refused. Compile it again from source.
- **BREAKING:** in a contract with an `addOutput` method under `SINGLE`, an `ALL` method can no longer merge several
  inputs of the contract into one output.
- Not covered: a paying contract whose script names the live outpoint of the other one, or that lets the spender choose
  the paid script or state. See "One continuation per input (D25)" in `docs/language-reference.md`.

### SDKs (Go, Rust, Python, Zig, Ruby, Java): fee rate 0 is valid, a negative rate is refused

- **BREAKING (Go, Java, Zig):** an explicit fee rate of 0 gives a fee of 0. It used to be replaced with 100 sat/KB. Leave
  the argument out (Go) or pass 100 (Java, Zig) for the standard rate. This also applies to a provider that reports 0. In
  Go, `WalletProviderOptions.FeeRate: 0` still means not set and gives 100.
- **BREAKING (Rust):** the transaction builders accept `Some(0)`, which they refused, and the estimators return 0 for it.
- **BREAKING (Python, Ruby):** rate 0 gives a fee of 0. It used to count as 1 sat/KB.
- **BREAKING (Go, Python, Zig, Ruby, Java):** a negative rate is refused where a transaction is built, also when the
  provider reports it. It used to count as 100 (Go, Zig, Java) or 1 (Python, Ruby) sat/KB. The Python, Ruby and Java
  estimators and coin selection refuse it too. The Go, Rust and Zig ones cannot return an error and still count it as 100.
- Python and Ruby also refuse a NaN or infinite rate, and a fractional rate gives a whole fee, rounded up. The Go
  `WalletProvider` rounds a fractional rate up and refuses a negative, NaN or infinite one.
- TypeScript is unchanged; it already worked this way. A transaction without a fee is relayed only by a node that allows it.

### SDKs (Go, Java, Zig): a one-byte inscription field is pushed as `01 <byte>` (F-0060)

- **BREAKING (Go, Java, Zig):** the inscription envelope builder writes a one-byte content type or data value in
  `0x01..0x10` or `0x81` as `01 <byte>`. It used to write the opcode (`OP_1`..`OP_16`, `OP_1NEGATE`), while TypeScript,
  Rust, Python and Ruby wrote `01 <byte>`. The locking script of such an inscription changes, and so does its script hash.
  No other length changes.
- Every SDK still reads both forms. To spend an output made with the old form, load the contract from the output's own
  script instead of building the envelope again.

### SDKs (Python, Ruby, Java): a wrong-typed envelope field is refused, not converted (F-0061)

- **BREAKING (Python):** `SignedEnvelope.from_dict` no longer calls `int()` on `nonce` and `expiresAt`, and
  `verify_envelope` answers `missing-fields` for a field with a wrong type. `"nonce": "1700000000000"` used to verify as
  `ok`. A missing field is also `missing-fields`; it used to raise `KeyError`.
- **BREAKING (Ruby):** `SignedEnvelope.from_h` no longer calls `to_i`, with the same result. `"nonce": "1700000000000abc"`
  used to verify as `ok`.
- **BREAKING (Java):** `SignedEnvelope.fromMap` throws `IllegalArgumentException`, naming the field, for a wrong type, a
  missing `nonce` or `expiresAt`, a fraction, or a number past 64 bits. It used to throw `ClassCastException` or
  `NullPointerException`, cut off a fraction, and wrap a large number.
- A whole number written with a fraction (`1700000000000.0`) is still accepted in TypeScript, Python, Ruby and Java. The Go
  and Rust JSON decoders refuse it, as they refuse every wrong type. TypeScript, Go and Rust are unchanged.
- New shared vectors: `conformance/sdk-envelope/outer-type-vectors.json`. Zig has no envelope decoder and does not replay them.

### SDKs (all seven): integers past 2^53-1 are refused in signed envelopes (F-0056)

- **BREAKING (TS, Go, Rust, Python, Zig, Ruby, Java):** `canonicalJson` and `signEnvelope` refuse a value that would be
  written as an integer outside `-(2^53-1)..2^53-1`, and `verifyEnvelope` refuses a payload that holds one in any field,
  with `envelope-mismatch`. TypeScript rounded such an integer and the other SDKs kept it, so the same data gave
  different signed bytes. For one envelope TypeScript said `ok` and Python `envelope-mismatch`. Pass a larger value as a
  string. Signed envelopes that carry such an integer no longer verify.
- The rule is on the text. A float such as `1e20` is written as `100000000000000000000` and is refused too. From `1e21` a
  float is written with an exponent and is still accepted.
- The TypeScript SDK's `canonicalJson` is now `canonicalWireJson` from `runar-ir-schema`. `canonicalJsonStringify`, which
  writes the compiler IR, still accepts integers of any size.
- New shared vectors: `conformance/sdk-envelope/integer-domain-vectors.json`.

### Release: the bumped tree passes its own version checks (F-0086)

- `scripts/bump-version.sh` committed and tagged a tree that failed `bump-version.sh --check` and other CI checks. It
  now rebuilds the TypeScript, Zig and Java compilers at the new version and regenerates the fixtures that carry it:
  `conformance/sdk-vertical`, `conformance/sdk-call`, `conformance/sdk-matches-artifact`, the frozen SDK fixtures and
  the WOTS+ wallet template of the SDKs. It updates the Go and Zig SDK test pins and runs `--check` before it stages
  anything. It stops if a fixture changes in more than the version strings.
- The bump re-pins the provenance entries of these goldens. An entry keeps its reviewer and its review status. The bump
  and `scripts/release.sh` refuse to start if such an entry names no real review or if its pin is stale.
- Both scripts now need `RUNAR_RELEASE_REVIEWER=gh:<handle>`. The entries name this person as the one who made the
  bump. There is no default.
- `conformance/frozen-fixture-sources/regenerate.mjs` uses the newest Java compiler jar and refuses a compiler that is
  not at the version of the checkout.
- The Java compiler wrote a fixed `version` in its artifacts that the bump did not change. It now follows the release.

### Documentation: IR input and the demo webapps (F-0001, F-0164, F-0099)

- IR input (`--ir`, `runar compile --from-ir`, `runar-zig compile-ir`) is trusted input. The checks on it do not catch
  every hand-made IR that breaks a key rule or a covenant rule. The help text of all seven compilers and
  `spec/ir-format.md` now say so. The behaviour did not change.
- The two demo webapps are for test networks only. Their keys are lost when the server restarts.

### Compilers (all seven tiers): an exported Go `Init()` is refused (F-0093, F-0042)

- **BREAKING:** in `.runar.go`, `func (c *C) Init()` was read as the unexported `init()` hook. Its assignments became
  property defaults, and the method was not in the ABI, without an error. All seven compilers now refuse an exported
  `Init()` without parameters. Name it `init()` to set defaults. `Init` with parameters stays a public method, and
  Rust `pub fn init(&mut self)` stays the hook.

### Testing: a failed `TestContract` call leaves the state unchanged (F-0482, F-1149)

- `TestContract.call` kept the state that a method wrote before a failing `assert`. A test could pass on a state that no
  transaction can reach. A failed call now restores the state and the outputs, as the chain does. The Java
  `ContractSimulator` does the same. A test that read `state` after a failed call can see a different value.

### Compilers (TS, Go, Rust, Python, Zig, Ruby): BN254 point builtins (F-0063, F-0084)

- **BREAKING:** `bn254G1ScalarMul` accepted a point that is not on the curve and returned a different point. For a point
  `(x, 0)` it returned the point at infinity for every scalar, so a signature check like `s*G == R + e*P` passed without
  the private key if the spender chose `P`. The script now fails unless the point is on the curve or is the point at
  infinity (64 zero bytes). The Go `Bn254G1ScalarMul`, `Bn254G1ScalarMulP` and `Bn254G1ScalarMulBigP` panic for the same
  points, and for a point of the wrong length or with a coordinate that is not below the field prime.
- `bn254G1Add` returned a wrong point, not on the curve, when one operand was the point at infinity. It now returns the
  other operand, as the Go off-chain version already did. The builtins produce the point at infinity themselves, for
  `P + (-P)` and for a scalar that is 0 modulo the curve order, so an honest spend could be refused.
- `bn254G1Add` and `bn254G1Negate` still do not check that their operands are on the curve. Use `bn254G1OnCurve` on a
  point that the spender supplies.
- Contracts that call these builtins compile to a new script, 45 bytes more per `bn254G1ScalarMul` call and 40 per
  `bn254G1Add` call before the peephole optimizer. Check outputs already locked by a contract that multiplies a point the
  spender chooses without `bn254G1OnCurve` on it. The Groth16 verifiers made by `groth16-wa` and
  `assertGroth16WitnessAssistedWithMSM` do not use these builtins, and their scripts did not change. The Java compiler
  still refuses these builtins.

### SDKs (all seven): a call with `terminalOutputs` refuses a far too high fee (F-0071)

- **BREAKING (TS, Go, Rust, Python, Zig, Ruby, Java):** a call with `terminalOutputs` has no change output, so all input
  value above the outputs is miner fee. A large `feeUtxo` or funding coin, or a contract balance that the outputs do not
  use, was paid to the miner without an error. `call` and `prepareCall` now refuse a fee above
  `max(50,000 sats, 10 * estimate)`. The estimate is the transaction size at the provider's fee rate, or at 100 sat/KB if
  that is higher. Nothing is broadcast. The bound is the same in all seven SDKs.
- Add an output for the surplus, or use smaller coins. To pay such a fee on purpose, set the new option `allowHighFee`
  (`AllowHighFee` in Go, `allow_high_fee` in Rust, Python, Zig and Ruby, `withAllowHighFee(true)` in Java). The typed
  wrappers that `runar codegen` generates have no such option yet: use the contract's `call` method instead.

### SDKs (all seven): `fundingSigner` spends its own coins and needs `changeAddress` (F-0072)

- **BREAKING (TS, Go, Rust, Python, Zig, Ruby, Java):** with `fundingSigner` set, the SDK looked up the funding coins at
  the deploy or method signer's address, and paid the change to that signer: the funder's surplus went to another key.
  `deploy`, `call` and `prepareCall` now look up the coins at the funding signer's address, and refuse when
  `fundingSigner` is set without `changeAddress`. Set `changeAddress` to the address that must get the change.
- In a stateful call the covenant pays the change to `changeAddress` too, so `changePubKey` is no longer needed with
  `fundingSigner`. If you set it, it must be the key of `changeAddress`, as before.
- A call with `terminalOutputs` has no change output and does not need `changeAddress`. Deploys and calls without
  `fundingSigner` do not change.

### Compilers (all seven tiers): EC encode and coordinate builtins refuse a coordinate `>= p` (F-0044)

- **BREAKING (TS, Go, Rust, Python, Zig, Ruby, Java):** `ecPointX`, `ecPointY`, `ecEncodeCompressed`,
  `p256EncodeCompressed` and `p384EncodeCompressed` accepted a point whose x or y is not below the field prime `p`. One
  point then had several encodings: `(x, y + p)` compressed to the key with the other `02`/`03` prefix, and `(x + p, y)`
  gave another x-coordinate. A check that a nullifier or key hash has not been used before could be passed twice with
  one point. The script now fails unless both coordinates are below `p`, also when only one of them is returned.
- Points that are off the curve and the point at infinity (all zero bytes) are still accepted. Use `ecOnCurve`,
  `p256OnCurve` or `p384OnCurve` to refuse them.
- Every contract that calls one of the five builtins compiles to a new script: 307 bytes more per `ecPointX` or
  `ecPointY` call, 543 per `ecEncodeCompressed` or `p256EncodeCompressed` call, 799 per `p384EncodeCompressed` call. The
  operand check that the EC optimizer keeps when it removes an `ecAdd` call uses `ecPointX` and `ecPointY`, so it grows
  too. Check outputs already locked by a contract that uses these builtins on a point the spender chooses, without
  `ecOnCurve` on that point.
- The off-chain versions in the TS, Go, Rust, Python, Zig, Ruby and Java packages and the interpreter of `TestContract`
  refuse the same points. The Go `P256EncodeCompressed` and `P384EncodeCompressed` no longer panic for a point that is off
  the curve, because the script accepts it.

### Compilers (all seven tiers): `gcd` aborts instead of returning a wrong value (F-0049)

- **BREAKING (TS, Go, Rust, Python, Zig, Ruby, Java):** the script of `gcd(a, b)` runs 256 Euclid rounds and then dropped
  the last remainder without checking it. Operands that need more rounds gave a value that is not the gcd: `gcd(F259, F258)`
  of two consecutive Fibonacci numbers of about 180 bits gave 2 instead of 1. The script now fails for such operands. If
  one operand is below 2^177, 256 rounds are always enough. Every contract that calls `gcd` compiles to a new script, one
  byte longer per call. Check outputs already locked by a contract that calls `gcd` on larger operands: a spender who
  chooses them can make it return a wrong value.
- A spending path that needs `gcd` on operands past the bound cannot be spent. Bound the operands before you lock funds.
- The off-chain `gcd` of the TS, Go (`GcdBig`), Python, Ruby and Java packages, the interpreter of `TestContract` and the
  SDK ANF interpreters of those languages now throw for such operands. The Rust and Zig ones take 64-bit operands only and
  are not affected.

### Compilers (all seven tiers): an output list must name the input it spends (F-0163)

- **BREAKING (TS, Go, Rust, Python, Zig, Ruby, Java):** in a stateful contract, a path that declares a raw or data
  output and reaches no `addOutput` is a compile error, on `--source` and `--ir`, in any method that calls `addOutput`
  or `addRawOutput`. Such a path committed to an output list that did not depend on the input. Anyone who may call the
  method could spend two UTXOs of the contract in one transaction with one set of outputs and take the second UTXO's
  value as change. The documentation said the hidden `_spentOutpointHash` field prevented this, but only `addOutput`
  carries it.
- No sighash mode and no signature check exempts a path. Under `SINGLE` each input commits to the output at its own
  index, but an input of a sibling method, or of another contract that pays the same script, can have that output in its
  own list, and one output then pays for both.
- To fix a refused contract, end it in a method that declares no outputs and checks a signature. Adding
  `addOutput` to the path helps only in a contract that also has a method with a compiler-made continuation. Contracts
  that still compile keep the same bytes. Check outputs already locked by a contract that is now refused: spend them
  one per transaction, before anyone pairs them.
- The example `compilers/zig/examples/HashToMint.runar.zig` now keeps the covenant after the final mint, with supply 0,
  and has a `sweep` method that releases the deploy deposit once no mint is left. `sweep` checks no signature: whoever
  spends it first takes the deposit.
- Not covered: `addOutput` in a contract in which every continuation method sizes its own outputs. It carries no
  outpoint hash there, and the authors conserve value across inputs themselves, as before. Also not covered: a method
  that checks the transaction's outputs itself, with `extractOutputHash` or `requireOutputP2PKH`.

### Compilers (all seven tiers): `super(...)` only in a constructor

- **TS, Go, Rust, Python, Zig, Ruby, Java:** `super(...)` in a method is a compile error on every source format
  (`super().__init__(...)` on `.runar.py`): "super() is only valid in a constructor". It used to compile to code that
  evaluated the arguments and dropped them, and loading the emitted IR with `--ir` was refused. In an `else`
  branch it could stop the compiler with an internal codegen error. Remove the call. Constructors are not affected.

### Compiler (Go): a Groth16 contract must bind the program key, exit code and vk root (F-0043)

- **BREAKING (Go):** a method that calls `assertGroth16WitnessAssistedWithMSM` is refused unless public inputs 0 (the
  SP1 program verifying-key hash), 2 (the exit code) and 3 (the vk root) are each fixed: pinned in the vk.json with
  `pinnedPublicInputs`, or compared in a top-level `assert(groth16PublicInput(i) == <literal or readonly value>)`.
  Fixing any one of the five inputs used to be enough. With input 0 open the contract accepts a proof of any SP1
  program, with input 2 open a run that failed, and with input 3 open a proof can be forged for any program and output.
  This applies to `--source`, `--ir`, `runar.CompileCheck` and `runar.CompileCheckWithGroth16VK`. Contracts that already
  fix the three inputs compile to the same bytes. Check outputs already locked by a contract that does not.
- The compiler does not check that the values are right, and does not ask for input 1, the digest of the values the
  program committed. Compare it with the values the contract relies on. Write the vk root of your SP1 version as a constant in the
  vk.json or the source; a wrong value locks the output. See `compilers/go/README.md`.
- In the Go API, `frontend.TypeCheckOptions.Groth16WAStatementPinned` is replaced by `Groth16WAPinnedSlots` and
  `codegen.Groth16Config.HasPinnedPublicInputs` by `PinnedSlots`.

### Compilers (all seven tiers): a method cannot be named `super`

- **TS, Go, Rust, Python, Zig, Ruby, Java:** a bare `super(x)` in a method was compiled as the base-constructor call,
  which evaluates its arguments and drops them. A private helper named `super` was therefore never run, and an
  `assert` in it was dropped from the script without a message. Declaring a method of that name is now an error;
  rename it. A contract that called such a helper as `super(x)` has a locking script without the helper's checks:
  check outputs already locked by it.
- **TS:** a method name that is not an identifier (`'super'`, `['super']`, `5`) is a parse error in `.runar.ts`, as it
  was in the other six tiers. The TS compiler accepted it: a bare `super(x)` skipped the checks of a helper named
  `'super'`, and a `public` one became a spending path.
- **`.runar.ts`, all tiers:** a class member that a parser left out without a message is refused if it could hold a
  check or state. With a bare `super(x)`, `#super(n) { assert(n > 5n); }` compiled without the assert in the Rust tier,
  and `private set super(n) { assert(n > 5n); }` in all seven. Also refused, where a tier dropped them:
  - other `#name` members, `static { }` blocks, index signatures and `accessor` fields;
  - a method without a body. Overload signatures are such methods; remove them;
  - decorators on the class, a member (the constructor included) or a parameter;
  - a non-public `get`/`set` accessor or a `static` property that may hold a check: a call, `new` or `throw`. Without
    one it is still ignored in the TS tier. The six others also refuse some code that holds none, such as a template (Go,
    Python, Ruby, Java, Zig), a division (Python, Ruby, Java, Zig) or a function that is not called (Rust).

- **Zig:** a bare `super(...)` in a method shifted every later stack position by one, so the script compared the wrong
  item. `super(x); assert(x === this.h);` gave `767b009c7777` instead of `767c009c77`: it refused the right `x`, and
  with one extra item in the unlocking script it accepted any `x`. Remove the call and recompile such a contract;
  an output already locked by its script can be spent without the checks that follow the `super(...)`.

### Compilers (all seven tiers): `checkMultiSig` checks the keys the source says

- **TS, Go, Rust, Python, Zig, Ruby, Java:** a key or signature array held in a local could be read with the wrong
  elements. `let k = [p1, p2]; if (x > 5n) { k = [p3, p4]; } assert(checkMultiSig([s1, s2], k));` always checked
  p1 and p2, and `let q = p1; const k = [q, p2]; q = p3;` checked p3, so signers the source excludes could spend
  and the intended ones could not. The same happened in loops, in private helpers, with signature arrays, and to a
  plain variable named like an array of a finished loop. Check outputs already locked by such a contract and
  recompile it. Only scripts of contracts that contain the shape change; no golden, fixture or example does.
- An `if`, ternary or loop that gives an array local another number of elements than it had before is refused: the
  number of keys is fixed at compile time.
- Using the array a private method returns (`const k = this.keys(); checkMultiSig([s1], k)`) is refused with one
  message. It compiled only when a temporary of the caller had the name of an array in the helper. When that was
  another array than the returned one, its owners could spend and the intended ones could not. Build the array in
  the method that uses it. That includes a ternary with such a call as an arm (`c ? this.keys() : [a, b]`). A call that
  ignores the result still compiles to the same script.
- **Zig:** an array literal written inside an `if` arm can use a local that was read before the `if`, as in the
  other tiers.

### Compilers (all seven tiers): a local assigned in a loop keeps its value (F-0032)

- **TS, Go, Rust, Python, Zig, Ruby, Java:** a local (or property) assigned in a `for` body and read there
  could resolve to an older value in the next lap or after the loop, so
  `for (let i = 0n; i < 2n; i++) { acc = step + i; w = w + acc; } assert(acc === e);` compared `e` with the
  value `acc` had before the loop. The script accepted a wrong value and rejected the right one; a stateful
  contract could become unspendable. Recompile a contract that reads such a local after the loop, or in a later
  lap, and check outputs already locked by one. Scripts of contracts that contain the shape change; so do some
  that were correct only because of the values involved. No golden, fixture or example in the repository changes.

### SDK (TypeScript): parameter checks exported from the package root (#243)

- **`runar-sdk`:** `assertFixedWidthValue`, `isSdkSuppliedParam` and `isAutoInjectedWitnessParam` can now
  be imported from `runar-sdk`. They are the functions `call()` and `buildContractUnlock()` use, so tools
  that build arguments or state themselves no longer need their own copies. No behaviour change.

### SDK ANF interpreters (all seven tiers): `addOutput` no longer writes the property (#197)

- **TS, Go, Rust, Python, Ruby, Zig, Java SDK ANF interpreters:** `this.addOutput(sats, ...values)` serialises
  its values into its own output and no longer overwrites the property that a later read of `this.<prop>`
  loads; only `update_prop` changes a property, as on-chain. A method with `addOutput(.., this.count + 1n);
  addOutput(.., this.count + 100n)` evaluated its second output from the first output's value, so the
  off-chain post-state (and, in the TS SDK, the continuation it built) disagreed with the deployed
  script. New conformance case `add-output-env` (fan-out and `addOutput; update_prop; addOutput`) pins the
  last-write state in all seven interpreters, checked against the compiled script on a real Spend.

### SDK (TypeScript): `call()` with raw outputs interleaved with several continuations (#197)

- **`runar-sdk`:** a stateful method that emits more than one `addOutput` continuation, interleaved
  with `addRawOutput` / `addDataOutput` (`addOutput(a); addRawOutput(fee, payee); addOutput(b)`), no
  longer throws in `call()`. The transaction is built from the ANF interpreter's source-ordered
  outputs (state and raw in source order, then data outputs, then change), each continuation from its
  own state. `call()` / `finalizeCall()` now return `continuations: [{ outputIndex, satoshis, state }]`
  (new `CallResult` / `CallContinuation` types) and `currentUtxo` / `state` track the index-ordered
  first continuation, set by output index rather than by script equality. This also fixes a raw output
  that is byte-identical to the continuation script capturing `currentUtxo`, a call emitting raw
  outputs but no continuation falling back to a raw output as `currentUtxo` (it is now cleared), and a
  single `addOutput(0n, ...)` continuation being tracked at the spent UTXO's satoshis instead of 0.
  `CallOptions.newState` with two or more continuations, and `CallOptions.outputs` together with a
  method that calls `addRawOutput`, are refused. No `CallOptions.outputPlan`. The other six SDKs keep
  their fail-closed refusal. Reported by `E-Jacko`. Fixes #197.

### SDK (TypeScript): `buildContractUnlock` for a transaction built elsewhere (#198)

- **`runar-sdk`:** new `buildContractUnlock(tx, inputIndex, input, { dryRun? })` returns
  `{ unlockingScript, preimage }` for a covenant input of a transaction built outside Rúnar, such as a
  BRC-100 wallet funding the call. `assembleMultiContractCall` now calls it (byte-identical output,
  pinned). New `buildContractUnlockSkeleton(input)` gives a placeholder unlock for fee sizing. A
  wallet-built tx verifies only if its outputs are exactly what the covenant hashes, including change at
  `_changeAmount` to `_changePKH`; the API refuses (throws) a non-zero declared change that is not the tx's
  last output, a trailing change the covenant does not commit (via a Spend dry run), a `changePKH` that is
  not 20 bytes, a mis-sized fixed-width argument and a wrong outpoint. The other six SDKs are unchanged.
  Reported by `E-Jacko`. Fixes #198.

### Release-trap warning and dropped state continuation (PR C)

- **All seven compilers — breaking (D18):** in a public `StatefulSmartContract` method that declares
  any `addOutput` / `addRawOutput` (which removes the auto-injected continuation for the whole
  method), every path that writes state must reach an `addOutput`; a path that does not is refused
  (`method '<m>' writes contract state on a path that reaches no addOutput(): ...`). Before, such a
  write was silently dropped and the contract's remaining value went to the spender's change, with
  the SDK then tracking a raw output as the contract's UTXO (issue #180's `Lock`). Refused shapes:
  a write with only raw outputs, a write on a raw-output branch beside an `addOutput` branch, a
  write before an `addOutput` only one branch reaches (directly or in a helper). The `--ir` /
  `compileFromANF` path of every tier re-derives the same rule from the ANF. `addDataOutput` is no
  trigger; a path that writes nothing still compiles. A write to a FixedArray element now counts
  as a state write everywhere before pass 3b, which also makes a mutate-only `@sighash SINGLE`
  method writing only an element a refused value skim (it compiled in all seven tiers before).
- **All seven compilers (#199):** a non-fatal warning (`contract 'X' has no terminal method and no
  public method that calls addOutput/addRawOutput; its satoshis can never leave instances of 'X'`)
  for a stateful contract whose every public method takes the default continuation, whose F-024
  value floor lets the value grow but never shrink. Bytes are unchanged.

### Checked preimage extractor arguments, IR-loader preimage properties, SDK `sha256Compress` (PR G)

- **All seven compilers — breaking:** a preimage extractor (`extractVersion`, `extractHashPrevouts`,
  `extractHashSequence`, `extractOutpoint`, `extractInputIndex`, `extractScriptCode`,
  `extractAmount`, `extractSequence`, `extractOutputHash`, `extractOutputs`, `extractLocktime`,
  `extractSigHashType`) reads only a checked preimage: its argument, and every argument passed to
  a private method's `SigHashPreimage` parameter, must be a `SigHashPreimage` parameter (which
  GK-GAP-010 forces through `assert(checkPreimage(...))`), a local declared from one, or the
  implicit `txPreimage` of a `StatefulSmartContract`. A `ByteString` parameter or property, a
  laundering local, a helper's return value or a ternary used to compile with the value never
  checked against the transaction; it is now a type error (`<fn>() needs a checked
  SigHashPreimage: ...`, spec/type-system.md 4.3).
- **All seven IR loaders (`--ir` / `compileFromANF`) — breaking:** the preimage rules the frontend
  enforces are re-derived on the ANF: a property typed `SigHashPreimage` is refused with the D9
  text; every `SigHashPreimage` parameter of a public method must be asserted with
  `checkPreimage` on every path (GK-GAP-010 text); and every extractor argument, and every
  argument to a private method's `SigHashPreimage` parameter, must resolve to a checked
  `SigHashPreimage` parameter or the implicit stateful `txPreimage` (D14 text). The ANF carries no
  source-level type, so a hand-written IR is taken at its declared parameter types; a check only
  inside a loop body or a multi-result `if` is refused on the IR path (spec/type-system.md 4.3).
- **SDK ANF interpreters (TS, Go, Rust, Python, Zig, Ruby, Java):** `sha256Compress` is computed
  as the compiled script computes it (one SHA-256 block compression; it returned nil / None /
  undefined in five SDKs and was refused in TS and Java), and refused for a state that is not 32
  bytes or a block that is not 64 bytes (`sha256Compress: state must be 32 bytes, got N`,
  `sha256Compress: block must be 64 bytes, got N`).

### Preimage properties, stateless `tx_preimage`, SDK `sha256Finalize` (PR F)

- **All seven compilers — breaking:** any property holding a `SigHashPreimage` (readonly or
  mutable, scalar or `FixedArray`, stateless or stateful) is refused at its declaration:
  `property '<name>' cannot hold a SigHashPreimage: a preimage stored in a property was fixed
  before the spending transaction existed, so it can never pass checkPreimage() and every field
  an extractor reads from it is unverified`. Take the preimage as a method parameter and
  `assert(checkPreimage(p))`. The implicit `txPreimage` of `StatefulSmartContract` is unaffected.
- **Rust DSL, all seven compilers — breaking:** a `tx_preimage` field in a contract that
  resolves to stateless (`#[runar::contract]` with no other mutable field, or
  `#[runar::unsafe_contract]`) is refused by the parser; the field no longer makes a contract
  stateful by itself (TS and Ruby used to compile such a contract as stateful, Python into a
  script that can never be spent).
- **Python compiler:** reading an undeclared property in a contract with no constructor-param
  property is refused instead of compiling to an always-aborting script.
- **SDK ANF interpreters (TS, Go, Rust, Python, Zig, Ruby, Java):** `sha256Finalize` is computed
  as the compiled script computes it (it returned nil / None / undefined in five SDKs and was
  refused in TS and Java), and refused for a non-32-byte state, more than 119 remaining bytes, or
  `msgBitLen` outside [0, 2^64).

### Packaging: `runar-testing` runtime dependency, `runar-ir-schema` validators subpath

- **`runar-testing`** (#188): `fast-check` moved from `devDependencies` to `dependencies`. The
  root entry re-exports the fuzzer, which imports it eagerly, so `import 'runar-testing'`
  threw `Cannot find module 'fast-check'` after a plain install. The duplicate `runar-sdk`
  devDependency was removed.
- **`runar-ir-schema`** (#181) — **breaking:** `validateANF`, `validateArtifact`,
  `assertValidANF` and `assertValidArtifact` (and their `Validation*` types) are no longer
  exported from the package root; import them from `runar-ir-schema/validators`. They load
  `node:fs` / `node:path` / `node:url` at module load, which made `runar-sdk` impossible to
  bundle for the browser. The package now has an `exports` map (`"."`, `"./validators"`) and
  `"sideEffects": false`; deep `runar-ir-schema/dist/...` imports are no longer resolvable.

### Off-chain ScriptVM: which SDKs ship one

Rúnar does not ship seven ScriptVMs, and it never claimed to — but the fact
lived in `CLAUDE.md` and in three SDK READMEs, none of which is where someone
upgrading looks. Stated once here so nobody plans around a VM that is not there:

| SDK | ScriptVM |
| --- | --- |
| TypeScript | yes — full execute + step (`@bsv/sdk` `Spend`, driven via `Spend.step()`) |
| Go | yes — full execute + step (go-sdk `interpreter`, via its `Debugger` hook) |
| Python | yes — full execute + step (bsv-sdk `Spend`; optional dependency, `pip install runar[script-vm]`) |
| Rust | yes, **execute-only** — upstream `Spend` keeps its stack and program counter `pub(crate)`, so per-opcode stepping is not observable from a downstream crate |
| Zig | no ScriptVM |
| Ruby | no ScriptVM |
| Java | no ScriptVM |

It is not an accidental gap in Zig, Ruby and Java: no canonical upstream BSV
script interpreter is usable from those runtimes (there is no bsv-blockchain
Ruby or Java SDK, and the Zig `bsvz` library's `script/engine.zig` does not
compile under the repo's Zig 0.16 toolchain). Per project policy those tiers do
NOT hand-roll one — a hand-written interpreter that disagrees with consensus is
worse than no interpreter. Off-chain verification there is the ANF interpreter
plus, in Java, `ContractSimulator`, with byte-level correctness gated by the
conformance suite instead.

The Zig SDK's `lastValidationReport()` reports `scripts_executed: 0` for the
same reason — the absence stays visible in the data, not only in prose.


### Testing architecture — six standing requirements for reviewers

Two 2026-08 fund-safety bugs (`23ef2d2b` / merge `e7221a7b`) produced
**unspendable or silently wrong** contracts while large parts of CI stayed
green: branch-merged locals (all seven compilers, byte-identical and
byte-identically wrong) and the state-section framing regression (all seven
SDKs co-changed encoder and decoder, so every round-trip passed and **zero
goldens moved**).

The branch-merged-locals fix covers locals merged by an `if`. A local that a
loop assigns without reading it first was a separate miscompile, also
byte-identical in all seven compilers, and has its own fix (F-0032).

The post-mortem produced six ranked testing-architecture requirements. They are
**requirements, not preferences** — any change to the test suite must preserve
them, and reviewers should load them before assessing a coverage claim. The
authoritative list, with rationale and plan IDs, is
[`docs/audit/2026-08-testing-gap-remediation-plan.md`](docs/audit/2026-08-testing-gap-remediation-plan.md)
**§0.1**:

1. **Broadcast validation is on by default.** Permissiveness is the allowlisted
   exception, not the default — `MockProvider` validates through the real
   `@bsv/sdk` `Spend` interpreter, and always-ack usage is machine-checked and
   ratcheted (`packages/runar-sdk/src/__tests__/always-ack-allowlist.json`).
2. **Coverage is counted in constructs, not fixtures.** A machine-checked
   construct ledger (`conformance/construct-ledger.json`) makes empty cells
   visible; both bugs were empty cells while the fixture count was healthy.
3. **A wire-format change must move a golden.** A serializer change that moves
   zero pinned bytes is untested by definition and blocks CI
   (`conformance/scripts/wire-format-pr-audit.ts`).
4. **Round-trip tests are never sufficient.** Every fund-critical wire
   primitive needs ≥1 assertion against the *other* implementation of the
   format, not its own inverse (`conformance/wire-primitives.json`).
5. **Parity must be vertical, not only horizontal.** Seven-compiler agreement
   and seven-SDK agreement do not substitute for a compiler↔SDK pin
   (`conformance/sdk-vertical/`).
6. **Fuzzing needs an absolute oracle.** Tier-vs-tier differential fuzz is
   horizontal; `conformance/fuzzer --spend-oracle` grades against a real
   `Spend` plus an independent state model.

The one-line version, which the rest follows from: **horizontal agreement
proves agreement, not correctness.** See
[`docs/testing-guide.md`](docs/testing-guide.md) ⇒ "Layers of assurance" for
the worked examples and which gate now catches which bug, and
[`conformance/README.md`](conformance/README.md) for the provenance-discipline
and weak-coverage-kind policies.

### Added

- **`txToTransactionData` is exported from `runar-sdk`** (TypeScript SDK). It turns a `@bsv/sdk` `Transaction` into the `TransactionData` that `Provider.getTransaction()` returns, the conversion the built-in providers and `deploy()` / `finalizeCall()` already use internally. A custom provider that holds `Transaction` objects can now return the same shape instead of re-deriving it (an input's txid comes from `sourceTXID` or the attached source transaction). No behaviour change.

### Changed

- **BREAKING (Go, witness-assisted Groth16): the residue witness replaces the final-exponentiation witnesses, and `assertGroth16WitnessAssisted` is refused** (GK-BUG-005, GK-BUG-006). `bn254witness.Witness` drops `FinalExpFInv`, `FinalExpA`, `FinalExpB`, `FinalExpC` (48 values) for `ResidueC`, `ResidueCInv` and `ResidueScaling` (25 values), so a witness built with an earlier `bn254witness` cannot spend a verifier compiled now, nor the reverse — regenerate both. `GenerateWitness` / `BuildFromProofWithInputs` keep their signatures; `MillerLoopProduct` and `ResidueLambda` are new. The raw `assertGroth16WitnessAssisted()` marker is a compile error in `--source` and `--ir` contracts: call `assertGroth16WitnessAssistedWithMSM()` and bind the statement with vk.json `pinnedPublicInputs` or `groth16PublicInput(i)` assertions.

- **TypeScript SDK: `deserializeState` throws `MalformedScriptError`, now exported from `runar-sdk`.** Every `deserializeState` rejection (odd length, non-hex input, a truncated field or push, a non-push opcode, trailing bytes) throws it, as `extractStateFromScript` and `RunarContract.fromUtxo` / `fromTxId` already did, so callers can catch it by type. It extends `Error` and the messages are unchanged; only the class and `name` change. Non-hex input in a `bigint` field used to throw a `RangeError`, and in a fixed-width field such as `PubKey` was accepted.

- **`WalletProvider` broadcasts to BSV Broadcaster by default, on mainnet and testnet** (TypeScript, Go, Python, Rust, Ruby). With no ARC URL (and, in TypeScript and Rust, no injected broadcaster), the provider posts to the BSV Association's BSV Broadcaster (`POST /tx`): `https://arcade-us-1.bsvblockchain.tech` on mainnet, `https://arcade-v2-testnet-us-1.bsvblockchain.tech` on testnet. A testnet provider no longer needs an ARC URL (R-179's invariant — the default endpoint matches the network — still holds; a network with no default is still refused). Passing an ARC URL keeps the previous behaviour (`POST <arc url>/v1/tx`); mainnet callers who relied on the GorillaPool ARC default can pass `https://arc.gorillapool.io` (`MAINNET_ARC_URL` in Python, Ruby and Rust). The stored ARC URL field is now empty/`None`/`nil`/`undefined` unless the caller passed one, and a new `broadcastUrl` / `broadcast_url` / `broadcastURL` field holds the submit URL. The F-042 acceptance checks (2xx body must not carry a rejected/orphan `txStatus` and must echo this transaction's txid) and the N-040 request timeout apply to the BSV Broadcaster path exactly as to ARC. The Zig and Java wallet providers have no default broadcaster (Zig's `WalletProvider.broadcast` fails closed — N-260 — and Java delegates to an injected `Provider`) and are unchanged.
- **`matchesArtifact` requires a stateful artifact's script to have an OP_RETURN after its code part** (all seven SDKs; Go, Rust, Python, Zig, Ruby and Java had the same gap and were ported with the constructor-slot fix below). For an artifact with `stateFields` it took the whole script as the code part when no OP_RETURN was found, so a stateful artifact's code part alone matched, and `fromUtxo` on it then failed with "could not extract state". Every deployment of a stateful contract carries an OP_RETURN and its state after the code part, so such a script now returns `false`, on both the slot-aware and the literal (slot-free template) paths. Pass the full locking script for a stateful artifact; its code part alone no longer matches. Only the OP_RETURN's presence is checked, not the state's length. Cases in `conformance/sdk-matches-artifact/slot-values.json`.
- **`@bsv/sdk` range widened to `^2.0.10 || ^3.0.0 || ^4.0.1`** (runar-sdk, runar-lang, runar-testing; lockfile now 4.0.1; `runar init` scaffolds the same range). The 2.x floor rises from 2.0.7 to 2.0.10, the first release whose `Spend` computes OP_RIGHT correctly and treats bytes from 0xba up as undefined opcodes. Projects locked at 2.0.0–2.0.9 should update `@bsv/sdk`: otherwise the package manager installs a second copy for runar, and passing their own `Transaction` to `Provider.broadcast` fails to type-check (TS2345, `#private`). @bsv/sdk 2.2.15 and later require Node >= 22.
- **TypeScript `ScriptVM` evaluates OP_RIGHT for 0 < n < size instead of refusing it** (N-210). The refusal guarded against @bsv/sdk 2.0.7's `Spend`, which returned the wrong bytes for that case; every SDK the new range admits returns the last n bytes, so `ScriptVM` and `runar debug` now report the correct result.

### Removed

- **BREAKING: `PreparedCall.opPushTxSig` (and its per-language equivalent — `OpPushTxSig` in Go, `op_push_tx_sig` in Rust/Python/Ruby) removed from the Go, Rust, Python, Ruby, and Zig SDKs.** Since BUG-100, the stateful unlocking script's OP_PUSH_TX signature is derived ON-CHAIN from the pushed preimage — `buildStatefulPrefix`'s (or `build_stateful_prefix` / `buildStatefulUnlockScript`'s) signature parameter has been accepted for call-site compatibility but ignored in every tier, so this field was documented public surface backing nothing a caller could use. A caller who read the field and prepended it to the unlock, as its doc comment implied, would have produced an INVALID unlock (one extra stack item). The TypeScript SDK dropped the equivalent field earlier (F-369); this closes the remaining five tiers. Code that reads `prepared.opPushTxSig` / `prepared.OpPushTxSig` / `prepared.op_push_tx_sig` must delete that read — nothing replaces it.

### Fixed

- **Witness-assisted Groth16 verifiers accepted proofs of false statements** (Go only; GK-BUG-005). The final exponentiation took its hard-part witnesses `f2^x`, `f2^x²`, `f2^x³` from the unlocking script and never checked them, so scaling one of them forced the result to 1 for any statement. Both emitters (and so `runarc groth16-wa` and every `assertGroth16WitnessAssistedWithMSM` contract) now check a residue witness instead (Novakovic & Eagen, eprint 2024/640): `c·c⁻¹ == 1` and `f·ω^s == c^λ` with `λ = 6x+2+p−p²+p³`, `c^(6x+2)` folded into the Miller loop and `s ∈ {0, 1, 2}` selecting a precomputed `MillerLoop(α, −β)·ω^s`. For the SP1 v6 VK the verifier grows 1,535 B (1,522,498 → 1,524,033 B) and needs 912,933 counted ops. The residue `c` is not unique, so the unlocking script remains malleable in it. Tests in `gk_bug_005_forged_power_witness_test.go` and `gk_bug_005_compiled_artifact_test.go`.
- **The raw `assertGroth16WitnessAssisted` verifier bound no public input** (GK-BUG-006): it is refused (see Changed), and a method mixing both markers is a compile error instead of silently getting the first one.
- **Groth16 MSM bind returned a wrong accumulator for a zero-denominator add** (Go only; GK-BUG-007). For `P == −Q` and the omega partners of the accumulator the unified-slope adder returned `(−(px+qx), −py)`; the MSM bind now aborts on `py + qy == 0 mod p`, as the `bn254G1Add` builtin already did.
- **BN254 G2 limbs and witness-assisted G1 coordinates outside `[0, p)` were accepted** (Go only; GK-GAP-009) as alternate encodings of the same point (third-party txid malleability). The G2 on-curve check (Groth16 preamble and pairing builtins) and the preamble's G1 check now require `0 <= v < p`; the `bn254-pairing` golden grows by the 615 bytes of those checks.

- **`matchesArtifact` accepted any element at a constructor slot** (all seven SDKs). It compared the template bytes between slots but not the slot contents, so it returned `true` for a non-push opcode at a constructor slot, for different bytes at two references of one param, and for a push of the wrong width at a `fixedValueByteLength` slot. `RunarContract` writes `encodeArg(value)` at every reference of a param, so none of these is a deployment of the artifact, and `extractConstructorArgs` reported arguments that do not describe the script (the first reference only, or for the opcode a value the script does not hold: `''`, `0n` or `true` by type). `matchesArtifact` now requires a push or small-integer opcode at each constructor slot, the same bytes at every reference of a param, and exactly `fixedValueByteLength` bytes where declared; `extractConstructorArgs` throws `MalformedScriptError` on a non-push opcode at a constructor slot and does not otherwise validate, so call `matchesArtifact` first. A script whose fixed-width arg has another width (for example a 65-byte uncompressed key in a `PubKey` slot, which SDKs before N-073's deploy-time width check could write) no longer matches. Shared vector `conformance/sdk-matches-artifact/slot-values.json`, replayed by `matches-artifact-slot-values.test.ts` (TypeScript), `sdk_matches_artifact_slot_values_test.go` (Go), `tests/matches_artifact_slot_values.rs` (Rust), `tests/test_matches_artifact_slot_values.py` (Python), `sdk_matches_artifact_slot_values_test.zig` (Zig), `spec/sdk/matches_artifact_slot_values_spec.rb` (Ruby) and `MatchesArtifactSlotValuesTest.java` (Java). The Go, Rust, Python, Zig, Ruby and Java artifact loaders now read `fixedValueByteLength` from `constructorSlots` (they dropped it before). The error on a non-push opcode is each tier's malformed-script error: `MalformedScriptError` in TypeScript, Python and Ruby, `*MalformedScriptError` in Go, `Err(String)` in Rust, `error.MalformedScript` in Zig, and `IllegalArgumentException` from Java's `ContractScript.extractConstructorArgs` (the walk `RunarContract.fromUtxo` uses).
- **`extractConstructorArgs` read constructor args from the wrong offset after a wide codeSepIndex slot** (TypeScript, Go, Rust, Python, Zig and Ruby SDKs; Java's `ContractScript.extractConstructorArgs` already walked codeSep slots for their deployed width and is unchanged). Its offset shift counted only constructor slots, so a codeSepIndex slot whose baked value is wider than one byte, placed before a constructor slot, made it read the arg from the wrong position. It now walks `codeSepIndexSlots` for their width. The TS compiler emits codeSep slots before constructor slots, but today always with `codeSepIndex` 1 (a one-byte OP_1), so its output is unaffected; only artifacts whose baked codeSep value is above 16 are. Test in `matches-artifact-slot-values.test.ts` and in each tier's port of it.
- **`resolveSlotLayout` and `computeTemplateHash` misread a 1-byte ByteString arg written as a single opcode** (TypeScript SDK). `encodeArg` writes a 1-byte ByteString `0x01`–`0x10` as OP_1..OP_16 and `0x81` as OP_1NEGATE, with no push header, but `classifyEncoded` handled single opcodes for bigint args only. Such an arg was classified as a data push with a 5-byte header (`valueByteLength` -4), so the template hash's excision kept the opcode and repeated the bytes after it, and two instances differing only in that value got different hashes. These values are now classified as `op-n` / `op-1negate` like the bigint case, matching the `conformance/sdk-vertical` reference layout (for example `bytes-op-n-mid`). `computeTemplateHash` changes for these 17 values only; every other value hashes as before (digests pinned in the test), and deployed script bytes do not change. A hash already computed with an earlier SDK for an instance with such an arg will differ from the one computed now. `computeTemplateHash` exists in the TypeScript SDK only. Tests in `slot-layout-op-n-bytestring.test.ts`.
- **Silent miscompile (all tiers): a branch arm could reorder the slots it inherits from the enclosing scope** (#178). Two shapes did it while keeping the same names at the same depth: rebinding a local that is dead after the `if` (`w = w - 1n` consumed the old slot and pushed the new value on top), and a nested `if` without `else` rebinding a live local (the new value ended on top of its neighbours). The sibling arm kept the parent's order and the compiler kept modelling it, so after the `if` a read of a moved slot on the taken path got its neighbour's value: `let w = a; let k = b; if (a > 0n) { w = w - 1n; } assert(k === expected);` accepted `expected = a - 1`. Every tier emitted the same bytes in both fold modes, and `TestContract` agreed with the source. `lowerIf` now rolls each arm's inherited slots back into the parent's pre-`if` order before the reconcile (the same contract the #149 `sinkBelow` repair keeps for declared results), and a new Layer D check refuses, at compile time, any pair of arms that still disagree slot by slot on a parent name. The check compares the two arms of one `if`; it does not see a stale copy left on the stack by an earlier statement. Two sequential `if`s that each rebind the same two locals reached a wrong script that way, and are refused by a separate check (F-0031). Bytes change only for affected contracts, one `OP_SWAP`/`OP_ROT`/`ROLL` per moved slot in the permuted arm. Spend-level tests in `branch-arm-permuted-parent-slots-vm.test.ts`.
- **TypeScript SDK: `WalletSigner.getPublicKey` asks the wallet for `counterparty: 'self'`**, as `sign` and `signHash` already did, so the key it reports is the key that signs without relying on the wallet's default counterparty. BRC-100 wallets that default to `'self'` behave as before.
- **TypeScript SDK: `WalletSigner` and `WalletProvider` accept any BRC-100 `WalletInterface`, not only `WalletClient`**. Their `wallet` option was typed as the `@bsv/sdk` `WalletClient` class, so an in-process wallet typed as `WalletInterface` did not compile without a cast (`missing … substrate, connectToSubstrate`), although the SDK only calls `WalletInterface` methods. Both options now take a `WalletInterface`. `WalletProvider` and `WalletProviderOptions` take the wallet's type as a parameter that defaults to `WalletClient` and is inferred at construction, so `walletClient` returns the type that was passed in, and existing annotations, subclasses and `WalletClient` callers compile unchanged. `WalletSigner` still creates a `WalletClient` when no wallet is passed.
- **`TestContract`: `assert(condition, "message")` failed every call with `Invalid hex character`** (TypeScript `runar-testing`). The parser lowers every string literal to a ByteString literal, and the interpreter evaluated the message together with the other arguments, so a human-readable message was hex-decoded before the condition was looked at, on passing calls too. `assert` now evaluates the condition alone and, when it fails, reports a literal message as written. Compiled scripts are unchanged (the message is stripped at compile time). Tests in `assert-message-literal.test.ts`.

- **TypeScript SDK: an OP_PUSHDATA4 length of 0x80000000 or more was read as negative** in the inscription envelope walker and the state decoder. `findInscriptionEnvelope` (and so `parseInscriptionEnvelope`, `stripInscriptionEnvelope`, `RunarContract.fromUtxo` and `fromTxId`) could loop forever or report a phantom envelope, and `deserializeState` could return field values for a state section the contract's own script rejects. Such a length now reads as a push past the end of the script: no envelope is found and `deserializeState` throws. The same class was fixed in `findCodesepOffsets`, `findLastOpReturn` and `readScriptElement` earlier. The other six SDKs hold the length in a 64-bit or arbitrary-precision integer (on 64-bit platforms) and are unaffected. Tests in `pushdata4-unsigned-length.test.ts`.

### Documentation and spec corrections

- The Ruby format guide, the README Zig P2PKH snippet and `examples/java/README.md` match the tree again; the whitepaper
  carries a status note saying it describes an earlier state (F-0871). The rebuilt whitepaper PDF also picks up the earlier WOTS+ key and size corrections to
  the `.tex` (F-1428).
- Byte-identity across compilers is now described as tested on the conformance corpus, not promised for every source (F-1434).
- The README pipeline table lists pass 3b, fixed-array expansion (F-1957).
- The Escrow pattern in `contract-patterns.md` compiles, and the TypeScript guide's `ByteString` literal example has no
  `0x` prefix (F-1433).
- The Zig guide and the grammar say that the counted `while` loop is accepted, and the Python guide describes `range`
  correctly (F-1453).
- The formats README no longer says parser parity has no exceptions in one place and names the Java `FixedArray` one in
  another, and no longer claims Stack IR parity (F-1452).
- The Java format guide lists `@EmbedAlways` and `@Sighash` (F-1467).
- The Move format guide states that unary `-` and `~` are accepted as a Rúnar extension (F-1484).
- The Solidity, Move, Python and Rust format guides say that bitwise operators bind looser than comparisons (F-1599).
- The Ruby format guide warns that a contract method named `send` shadows `Object#send` (F-0573).
- The Rust format guide documents that a `0x` hex token is a ByteString (F-1970).
- The post-quantum analysis and the language reference warn that a WOTS+ key must never sign twice; they no longer call
  one-time use a natural fit for UTXOs (F-1348).
- The language reference explains what partial SHA-256 verification does and does not prove (F-1462).
- `spec/type-system.md` no longer shows a `FixedArray` local or an `arr.length` operation (F-1438).
- `spec/grammar.md` no longer says the Go-only families have codegen in the Go compiler alone (F-1971).
- `spec/opcodes.md` and `spec/semantics.md` describe `OP_RETURN` as ending execution, not failing the script; the
  Chronicle section is no longer headed "Future" and the unsound alternative OP_PUSH_TX description is gone (F-1440).
- `spec/semantics.md` gives the loop trip count for `<`, `<=`, `>` and `>=`, including empty ranges (F-1436).
- `spec/semantics.md` defines `ecAdd(P, -P)`, the all-zero operand and `ecOnCurve` of the all-zero point (F-1465).
- The language reference and type system say that Script numbers are little-endian and hex of contract bytes is in Script
  order.
- The Rust and Go format guides, the integration guide and the README describe the two-signature escrow; the older
  single-signature form let one party take the funds alone (F-1433).
- The `runar-lang` README and `verifyWOTS` doc comment warn that a WOTS+ key must never sign twice (F-1348).

## [1.0.0-rc.1] — 2026-06-22

First release candidate for 1.0.0. All seven compiler and SDK tiers are unified
on a single version (`1.0.0-rc.1`); CI now enforces version coherence via
`scripts/bump-version.sh --check`.

### Fixed

- **Stateful conditional multi-field write (#99) and terminal var-length state read (#100).** Two stack-lowering / SDK bugs that produced silently unspendable locking scripts, fixed identically across all seven tiers with byte-exact cross-tier parity and a compile-time branch-balance invariant. New conformance fixtures (`cond-write-multi-field`, `terminal-varlen-read`) enforce both across every tier.
- **Groth16 G2 off-subgroup negative test no longer silently skips** — replaced a seed-search + `t.Skip` with a deterministic off-subgroup point + `t.Fatalf`.

### Changed

- **Rust DSL (`.runar.rs`) is now idiomatic Rust.** All seven compilers parse a plain `impl ContractName { ... }` block — no `#[runar::methods(...)]` attribute is required — and use `pub fn` / `fn` for public-vs-private method visibility. Previously only the TypeScript reference parser accepted bare `impl` blocks; the Go, Rust, Python, Zig, Ruby, and Java parsers required the `#[runar::methods]` gate, a latent frontend-parity divergence now closed. The full 57-file `.runar.rs` corpus, the `runar init` Rust scaffold, and the fuzzer's Rust renderer were migrated to the new style.

### Removed

- **BREAKING (Rust DSL):** the `#[runar::methods(ContractName)]` and `#[public]` attribute macros have been removed from `runar-lang-macros` (and dropped from the `runar-lang` prelude re-export). No parser accepts them any longer — `#[runar::methods]` and `#[public]` now produce a migration parse error. Migrate `.runar.rs` files by deleting those attributes: write a bare `impl` block and mark spending entry points with `pub fn`. Struct-level `#[runar::contract]` / `#[runar::stateful_contract]` (which strip `#[readonly]` so the struct compiles under `rustc`) are unchanged. This breaking Rust-DSL change briefly carried the Rust crates at `0.6.0` while the other tiers stayed at `0.5.0`; all tiers are now unified at `1.0.0-rc.1`.

### Performance

- **Conformance runner now parallel.** `conformance/runner/runner.ts` rewritten to spawn compiler subprocesses concurrently with bounded concurrency (default `cpus/4`, capped at 8; override with `RUNAR_CONFORMANCE_CONCURRENCY`). `pnpm run conformance:multi` now finishes in under five minutes on a typical dev box, down from 30+ minutes serial.
- **Java compile daemon.** `compilers/java`'s `Cli` gained a `--daemon` mode (line-delimited JSON-RPC on stdin/stdout). The conformance runner starts one persistent JVM per run instead of paying ~1.5 s of cold-start per compile. Disable with `RUNAR_JAVA_DAEMON=0`.
- **`node --import tsx` instead of `npx tsx`.** Hot paths (`integration/java/.../helpers/ContractCompiler.java`, `integration/go/helpers/compiler.go`, `conformance/runner/runner.ts`) now resolve the tsx loader directly, skipping the per-call npm package-manager overhead.
- **Per-class compile cache for Java integration.** `ContractCompiler` now caches `RunarArtifact` by absolute source path in a `ConcurrentHashMap`, so test classes that hit the same contract from many `@Test` methods only compile it once per JVM.
- **Optional native pre-build.** `conformance/runner/index.ts` accepts `--prebuild` (or `RUNAR_PREBUILD=1`) to build Go / Rust / Zig / Java compiler binaries before the test loop. Off by default to preserve CI flows that ship prebuilt artifacts via `actions/download-artifact`.
- **Parallel-per-language regtest.** New `pnpm run integration:all:parallel` (and `:run` variant) at `integration/run-all-parallel.sh` spins up one bitcoin-sv regtest container per language on a unique RPC port and runs the seven integration suites concurrently. `integration/regtest.sh` extended with a backwards-compatible `<name> <rpcport> <p2pport> <zmqport>` argument set so multiple instances can coexist.

## [0.5.0] — 2026-04-29

### Added

- **Java as the seventh native compiler + SDK tier**, completing the shipped portion of [`docs/java-tier-plan.md`](docs/java-tier-plan.md).

  Compiler (`compilers/java/`):
  - Parse → Validate → Typecheck → ANF Lower → ANF Optimize → Constant Fold → Expand Fixed Arrays → Stack Lower → Peephole → Emit pipeline in pure Java 17 with zero external parser dependencies (uses `javax.tools.JavaCompiler` + `com.sun.source.tree`).
  - Rúnar AST + ANF IR schemas as Java records + sealed interfaces; RFC 8785 / JCS canonical JSON serializer producing byte-identical output to the other six compilers.
  - Built-in registry mirroring `packages/runar-lang/src/builtins.ts` (124 signatures).
  - Stack IR + peephole (all 24 rules ported) + emit producing byte-identical Bitcoin Script hex across the conformance suite.
  - Cross-format parsers via `ParserDispatch.java`: the Java compiler accepts `.runar.{ts,sol,move,py,go,rs,zig,rb,java}` so it can consume every other Rúnar surface format.
  - Crypto codegen modules: SHA-256 (`Sha256.java`), full secp256k1 (`Ec.java`), SLH-DSA + WOTS+ (`SlhDsa.java`, `Wots.java`), Rabin (`Rabin.java`), Blake3 (`Blake3.java`), and NIST P-256 / P-384 (`P256P384.java`). Java-tier crypto codegen is now at parity with the six peer compilers (BN254 Groth16 and SP1 STARK codegen remain Go-only across the project).

  SDK (`packages/runar-java/`):
  - `RunarContract`, `RunarArtifact`, `Provider`/`MockProvider`/`RPCProvider`/`WhatsOnChainProvider`/`GorillaPoolProvider`/`WalletProvider` (BRC-100 `BRC100Wallet`), `Signer`/`LocalSigner`/`MockSigner`/`ExternalSigner`, `TransactionBuilder`, `StateSerializer`, `UtxoSelector`, `FeeEstimator`, `CompileCheck` (composite-builds the `compilers/java` Gradle project), `OpPushTx`, `RawTx`/`RawTxParser`.
  - Multi-signer API (`PreparedCall` + `prepareCall`/`finalizeCall`).
  - Typed contract codegen (under `runar.lang.sdk.codegen`).
  - Off-chain runtime simulator (`ContractSimulator` + `MockCrypto` + `Preimage`) for native-Java unit testing with real hashes + real secp256k1 EC + mocked signature-verify.
  - ANF interpreter (`AnfInterpreter.java`) for off-chain execution against compiled artifacts.
  - Full domain-type set (`Addr`, `Sig`, `PubKey`, `ByteString`, `Bigint`, `Sha256Digest`, `Ripemd160`, `SigHashPreimage`, `RabinSig`/`RabinPubKey`, `Point`/`P256Point`/`P384Point`, `OpCodeType`, `FixedArray<T>`).
  - 1sat ordinals: `Inscription` envelope plus BSV-20 / BSV-21 mint + transfer helpers (`ordinals/Bsv20.java`, `ordinals/Bsv21.java`, `ordinals/TokenWallet.java`).

  Examples (`examples/java/`): 21 ported contracts with JUnit 5 tests (P2PKH, Counter, BoundedCounter, Auction, TicTacToe, Escrow, OrdinalNFT, BSV-20/BSV-21 tokens, CovenantVault, OraclePriceFeed, MathDemo, BitwiseOps, RawOutputTest, DataOutputTest, MessageBoard, SimpleNFT, FungibleToken, P256Wallet, plus a wiring smoke test).

  Integration (`integration/java/`): Gradle harness with `RpcProvider` / `RpcClient` / `IntegrationWallet` helpers, wired into `integration/run-all.sh`, targeting BSV regtest and Teranode. Tests are gated by `-Drunar.integration=true` and skip cleanly when the backend is absent.

  Conformance: Java compiler wired into `conformance/runner/runner.ts` (byte-identical ANF + hex checks across the suite); Java SDK driver at `conformance/sdk-output/tools/java-driver/` makes all 41 SDK-output fixtures produce identical locking scripts across all seven SDKs; Java included in `conformance/fuzzer/differential.ts` and `ir-differential.ts`.

  Playground (`examples/end2end-example/webapp`): Java added as a selectable input language with a P2PKH default template.

  Documentation: `docs/formats/java.md` format guide; README language badges + supported-formats matrix updated.

  CI: `java-compiler` and `java-sdk` jobs (split, gated as required) running on JDK 17 Temurin via `gradle/actions/setup-gradle`.

- **Formal verification (Lean 4)** in `runar-verification/`:
  - Phase 1: Lean 4 ANF formal model bootstrapped + CI integration.
  - Phase 3: Verified ANF → Stack → Bitcoin Script pipeline; 25/46 byte-exact PipelineGolden cases.
  - Phase 4: Operational soundness theorem + SHA-256 codegen helpers.
  - Tail-recursive peephole shadows lift the stack-overflow bound on large programs; verification job runs independently in CI.

- **SP1 FRI verifier (R10)** in `compilers/go` and `packages/runar-go`:
  - Off-chain Plonky3 STARK + FRI verifier in Go (Phase 1.5), plus postcard decoder and KoalaBear FRI fixture.
  - On-chain `runar.VerifySP1FRI` Bitcoin Script verifier emitted by the Go compiler (Steps 1 → 11 + reduced-opening accumulator, conditional colinearity fold, Merkle verify, Ext4 macros, final-poly Horner, commit-phase absorbs + beta squeezes).
  - Host-side encoder + production-scale fixture; deploys + spends on real BSV regtest at production scale.
  - Compiler-frontend tests + mainnet readiness doc closing R10 polish.

- **BN254 Groth16-WA verifier** in the Go compiler:
  - End-to-end MSM binding, soundness-gap closures, generic Groth16 path correctness, cross-compiler primitives port.
  - `BigintBig` DSL type plus operator helpers for `.runar.go` contracts; `BN254 *Big` wrappers and `KoalaBear` / `BN254` / `G1` `FuncSig`s registered in Rust, Python, Ruby, and Zig type-checkers.
  - `addDataOutput` intrinsic plus `Sha256` rename across all SDKs.
  - Note: full BN254 / KoalaBear / Poseidon2 codegen remains Go-only by design; the other six tiers consume it through cross-compiler primitive registration and runtime helpers.

- **NIST P-256 and P-384 ECDSA support** across the project:
  - `P256Point` / `P384Point` types and 14 builtin stubs in `runar-lang`.
  - P-256 / P-384 Bitcoin Script codegen modules (TypeScript, Go, Rust, Python, Zig, Ruby, Java); P-256 / P-384 stack-lowering dispatch wired in `05-stack-lower.ts`.
  - `P256Wallet` example contracts for TypeScript, Go, Rust, Python, and Java.
  - Conformance tests for P-256 wallet and primitives across all SDKs; on-chain integration tests for Go and TypeScript (P-256) plus P-384 examples and integration tests.
  - Off-chain helpers in `runar-go`; bundled / production secp256k1 fallbacks aligned per language.

- **`FixedArray<T,N>` state and parameters** across all seven compilers and SDKs:
  - `expand-fixed-arrays` pass that flattens `FixedArray` props to scalar siblings, plus a marker-gated regrouping pass that re-assembles them in the ABI (with nested-array support via chain markers).
  - Statement-form dispatch for runtime reads; `array_value` handling in stateValueToAnf.
  - `runar-py`, `runar-rs`, `runar-go`, `runar-rb`, `runar-zig`, and `runar-java` SDKs flatten + regroup `FixedArray` state and constructor args.
  - TS SDK round-trips `FixedArray` state as a JS array.
  - Examples: TicTacToe v2 and Grid2x2 `FixedArray` contracts in TS, Go, Rust, Python, Ruby, Zig, and Java; byte-equality v2 acceptance test.
  - Spec: `FixedArray<T,N>` semantics documented in `spec/`.

- **1sat ordinals support** in all SDKs:
  - 1sat ordinals envelope and BSV-20 / BSV-21 mint + transfer helpers across TS, Go, Rust, Python, Ruby, Zig, and Java.
  - Ordinal contract examples (OrdinalNFT, BSV-20, BSV-21) ported to Go, Python, Rust, Zig, Ruby, and Java.
  - Live `WalletClient` integration in the Ruby SDK with mock-backed spec coverage; deploy-then-call lifecycle spec.

- **SDK output conformance suite** (`conformance/sdk-output/`):
  - Cross-SDK locking-script parity harness covering all 7 SDKs.
  - Generator script + golden inputs; per-language driver tools (TS, Go, Rust, Python, Ruby, Zig, Java).
  - All 41 SDK-output fixtures produce byte-identical deployed locking scripts across every SDK; manifest-driven runner with `array_literal` goldens and an ANF interpreter parity test.
  - Wired as `pnpm conformance:sdk`; documented design + implementation plan.

- **IR-based differential fuzzer** (`conformance/fuzzer/ir-differential.ts`) running across all six (now seven, with Java) compilers; native golden-diff harnesses added for all five non-TS compilers; conformance migrated to use `examples/` as the canonical contract source.

- **Cross-compiler parser parity** across all 9 surface formats:
  - Closed all 406 multi-format conformance gaps; cross-compiler `.runar.java` support (Bigint.of/.value() identity, Bigint method lowering, `assertThat` rewrite).
  - Zig parser handles `[N]T` fields and indexing, FixedArray shape from Ruby, hexToBytes from TS; Ruby parser supports `@var[i] = expr` assignment; Go DSL composite literals and else-if chains; Rust DSL strips `.clone()`; Python and Zig port `liftBranchUpdateProps`.
  - Shift operators (`<<`, `>>`) added to `.runar.sol`, `.runar.move`, `.runar.go`, and `.runar.rs` parsers.

- **Zig SDK production HTTP transports** (`packages/runar-zig`):
  - Real `WhatsOnChainProvider`, `GorillaPoolProvider`, and `RPCProvider` HTTP transports; orphan SDK tests wired up.
  - `TokenWallet`, codegen, and `estimateCallFee` helpers; deploy → call E2E tests; `Sha256Digest` test; Zig 0.16 API support throughout.

- **Ruby compiler real crypto**:
  - Real WOTS+ and SLH-DSA verifier implementations (replacing mocks).
  - Real BLAKE3 runtime; `WalletClient` mock-backed spec coverage.
  - Merkle proof mocks added; helper name-collision fixes.

- **`runar-rs-macros` rewrite**: syn-based proc-macro implementation with trybuild compile-fail coverage.

- **Static analyzer enhancements**: flag unconditionally-successful paths and inconsistent branch depths; emit a `PATHS_TRUNCATED` finding when the `MAX_PATHS` cap is hit.

- **CLI**: WIF-checksum verification; six-language `runar init` scaffolding; backfilled command tests; pre-warm compiler import to avoid CI test timeout.

- **Cross-compiler primitives**: `bb_ext4` (BabyBear extension-4) runtime helpers added to Rust, Python, and Zig (alongside the existing Go implementation); `BbExt4Inv` re-exported from `runar-go`.

- **Documentation**: all 7 SDK READMEs rewritten to a shared 19-section structure (Section 12 expanded across Go/Py/Rust/Ruby); `docs/formats/` updated to list all 6 compilers as supported for `.sol` and `.move`; whitepaper PDF regenerated to match six-compiler reality (Java-tier whitepaper update tracked separately); root cruft removed.

### Fixed

- NULLFAIL in multi-method stateful contracts (float64 satoshi truncation); reproduction tests added.
- `constructorSlots` `paramIndex` correctness; ANF interpreter readonly field lookup; constructor args passed to the ANF interpreter so readonly field access works during off-chain simulation.
- `deserialize_state` allowlist extended to match the validator across TS, Go, Python, Ruby, and Rust; Zig `statePropSize` `P384Point` data-corruption bug fixed alongside the full state-type allowlist.
- `addDataOutput` payloads now emitted as real tx outputs (R9).
- ByteString state checkSig failure in multi-method stateful contracts; missing `_newAmount` in terminal stateful unlock; `codeSepIndexSlots` substitution wired across Go, Rust, Python, Zig, and Ruby SDKs.
- Merkle on-chain `OP_SPLIT` bug; Ruby and Python `len()` codegen now emit `OP_NIP` after `OP_SIZE`.
- Compiler stack divergence bugs across Python, Ruby, Zig, and Go (documented in compiler-stack-divergence bug report); achieve integration-test parity.
- `liftBranchUpdateProps` ported to Python and Zig; `else-if` chains parse correctly in the Go DSL.
- TicTacToe Zig divergence (91-byte) closed against the TS reference; v1/v2 contracts ported to inline P2PKH form.
- Go runtime math builtins: false-overflow panics removed; `<<` / `>>` mapping corrected in the `.runar.go` parser; variable name preserved past `=` in `parseVariableDecl`.
- IR schema aligned with real artifact + ANF output; `StateField.initialValue` widened to a real array.
- Zig SDK: `liveHttpEnabled()` no longer requires libc; `std.testing.environ` initialized in the custom test runner; P-384 sqrt exponent corrected.
- Python `LocalSigner` falls back to bundled ECDSA when `bsv-sdk` is absent.
- Java SDK: `RunarContract.call()` unlocking-script construction wired up; testnet/regtest P2PKH addresses accepted in `Base58Check`; integration `LocalSigner` wraps and reports a regtest address.
- Numerous CI fixes: integration suites hard-fail when the regtest node is unavailable instead of silently skipping; Rust regtest tests gated behind a feature flag; Go integration timeouts raised for large Groth16 WA broadcasts; turbo's default test pipeline excludes `integration/ts`; pre-existing TS / Zig / Ruby CI failures repaired.

## [0.4.5] — 2026-04-29

### Fixed

- Runtime guard for `pow` exponent cap across all six compilers (issue #34): exponents exceeding the maximum safe integer boundary now raise a compile-time or runtime error rather than silently producing incorrect output. Includes red/green conformance fixture and corrected test prologues.
- Param-type lookup scoped to the current method in all six compilers (TypeScript, Go, Rust, Python, Zig, Ruby), preventing false type errors when identically-named parameters appear in different methods.

## [0.4.4] — 2026-03-28

### Fixed

- Ruby `Gemfile.lock` files updated to 0.4.4; Ruby version entry added to `bump-version.sh`.
- Hardcoded version expectations in Go, Python, and Rust compiler tests corrected after version bump.

### Changed

- Removed stale planning documents.

## [0.4.3] — 2026-03-27

### Fixed

- Six compiler bugs resolved across the TypeScript, Go, Rust, Python, Zig, and Ruby compilers (tracked in `COMPILER-BUGS.md`).

### Changed

- Example contract tests upgraded to run the full 6-pass compilation pipeline (parse → validate → typecheck → ANF → stack → emit).
- `bump-version.sh` now auto-commits and creates a git tag.

## [0.4.2] — 2026-03-27

### Fixed

- Compiler bugs across Rust, Python, Move, Go, and Ruby format parsers.
- Type checker correctly handles `addOutput`/`addRawOutput` calls expressed as `member_expr` callees.

### Added

- Targeted regression tests for each compiler bug to prevent recurrence.

## [0.4.1] — 2026-03-25

### Fixed

- All known limitations in the Zig and Ruby compilers resolved.

## [0.4.0] — 2026-03-25

### Added

- **Zig as the fifth native compiler** (`compilers/zig/`): full parse → validate → typecheck → ANF → stack → emit pipeline (~18K LOC); deployment SDK in `packages/runar-zig/` (transaction building, signing, integration tests against regtest); `runar init --lang zig` and `codegen --lang zig`; bsvz script-engine integration; `runar.Readonly(T)` for explicit readonly fields; `assert_probe` infrastructure with negative-path coverage; full e2e (compile `.runar.zig` → verify in bsvz with real ECDSA).
- **Ruby as the sixth native compiler** (`compilers/ruby/`): full parse → validate → typecheck → ANF → stack → emit pipeline in pure Ruby; registered in conformance runner and differential fuzzer.
- **Ruby LSP addon** (`compilers/ruby/lib/ruby_lsp/`): `IndexingEnhancement` for property declarations, hover documentation for builtins/properties/types, completion lists derived from hover docs, and parameter-type annotations via `runar_public`/`params`.
- `.runar.zig` parser registered in TypeScript, Go, Rust, and Python compilers; Zig compiler also adds `.runar.{ts,sol,move,go,rs,py,rb}` parsers for cross-format parity.
- Zig `call()` method in the SDK, with `codeSeparatorIndices` and `_newAmount` wired correctly; Zig integration tests extended.
- Ruby and Zig added to `integration/run-all.sh`; Zig uses native compiler binary.
- `CompileResult` type and `compile_from_source_with_result()` added to the Python compiler (pass 5-01 parity).
- Structured `Diagnostic` type in Go and Rust `ParseResult`; `ErrorStrings()` / `error_strings()` accessors for callers that want flat strings.
- Source locations surfaced in Go and Python type-checker diagnostics.
- `codeSeparatorIndex`, `codeSeparatorIndices`, and `anfIr` fields added to the Go compiler's `Artifact` JSON output.
- `OpCodeType` constant added to the Ruby gem.
- CI: Ruby compiler job; Zig example tests; Go SDK tests; Zig integration pipeline.

### Fixed

- Ruby `liftBranchUpdateProps` missing from ANF lowering; SDK `require` path corrected.
- Ruby forward-declaration of `ser_binding` in the artifact JSON serializer.
- Ruby: removed trailing-underscore convention from builtin names (breaking change within the pre-1.0 series).
- Ruby: `add_output`/`add_raw_output`/`get_state_script` bare calls rewritten to `this.method()` form.
- Zig: conformance mismatches with TypeScript gold standard resolved.
- Zig: `FunctionPatterns` test `new_state` limited to mutable fields only.
- Zig: `constructorSlots` now emitted from stack-lowering placeholder ops.
- Zig `bsvz` dependency resolved via `build.zig.zon` for CI.
- Go `parseRbNumber` reports an error instead of silently returning 0.

## [0.3.4] — 2026-03-21

### Added

- Source locations in compiler diagnostics across all compilers (TypeScript, Go, Rust, Python); diagnostic messages now include file, line, and column information.

## [0.3.3] — 2026-03-21

### Added

- `ByteString` support for stateful contract state fields: `ByteString`-typed properties can be used as mutable state in `StatefulSmartContract`, with correct serialization and deserialization in the continuation output.
- Restructured `runar init` to match real-world project layout.

### Fixed

- Replaced `require('@bsv/sdk')` with `import` in `ecdsa.ts` for ESM compatibility.

## [0.3.2] — 2026-03-17

### Fixed

- `addRawOutput` wired into the TypeScript type checker and test interpreter; previously the call was accepted syntactically but not validated or executed.
- Release scripts made resilient to re-runs (idempotent publish flow).

## [0.3.1] — 2026-03-17

### Fixed

- Codegen moved to a separate `runar-compiler/codegen` subpath export for browser compatibility (avoids pulling Node.js-only modules into browser bundles).
- `Cargo.lock` files updated after v0.3.0 crates.io publish.

### Added

- Release scripts for version bumping and publishing (`scripts/bump-version.sh`, `scripts/publish.sh`).

## [0.3.0] — 2026-03-16

### Added

- **Template-based SDK code generation** for Go, Rust, and Python: `runar codegen` produces typed wrapper classes/structs from compiled artifacts.
- **ANF constant folding** optimizer enabled across all four compilers (TypeScript, Go, Rust, Python); can be disabled with `--disable-constant-folding` for conformance testing.
- `sha256Compress` / `sha256Finalize` SDK implementations in all four languages, with Blake3 and SHA-256 test coverage.
- `blake3Compress` and `blake3Hash` builtins across all four compilers; `P2Blake3PKH` example contract in all six input formats.
- `ArrayLiteralExpression` and `checkMultiSig` support across all four compilers.
- Mock preimage helper (`mockPreimage`) for stateful contract off-chain execution.
- ANF interpreter in the TypeScript SDK for computing stateful contract state transitions automatically.
- `prepareCall` / `finalizeCall` multi-signer API in all four SDKs.
- Typed contract codegen: `runar codegen` produces language-specific wrapper classes.
- **Property initializers** (`= value` defaults on contract properties) across all four compilers; initialized properties excluded from auto-generated constructors.
- `WalletSigner` (BRC-100 wallet integration) in the TypeScript SDK.
- `debug` CLI command; source maps and IR debug snapshots included in compiled artifacts.
- Source locations added to Go and Python type-checker diagnostics.
- Conformance test suite expanded to all 27 cases across Go, Rust, and Python; `source.json` references resolved.
- Multi-language integration test suites (TypeScript, Go, Rust, Python, Zig, Ruby) in `integration/`.
- EC ANF optimizer alias rules; extended peephole optimizer.
- Undefined variable detection via `ParserCore`; Go and Rust TypeScript-format parsers.
- SDK uses `Transaction` objects instead of raw hex across all four languages.
- Fee rate unit changed from sat/byte to sat/KB across all four SDKs.

### Fixed

- `if`-without-`else` silently skipping body in compiled Bitcoin Script.
- EC scalar multiplication overflow; SDK `CLEANSTACK` bug; `add_output` preimage field.
- EC optimizer alias rules use `load_const` instead of `load_param`.
- `@ref:` aliases skipped in constant folding to prevent incorrect string comparisons.
- Various CI and documentation fixes.

## [0.2.0] — 2026-03-09

### Added

- **Python as the sixth input format** and fourth compiler implementation (`compilers/python/`): full parse → validate → typecheck → ANF → stack → emit pipeline; snake_case identifiers converted to camelCase in the AST; `@public` decorator for public methods; `Readonly[T]` for stateful readonly properties.
- **Real secp256k1 ECDSA signing** in all four runtime SDKs via `LocalSigner` (TypeScript uses `@bsv/sdk`; Go uses `go-sdk`; Rust uses `k256`; Python uses bundled pure-Python ECDSA with optional `bsv-sdk` acceleration).
- **EC codegen primitives**: `ecAdd`, `ecMul`, `ecMulGen`, `ecNegate`, `ecOnCurve`, `ecModReduce`, `ecEncodeCompressed`, `ecMakePoint`, `ecPointX`, `ecPointY`; `Point` 64-byte type (`x[32] || y[32]`); `EC_P`, `EC_N`, `EC_G` constants.
- **Post-quantum signature verification**: `verifyWOTS` (~10 KB script) and `verifySLHDSA_SHA2_*` (six FIPS 205 parameter sets, 200–900 KB scripts); RFC 8391 tweakable hash in WOTS+ chain verification; hybrid ECDSA + WOTS/SLH-DSA wallet support with real crypto.
- **Go and Rust deployment SDKs** (`packages/runar-go/sdk_*.go`, `packages/runar-rs/src/sdk/`): `RunarContract`, `MockProvider`, `LocalSigner`, `MockSigner`/`ExternalSigner`, `BuildDeployTransaction`, `BuildCallTransaction`, state serialization; constructor args spliced at byte offsets from `constructorSlots`.
- `OP_CODESEPARATOR` auto-inserted for stateful contracts; `codeSeparatorIndex` and `codeSeparatorIndices` in compiled artifact.
- `ByteString` bitwise operators (`&`, `|`, `^`, `~`) and `addRawOutput` intrinsic across all compilers.
- `sha256Compress` / `sha256Finalize` built-ins and script-level SHA-256 partial verification.
- Conditional `addOutput` support (outputs contingent on branch execution).
- `WalletSigner` (BRC-100) in the TypeScript SDK.
- `prepareCall` / `finalizeCall` multi-signer API.
- Typed contract codegen: `runar codegen` generates TypeScript/Go/Rust wrapper classes from artifacts.
- Property initializers (`= value` defaults) across all compilers.
- `runar-lang/runtime` subpath export for off-chain contract simulation.
- **PriceBet** and **Blackjack** webapps and regtest demos in `examples/end2end-example/`.
- Comprehensive integration test suites for all example contracts; SDK `OP_PUSH_TX` support; `getRawTransaction` helper.
- BSV-20 / BSV-21 token contract examples ported across all input formats.
- int64 overflow detection in Go and Rust runtimes.

### Fixed

- OP_RETURN state extraction bug in locking scripts.
- Constructor arg append replaced with byte-offset splicing in `getLockingScript`.
- Rabin signature stack order; `sign(0)` divide-by-zero; `right()` semantics.
- Terminal-assert `if`/`else` stack cleanup ported to Rust compiler.
- `composePoint` coordinate swap; Rust `ecMul` encoding.
- `_newAmount` parameter used for stateful continuation output satoshis.
- Fee rounding when calculating transaction fees in the TypeScript SDK.
- Dual-sig escrow, covenant output verification, Fiat-Shamir challenge, and conformance deduplication (security audit findings).
- `OP_REVERSE` replaced with `OP_DIV` in `log2`; `log2` accuracy corrected.
- `OP_INVERT` implemented correctly across all compilers.
- Positional index used for state field initialization from constructor args.
