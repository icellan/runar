import { execFileSync } from 'child_process';
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'fs';
import { join, basename, dirname, resolve, relative } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '../..');
const TESTS_DIR = join(__dirname, 'tests');
const CONFORMANCE_TESTS_DIR = join(ROOT, 'conformance/tests');
// Reuse the loader that is already executing this TypeScript generator. This
// works for both a workspace-local tsx and the temporary package installed by
// `npx tsx`, without a second package-manager invocation or module lookup.
const TSX_NODE_ARGS = process.execArgv;

interface TestSpec {
  name: string;
  /**
   * Repo-root-relative path to a `.runar.ts` source. If omitted, resolved
   * via conformance/tests/<name>/source.json's `.runar.ts` entry. Conformance
   * cases no longer host their own contracts — they reference examples/.
   */
  source?: string;
  constructorArgs: Array<{ type: string; value: string }>;
  /**
   * Optional 1sat-ordinals inscription to attach before rendering the locking
   * script. The envelope lands INSIDE the code part, so this is the only knob
   * that exercises the seven SDKs' `withInscription` guards (N-043).
   */
  inscription?: { contentType: string; data: string };
  /**
   * N-043: mark the (artifact, inscription) pair as one every SDK must REFUSE.
   * The runner then requires every tier to exit non-zero with a reason matching
   * `pattern`, and compares no golden — the verdict IS the golden.
   */
  expectRefusal?: { pattern: string; reason: string };
}

/** Resolve a TestSpec's source path. Reads source.json when source is absent. */
function resolveTestSource(spec: TestSpec): string {
  if (spec.source) return spec.source;
  const configPath = join(CONFORMANCE_TESTS_DIR, spec.name, 'source.json');
  if (!existsSync(configPath)) {
    throw new Error(`No source for spec '${spec.name}': missing ${configPath}`);
  }
  const cfg = JSON.parse(readFileSync(configPath, 'utf-8')) as {
    sources?: Record<string, string>;
    path?: string;
  };
  const tsRel = cfg.sources?.['.runar.ts'] ?? (cfg.path?.endsWith('.runar.ts') ? cfg.path : undefined);
  if (!tsRel) {
    throw new Error(`No .runar.ts source for spec '${spec.name}' in ${configPath}`);
  }
  const abs = resolve(dirname(configPath), tsRel);
  return relative(ROOT, abs);
}

// Standard test values
const PK = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const ADDR = '751e76e8199196d454941c45d1b3a323f1433bd6';
const ALT_ADDR = '89abcdefabbaabbaabbaabbaabbaabbaabbaabba';
const HASH32 = '0000000000000000000000000000000000000000000000000000000000000001';
const POINT = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8';
const HELLO = '48656c6c6f';
// A 1-byte ByteString whose value is in the OP_1..OP_16 range. Serialised into
// the state section it must stay the direct push `01 05`, NOT the MINIMALDATA
// opcode `55` — the state section is raw data after OP_RETURN, never executed,
// and the compiler's on-chain reader only understands <len><data>.
const ONE_BYTE_OP_N = '05';
// NIST P-256 generator point (64 bytes: x[32] || y[32], big-endian).
const P256_POINT = '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5';
// NIST P-384 generator point (96 bytes: x[48] || y[48], big-endian).
const P384_POINT = 'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f';
// SHA-256(33-byte compressed P-256 PK) — placeholder hash for wallet contracts.
const P256_PKHASH = '0000000000000000000000000000000000000000000000000000000000000002';
// SHA-256(49-byte compressed P-384 PK) — placeholder hash for wallet contracts.
const P384_PKHASH = '0000000000000000000000000000000000000000000000000000000000000003';

const TEST_SPECS: TestSpec[] = [
  // ===== Example contracts (examples/ts/) =====

  {
    name: 'all-readonly-cleanstack',
    constructorArgs: [
      { type: 'PubKey', value: PK },
    ],
  },
  {
    name: 'auction',
    source: 'examples/ts/auction/Auction.runar.ts',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'PubKey', value: PK },
      { type: 'bigint', value: '0' },
      { type: 'bigint', value: '1000000' },
    ],
  },
  {
    name: 'babybear',
    source: 'examples/ts/babybear/BabyBearDemo.runar.ts',
    constructorArgs: [],
  },
  {
    name: 'blake3',
    source: 'examples/ts/blake3/Blake3Test.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: HASH32 },
    ],
  },
  {
    name: 'convergence-proof',
    source: 'examples/ts/convergence-proof/ConvergenceProof.runar.ts',
    constructorArgs: [
      { type: 'Point', value: POINT },
      { type: 'Point', value: POINT },
      { type: 'PubKey', value: PK },
    ],
  },
  {
    name: 'covenant-vault',
    source: 'examples/ts/covenant-vault/CovenantVault.runar.ts',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'Addr', value: ADDR },
      { type: 'bigint', value: '10000' },
    ],
  },
  {
    name: 'cross-covenant',
    source: 'examples/ts/cross-covenant/CrossCovenantRef.runar.ts',
    constructorArgs: [
      { type: 'Sha256', value: HASH32 },
      { type: 'PubKey', value: PK },
    ],
  },
  {
    name: 'ec-demo',
    source: 'examples/ts/ec-demo/ECDemo.runar.ts',
    constructorArgs: [
      { type: 'Point', value: POINT },
    ],
  },
  {
    name: 'escrow',
    source: 'examples/ts/escrow/Escrow.runar.ts',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'PubKey', value: PK },
      { type: 'PubKey', value: PK },
    ],
  },
  {
    name: 'function-patterns',
    source: 'examples/ts/function-patterns/FunctionPatterns.runar.ts',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'bigint', value: '1000' },
    ],
  },
  {
    name: 'math-demo',
    source: 'examples/ts/math-demo/MathDemo.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '100' },
    ],
  },
  {
    name: 'merkle-proof',
    source: 'examples/ts/merkle-proof/MerkleProofDemo.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: HASH32 },
    ],
  },
  {
    name: 'message-board',
    source: 'examples/ts/message-board/MessageBoard.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: HELLO },
      { type: 'PubKey', value: PK },
    ],
  },
  {
    name: 'oracle-price',
    source: 'examples/ts/oracle-price/OraclePriceFeed.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '12345678901234567890' },
      { type: 'PubKey', value: PK },
    ],
  },
  {
    name: 'p2blake3pkh',
    source: 'examples/ts/p2blake3pkh/P2Blake3PKH.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: HASH32 },
    ],
  },
  {
    name: 'p2pkh',
    source: 'examples/ts/p2pkh/P2PKH.runar.ts',
    constructorArgs: [
      { type: 'Addr', value: ADDR },
    ],
  },
  {
    name: 'post-quantum-wallet',
    source: 'examples/ts/post-quantum-wallet/PostQuantumWallet.runar.ts',
    constructorArgs: [
      { type: 'Addr', value: ADDR },
      { type: 'ByteString', value: HASH32 },
    ],
  },
  {
    name: 'post-quantum-wots-plus',
    constructorArgs: [
      { type: 'Addr', value: ADDR },
      { type: 'ByteString', value: HASH32 },
    ],
  },
  {
    name: 'post-quantum-wots-plus-short-hash-refused',
    source: 'examples/ts/post-quantum-wots-plus-wallet/PostQuantumWOTSPlusWallet.runar.ts',
    constructorArgs: [
      { type: 'Addr', value: ADDR },
      { type: 'Sha256', value: HASH32.slice(0, 62) },
    ],
    expectRefusal: {
      pattern:
        "constructor arg 'wotsPubKeyHash' \\(Sha256\\) must be exactly 32 bytes of hex, got 31 bytes" +
        '|InvalidConstructorArg',
      reason:
        'wotsPubKeyHash is a Sha256 slot (fixedValueByteLength 32). The script compares it to ' +
        'sha256(wotsPubKey), which is always 32 bytes, so a 31-byte value deploys an output no ' +
        'signature can ever spend. All seven SDKs must refuse it before deploying: six with the ' +
        'shared message, Zig with its InvalidConstructorArg error tag (N-329: Zig returns a tag).',
    },
  },
  {
    name: 'property-initializers',
    source: 'examples/ts/property-initializers/BoundedCounter.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '100' },
    ],
  },
  {
    name: 'schnorr-zkp',
    source: 'examples/ts/schnorr-zkp/SchnorrZKP.runar.ts',
    constructorArgs: [
      { type: 'Point', value: POINT },
    ],
  },
  {
    name: 'sha256-compress',
    source: 'examples/ts/sha256-compress/Sha256CompressTest.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: HASH32 },
    ],
  },
  {
    name: 'sha256-finalize',
    source: 'examples/ts/sha256-finalize/Sha256FinalizeTest.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: HASH32 },
    ],
  },
  {
    name: 'sphincs-wallet',
    source: 'examples/ts/sphincs-wallet/SPHINCSWallet.runar.ts',
    constructorArgs: [
      { type: 'Addr', value: ADDR },
      { type: 'ByteString', value: HASH32 },
    ],
  },
  {
    name: 'p256-primitives',
    source: 'examples/ts/p256-primitives/P256Primitives.runar.ts',
    constructorArgs: [
      { type: 'P256Point', value: P256_POINT },
    ],
  },
  {
    name: 'p256-wallet',
    source: 'examples/ts/p256-wallet/P256Wallet.runar.ts',
    constructorArgs: [
      { type: 'Addr', value: ADDR },
      { type: 'ByteString', value: P256_PKHASH },
    ],
  },
  {
    name: 'r1-k1-wallet',
    source: 'examples/ts/r1-k1-wallet/R1K1Wallet.runar.ts',
    constructorArgs: [
      { type: 'Addr', value: ADDR },
      { type: 'Addr', value: ALT_ADDR },
    ],
  },
  {
    name: 'p384-primitives',
    source: 'examples/ts/p384-primitives/P384Primitives.runar.ts',
    constructorArgs: [
      { type: 'P384Point', value: P384_POINT },
    ],
  },
  {
    name: 'p384-wallet',
    source: 'examples/ts/p384-wallet/P384Wallet.runar.ts',
    constructorArgs: [
      { type: 'Addr', value: ADDR },
      { type: 'ByteString', value: P384_PKHASH },
    ],
  },
  {
    name: 'state-covenant',
    source: 'examples/ts/state-covenant/StateCovenant.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: HASH32 },
      { type: 'bigint', value: '0' },
      { type: 'ByteString', value: HASH32 },
      { type: 'PubKey', value: PK },
    ],
  },
  {
    name: 'stateful-counter',
    source: 'examples/ts/stateful-counter/Counter.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '0' },
    ],
  },
  // F-1420: `data[i]` on a ByteString, in a stateful contract.
  {
    name: 'bytestring-index',
    constructorArgs: [
      { type: 'bigint', value: '7' },
    ],
  },
  // N-179 (N-038): a stateful method declared `@sighash SINGLE|FORKID`, whose
  // ABI carries no change params. The deploy locking script is pinned here;
  // the call-time behaviour all seven SDKs must share is pinned by
  // conformance/sdk-call/.
  {
    name: 'sighash-single-stateful',
    source: 'examples/ts/sighash-single-stateful/SingleCounter.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '0' },
    ],
  },
  // F-352 (CL-GAP-148): the second witness for six mutable-state shapes that
  // had exactly one. Each pins the deploy-time state layout of its shape at
  // the SDK layer; the fixtures themselves live under conformance/tests/.
  {
    name: 'state-leaderboard',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'bigint', value: '10' },
    ],
  },
  {
    name: 'state-digest-log',
    constructorArgs: [
      { type: 'Ripemd160', value: ADDR },
    ],
  },
  {
    name: 'state-ledger',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'bigint', value: '100' },
      { type: 'bigint', value: '0' },
    ],
  },
  {
    name: 'state-owner-box',
    constructorArgs: [
      { type: 'PubKey', value: PK },
    ],
  },
  {
    name: 'state-notary',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'ByteString', value: 'aabb' },
      { type: 'bigint', value: '0' },
    ],
  },
  {
    name: 'state-array-set',
    constructorArgs: [],
  },
  // R-248: the corpus's only MUTABLE `boolean` state field. The compiler
  // spells the type `boolean` (never `bool`) and annotates it
  // `encoding: "bool1", byteLength: 1`; five of the seven SDKs matched only
  // on the spelling `bool` and mis-encoded the canonical one three different
  // ways. Both polarities are pinned: two of the five wrote a constant `00`
  // regardless of the value, and a false-only fixture would have let them
  // through.
  {
    name: 'stateful-boolean-true',
    source: 'conformance/sdk-output/contracts/StatefulFlag.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '7' },
      { type: 'boolean', value: 'true' },
    ],
  },
  {
    name: 'stateful-boolean-false',
    source: 'conformance/sdk-output/contracts/StatefulFlag.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '7' },
      { type: 'boolean', value: 'false' },
    ],
  },
  // F-0473: mutable `boolean` state fields seeded by INITIALIZERS (true and
  // false in one contract, a constructor-seeded bigint between them). The
  // Zig SDK refused this shape (it matched only the spelling `bool`).
  {
    name: 'state-boolean-initializer',
    source: 'conformance/sdk-output/contracts/StatefulFlagInitializer.runar.ts',
    constructorArgs: [{ type: 'bigint', value: '7' }],
  },
  // F-0447: bigint state INITIALIZERS above 2^53, scalar and in a FixedArray.
  // An SDK that reads an initialValue through a double deploys a neighbour.
  {
    name: 'state-initializer-above-2p53',
    source: 'conformance/sdk-output/contracts/StateInitializerAbove2p53.runar.ts',
    constructorArgs: [],
  },
  // F-0251: an `if` arm with three outputs, the shape whose joining
  // temporaries the ANF lowering of all seven compilers used to name twice.
  {
    name: 'branch-three-outputs',
    source: 'conformance/sdk-output/contracts/BranchThreeOutputs.runar.ts',
    constructorArgs: [{ type: 'bigint', value: '7' }],
  },
  // A key array reassigned in an `if`: the compilers used to drop the
  // assignment and check the old keys.
  {
    name: 'branch-array-keys',
    source: 'conformance/sdk-output/contracts/BranchArrayKeys.runar.ts',
    constructorArgs: [
      { type: 'PubKey', value: '02' + '11'.repeat(32) },
      { type: 'PubKey', value: '03' + '22'.repeat(32) },
      { type: 'PubKey', value: '02' + '33'.repeat(32) },
      { type: 'PubKey', value: '03' + '44'.repeat(32) },
    ],
  },
  // F-0450: a NESTED FixedArray state field (2 rows of 3), written row by row.
  {
    name: 'state-nested-fixed-array',
    source: 'conformance/sdk-output/contracts/NestedFixedArrayState.runar.ts',
    constructorArgs: [],
  },
  // F-0182: a constructor-seeded state field must be seeded from the argument
  // at `stateFields[].ctorParamIndex`, never from `index` (a declaration
  // position that counts initialized properties) nor by name (the parameter
  // can be renamed, or cross another property). Each deploys count = 1 /
  // owner = A; the pre-fix SDKs deployed 99 / the backup key.
  {
    name: 'state-index-after-initializer',
    source: 'conformance/sdk-output/contracts/StateIndexAfterInitializer.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '1' },
      { type: 'bigint', value: '99' },
    ],
  },
  {
    name: 'state-index-owner-backup',
    source: 'conformance/sdk-output/contracts/StateIndexOwnerBackup.runar.ts',
    constructorArgs: [
      { type: 'PubKey', value: '02' + '11'.repeat(32) },
      { type: 'PubKey', value: '03' + '22'.repeat(32) },
    ],
  },
  {
    name: 'state-index-renamed-param',
    source: 'conformance/sdk-output/contracts/StateIndexRenamedParam.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '1' },
      { type: 'bigint', value: '99' },
    ],
  },
  {
    name: 'state-index-crossed-param',
    source: 'conformance/sdk-output/contracts/StateIndexCrossedParam.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '99' },
      { type: 'bigint', value: '1' },
    ],
  },
  // F-035: the corpus's only MUTABLE RabinPubKey / RabinSig state fields.
  // Every compiler stores both as a bare 8-byte OP_NUM2BIN word (they are
  // bigint aliases); the SDKs used to push-data frame them. The values are
  // multi-byte and the second is negative, so byte order and the sign bit are
  // pinned too. The tool `type` is the arg CONVERSION (bigint -> integer); the
  // field type the codec sees comes from the artifact's stateFields.
  {
    name: 'state-rabin',
    source: 'conformance/sdk-output/contracts/RabinState.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '1311768467294899695' },
      { type: 'bigint', value: '-1000000007' },
      { type: 'bigint', value: '3' },
    ],
  },
  // N-043: the three verdicts every SDK must agree on when a 1sat-ordinals
  // envelope meets a `SIZE(_codePart)` pin. The envelope is concatenated INTO
  // the code part, and its length is a deploy-time value the compiler never
  // sees, so the combination is only decidable here — in the SDK.
  //
  // MessageBoard has a ByteString state field, so its pin is an EQUALITY pin
  // (9c) on the deployed code-part length: 1337 bytes (1312 before `post`'s
  // continuation carried _spentOutpointHash; 1355 before D25: `post`
  // is mutate-only, so it commits under SIGHASH_SINGLE with no change segment
  // or `_changePKH` gate; 1348 before PR B's
  // #213 entry width gate on `post`'s `_changePKH` grew it by 7; 1360 before the C=1
  // binding blob, ports #170, shrank each of its two methods by 6; 1304 before W1's
  // unsigned 32-bit extractor zero-pad grew MessageBoard by 6, 1310 before
  // F-024's continuation value check grew its `post` method by 16, 1326 before
  // N-044's unsigned PUSHDATA reader + PUSHDATA4 writer grew it by 34). Attaching a
  // 23-byte envelope makes the real code part 1360, every honest spend fails OP_VERIFY,
  // and the funds are locked. Both escape routes are closed (the truncated code
  // part dies on clause 8b), so refusal is the only safe verdict.
  {
    name: 'inscription-pin-exact-refused',
    source: 'examples/ts/message-board/MessageBoard.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: HELLO },
      { type: 'PubKey', value: PK },
    ],
    inscription: { contentType: 'text/plain', data: '6869' },
    expectRefusal: {
      pattern: 'pins SIZE\\(_codePart\\) == 1337',
      reason:
        'MessageBoard pins its deployed code-part length exactly; a 23-byte ' +
        'ordinals envelope lands inside the code part and breaks the pin, so ' +
        'every spend would fail OP_VERIFY with the funds already committed.',
    },
  },
  // Control 1: StateCovenant's readonly params are variable-width. This used
  // to degrade the pin to a LOWER bound (a2), which the envelope satisfied.
  // Since N-051 the pin is an equality whose 4-byte value is an artifact
  // `codePartLenSlots` entry each SDK writes at deploy time — the INSCRIBED
  // code-part length here, since the envelope is part of `_codePart`. Refusing
  // would turn the N-043 fix into an outage for every contract of this shape,
  // so this fixture must stay ACCEPTED by all seven tiers, with byte-identical
  // patched lengths. (The case name predates N-051.)
  {
    name: 'inscription-pin-lower-bound',
    source: 'examples/ts/state-covenant/StateCovenant.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: HASH32 },
      { type: 'bigint', value: '0' },
      { type: 'ByteString', value: HASH32 },
      { type: 'PubKey', value: PK },
    ],
    inscription: { contentType: 'text/plain', data: '6869' },
  },
  // Control 2: a fixed-size state layout emits NO code-part length pin at all —
  // clause 8a pins the remainder instead, and the remainder is unaffected by an
  // envelope that lands inside the code part. Nothing here is broken, so this
  // must stay ACCEPTED by all seven tiers.
  {
    name: 'inscription-fixed-state',
    source: 'examples/ts/stateful-counter/Counter.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '0' },
    ],
    inscription: { contentType: 'text/plain', data: '6869' },
  },
  {
    name: 'tic-tac-toe',
    source: 'examples/ts/tic-tac-toe/TicTacToe.runar.ts',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'bigint', value: '10000' },
    ],
  },
  {
    name: 'token-ft',
    source: 'examples/ts/token-ft/FungibleTokenExample.runar.ts',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'bigint', value: '1000' },
      { type: 'bigint', value: '0' },
      { type: 'ByteString', value: HELLO },
    ],
  },
  {
    name: 'token-nft',
    source: 'examples/ts/token-nft/NFTExample.runar.ts',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'ByteString', value: HELLO },
      { type: 'ByteString', value: HELLO },
    ],
  },

  // ===== Conformance contracts (source resolved via source.json → examples/) =====

  {
    name: 'arithmetic',
    constructorArgs: [
      { type: 'bigint', value: '42' },
    ],
  },
  {
    name: 'babybear-ext4',
    constructorArgs: [],
  },
  {
    name: 'basic-p2pkh',
    constructorArgs: [
      { type: 'Addr', value: '89abcdefabbaabbaabbaabbaabbaabbaabbaabba' },
    ],
  },
  {
    name: 'boolean-logic',
    constructorArgs: [
      { type: 'bigint', value: '10' },
    ],
  },
  {
    name: 'bounded-loop',
    constructorArgs: [
      { type: 'bigint', value: '25' },
    ],
  },
  {
    name: 'ec-primitives',
    constructorArgs: [
      { type: 'Point', value: POINT },
    ],
  },
  {
    name: 'if-else',
    constructorArgs: [
      { type: 'bigint', value: '10' },
    ],
  },
  {
    name: 'if-without-else',
    constructorArgs: [
      { type: 'bigint', value: '5' },
    ],
  },
  {
    name: 'multi-method',
    constructorArgs: [
      { type: 'PubKey', value: PK },
      { type: 'PubKey', value: PK },
    ],
  },
  {
    name: 'post-quantum-slhdsa',
    constructorArgs: [
      { type: 'ByteString', value: HASH32 },
    ],
  },
  {
    // PQ-F1: verifyWOTS splits its key as pubSeed(32) || pkRoot(32), so the
    // deployed key must be 64 bytes. This spec used a 32-byte key, which every
    // SDK now refuses (see post-quantum-wots-short-key-refused below).
    name: 'post-quantum-wots',
    constructorArgs: [
      { type: 'ByteString', value: HASH32 + HASH32 },
    ],
  },
  {
    name: 'post-quantum-wots-short-key-refused',
    source: 'examples/ts/post-quantum-wots-naive-INSECURE/PostQuantumWOTSNaiveInsecure.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: HASH32 },
    ],
    expectRefusal: {
      pattern: "constructor arg 'pubkey' is the verifyWOTS public key and must be exactly 64 bytes, got 32",
      reason:
        'PQ-F1. The artifact lists the param in pqPubKeyParams (64 bytes for verifyWOTS); a 32-byte key ' +
        'deploys a locking script that refuses every valid WOTS+ signature, so the funds could never be ' +
        'spent. All seven SDKs must refuse it before deploying, with the shared message.',
    },
  },
  {
    name: 'stateful',
    constructorArgs: [
      { type: 'bigint', value: '0' },
      { type: 'bigint', value: '100' },
    ],
  },
  {
    // The branch-merged-local regression fixture. Deployed-locking-script
    // parity across all seven SDKs for a contract whose compiled script
    // exercises the merged-local result block.
    name: 'branch-merged-locals',
    constructorArgs: [
      { type: 'bigint', value: '0' },
      { type: 'bigint', value: '0' },
    ],
  },
  {
    name: 'stateful-bytestring',
    constructorArgs: [
      { type: 'ByteString', value: HELLO },
      { type: 'PubKey', value: PK },
    ],
  },
  {
    // Same contract as `stateful-bytestring`, but the ByteString state field
    // holds a SINGLE byte in the OP_1..OP_16 range. That is the one value
    // class where the state serializer used to disagree with the compiler's
    // on-chain state codec: #110 taught all seven SDKs the MINIMALDATA push
    // rule (0x05 -> OP_5 = "55"), while every compiler kept writing and
    // parsing <len><data> ("0105"). Any contract carrying such a value became
    // permanently unspendable, and #110's own commit note recorded that no
    // fixture covered it. This is that fixture.
    name: 'stateful-bytestring-op-n-state',
    source: 'examples/ts/message-board/MessageBoard.runar.ts',
    constructorArgs: [
      { type: 'ByteString', value: ONE_BYTE_OP_N },
      { type: 'PubKey', value: PK },
    ],
  },
  {
    // Issue #162. The constructor arg is the sum the contract asserts —
    // 85070591730234615893513767959916445698, a 126-bit value that needs a
    // 16-byte script number. Every other bigint slot in this suite fits a
    // machine word, so nothing here previously spliced a constructor value
    // wider than 8 bytes, and a tier whose slot encoder narrowed to i64
    // would have gone unnoticed. The compiler-side analogue of exactly that
    // narrowing is what #162 fixed in the Zig tier.
    name: 'integer-boundary',
    constructorArgs: [
      { type: 'bigint', value: '85070591730234615893513767959916445698' },
    ],
  },
  {
    // R-094's FixedArray WRITE fixture, mirrored at the SDK layer. Pass 3b
    // expands `table: FixedArray<bigint, 4>` into four mutable properties
    // `table__0..table__3`, so this is the only artifact in the suite whose
    // state section is a compiler-SYNTHESISED field list — every other
    // fixture's stateFields are names the developer wrote. A tier whose state
    // serializer ordered, named or counted the expanded slots differently
    // would produce a divergent state section and the contract would not be
    // spendable; nothing covered that, because no sdk-output fixture carried
    // a `__N` state field at all.
    name: 'fixed-array-write',
    constructorArgs: [],
  },
  {
    // CK21-FU2 (checkpoint-21 red): N-093's `@embedAlways` / `@sighash`
    // directives fixture. readonly pubKeyHash: Addr, readonly deployTag:
    // ByteString (the latter kept alive only by `@embedAlways` — without
    // the directive it would be dead-code-eliminated and never reach the
    // locking script, since neither spendAll nor spendSingle reads it).
    name: 'compiler-directives',
    constructorArgs: [
      { type: 'Addr', value: ADDR },
      { type: 'ByteString', value: HASH32 },
    ],
  },
  {
    // CK21-FU2: N-093's companion fixture — `@embedAlways` applied to EVERY
    // scalar slot a FixedArray<bigint, 3> expands into (tags__0..tags__2),
    // keeping tags__0 and tags__2 alive even though unlock() reads only
    // tags[1]. `tags` carries a literal initializer ([7n, 9n, 11n]), so per
    // the property-initializer rule it is excluded from the auto-generated
    // constructor — the only constructor arg is pubKeyHash: Addr.
    name: 'embed-always-fixed-array',
    constructorArgs: [
      { type: 'Addr', value: ADDR },
    ],
  },
  // The merged-local / branch-node regression fixtures (4b0f688f3, 62ff2dad7,
  // 32b9cb2ae). They were hand-added without a spec here, so `--check` never
  // saw them, and they kept a frozen pre-C=1 artifact after the compiler moved
  // on. Listing them here makes that drift a CI failure.
  {
    // `if (c) { this.count = ... } else { assert(false) }`: the guard shape
    // that compiled to an unspendable UTXO before 62ff2dad7 (P0-1).
    name: 'assert-false-guard',
    constructorArgs: [
      { type: 'bigint', value: '7' },
      { type: 'bigint', value: '0' },
      { type: 'bigint', value: '0' },
    ],
  },
  {
    name: 'loop-if-merged-locals',
    constructorArgs: [
      { type: 'bigint', value: '0' },
      { type: 'bigint', value: '0' },
      { type: 'bigint', value: '9' },
    ],
  },
  {
    name: 'merge-locals-prop-updates',
    constructorArgs: [
      { type: 'bigint', value: '3' },
      { type: 'bigint', value: '5' },
      { type: 'bigint', value: '8' },
    ],
  },
  {
    name: 'merge-locals-shapes',
    constructorArgs: [
      { type: 'bigint', value: '0' },
      { type: 'bigint', value: '0' },
      { type: 'bigint', value: '9' },
    ],
  },
  // StateBigintEdges with two signed bigint state fields at the script-number
  // width boundaries: the sign bit, 0x7f/0x80, 0xff/0x0100, and a 5-byte value.
  // Every case compiles the same contract; only the deploy-time state differs.
  {
    name: 'state-bigint-edges',
    constructorArgs: [
      { type: 'bigint', value: '-1' },
      { type: 'bigint', value: '1' },
    ],
  },
  {
    name: 'state-bigint-edges-zero',
    source: 'conformance/tests/state-bigint-edges/StateBigintEdges.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '0' },
      { type: 'bigint', value: '1' },
    ],
  },
  {
    name: 'state-bigint-edges-127',
    source: 'conformance/tests/state-bigint-edges/StateBigintEdges.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '-127' },
      { type: 'bigint', value: '127' },
    ],
  },
  {
    name: 'state-bigint-edges-128',
    source: 'conformance/tests/state-bigint-edges/StateBigintEdges.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '-128' },
      { type: 'bigint', value: '128' },
    ],
  },
  {
    name: 'state-bigint-edges-255',
    source: 'conformance/tests/state-bigint-edges/StateBigintEdges.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '-255' },
      { type: 'bigint', value: '255' },
    ],
  },
  {
    name: 'state-bigint-edges-256',
    source: 'conformance/tests/state-bigint-edges/StateBigintEdges.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '-256' },
      { type: 'bigint', value: '256' },
    ],
  },
  {
    name: 'state-bigint-edges-large',
    source: 'conformance/tests/state-bigint-edges/StateBigintEdges.runar.ts',
    constructorArgs: [
      { type: 'bigint', value: '-9999999999' },
      { type: 'bigint', value: '9999999999' },
    ],
  },
  // F-0145: the Java static deploy builder (TransactionBuilder.
  // buildDeployTransaction) used to render a stateful artifact with no state
  // section. The Java driver now deploys every plain fixture through it; this
  // one is the contract and args of the builder's own TS-reference vector
  // (packages/runar-java/src/test/resources/artifacts/
  // f0145-stateful-bytes.ts-locking.hex): bigint + ByteString + PubKey state.
  {
    name: 'f0145-stateful-bytes',
    source: 'conformance/sdk-output/contracts/F0145StatefulBytes.runar.ts',
    constructorArgs: [
      { type: 'PubKey', value: '02' + '11'.repeat(32) },
      { type: 'bigint', value: '7' },
      { type: 'ByteString', value: 'deadbeefcafe' },
      { type: 'PubKey', value: '03' + '22'.repeat(32) },
    ],
  },
];

const TMP_DIR = join(__dirname, '.tmp');
if (!existsSync(TMP_DIR)) mkdirSync(TMP_DIR, { recursive: true });

/**
 * `--check`: recompile every spec and FAIL if the checked-in input.json
 * differs from what the compiler produces today, instead of rewriting it.
 *
 * Why this mode has to exist. `input.json` embeds a FROZEN artifact, and
 * sdk-runner compares the seven SDKs against `expected-locking.hex` built
 * from that artifact. Nothing tied either file to the current compiler, so
 * a codegen change that moved bytes left the pair internally consistent and
 * the suite green — while silently testing seven-SDK agreement on a script
 * the compiler no longer emits.
 *
 * That is not hypothetical. Four fixtures had drifted this way before this
 * flag existed: boolean-logic still carried the 15-byte pre-NEW-014 script
 * where the compiler now emits 36, and post-quantum-slhdsa, sphincs-wallet
 * and tic-tac-toe carried pre-Any-S artifacts (#161). Each was found only
 * by regenerating by hand and noticing the diff.
 *
 * Mirrors `sdk-vertical:check`, which guards its own fixtures the same way.
 */
const CHECK_ONLY = process.argv.includes('--check');
const drifted: string[] = [];
// A fixture that cannot be resolved, cannot be compiled, or produces no
// artifact is a HARD failure in both modes, never a skip. Previously each of
// those three paths logged and `continue`d, so `--check` reported
// "inputs match the current compiler" and exited 0 for a fixture whose
// contract no longer builds at all — the one case the gate exists to catch.
const failures: string[] = [];

for (const spec of TEST_SPECS) {
  let sourceRel: string;
  try {
    sourceRel = resolveTestSource(spec);
  } catch (err: any) {
    console.error(`  ${err.message}`);
    failures.push(`${spec.name} (source unresolvable: ${err.message})`);
    continue;
  }
  const sourcePath = join(ROOT, sourceRel);
  console.log(`Compiling ${spec.name} (${sourceRel})...`);
  try {
    execFileSync(
      process.execPath,
      [
        ...TSX_NODE_ARGS,
        'packages/runar-cli/src/bin.ts',
        'compile',
        sourcePath,
        '-o',
        TMP_DIR,
      ],
      { cwd: ROOT, stdio: 'pipe' },
    );
  } catch (err: any) {
    console.error(`  FAILED to compile ${spec.name}: ${err.stderr?.toString().slice(0, 200)}`);
    failures.push(`${spec.name} (does not compile)`);
    continue;
  }

  const sourceBase = basename(sourceRel, '.ts');
  const artifactPath = join(TMP_DIR, `${sourceBase}.json`);
  if (!existsSync(artifactPath)) {
    console.error(`  No artifact found for ${spec.name} at ${artifactPath}`);
    failures.push(`${spec.name} (compiler produced no artifact)`);
    continue;
  }
  const artifact = JSON.parse(readFileSync(artifactPath, 'utf-8'));

  // Strip fields not needed by SDK tools
  delete artifact.ir;
  delete artifact.anf;
  delete artifact.asm;
  delete artifact.sourceMap;
  delete artifact.buildTimestamp;

  const input: Record<string, unknown> = { artifact, constructorArgs: spec.constructorArgs };
  if (spec.inscription) input.inscription = spec.inscription;
  if (spec.expectRefusal) input.expectRefusal = spec.expectRefusal;
  const testDir = join(TESTS_DIR, spec.name);
  const inputPath = join(testDir, 'input.json');
  const rendered = JSON.stringify(input, null, 2) + '\n';

  if (CHECK_ONLY) {
    if (!existsSync(inputPath)) {
      drifted.push(`${spec.name} (no input.json on disk)`);
      console.error(`  DRIFT ${spec.name}: input.json missing`);
      continue;
    }
    const onDisk = readFileSync(inputPath, 'utf-8');
    if (onDisk !== rendered) {
      const storedScript = (JSON.parse(onDisk).artifact ?? {}).script ?? '';
      const freshScript = artifact.script ?? '';
      const detail =
        storedScript === freshScript
          ? 'artifact metadata differs'
          : `script ${storedScript.length / 2} B on disk vs ${freshScript.length / 2} B fresh`;
      drifted.push(`${spec.name} (${detail})`);
      console.error(`  DRIFT ${spec.name}: ${detail}`);
    } else {
      console.log(`  ok ${spec.name}`);
    }
    continue;
  }

  if (!existsSync(testDir)) mkdirSync(testDir, { recursive: true });
  writeFileSync(inputPath, rendered);
  console.log(`  Wrote ${spec.name}/input.json`);
}

if (failures.length > 0) {
  console.error(
    `\n\u2717 ${failures.length} sdk-output fixture(s) could not be regenerated at all:\n` +
      failures.map((f) => `    - ${f}`).join('\n') +
      `\n\n  These are NOT drift — nothing was compared for them. Whatever input.json is on\n` +
      `  disk is stale by definition, and the seven-SDK comparison is still running against it.\n` +
      `  Fix the contract or the spec; do not re-stamp the golden.\n`,
  );
  process.exit(1);
}

if (CHECK_ONLY) {
  if (drifted.length > 0) {
    console.error(
      `\n✗ sdk-output input drift: ${drifted.length} fixture(s) carry a FROZEN artifact that the\n` +
        `  compiler no longer produces. expected-locking.hex is derived from that artifact, so the\n` +
        `  seven-SDK comparison for these fixtures is agreeing on a script that is no longer shipped:\n` +
        drifted.map((d) => `    - ${d}`).join('\n') +
        `\n\n  Fix: npx tsx conformance/sdk-output/generate-inputs.ts` +
        `\n       npx tsx conformance/sdk-output/runner/sdk-runner.ts --update-golden` +
        `\n  Regenerate the INPUT first — refreshing only the expected hex compares fresh SDK` +
        `\n  output against a stale codePart and proves nothing.\n`,
    );
    process.exit(1);
  }
  console.log('\n✓ sdk-output inputs match the current compiler.');
} else {
  console.log('\nDone. Run SDK tools to generate expected-locking.hex files.');
}
