/**
 * Compile PriceBet and dump every intermediate representation:
 *   1. Parsed AST (contract structure)
 *   2. ANF IR (flattened let-bindings)
 *   3. Stack IR (stack machine ops)
 *   4. Bitcoin Script ASM (human-readable opcodes)
 *   5. Bitcoin Script Hex (raw bytes)
 *   6. Artifact summary (version, compiler, contract, script size, ABI signatures)
 *   7. Annotated walkthrough of the locking + unlocking scripts
 *   8. Transaction structure explanation
 *
 * Run:  npx tsx examples/end2end-example/ts/dump-compiled.ts
 */

import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile, lowerToStack, optimizeStackIR, type StackOp } from 'runar-compiler';
import { ALICE, BOB } from 'runar-testing';

const __dirname = dirname(fileURLToPath(import.meta.url));
const source = readFileSync(join(__dirname, 'PriceBet.runar.ts'), 'utf8');

// ─── Compile with baked constructor args ────────────────────────────────────
// The ALICE / BOB test keys PriceBet.test.ts uses: both are valid compressed secp256k1 points.
const ALICE_PK = ALICE.pubKey;
const BOB_PK   = BOB.pubKey;
const ORACLE_PK_INT = 12345n;
const STRIKE = 50000n;

const result = compile(source, {
  fileName: 'PriceBet.runar.ts',
  constructorArgs: {
    alicePubKey:  ALICE_PK,
    bobPubKey:    BOB_PK,
    oraclePubKey: ORACLE_PK_INT,
    strikePrice:  STRIKE,
  },
});

if (!result.success) {
  console.error('Compilation failed:');
  for (const d of result.diagnostics) {
    console.error(`  [${d.severity}] ${d.message}`);
  }
  process.exit(1);
}

// ─── Helper: pretty-print with bigint support ───────────────────────────────
function toJSON(obj: unknown): string {
  return JSON.stringify(obj, (_, v) => typeof v === 'bigint' ? `${v}n` : v, 2);
}

// ═══════════════════════════════════════════════════════════════════════════════
//  1. PARSED AST
// ═══════════════════════════════════════════════════════════════════════════════
console.log('═'.repeat(78));
console.log('  1. PARSED AST  (Pass 1: Source → Rúnar AST)');
console.log('═'.repeat(78));
const c = result.contract!;
console.log(`Contract:    ${c.name}`);
console.log(`Base class:  ${c.parentClass}`);
console.log(`Properties:  ${c.properties.map(p => `${p.readonly ? 'readonly ' : ''}${p.name}: ${p.type.kind === 'primitive_type' ? p.type.name : '?'}`).join(', ')}`);
console.log(`Methods:`);
for (const m of c.methods) {
  const params = m.params.map(p => `${p.name}: ${p.type.kind === 'primitive_type' ? p.type.name : '?'}`).join(', ');
  console.log(`  ${m.visibility} ${m.name}(${params})`);
}
console.log();

// ═══════════════════════════════════════════════════════════════════════════════
//  2. ANF IR
// ═══════════════════════════════════════════════════════════════════════════════
console.log('═'.repeat(78));
console.log('  2. ANF IR  (Pass 4: AST → A-Normal Form)');
console.log('═'.repeat(78));
const anf = result.anf!;
console.log(`Contract: ${anf.contractName}`);
console.log(`Properties: ${anf.properties.map(p => p.name).join(', ')}`);
for (const m of anf.methods) {
  console.log(`\n  method ${m.isPublic ? 'public' : 'private'} ${m.name}(${m.params.map(p => p.name).join(', ')}):`);
  printBindings(m.body, '    ');
}
console.log();

function printBindings(bindings: any[], indent: string) {
  for (const b of bindings) {
    const v = b.value;
    switch (v.kind) {
      case 'load_param':
        console.log(`${indent}let ${b.name} = param(${v.name})`);
        break;
      case 'load_prop':
        console.log(`${indent}let ${b.name} = this.${v.name}`);
        break;
      case 'load_const':
        console.log(`${indent}let ${b.name} = ${typeof v.value === 'string' ? `"${v.value.slice(0,20)}${v.value.length > 20 ? '...' : ''}"` : v.value}`);
        break;
      case 'bin_op':
        console.log(`${indent}let ${b.name} = ${v.left} ${v.op} ${v.right}`);
        break;
      case 'call':
        console.log(`${indent}let ${b.name} = ${v.func}(${v.args.join(', ')})`);
        break;
      case 'assert':
        console.log(`${indent}assert(${v.value})`);
        break;
      case 'if': {
        console.log(`${indent}if (${v.cond}) {`);
        printBindings(v.then, indent + '  ');
        if (v.else && v.else.length > 0) {
          console.log(`${indent}} else {`);
          printBindings(v.else, indent + '  ');
        }
        console.log(`${indent}}`);
        break;
      }
      default:
        console.log(`${indent}let ${b.name} = ${v.kind}(${toJSON(v).slice(0, 80)})`);
    }
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  3. STACK IR
// ═══════════════════════════════════════════════════════════════════════════════
console.log('═'.repeat(78));
console.log('  3. STACK IR  (Pass 5: ANF → Stack Machine Ops)');
console.log('═'.repeat(78));
const artifact = result.artifact!;
// The artifact does not carry Stack IR, so lower the returned ANF the way
// compile() does: lowerToStack, then the peephole pass.
function printStackOps(ops: StackOp[], indent: string) {
  for (const op of ops) {
    if (op.op === 'if') {
      console.log(`${indent}IF {`);
      printStackOps(op.then, indent + '  ');
      if (op.else && op.else.length > 0) {
        console.log(`${indent}} ELSE {`);
        printStackOps(op.else, indent + '  ');
      }
      console.log(`${indent}}`);
    } else if (op.op === 'opcode') {
      console.log(`${indent}${op.code}`);
    } else if (op.op === 'push') {
      const v = op.value instanceof Uint8Array ? `<${Buffer.from(op.value).toString('hex')}>` : String(op.value);
      console.log(`${indent}push ${v}`);
    } else if (op.op === 'roll' || op.op === 'pick') {
      console.log(`${indent}OP_${op.op.toUpperCase()} (depth ${op.depth})`);
    } else {
      console.log(`${indent}OP_${op.op.toUpperCase()}`);
    }
  }
}
for (const m of lowerToStack(anf).methods) {
  console.log(`\n  method ${m.name}:`);
  printStackOps(optimizeStackIR(m.ops), '    ');
}
console.log();

// ═══════════════════════════════════════════════════════════════════════════════
//  4. BITCOIN SCRIPT ASM
// ═══════════════════════════════════════════════════════════════════════════════
console.log('═'.repeat(78));
console.log('  4. BITCOIN SCRIPT ASM  (Pass 6: Stack IR → Opcodes)');
console.log('═'.repeat(78));
const asm = result.scriptAsm!;
const asmParts = asm.split(' ');
let lineNum = 1;
let indentLevel = 0;
for (const part of asmParts) {
  if (part === 'OP_ELSE' || part === 'OP_ENDIF') indentLevel = Math.max(0, indentLevel - 1);
  const indent = '  '.repeat(indentLevel);
  console.log(`  ${String(lineNum).padStart(3)}: ${indent}${part}`);
  if (part === 'OP_IF' || part === 'OP_ELSE') indentLevel++;
  lineNum++;
}
console.log();

// ═══════════════════════════════════════════════════════════════════════════════
//  5. BITCOIN SCRIPT HEX
// ═══════════════════════════════════════════════════════════════════════════════
console.log('═'.repeat(78));
console.log('  5. BITCOIN SCRIPT HEX  (raw locking script bytes)');
console.log('═'.repeat(78));
const hex = result.scriptHex!;
console.log(`Length: ${hex.length / 2} bytes`);
// Print in 32-byte rows
for (let i = 0; i < hex.length; i += 64) {
  const offset = (i / 2).toString(16).padStart(4, '0');
  console.log(`  ${offset}: ${hex.slice(i, i + 64)}`);
}
console.log();

// ═══════════════════════════════════════════════════════════════════════════════
//  6. ARTIFACT SUMMARY  (fields and ABI of the deployable artifact)
// ═══════════════════════════════════════════════════════════════════════════════
console.log('═'.repeat(78));
console.log('  6. ARTIFACT SUMMARY  (selected fields and ABI signatures only)');
console.log('═'.repeat(78));
console.log(`  version:       ${artifact.version}`);
console.log(`  compiler:      ${artifact.compilerVersion}`);
console.log(`  contract:      ${artifact.contractName}`);
console.log(`  script length: ${artifact.script.length / 2} bytes`);
console.log(`  ABI:`);
console.log(`    constructor(${artifact.abi.constructor.params.map(p => `${p.name}: ${p.type}`).join(', ')})`);
for (const m of artifact.abi.methods) {
  const vis = m.isPublic ? 'public' : 'private';
  console.log(`    ${vis} ${m.name}(${m.params.map(p => `${p.name}: ${p.type}`).join(', ')})`);
}
console.log();

// ═══════════════════════════════════════════════════════════════════════════════
//  7. ANNOTATED SCRIPT WALKTHROUGH
// ═══════════════════════════════════════════════════════════════════════════════
console.log('═'.repeat(78));
console.log('  7. ANNOTATED SCRIPT WALKTHROUGH');
console.log('═'.repeat(78));
console.log(`
This is a STATELESS contract (extends SmartContract), so the entire
contract logic lives in a SINGLE locking script placed in a UTXO.

The contract has 2 public methods: settle() and cancel().
The compiler emits a METHOD DISPATCH preamble that checks a numeric
selector pushed by the spending transaction:

  selector = 0  →  settle()
  selector = 1  →  cancel()

CONSTRUCTOR ARGS ARE BAKED IN:
  alicePubKey  = ${ALICE_PK.slice(0,16)}...  (33-byte compressed pubkey)
  bobPubKey    = ${BOB_PK.slice(0,16)}...  (33-byte compressed pubkey)
  oraclePubKey = ${ORACLE_PK_INT}  (Rabin public key, integer)
  strikePrice  = ${STRIKE}  (price threshold)

These values are embedded as push-data opcodes in the locking script
at compile time. They become IMMUTABLE once the UTXO is created.

HOW THE ASM READS:

Method dispatch:
  1. The top of the scriptSig stack has the method selector.
  2. OP_DUP + push(0) + OP_NUMEQUAL + OP_IF  → if selector == 0, run settle()
  3. OP_DROP removes the selector inside the matched branch.
  4. OP_ELSE → OP_1 OP_NUMEQUALVERIFY: the selector must be 1 for cancel().
  5. OP_ENDIF closes the dispatch.

Inside settle(price, rabinSig, padding, aliceSig, bobSig):
  1. Computes msg = num2bin(price, 8)
  2. Calls verifyRabinSig(msg, rabinSig, padding, oraclePubKey) → OP_NUMEQUALVERIFY
  3. Asserts price > 0
  4. OP_IF/OP_ELSE branch: if price > strikePrice
       → OP_CHECKSIG with aliceSig + alicePubKey
     else
       → OP_CHECKSIG with bobSig + bobPubKey

Inside cancel(aliceSig, bobSig):
  1. OP_CHECKSIGVERIFY with aliceSig + alicePubKey
  2. OP_CHECKSIG with bobSig + bobPubKey
`);

// ═══════════════════════════════════════════════════════════════════════════════
//  8. TRANSACTION STRUCTURE
// ═══════════════════════════════════════════════════════════════════════════════
console.log('═'.repeat(78));
console.log('  8. BITCOIN TRANSACTIONS ON-CHAIN');
console.log('═'.repeat(78));
console.log(`
┌─────────────────────────────────────────────────────────────────┐
│  TX 1: FUNDING (creates the bet UTXO)                          │
├─────────────────────────────────────────────────────────────────┤
│  Inputs:                                                        │
│    [0] Alice funds (e.g. 0.5 BSV) ─ standard P2PKH spend       │
│    [1] Bob funds   (e.g. 0.5 BSV) ─ standard P2PKH spend       │
│                                                                 │
│  Outputs:                                                       │
│    [0] PriceBet UTXO                                            │
│        satoshis:       100,000,000  (1 BSV combined)            │
│        locking script: <compiled PriceBet script>               │
│                        (${hex.length / 2} bytes, hex shown above)          │
│                                                                 │
│  The locking script contains the baked-in constructor args      │
│  (both pubkeys, oracle key, strike price) as literal push data. │
│  This UTXO can ONLY be spent by satisfying one of the two       │
│  public methods: settle() or cancel().                          │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│  TX 2a: SETTLEMENT (oracle publishes price, winner claims)      │
├─────────────────────────────────────────────────────────────────┤
│  Input [0] spends the PriceBet UTXO with:                       │
│    scriptSig (unlocking script), pushed LEFT to RIGHT:          │
│                                                                 │
│      <price>        ─ The oracle-attested price (integer)        │
│      <rabinSig>     ─ Oracle's Rabin signature (integer)        │
│      <padding>      ─ Rabin padding bytes                       │
│      <aliceSig>     ─ Alice's DER signature (72 bytes)          │
│      <bobSig>       ─ Bob's DER signature (72 bytes)            │
│      <0>            ─ Method selector: 0 = settle()             │
│                                                                 │
│  The BSV node concatenates: scriptSig | scriptPubKey            │
│  and evaluates. The locking script:                             │
│    1. Checks selector == 0 → enters settle() branch            │
│    2. Verifies the Rabin signature over the price               │
│    3. Checks price > 0                                          │
│    4. If price > 50000 → OP_CHECKSIG(aliceSig, alicePubKey)    │
│       else             → OP_CHECKSIG(bobSig, bobPubKey)         │
│    5. Script succeeds → TX is valid → winner gets the funds     │
│                                                                 │
│  Output [0]:                                                    │
│    <winner's address>  1 BSV (minus miner fee)                  │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│  TX 2b: CANCELLATION (both parties agree to refund)             │
├─────────────────────────────────────────────────────────────────┤
│  Input [0] spends the PriceBet UTXO with:                       │
│    scriptSig (unlocking script):                                │
│                                                                 │
│      <aliceSig>     ─ Alice's DER signature                     │
│      <bobSig>       ─ Bob's DER signature                       │
│      <1>            ─ Method selector: 1 = cancel()             │
│                                                                 │
│  The locking script:                                            │
│    1. Checks selector != 0 → enters cancel() branch            │
│    2. OP_CHECKSIGVERIFY(aliceSig, alicePubKey) → Alice        │
│    3. OP_CHECKSIG(bobSig, bobPubKey)     → verifies Bob        │
│    4. Both pass → TX is valid → funds returned                  │
│                                                                 │
│  Outputs:                                                       │
│    [0] Alice refund  0.5 BSV                                    │
│    [1] Bob refund    0.5 BSV                                    │
└─────────────────────────────────────────────────────────────────┘

KEY INSIGHT: The locking script is PURE VERIFICATION.
It doesn't move money — it only says YES or NO.
The spending transaction chooses where the money goes (outputs).
The script just gates whether that transaction is valid.

THE ORACLE IS TRUSTED: it is trusted for price accuracy.
The attested price decides which participant can authorize settlement,
so an oracle that signs a false price picks the winner. It cannot spend
the funds itself, because settlement also needs that participant's
signature. The script checks the Rabin signature, not the price.
`);

// ═══════════════════════════════════════════════════════════════════════════════
//  9. OPCODE-BY-OPCODE TRACE (cancel path — simpler to follow)
// ═══════════════════════════════════════════════════════════════════════════════
console.log('═'.repeat(78));
console.log('  9. OPCODE-BY-OPCODE STACK TRACE  (cancel path)');
console.log('═'.repeat(78));
console.log(`
Scenario: Alice and Bob both agree to cancel. The spending TX pushes:
  scriptSig: <aliceSig> <bobSig> <1>

The scriptSig pushes params in declaration order (left to right), so
the first param declared (aliceSig) is deepest on the stack and the method
selector goes on top. After scriptSig, the stack is (top on right):

  [ aliceSig, bobSig, 1 ]

Op numbers are the indices printed in section 4. Then the locking script
runs against this stack:

 Op#  Opcode                Stack (top → right)
 ───  ─────────────────────  ─────────────────────────────────────────────
  1   OP_DUP                [ aliceSig, bobSig, 1, 1 ]
  2   OP_0                  [ aliceSig, bobSig, 1, 1, 0 ]
  3   OP_NUMEQUAL           [ aliceSig, bobSig, 1, false ]
                            (1 != 0 → false)
  4   OP_IF                 [ aliceSig, bobSig, 1 ]
                            false → skip to OP_ELSE (cancel branch)

       ── skips settle() body (ops 5-74) ──

 75   OP_ELSE               [ aliceSig, bobSig, 1 ]
 76   OP_1                  [ aliceSig, bobSig, 1, 1 ]
 77   OP_NUMEQUALVERIFY     [ aliceSig, bobSig ]
                            selector must equal 1, and is consumed
 78   OP_SWAP               [ bobSig, aliceSig ]
                            puts aliceSig where the first checkSig expects it
 79   push <alicePK>        [ bobSig, aliceSig, alicePK ]
                            baked-in 03a34b... (33 bytes, ALICE.pubKey)
 80   OP_CHECKSIGVERIFY     [ bobSig ]
                            pops pubkey then sig → verifies aliceSig
                            against alicePK. Passes → continues.
 81   push <bobPK>          [ bobSig, bobPK ]
                            baked-in 03d6bf... (33 bytes, BOB.pubKey)
 82   OP_CHECKSIG           [ true ]
                            pops pubkey then sig → verifies bobSig
                            against bobPK. Leaves TRUE on stack.
 83   OP_ENDIF              [ true ]

      Final stack has TRUE on top → script SUCCEEDS → TX is valid.

Note: OP_CHECKSIG always pops top=pubkey, top-1=sig. The compiler's
stack lowering pass (Pass 5) inserts the right OP_SWAP/OP_ROLL/OP_PICK
ops to ensure each value is at the correct stack depth when consumed.
`);

// ═══════════════════════════════════════════════════════════════════════════════
//  10. SIZE COMPARISON
// ═══════════════════════════════════════════════════════════════════════════════
console.log('═'.repeat(78));
console.log('  10. SIZE COMPARISON');
console.log('═'.repeat(78));
console.log(`
  PriceBet locking script:  ${hex.length / 2} bytes

  For reference:
    Standard P2PKH script:    25 bytes  (OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG)
    2-of-3 multisig:          ~105 bytes
    PriceBet (this contract): ${hex.length / 2} bytes

  The extra size comes from:
    - Rabin signature verification inline (~40 bytes of opcodes)
    - Two baked-in 33-byte compressed pubkeys (×2 for settle + cancel = ×4)
    - Method dispatch logic (~10 bytes)
    - If/else branching for price comparison

  At current BSV fee rates (~0.05 sat/byte), this script costs
  approximately ${Math.ceil(hex.length / 2 * 0.05)} satoshis in transaction fees to deploy.
`);
