// ---------------------------------------------------------------------------
// F-0157 — `runar verify` must verify PARAMETERISED contracts, and must not
// pass a script that merely starts with the artifact template.
//
// The bug: verify.ts compared the on-chain locking script with
// `artifact.script` (the compiled TEMPLATE, which carries a 1-byte OP_0
// placeholder at every constructor slot) using `===` and `startsWith`.
//   - every honest deployment of a contract with a constructor slot reported
//     MISMATCH (false negative: P2PKH, MessageBoard, ...);
//   - any script equal to the template plus arbitrary trailing bytes reported
//     "PARTIAL MATCH" and exited 0 (false POSITIVE: for a stateless contract
//     the trailing bytes are executed opcodes, i.e. a different contract).
//
// The fix: the constructor args (and, for a stateful contract, the state) are
// read back out of the on-chain script, the locking script is REBUILT from the
// artifact template with those values exactly as the SDK builds it at deploy
// time, and the whole on-chain script must equal the rebuilt one byte for
// byte. Anything that cannot be decoded, or does not re-encode to the same
// bytes, is a MISMATCH with exit code 1.
//
// What this proves: through `verifyCommand` itself (provider stubbed, no
// network), honest parameterised stateless + stateful deployments verify and
// report their args/state, and each crafted variant below (code byte flipped,
// trailing opcodes, non-minimal push, wrong-width Addr, non-push opcode in a
// slot, missing/garbled/truncated state section, same-length alien script)
// is refused with exit code 1.
//
// What it does not prove: that the artifact itself was compiled from a given
// source file (verify takes an artifact, not source), nor that the extracted
// args are the ones the user intended — verify reports them, the user checks
// them. The honest inputs of the first three blocks are built with the SDK
// builder verify itself rebuilds with; the conformance/sdk-output blocks below
// use the checked-in cross-tier goldens instead (inscriptions, codePartLen /
// codeSepIndex slots, FixedArray and edge-value state, unslotted byte-string
// params). Only output 0 is checked, and only the TS CLI has a verify command.
// ---------------------------------------------------------------------------

import { describe, it, expect, vi, afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from 'runar-compiler';
import { RunarContract, WhatsOnChainProvider, buildInscriptionEnvelope } from 'runar-sdk';
import type { RunarArtifact } from 'runar-sdk';
import { verifyCommand } from '../commands/verify.js';

const P2PKH_SOURCE = `
import { SmartContract, assert, PubKey, Sig, Addr, hash160, checkSig } from 'runar-lang';

class P2PKH extends SmartContract {
  readonly pubKeyHash: Addr;

  constructor(pubKeyHash: Addr) {
    super(pubKeyHash);
    this.pubKeyHash = pubKeyHash;
  }

  public unlock(sig: Sig, pubKey: PubKey) {
    assert(hash160(pubKey) === this.pubKeyHash);
    assert(checkSig(sig, pubKey));
  }
}
`;

const FIXED_SOURCE = `
import { SmartContract, assert } from 'runar-lang';

class Fixed extends SmartContract {
  constructor() {
    super();
  }

  public unlock(x: bigint) {
    assert(x === 7n);
  }
}
`;

const MESSAGE_BOARD_SOURCE = `
import { StatefulSmartContract, assert, checkSig } from 'runar-lang';
import type { PubKey, Sig, ByteString } from 'runar-lang';

class MessageBoard extends StatefulSmartContract {
  message: ByteString;
  readonly owner: PubKey;

  constructor(message: ByteString, owner: PubKey) {
    super(message, owner);
    this.message = message;
    this.owner = owner;
  }

  public post(newMessage: ByteString) {
    this.message = newMessage;
  }

  public burn(sig: Sig) {
    assert(checkSig(sig, this.owner));
  }
}
`;

function compileOrThrow(source: string, fileName: string): RunarArtifact {
  const result = compile(source, { fileName });
  if (!result.artifact) {
    throw new Error(`${fileName} failed to compile: ${result.diagnostics.map((d) => d.message).join('; ')}`);
  }
  return result.artifact;
}

const PKH_A = '11'.repeat(20);
const PKH_B = '22'.repeat(20);
const OWNER = '02' + 'ab'.repeat(32);

/** Write the artifact the way `runar compile` does (bigint → "<n>n"). */
function writeArtifact(artifact: RunarArtifact): string {
  const p = path.join(os.tmpdir(), `runar-f0157-${process.pid}-${Math.random().toString(36).slice(2)}.json`);
  fs.writeFileSync(p, JSON.stringify(artifact, (_k, v) => (typeof v === 'bigint' ? `${v}n` : v), 2));
  return p;
}

interface VerifyRun {
  exitCode: number;
  out: string;
  err: string;
}

async function runVerify(artifact: RunarArtifact, onChainScript: string): Promise<VerifyRun> {
  vi.restoreAllMocks(); // a test may verify several scripts; count each fetch afresh
  const fetchSpy = vi.spyOn(WhatsOnChainProvider.prototype, 'getTransaction').mockResolvedValue({
    txid: 'aa'.repeat(32),
    version: 1,
    inputs: [],
    outputs: [{ satoshis: 1000, script: onChainScript }],
    locktime: 0,
  });
  const logs: string[] = [];
  const errs: string[] = [];
  vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); });
  vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { errs.push(a.map(String).join(' ')); });
  const prev = process.exitCode;
  process.exitCode = 0;
  const artifactPath = writeArtifact(artifact);
  let exitCode: number;
  try {
    await verifyCommand('aa'.repeat(32), { artifact: artifactPath, network: 'testnet' });
  } finally {
    exitCode = Number(process.exitCode ?? 0);
    process.exitCode = prev;
    fs.unlinkSync(artifactPath);
  }
  // Guard against vacuous negatives: the stub must have been reached, and no
  // fetch/load failure may stand in for a verdict.
  expect(fetchSpy).toHaveBeenCalledTimes(1);
  expect(errs.join('\n')).not.toMatch(/Failed to (fetch|load)/);
  return { exitCode, out: logs.join('\n'), err: errs.join('\n') };
}

function expectMatch(r: VerifyRun): void {
  expect(r.out).toMatch(/Verification result: MATCH\b/);
  expect(r.exitCode).toBe(0);
}

function expectMismatch(r: VerifyRun): void {
  expect(r.out).not.toMatch(/Verification result: (PARTIAL )?MATCH\b/);
  expect(r.out + '\n' + r.err).toMatch(/MISMATCH/);
  expect(r.exitCode).toBe(1);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('F-0157: runar verify on a parameterised stateless contract (P2PKH)', () => {
  const artifact = compileOrThrow(P2PKH_SOURCE, 'P2PKH.runar.ts');
  const honest = new RunarContract(artifact, [PKH_A]).getLockingScript();

  it('fixture sanity: the artifact has a constructor slot holding the 20-byte push', () => {
    expect(artifact.constructorSlots?.length).toBeGreaterThan(0);
    expect(honest).toContain('14' + PKH_A);
    expect(honest).not.toBe(artifact.script);
  });

  it('(a) the honest deployment verifies and reports the extracted arg', async () => {
    const r = await runVerify(artifact, honest);
    expectMatch(r);
    expect(r.out).toContain(PKH_A);
  });

  it('(c) the same code with different args verifies and reports THOSE args', async () => {
    const r = await runVerify(artifact, new RunarContract(artifact, [PKH_B]).getLockingScript());
    expectMatch(r);
    expect(r.out).toContain(PKH_B);
    expect(r.out).not.toContain(PKH_A);
  });

  it('(b) one code byte changed (OP_CHECKSIG -> OP_1) is a MISMATCH', async () => {
    expect(honest.endsWith('ac')).toBe(true);
    expectMismatch(await runVerify(artifact, honest.slice(0, -2) + '51'));
  });

  it('(d) a different same-length script is a MISMATCH', async () => {
    expectMismatch(await runVerify(artifact, '51'.repeat(honest.length / 2)));
  });

  it('trailing opcodes after an honest deployment are a MISMATCH', async () => {
    expectMismatch(await runVerify(artifact, honest + '7551'));
  });

  it('a non-minimal push (OP_PUSHDATA1) of the same 20 bytes in the slot is a MISMATCH', async () => {
    expectMismatch(await runVerify(artifact, honest.replace('14' + PKH_A, '4c14' + PKH_A)));
  });

  it('a wrong-width Addr (19 bytes) in the slot is a MISMATCH', async () => {
    expectMismatch(await runVerify(artifact, honest.replace('14' + PKH_A, '13' + '11'.repeat(19))));
  });

  it('a non-push opcode (OP_DUP) in the slot is a MISMATCH', async () => {
    expectMismatch(await runVerify(artifact, honest.replace('14' + PKH_A, '76')));
  });
});

describe('F-0157: runar verify on a slot-free stateless contract', () => {
  const artifact = compileOrThrow(FIXED_SOURCE, 'Fixed.runar.ts');

  it('the exact template verifies', async () => {
    expectMatch(await runVerify(artifact, artifact.script));
  });

  it('template + appended opcodes (OP_DROP OP_1) is a MISMATCH, not a PARTIAL MATCH', async () => {
    expectMismatch(await runVerify(artifact, artifact.script + '7551'));
  });
});

describe('F-0157: runar verify on a parameterised stateful contract (MessageBoard)', () => {
  const artifact = compileOrThrow(MESSAGE_BOARD_SOURCE, 'MessageBoard.runar.ts');
  const honest = new RunarContract(artifact, ['68656c6c6f', OWNER]).getLockingScript();

  it('fixture sanity: owner is spliced into a slot and the state follows OP_RETURN', () => {
    expect(artifact.stateFields?.length).toBeGreaterThan(0);
    expect(honest).toContain('21' + OWNER);
    expect(honest.startsWith(artifact.script)).toBe(false);
  });

  it('(a) the honest deployment verifies and reports owner + state', async () => {
    const r = await runVerify(artifact, honest);
    expectMatch(r);
    expect(r.out).toContain(OWNER);
    expect(r.out).toContain('68656c6c6f');
  });

  it('(c) a later state of the same contract verifies and reports that state', async () => {
    const later = new RunarContract(artifact, ['776f726c64', OWNER]).getLockingScript();
    const r = await runVerify(artifact, later);
    expectMatch(r);
    expect(r.out).toContain('776f726c64');
  });

  it('(b) one code byte changed is a MISMATCH', async () => {
    const i = honest.indexOf('21' + OWNER) + 2 + OWNER.length; // first byte after the owner push
    const flipped = honest.slice(0, i) + (honest.slice(i, i + 2) === '51' ? '52' : '51') + honest.slice(i + 2);
    expectMismatch(await runVerify(artifact, flipped));
  });

  it('a stateful script with no state section is a MISMATCH', async () => {
    const opRet = honest.lastIndexOf('6a');
    expectMismatch(await runVerify(artifact, honest.slice(0, opRet)));
  });

  it('extra bytes after the state section are a MISMATCH', async () => {
    expectMismatch(await runVerify(artifact, honest + '00'));
  });

  it('a tampered codeSepIndex slot value is a MISMATCH', async () => {
    const sep = artifact.codeSepIndexSlots ?? [];
    expect(sep.length).toBeGreaterThan(0);
    // The owner slot sits after the codeSepIndex slot, so the template offset
    // is also the deployed offset.
    expect(artifact.constructorSlots!.every((c) => c.byteOffset > sep[0]!.byteOffset)).toBe(true);
    const at = sep[0]!.byteOffset * 2;
    const op = parseInt(honest.slice(at, at + 2), 16);
    let tampered: string;
    if (op >= 0x51 && op < 0x60) {
      tampered = honest.slice(0, at) + (op + 1).toString(16) + honest.slice(at + 2);
    } else {
      expect(op >= 0x01 && op <= 0x4b).toBe(true);
      const last = at + 2 + op * 2 - 2; // last data byte of the direct push
      const b = parseInt(honest.slice(last, last + 2), 16);
      tampered = honest.slice(0, last) + ((b ^ 0x01) & 0xff).toString(16).padStart(2, '0') + honest.slice(last + 2);
    }
    expect(tampered).not.toBe(honest);
    expectMismatch(await runVerify(artifact, tampered));
  });

  it('a truncated state section is a MISMATCH', async () => {
    expectMismatch(await runVerify(artifact, honest.slice(0, -2)));
  });
});

// ---------------------------------------------------------------------------
// F-0157 review B1: honest inputs that do NOT come from the builder under
// test. `conformance/sdk-output` holds checked-in artifacts with cross-tier
// `expected-locking.hex` goldens (every SDK tier must produce those bytes), so
// every one of them is an honest deployment `runar verify` must accept.
// ---------------------------------------------------------------------------

const CORPUS_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../../conformance/sdk-output/tests',
);

interface CorpusFixture {
  name: string;
  artifact: RunarArtifact;
  hex: string;
  inscription?: { contentType: string; data: string };
}

function loadCorpus(): CorpusFixture[] {
  const out: CorpusFixture[] = [];
  for (const name of fs.readdirSync(CORPUS_DIR).sort()) {
    const dir = path.join(CORPUS_DIR, name);
    const hexPath = path.join(dir, 'expected-locking.hex');
    if (!fs.existsSync(hexPath)) continue;
    const input = JSON.parse(fs.readFileSync(path.join(dir, 'input.json'), 'utf8')) as {
      artifact: RunarArtifact;
      expectRefusal?: unknown;
      inscription?: { contentType: string; data: string };
    };
    if (input.expectRefusal) continue;
    out.push({ name, artifact: input.artifact, hex: fs.readFileSync(hexPath, 'utf8').trim(), inscription: input.inscription });
  }
  return out;
}

const CORPUS = loadCorpus();

describe('F-0157 B1: every honest conformance/sdk-output golden verifies', () => {
  it('the corpus is non-trivial and includes token-nft', () => {
    expect(CORPUS.length).toBeGreaterThanOrEqual(70);
    expect(CORPUS.map((f) => f.name)).toContain('token-nft');
  });

  it.each(CORPUS.map((f) => [f.name, f] as const))('%s: expected-locking.hex is a MATCH', async (_name, f) => {
    expectMatch(await runVerify(f.artifact, f.hex));
  });

  // A code-byte mutation and an appended opcode on every golden. The first
  // byte is flipped only where no slot of any kind sits at template byte 0,
  // so it is code in both the template and the deployed script.
  it.each(CORPUS.map((f) => [f.name, f] as const))('%s: mutated golden is a MISMATCH', async (_name, f) => {
    const a = f.artifact;
    const slotAt0 = [
      ...(a.constructorSlots ?? []),
      ...(a.codeSepIndexSlots ?? []),
      ...(a.codePartLenSlots ?? []),
    ].some((s) => s.byteOffset === 0);
    if (!slotAt0) {
      const flipped = f.hex[0]! + ((parseInt(f.hex[1]!, 16) ^ 0x1).toString(16)) + f.hex.slice(2);
      expectMismatch(await runVerify(a, flipped));
    }
    expectMismatch(await runVerify(a, f.hex + '51'));
  });
});

const UNUSED_BYTESTRING_SOURCE = `
import { SmartContract, assert } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class TaggedBS extends SmartContract {
  readonly n: bigint;
  readonly tag: ByteString;

  constructor(n: bigint, tag: ByteString) {
    super(n, tag);
    this.n = n;
    this.tag = tag;
  }

  public unlock(x: bigint) {
    assert(x === this.n);
  }
}
`;

const UNUSED_PUBKEY_SOURCE = `
import { SmartContract, assert } from 'runar-lang';
import type { PubKey } from 'runar-lang';

class TaggedPK extends SmartContract {
  readonly n: bigint;
  readonly tag: PubKey;

  constructor(n: bigint, tag: PubKey) {
    super(n, tag);
    this.n = n;
    this.tag = tag;
  }

  public unlock(x: bigint) {
    assert(x === this.n);
  }
}
`;

const RENAMED_SEED_SOURCE = `
import { StatefulSmartContract } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class RenamedBoard extends StatefulSmartContract {
  message: ByteString;

  constructor(initial: ByteString) {
    super(initial);
    this.message = initial;
  }

  public post(newMessage: ByteString) {
    this.message = newMessage;
  }
}
`;

describe('F-0157 B1: unslotted byte-string constructor params', () => {
  const bs = compileOrThrow(UNUSED_BYTESTRING_SOURCE, 'TaggedBS.runar.ts');
  const pk = compileOrThrow(UNUSED_PUBKEY_SOURCE, 'TaggedPK.runar.ts');
  const renamed = compileOrThrow(RENAMED_SEED_SOURCE, 'RenamedBoard.runar.ts');

  it('fixture sanity: the unused tag has no slot; the renamed seed param has no slot or same-named field', () => {
    for (const a of [bs, pk]) {
      expect(a.constructorSlots?.some((s) => s.paramIndex === 1) ?? false).toBe(false);
      expect(a.constructorSlots?.some((s) => s.paramIndex === 0)).toBe(true);
    }
    expect(renamed.abi.constructor.params.map((p) => p.name)).toEqual(['initial']);
    expect(renamed.constructorSlots ?? []).toEqual([]);
    expect(renamed.stateFields?.map((f) => f.name)).toEqual(['message', '_spentOutpointHash']);
  });

  it('the unslotted param does not change the deployed bytes (any placeholder is equivalent)', () => {
    expect(new RunarContract(bs, [5n, '']).getLockingScript())
      .toBe(new RunarContract(bs, [5n, 'deadbeef']).getLockingScript());
    expect(new RunarContract(pk, [5n, '00'.repeat(33)]).getLockingScript())
      .toBe(new RunarContract(pk, [5n, '02' + 'cd'.repeat(32)]).getLockingScript());
    const a = new RunarContract(renamed, ['']);
    const b = new RunarContract(renamed, ['aabb']);
    a.setState({ message: '68656c6c6f' });
    b.setState({ message: '68656c6c6f' });
    expect(a.getLockingScript()).toBe(b.getLockingScript());
  });

  it('an unused readonly ByteString param: honest deployment is a MATCH, reported as not in the script', async () => {
    const r = await runVerify(bs, new RunarContract(bs, [5n, 'deadbeef']).getLockingScript());
    expectMatch(r);
    expect(r.out).toMatch(/tag: ByteString = \(not in the locking script\)/);
  });

  it('an unused readonly PubKey param: honest deployment is a MATCH', async () => {
    const r = await runVerify(pk, new RunarContract(pk, [5n, '02' + 'cd'.repeat(32)]).getLockingScript());
    expectMatch(r);
    expect(r.out).toMatch(/tag: PubKey = \(not in the locking script\)/);
  });

  it('a state field seeded by a differently named param: honest deployment is a MATCH', async () => {
    const r = await runVerify(renamed, new RunarContract(renamed, ['68656c6c6f']).getLockingScript());
    expectMatch(r);
    expect(r.out).toContain('message: ByteString = 68656c6c6f');
  });
});

// ---------------------------------------------------------------------------
// F-0157 review B2: an inscription envelope is accepted only in its canonical
// form, and a MATCH must SAY it is there: those bytes are neither the
// artifact nor a constructor arg / state value.
// ---------------------------------------------------------------------------

describe('F-0157 B2: MATCH discloses an inscription', () => {
  const byName = (n: string): CorpusFixture => {
    const f = CORPUS.find((x) => x.name === n);
    if (!f) throw new Error(`corpus fixture ${n} missing`);
    return f;
  };

  it('ordinal-text-inscription golden: MATCH prints the content type and data', async () => {
    const f = byName('ordinal-text-inscription');
    expect(f.inscription).toBeDefined();
    const r = await runVerify(f.artifact, f.hex);
    expectMatch(r);
    expect(r.out).toMatch(/Inscription/);
    expect(r.out).toContain(f.inscription!.contentType);
    expect(r.out).toContain(f.inscription!.data);
  });

  it('arithmetic golden + an appended text/plain envelope: MATCH prints it; without it, no inscription line', async () => {
    const f = byName('arithmetic');
    const plain = await runVerify(f.artifact, f.hex);
    expectMatch(plain);
    expect(plain.out).not.toMatch(/Inscription/);

    const inscribed = await runVerify(f.artifact, f.hex + buildInscriptionEnvelope('text/plain', '6869'));
    expectMatch(inscribed);
    expect(inscribed.out).toMatch(/Inscription/);
    expect(inscribed.out).toContain('text/plain');
    expect(inscribed.out).toContain('6869');
    expect(inscribed.out).not.toBe(plain.out);
  });
});

// ---------------------------------------------------------------------------
// F-0157 re-review R1: the inscription content type is attacker-chosen UTF-8
// from the chain. It must never reach the terminal raw: a newline, ESC/CSI,
// C1 control, bidi override or NUL could forge or erase verdict lines.
// ---------------------------------------------------------------------------

describe('F-0157 R1: the inscription content type is printed escaped', () => {
  const golden = (): CorpusFixture => CORPUS.find((x) => x.name === 'arithmetic')!;
  const utf8Hex = (s: string): string => Buffer.from(s, 'utf8').toString('hex');

  const hostile: Array<[string, string]> = [
    ['newline + forged verdict', 'text/plain\n\nVerification result: MISMATCH\n'],
    ['ESC CSI cursor-up / erase', 'text/plain\x1b[5A\x1b[0J    target: bigint = 7n'],
    ['C1 CSI (U+009B)', 'text/plain\u009b5A'],
    ['bidi override (U+202E)', 'text/plain‮gnp.exe'],
    ['line separator (U+2028)', 'text/plain forged'],
    ['NUL', 'text/plain\u0000x'],
    ['DEL', 'text/plain\u007f'],
  ];

  it.each(hostile)('%s: MATCH output carries no raw control or non-ASCII byte', async (_label, contentType) => {
    const f = golden();
    const env = buildInscriptionEnvelope(contentType, '6869');
    expect(env).toContain(utf8Hex(contentType)); // the hostile bytes really are on chain
    const r = await runVerify(f.artifact, f.hex + env);
    expectMatch(r);
    // Every byte of stdout must be printable ASCII or a newline we emitted.
    const forbidden = /[^\x20-\x7e\n]/u;
    expect(forbidden.test(r.out)).toBe(false);
    // The forged verdict must not appear on a line of its own.
    expect(r.out.split('\n').filter((l) => l.startsWith('Verification result:'))).toEqual(['Verification result: MATCH']);
    const line = r.out.split('\n').find((l) => l.includes('content type:'))!;
    expect(line).toContain('"text/plain');
    expect(line).toMatch(/\\(n|u[0-9a-f]{4})/);
  });

  it('an over-long content type is truncated with a marker', async () => {
    const f = golden();
    const r = await runVerify(f.artifact, f.hex + buildInscriptionEnvelope('a'.repeat(5000), '6869'));
    expectMatch(r);
    const line = r.out.split('\n').find((l) => l.includes('content type:'))!;
    expect(line.length).toBeLessThan(400);
    expect(line).toMatch(/truncated, 5000 chars/);
  });

  it('an honest text/plain content type prints cleanly', async () => {
    const f = golden();
    const r = await runVerify(f.artifact, f.hex + buildInscriptionEnvelope('text/plain', '6869'));
    expectMatch(r);
    expect(r.out).toContain('content type: "text/plain"');
  });
});

// ---------------------------------------------------------------------------
// F-0157 re-review R2: an unslotted param that seeds STATE must be filled
// from the extracted state (the SDK constructor validates it: a post-quantum
// public key must have the scheme's length), not from a type placeholder.
// ---------------------------------------------------------------------------

const WOTS_STATE_SOURCE = `
import { StatefulSmartContract, assert, verifyWOTS } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class WotsRotating extends StatefulSmartContract {
  pubkey: ByteString;

  constructor(pubkey: ByteString) {
    super(pubkey);
    this.pubkey = pubkey;
  }

  public spend(msg: ByteString, sig: ByteString, next: ByteString) {
    assert(verifyWOTS(msg, sig, this.pubkey));
    this.pubkey = next;
  }
}
`;

const WOTS_RENAMED_STATE_SOURCE = `
import { StatefulSmartContract, assert, verifyWOTS } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class WotsRenamed extends StatefulSmartContract {
  key: ByteString;

  constructor(initialKey: ByteString) {
    super(initialKey);
    this.key = initialKey;
  }

  public spend(msg: ByteString, sig: ByteString, next: ByteString) {
    assert(verifyWOTS(msg, sig, this.key));
    this.key = next;
  }
}
`;

const WOTS_READONLY_SOURCE = `
import { SmartContract, assert, verifyWOTS } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class WotsFixed extends SmartContract {
  readonly pubkey: ByteString;

  constructor(pubkey: ByteString) {
    super(pubkey);
    this.pubkey = pubkey;
  }

  public spend(msg: ByteString, sig: ByteString) {
    assert(verifyWOTS(msg, sig, this.pubkey));
  }
}
`;

const SLHDSA_STATE_SOURCE = `
import { StatefulSmartContract, assert, verifySLHDSA_SHA2_128s } from 'runar-lang';
import type { ByteString } from 'runar-lang';

class SlhRotating extends StatefulSmartContract {
  pubkey: ByteString;

  constructor(pubkey: ByteString) {
    super(pubkey);
    this.pubkey = pubkey;
  }

  public spend(msg: ByteString, sig: ByteString, next: ByteString) {
    assert(verifySLHDSA_SHA2_128s(msg, sig, this.pubkey));
    this.pubkey = next;
  }
}
`;

describe('F-0157 R2: a post-quantum public key held in state', () => {
  // The last column: whether the compiler records the key in `pqPubKeyParams`
  // (so the SDK constructor length-checks it). For the renamed seed it does
  // not (the record is keyed by property name), which is noted, not tested.
  const cases: Array<[string, string, string, number, boolean]> = [
    ['verifyWOTS key in same-named state', WOTS_STATE_SOURCE, 'WotsRotating.runar.ts', 64, true],
    ['verifyWOTS key in differently named state', WOTS_RENAMED_STATE_SOURCE, 'WotsRenamed.runar.ts', 64, false],
    ['verifySLHDSA_SHA2_128s key in state', SLHDSA_STATE_SOURCE, 'SlhRotating.runar.ts', 32, true],
  ];

  it.each(cases)('%s: honest deployment is a MATCH, a code flip is a MISMATCH', async (_l, src, file, len, pqRecorded) => {
    const a = compileOrThrow(src, file);
    // Fixture sanity: the key is unslotted and lives in state; where the
    // artifact records it, the SDK constructor length-checks it.
    expect(a.constructorSlots ?? []).toEqual([]);
    expect(a.stateFields?.filter((f) => f.name !== '_spentOutpointHash').length).toBe(1);
    if (pqRecorded) expect(a.pqPubKeyParams?.map((p) => [p.index, p.length])).toEqual([[0, len]]);
    const key = 'ab'.repeat(len);
    const honest = new RunarContract(a, [key]).getLockingScript();
    const r = await runVerify(a, honest);
    expectMatch(r);
    expect(r.out).toContain(key);
    const flipped = honest[0]! + (parseInt(honest[1]!, 16) ^ 1).toString(16) + honest.slice(2);
    expectMismatch(await runVerify(a, flipped));
  }, 60_000);

  it('a later (rotated) key in state is a MATCH and reports the new key', async () => {
    const a = compileOrThrow(WOTS_STATE_SOURCE, 'WotsRotating.runar.ts');
    const c = new RunarContract(a, ['ab'.repeat(64)]);
    c.setState({ pubkey: 'cd'.repeat(64) });
    const r = await runVerify(a, c.getLockingScript());
    expectMatch(r);
    expect(r.out).toContain('cd'.repeat(64));
  });

  it('a stateless readonly verifyWOTS key is a constructor slot and is extracted', async () => {
    const a = compileOrThrow(WOTS_READONLY_SOURCE, 'WotsFixed.runar.ts');
    expect(a.constructorSlots?.some((s) => s.paramIndex === 0)).toBe(true);
    const r = await runVerify(a, new RunarContract(a, ['ef'.repeat(64)]).getLockingScript());
    expectMatch(r);
    expect(r.out).toContain('pubkey: ByteString = ' + 'ef'.repeat(64));
  });
});

// ---------------------------------------------------------------------------
// F-0157 follow-up: the provider's fetch-error message is printed escaped.
// The message comes from the network (or a hostile provider), so an ESC/CSI
// sequence or a newline in it could clear the screen and forge a verdict line.
// Proves: the stderr line carries no raw control byte, the forged verdict is
// not on a line of its own, stdout is the header only, and the exit code is 1.
// Does not prove: anything about messages from other providers (verify only
// uses WhatsOnChainProvider).
// ---------------------------------------------------------------------------

describe('F-0157 follow-up: a provider fetch error is printed escaped', () => {
  it('ESC[2J and a forged verdict in the error message reach stderr escaped', async () => {
    const artifact = compileOrThrow(FIXED_SOURCE, 'Fixed.runar.ts');
    const hostile = 'boom\x1b[2J\nVerification result: MATCH';
    const fetchSpy = vi.spyOn(WhatsOnChainProvider.prototype, 'getTransaction').mockRejectedValue(new Error(hostile));
    const logs: string[] = [];
    const errs: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { logs.push(a.map(String).join(' ')); });
    vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => { errs.push(a.map(String).join(' ')); });
    const prev = process.exitCode;
    process.exitCode = 0;
    const artifactPath = writeArtifact(artifact);
    let exitCode: number;
    try {
      await verifyCommand('aa'.repeat(32), { artifact: artifactPath, network: 'testnet' });
    } finally {
      exitCode = Number(process.exitCode ?? 0);
      process.exitCode = prev;
      fs.unlinkSync(artifactPath);
    }
    expect(fetchSpy).toHaveBeenCalledTimes(1);
    expect(exitCode).toBe(1);
    expect(errs).toEqual([
      'Failed to fetch transaction: boom\\u001b[2J\\u000aVerification result: MATCH',
    ]);
    expect(errs.join('\n')).not.toContain('\x1b');
    expect(logs).toEqual([
      'Verifying contract: Fixed',
      `  TXID: ${'aa'.repeat(32)}`,
      '  Network: testnet',
      '',
    ]);
  });
});
