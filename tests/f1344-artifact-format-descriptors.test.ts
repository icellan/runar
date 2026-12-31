/**
 * F-1344: spec/artifact-format.md must document the state-field layout
 * descriptors and the templateDigest shape, and say which compiler emits them.
 *
 * Proves: every key of the emitted stateFields entries and templateDigest has a
 * table row, and the sections say they are TypeScript-compiler-only. Does not
 * prove: that no native compiler starts emitting them (checked by grep).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { compile } from '../packages/runar-compiler/src/index.js';

const spec = readFileSync(resolve(__dirname, '../spec/artifact-format.md'), 'utf8');
const section = (n: string, next: string) =>
  spec.slice(spec.indexOf(`### ${n} `), spec.indexOf(`### ${next} `));

const artifact = compile(`import { StatefulSmartContract, assert, ByteString } from 'runar-lang';
class Layout extends StatefulSmartContract {
  count: bigint;
  tag: ByteString;
  flag: boolean;
  readonly k: bigint;
  constructor(count: bigint, tag: ByteString, flag: boolean, k: bigint) {
    super(count, tag, flag, k);
    this.count = count; this.tag = tag; this.flag = flag; this.k = k;
  }
  public bump(n: bigint) { assert(n === this.k); this.count = this.count + 1n; }
}`, { fileName: 'Layout.runar.ts' }).artifact!;

describe('F-1344: artifact-format.md', () => {
  it('§3.9 documents every emitted stateFields key and the encodings', () => {
    const s = section('3.9', '3.10');
    const keys = new Set(artifact.stateFields!.flatMap((f) => Object.keys(f)));
    expect(keys).toContain('tailOffset');
    expect([...keys].filter((k) => !s.includes(`| \`${k}\` |`))).toEqual([]);
    for (const e of ['num2bin-le8', 'bool1', 'raw', 'pushdata']) expect(s).toContain(e);
    expect(s).toContain('TypeScript compiler only');
  });

  it('§3.13 documents the templateDigest shape', () => {
    const s = section('3.13', '3.14');
    const d = artifact.templateDigest!;
    for (const k of [...Object.keys(d), ...d.pieces.flatMap((p) => Object.keys(p))]) {
      expect(s).toContain(`\`${k}\``);
    }
    expect(s).toContain(d.algorithm);
    expect(s).toContain('TypeScript compiler only');
    // Only VALUE bytes are excised; push headers stay in the hashed code part.
    expect(s).toContain('VALUE bytes removed');
    expect(s).toContain('push header');
    expect(s).not.toContain('with the slot bytes removed');
    expect(s).not.toContain('every constructor-argument slot removed');
  });
});
