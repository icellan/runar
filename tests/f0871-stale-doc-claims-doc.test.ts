/**
 * F-0871: stale claims in long-form docs
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

describe('F-0871: stale claims in long-form docs', () => {
  it('ruby.md names the math builtins without a trailing underscore', () => {
    const line = read('docs/formats/ruby.md').split('\n').find((l) => l.startsWith('- **Math**:'))!;
    expect(line).not.toMatch(/(sqrt|gcd|sign|pow|log2)_`/);
  });

  it('the README Zig P2PKH snippet matches the shipped example comparison', () => {
    const zig = /```zig\n([\s\S]*?)```/.exec(read('README.md'))![1]!;
    expect(zig).toContain('runar.assert(runar.bytesEq(runar.hash160(pubKey), self.pubKeyHash));');
  });

  it('examples/java/README.md does not claim a single committed example', () => {
    expect(read('examples/java/README.md')).not.toContain('Only `p2pkh/P2PKH.runar.java` is committed');
  });

  it('the whitepaper carries a dated status note', () => {
    expect(read('docs/runar-whitepaper.tex')).toContain('Status (December 2026)');
  });

  it('gate0-evaluation.md carries a dated status note', () => {
    expect(read('docs/gate0-evaluation.md')).toContain('Status (December 2026)');
  });
});
