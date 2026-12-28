import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

// F-0001 / F-0164 (user decision 2026-12-28): ANF IR input is trusted input. The
// IR checks do not catch every hand-made IR that defeats a covenant or key rule,
// so each compiler says so where it describes the flag. This pins the text only.

const ROOT = join(__dirname, '..');
const PHRASE = 'trusted input only';

const HELP: Record<string, string> = {
  ts: 'packages/runar-cli/src/bin.ts',
  go: 'compilers/go/main.go',
  rust: 'compilers/rust/src/main.rs',
  python: 'compilers/python/runar_compiler/__main__.py',
  zig: 'compilers/zig/src/main.zig',
  ruby: 'compilers/ruby/lib/runar_compiler/cli.rb',
  java: 'compilers/java/src/main/java/runar/compiler/Cli.java',
};

describe('F-0001: ANF IR input is documented as trusted input', () => {
  for (const [tier, file] of Object.entries(HELP)) {
    it(`${tier}: the CLI help says it`, () => {
      expect(readFileSync(join(ROOT, file), 'utf8')).toContain(PHRASE);
    });
  }

  it('the IR specification says why', () => {
    expect(readFileSync(join(ROOT, 'spec/ir-format.md'), 'utf8')).toContain('### IR input must be trusted');
  });
});
