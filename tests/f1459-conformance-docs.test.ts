/**
 * F-1459: compiler-architecture.md and CONTRIBUTING.md said that the
 * conformance runner compares RFC 8785 JSON, its SHA-256 and Stack IR, and
 * that the folding-ON run covers all seven tiers for every fixture.
 *
 * Proves: those claims are gone, and the runner still canonicalizes the way
 * the pages now say. Does not prove: the rest of the pages.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8').replace(/\s+/g, ' ');

describe('F-1459: conformance documentation', () => {
  const arch = read('docs/compiler-architecture.md');
  const contributing = read('CONTRIBUTING.md');

  it('compiler-architecture.md', () => {
    expect(arch).not.toMatch(/RFC 8785|SHA-256 of the canonical JSON/);
    expect(arch).toContain('sorted keys, two-space indentation and no `sourceLoc`');
    for (const tier of ['TypeScript', 'Go', 'Rust', 'Python', 'Zig', 'Ruby', 'Java']) expect(arch).toContain(`| **${tier}**`);
  });

  it('CONTRIBUTING.md', () => {
    expect(contributing).not.toContain('Stack-IR/hex parity');
    expect(contributing).not.toContain('is canonical JSON (RFC 8785)');
    expect(contributing).not.toContain('across all 7 tiers');
  });

  it('runner.ts canonicalizes as described', () => {
    const runner = read('conformance/runner/runner.ts');
    expect(runner).toMatch(/JSON\.stringify\(sortKeys\(parsed\), null, 2\)/);
    expect(runner).toMatch(/['"]sourceLoc['"]/);
  });
});
