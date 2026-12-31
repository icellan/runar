import { describe, it, expect, vi } from 'vitest';

// F-1557: the tool advertises Stack IR; section 3 printed only a pointer to the
// ASM section.
describe('PriceBet dump-compiled', () => {
  it('prints the Stack IR of each public method in section 3', async () => {
    const lines: string[] = [];
    const log = vi.spyOn(console, 'log').mockImplementation((...a) => void lines.push(a.join(' ')));
    try {
      await import('./dump-compiled.js');
    } finally {
      log.mockRestore();
    }
    const out = lines.join('\n');
    const section = out.slice(out.indexOf('  3. STACK IR'), out.indexOf('  4. BITCOIN SCRIPT ASM'));
    expect(section).toMatch(/method settle\b/);
    expect(section).toMatch(/method cancel\b/);
    expect(section).toContain('OP_CHECKSIGVERIFY');
  });
});
