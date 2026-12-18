/**
 * F-0648 (CL-BUG-436): the Blackjack page's decodeOpReturnHex built a PUSHDATA4
 * length with `bytes[pos+3] << 24`, a signed int32 in JavaScript. A length with
 * the top bit set was negative, `pos += len` moved the cursor backwards onto the
 * same opcode, and the loop never ended: it kept pushing segments until the tab
 * ran out of heap. syntaxHighlight runs the decoder on every JSON string shaped
 * like "(00)?6a<hex>" in the getrawtransaction output the tx and audit modals
 * show, so the loop was reachable from any such string.
 *
 * The function lives inline in static/index.html (an Alpine component, no DOM
 * needed for this method), so its source is cut out of the page verbatim and run
 * in a child node process with a 256 MB heap cap and a hard timeout. A child
 * process, not vm: an unbounded loop that allocates would take the vitest worker
 * down with it instead of failing one test.
 *
 * What this proves: hostile PUSHDATA4 (and PUSHDATA2/1) lengths terminate
 * quickly with null or a truncated segment, and an honest push still decodes.
 * What it does not prove: anything about the rest of the page (tooltip HTML,
 * syntaxHighlight), or behaviour in a real browser.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';

const REPO = resolve(__dirname, '..');
const html = readFileSync(
  join(REPO, 'examples/end2end-example/webapp-blackjack/static/index.html'),
  'utf8',
);
const m = html.match(/^ {4}decodeOpReturnHex\(hex\) \{[\s\S]*?^ {4}\},?$/m);

function decode(hex: string): { status: number | null; result: unknown; ms: number; stderr: string } {
  const script = `
    const o = { ${m![0]} };
    const t = performance.now();
    const result = o.decodeOpReturnHex(${JSON.stringify(hex)});
    console.log(JSON.stringify({ result, ms: performance.now() - t }));
  `;
  const r = spawnSync(process.execPath, ['--max-old-space-size=256', '-e', script], {
    encoding: 'utf8',
    timeout: 20000,
  });
  let parsed: { result: unknown; ms: number } = { result: undefined, ms: Infinity };
  try {
    parsed = JSON.parse(r.stdout);
  } catch {
    /* crash or timeout: leave ms = Infinity */
  }
  return { status: r.status, result: parsed.result, ms: parsed.ms, stderr: r.stderr.slice(0, 300) };
}

describe('F-0648: Blackjack OP_RETURN decoder terminates on hostile push lengths', () => {
  it('finds the decoder in index.html', () => {
    expect(m).not.toBeNull();
  });

  it('control: an honest 5-byte push decodes', () => {
    const r = decode('006a0548656c6c6f');
    expect(r.status).toBe(0);
    expect((r.result as Array<{ display: string }>)[0]!.display).toBe('Hello');
  });

  it.each([
    ['PUSHDATA4 length 0xfffffffb (top bit set)', '006a4efbffffff'],
    ['PUSHDATA4 length 0x80000000', '006a4e00000080'],
    ['PUSHDATA4 length 0xffffffff', '006a4effffffff'],
    ['PUSHDATA4 length past the end, top bit clear', '006a4eff000000'],
    ['PUSHDATA2 length past the end', '006a4dffff'],
    ['PUSHDATA1 length past the end', '006a4cff'],
  ])('%s returns null or one truncated segment, quickly', (_name, hex) => {
    const r = decode(hex);
    expect(r.status, r.stderr).toBe(0);
    expect(r.ms).toBeLessThan(1000);
    const res = r.result as Array<{ len: number }> | null;
    expect(res === null || (Array.isArray(res) && res.length <= 1)).toBe(true);
  });
});
