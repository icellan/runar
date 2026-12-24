/**
 * F-1007 round 2: the TypeScript twin of the Go dump tool
 * (examples/end2end-example/ts/dump-compiled.ts) had the same trace defect the Go
 * tool had.
 *
 * F-1007: its cancel-path trace started from `scriptSig: <bobSig> <aliceSig> <1>`
 * (the stack [bobSig, aliceSig, 1]), listed opcodes the emitted script does not
 * contain (OP_DROP, op numbers 55..62 against the real 75..83) and said the first
 * CHECKSIGVERIFY "verifies bobSig against alicePK". cancel(aliceSig, bobSig)
 * takes its parameters in declaration order (first one deepest) with the method
 * selector on top, so the real scriptSig is <aliceSig> <bobSig> 1, and the
 * section 8 settle box had the reversed order too.
 *
 *
 * The tool prints through console.log at import time and, unlike the Go tool,
 * cannot be run with plain `npx tsx` in a checkout whose dist is stale, so this
 * test imports it under vitest (which aliases runar-compiler to the source) and
 * captures what it prints.
 *
 * Proves: the printed trace rows equal a symbolic replay of the opcodes in the
 * ASM the tool itself prints in section 4, starting from <aliceSig> <bobSig> 1;
 * the replay's two checksigs consume (aliceSig, alicePK) and (bobSig, bobPK);
 * the section 8 and 9 scriptSig lines use that order.
 * Does not prove: real signature validity (the replay is symbolic) or the Go
 * tool's output (covered by cmd/dump-compiled/main_test.go).
 */
import { describe, it, expect, vi } from 'vitest';
import { ALICE, BOB } from 'runar-testing';

async function captureDump(): Promise<string> {
  const lines: string[] = [];
  const spy = vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => {
    lines.push(a.map(String).join(' '));
  });
  try {
    await import('../examples/end2end-example/ts/dump-compiled.ts');
  } finally {
    spy.mockRestore();
  }
  return lines.join('\n');
}

type Row = { idx: number; op: string; stack: string };

function replayCancel(asm: string[]): { rows: Row[]; pairs: [string, string][] } {
  let stack = ['aliceSig', 'bobSig', '1'];
  const rows: Row[] = [];
  const pairs: [string, string][] = [];
  const pop = () => {
    const v = stack.pop();
    if (v === undefined) throw new Error('stack underflow');
    return v;
  };
  const elseOf = (i: number) => {
    let depth = 0;
    for (let j = i; j < asm.length; j++) {
      if (asm[j] === 'OP_IF') depth++;
      else if (asm[j] === 'OP_ENDIF') { depth--; if (depth === 0) return j; }
      else if (asm[j] === 'OP_ELSE' && depth === 1) return j;
    }
    throw new Error('unmatched OP_IF');
  };
  const key = (tok: string) => (tok === `<${ALICE.pubKey}>` ? 'alicePK' : tok === `<${BOB.pubKey}>` ? 'bobPK' : null);
  for (let pc = 0; pc < asm.length; pc++) {
    const tok = asm[pc]!;
    let name = tok;
    if (tok === 'OP_DUP') { const v = pop(); stack.push(v, v); }
    else if (tok === 'OP_0') stack.push('0');
    else if (tok === 'OP_1') stack.push('1');
    else if (tok === 'OP_NUMEQUAL') { const b = pop(); const a = pop(); stack.push(a === b ? 'true' : 'false'); }
    else if (tok === 'OP_NUMEQUALVERIFY') { const b = pop(); const a = pop(); if (a !== b) throw new Error('NUMEQUALVERIFY failed'); }
    else if (tok === 'OP_SWAP') { const n = stack.length; [stack[n - 1], stack[n - 2]] = [stack[n - 2]!, stack[n - 1]!]; }
    else if (tok === 'OP_VERIFY') { if (pop() !== 'true') throw new Error('VERIFY failed'); }
    else if (tok === 'OP_CHECKSIG' || tok === 'OP_CHECKSIGVERIFY') {
      const pk = pop(); const sig = pop(); pairs.push([sig, pk]);
      if (tok === 'OP_CHECKSIG') stack.push('true');
    }
    else if (tok === 'OP_ELSE' || tok === 'OP_ENDIF') { /* no stack effect */ }
    else if (tok === 'OP_IF') {
      if (pop() === 'false') {
        rows.push({ idx: pc + 1, op: name, stack: stack.join(', ') });
        pc = elseOf(pc) - 1;
        continue;
      }
    }
    else if (key(tok)) { name = `push <${key(tok)}>`; stack.push(key(tok)!); }
    else throw new Error(`replay: unhandled token ${tok}`);
    rows.push({ idx: pc + 1, op: name, stack: stack.join(', ') });
  }
  return { rows, pairs };
}

describe('F-1007 round 2: TypeScript dump-compiled', () => {
  it('prints a cancel trace that replays the emitted script', async () => {
    const out = await captureDump();

    const between = (from: string, to: string) => {
      const i = out.indexOf(from); const j = out.indexOf(to);
      expect(i, from).toBeGreaterThanOrEqual(0);
      expect(j, to).toBeGreaterThan(i);
      return out.slice(i, j);
    };

    // The script exactly as the tool prints it (section 4).
    const asm = [...between('  4. BITCOIN SCRIPT ASM', '  5. BITCOIN SCRIPT HEX').matchAll(/^\s+(\d+): +(\S+)$/gm)].map((m) => m[2]!);
    expect(asm.length).toBeGreaterThan(50);

    // F-1007: rows equal the replay.
    const { rows: want, pairs } = replayCancel(asm);
    const trace = between('  9. OPCODE-BY-OPCODE STACK TRACE', '  10. SIZE COMPARISON');
    const got: Row[] = [...trace.matchAll(/^ *(\d+) +(OP_\w+|push <\w+>) +\[ (.*) \]$/gm)].map((m) => ({
      idx: Number(m[1]), op: m[2]!, stack: m[3]!,
    }));
    expect(got).toEqual(want);
    expect(pairs).toEqual([['aliceSig', 'alicePK'], ['bobSig', 'bobPK']]);

    expect(trace).toContain('scriptSig: <aliceSig> <bobSig> <1>');
    expect(trace).not.toMatch(/verifies bobSig\s+against alicePK/);
    const cancel = between('TX 2b: CANCELLATION', 'KEY INSIGHT');
    expect([...cancel.matchAll(/<(aliceSig|bobSig|1)>/g)].map((m) => m[1])).toEqual(['aliceSig', 'bobSig', '1']);
    const settle = between('TX 2a: SETTLEMENT', 'TX 2b: CANCELLATION');
    const order = [...settle.matchAll(/<(price|rabinSig|padding|aliceSig|bobSig|0)>/g)].map((m) => m[1]);
    expect(order.slice(0, 6)).toEqual(['price', 'rabinSig', 'padding', 'aliceSig', 'bobSig', '0']);
  });
});
