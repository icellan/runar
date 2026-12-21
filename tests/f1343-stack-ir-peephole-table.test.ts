/**
 * F-1343: spec/stack-ir.md §7 must list exactly the rules in PEEPHOLE_RULES,
 * and §5.2 must give a depth rule for every StackOp variant.
 *
 * Proves: table rows and PEEPHOLE_RULES agree both ways (name, pattern,
 * replacement). Does not prove: that peephole.ts matches PEEPHOLE_RULES (the
 * table is a hand-kept mirror, swept by peephole-exhaustive.test.ts).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { PEEPHOLE_RULES, type PeepholeRuleSpec } from '../packages/runar-compiler/src/optimizer/peephole-rules.js';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const spec = read('spec/stack-ir.md');

/** Spec notation. Fold rules carry representative constants; show them as a, b. */
function row(rule: PeepholeRuleSpec): string {
  // PEEPHOLE_RULES gives one representative producer; peephole.ts accepts any
  // producer of a canonical boolean, so the document names the class.
  if (rule.name === 'not-not-elim') {
    return '| `not-not-elim` | `<canonical-bool producer>, OP_NOT, OP_NOT` | `<canonical-bool producer>` |';
  }
  const fold = rule.sweep.kind === 'fold-bin' || rule.sweep.kind === 'fold-chain';
  const sign = rule.name === 'fold-add' ? 'a+b' : rule.name === 'fold-sub' ? 'a-b'
    : rule.name === 'fold-mul' ? 'a*b' : 'a+b';
  const show = (ops: PeepholeRuleSpec['pattern'], replacement: boolean) => {
    let seen = 0;
    return ops.map((o) => {
      if (o.op === 'opcode') return o.code;
      if (o.op === 'push') {
        if (fold) return `PUSH ${replacement ? sign : ['a', 'b'][seen++]}`;
        return rule.name === 'push-drop-elim' ? 'PUSH x' : `PUSH ${o.value}`;
      }
      if (o.op === 'roll' || o.op === 'pick') return `${o.op.toUpperCase()} ${o.depth}`;
      return o.op.toUpperCase();
    }).join(', ');
  };
  const out = show(rule.replacement, true);
  return `| \`${rule.name}\` | \`${show(rule.pattern, false)}\` | ${out ? `\`${out}\`` : '(removed)'} |`;
}

describe('F-1343: stack-ir.md peephole table and depth rules', () => {
  it('§7 lists exactly PEEPHOLE_RULES', () => {
    const section = spec.slice(spec.indexOf('## 7. Peephole'), spec.indexOf('## 8.'));
    const rows = section.split('\n').filter((l) => /^\| `/.test(l));
    expect(rows).toEqual(PEEPHOLE_RULES.map(row));
  });

  it('names every opcode that peephole.ts treats as a canonical-bool producer', () => {
    const source = read('packages/runar-compiler/src/optimizer/peephole.ts');
    const set = /CANONICAL_BOOL_OPCODES = new Set<string>\(\[([\s\S]*?)\]\)/.exec(source)![1]!;
    const codes = [...set.matchAll(/'(OP_[A-Z0-9]+)'/g)].map((m) => m[1]!);
    expect(codes.length).toBeGreaterThan(10);
    const line = spec.split('\n').find((l) => l.startsWith('`not-not-elim` fires'))!;
    expect(codes.filter((c) => !line.includes(`\`${c}\``))).toEqual([]);
  });

  it('§5.2 covers every StackOp tag, and no stale count of 13 remains', () => {
    const section = spec.slice(spec.indexOf('### 5.2'), spec.indexOf('### 5.3'));
    const tags = [...read('packages/runar-compiler/src/ir/stack-ir.ts')
      .matchAll(/^\s{2}op: '([a-z_0-9]+)';/gm)].map((m) => m[1]!);
    expect(tags.length).toBe(16);
    expect(tags.filter((t) => t !== 'opcode' && !new RegExp(`depth_after\\(${t}[()]`).test(section))).toEqual([]);
    expect(spec).not.toMatch(/\b13\b[^\n]*(variants|operation types)/);
  });
});
