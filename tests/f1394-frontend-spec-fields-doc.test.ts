/**
 * F-1394: spec/frontend-spec.md lagged runar-ast.ts: no UnsafeSmartContract, no
 * embedAlways / sighashType / bindingVariant / returnType / operandType /
 * asmReturnType, and no row for Java (nor, in several tables, Zig, Ruby, Python).
 *
 * Proves: every field of every exported AST interface is declared in that
 * node's shape block in the spec, all three parent classes are listed, and each
 * of the three surface tables has a row per format.
 * Does not prove: that the prose about a field is right, or that the table
 * cells match each parser.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const read = (p: string) => readFileSync(resolve(__dirname, '..', p), 'utf8');
const ast = read('packages/runar-compiler/src/ir/runar-ast.ts').replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
const spec = read('spec/frontend-spec.md');

const interfaces = [...ast.matchAll(/^export interface (\w+) \{\n([\s\S]*?)^\}/gm)].map((m) => ({
  name: m[1]!,
  fields: [...m[2]!.matchAll(/^ {2}(\w+)\??:/gm)].map((f) => f[1]!),
}));

/** The body of the spec's fenced shape block for one node. */
function block(name: string): string {
  const inline = spec.match(new RegExp(`^${name} = \\{\\n([\\s\\S]*?)^\\}`, 'm'));
  const headed = spec.match(new RegExp(`^### ${name}\\n\\n\`\`\`\\n\\{\\n([\\s\\S]*?)^\\}`, 'm'));
  return (inline ?? headed)?.[1] ?? '';
}

describe('F-1394: frontend-spec.md matches runar-ast.ts', () => {
  it('parses the AST interfaces', () => {
    expect(interfaces.length).toBeGreaterThan(20);
  });

  it('declares every field of every interface', () => {
    const missing = interfaces.flatMap(({ name, fields }) =>
      fields.filter((f) => !new RegExp(`^\\s+${f}\\??:`, 'm').test(block(name))).map((f) => `${name}.${f}`),
    );
    expect(missing).toEqual([]);
  });

  it('lists all three parent classes', () => {
    expect(block('ContractNode')).toContain('"UnsafeSmartContract"');
    expect(spec).not.toMatch(/must be exactly `"SmartContract"` or `"StatefulSmartContract"`/);
  });

  it('has a row per surface in the three format tables', () => {
    for (const heading of ['## 2. ContractNode', '## 3. PropertyNode', '## 4. MethodNode']) {
      const section = spec.slice(spec.indexOf(heading)).split('\n## ')[0]!;
      for (const f of ['TypeScript', 'Solidity', 'Move', 'Go', 'Rust', 'Python', 'Zig', 'Ruby', 'Java']) {
        expect(section, `${heading}: ${f}`).toMatch(new RegExp(`^\\| ${f} \\|`, 'm'));
      }
    }
  });
});
