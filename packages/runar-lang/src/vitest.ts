// ---------------------------------------------------------------------------
// runar-lang/vitest — Script's operators for contracts run as TypeScript
// ---------------------------------------------------------------------------

interface Node {
  type: string;
  start: number;
  end: number;
  [key: string]: unknown;
}

/** The part of a Vite plugin this file uses, so that Vite stays optional. */
export interface ScriptOperatorsPlugin {
  name: string;
  enforce: 'post';
  transform(this: { parse(code: string): unknown }, code: string): { code: string; map: null } | null;
}

const BASES = new Set(['SmartContract', 'StatefulSmartContract', 'UnsafeSmartContract']);
const TAKES_ANY_ITEM = new Set(['num2bin', 'int2str', 'pack', 'assert']);
const PURE = new Set(['Number', 'BigInt']);
const HOST = new Set(['in', 'instanceof']);
const S = '__runarScript.scriptOperators';

/**
 * A Vite / Vitest plugin that gives the operators in contract classes, and
 * `data[i]` on a ByteString, the meaning they have in the compiled script:
 *
 * ```ts
 * import { scriptOperators } from 'runar-lang/vitest';
 * export default defineConfig({ plugins: [scriptOperators()] });
 * ```
 *
 * It rewrites classes that extend `SmartContract`, `StatefulSmartContract` or
 * `UnsafeSmartContract`, in any file. A contract class it did not rewrite
 * throws when it is constructed. Line numbers do not change.
 */
export function scriptOperators(): ScriptOperatorsPlugin {
  return {
    name: 'runar-script-operators',
    enforce: 'post',
    transform(code) {
      if (!/\bextends\b[^{]*\bSmartContract\b|\bextends\b[^{]*(Stateful|Unsafe)SmartContract\b/.test(code)) return null;
      const out = rewriteContracts(code, this.parse(code) as Node);
      return out === code ? null : { code: out, map: null };
    },
  };
}

/**
 * Rewrites the contract classes of an ESTree program. `runtime` is where the
 * result imports the operators from. Exported for the tests and for the build of
 * this package, which rewrites the contracts in `runar-lang/tokens`.
 */
export function rewriteContracts(code: string, program: Node, runtime = 'runar-lang/script-operators'): string {
  if (code.includes(S)) return code; // published already rewritten
  let found = false;

  const children = (node: Node): Node[] =>
    Object.values(node)
      .flat()
      .filter((v): v is Node => typeof (v as Node | null)?.type === 'string' && typeof (v as Node).start === 'number')
      .sort((a, b) => a.start - b.start);

  const refuse = (node: Node, why: string): never => {
    throw new Error(`runar-lang/vitest: line ${code.slice(0, node.start).split('\n').length}: ${why}`);
  };

  // The source of `node`, with `inner` applied to each child.
  const splice = (node: Node, inner: (n: Node) => string): string => {
    let out = '';
    let pos = node.start;
    for (const c of children(node)) {
      if (c.start < pos) continue; // `{ a }`: key and value are the same source
      out += code.slice(pos, c.start) + inner(c);
      pos = c.end;
    }
    return out + code.slice(pos, node.end);
  };

  // The line breaks between two offsets, so that the lines keep their numbers.
  const breaks = (from: number, to: number): string => '\n'.repeat(code.slice(from, to).split('\n').length - 1);

  // The operands of `node`, as arguments of a call.
  const operands = (node: Node, left: Node, right: Node, leftText: string): string =>
    breaks(node.start, left.start) + leftText + ', ' + breaks(left.end, right.start) + inside(right) + breaks(right.end, node.end);

  const outside = (node: Node): string => {
    if (node.type === 'ClassDeclaration' || node.type === 'ClassExpression') {
      const parent = node['superClass'] as Node | null;
      const name = parent && ((parent['property'] as Node | undefined) ?? parent)['name'];
      if (BASES.has(name as string)) {
        found = true;
        const body = node['body'] as Node;
        const text = splice(body, inside);
        return code.slice(node.start, body.start) + `{ static { ${S}.contract(this); } ` + text.slice(1);
      }
    }
    return splice(node, outside);
  };

  const inside = (node: Node): string => {
    const op = node['operator'] as string;
    const at = (key: string) => node[key] as Node;
    switch (node.type) {
      case 'SwitchStatement':
        return refuse(node, 'a switch compares with ===; use if statements in a contract');
      case 'BinaryExpression':
        if (HOST.has(op)) break;
        return `${S}.binary("${op}", ${operands(node, at('left'), at('right'), inside(at('left')))})`;
      case 'MemberExpression':
        if (!node['computed'] || node['optional'] || at('object').type === 'Super') break;
        return `${S}.index(${operands(node, at('object'), at('property'), inside(at('object')))})`;
      case 'CallExpression': {
        // A builtin reads its integers as numbers; num2bin, pack and a contract's own
        // methods take a stack item as it is.
        const callee = at('callee');
        const fn = ((callee['property'] as Node | undefined) ?? callee)['name'] as string;
        const own = ['ThisExpression', 'Super'].includes(((callee['object'] as Node | undefined) ?? callee).type);
        const plain = own || TAKES_ANY_ITEM.has(fn);
        return splice(node, (c) => {
          if (c === callee) return place(c);
          return plain || c.type === 'SpreadElement' ? inside(c) : `${S}.number(${inside(c)})`;
        });
      }
      case 'UnaryExpression':
        if ((op !== '-' && op !== '~') || (op === '-' && at('argument').type === 'Literal')) break;
        return `${S}.unary("${op}", ${breaks(node.start, at('argument').start)}${inside(at('argument'))}${breaks(at('argument').end, node.end)})`;
      case 'AssignmentExpression': {
        if (['=', '&&=', '||=', '??='].includes(op)) return splice(node, (c) => (c === at('left') ? place(c) : inside(c)));
        const target = assignable(at('left'));
        // The first spelling keeps the line breaks of the target.
        return `(${target} = ${S}.binary("${op.slice(0, -1)}", ${operands(node, at('left'), at('right'), target.replaceAll('\n', ' '))}))`;
      }
      case 'UpdateExpression': {
        const target = assignable(at('argument'));
        const step = `${target} = ${S}.binary("${op[0]}", ${target}, 1n)`;
        return node['prefix'] ? `(${step})` : `${S}.before(${target}, ${step})`;
      }
    }
    return splice(node, inside);
  };

  // `a[i]` where it names a place to write or a method to call, not a value.
  const place = (node: Node): string => {
    if (node.type === 'MemberExpression') return splice(node, inside);
    return /Pattern$|^Property$|^RestElement$/.test(node.type) ? splice(node, place) : inside(node);
  };

  // `x op= y` reads and writes x, so x is spelled twice.
  const assignable = (target: Node): string => {
    const check = (n: Node): void => {
      const pure = n.type === 'CallExpression' && PURE.has((n['callee'] as Node)['name'] as string);
      if (!pure && /^(Call|New|Update|Assignment|Await|Yield)Expression$/.test(n.type)) {
        refuse(n, 'this assignment target has a side effect; put the index in a variable first');
      }
      children(n).forEach(check);
    };
    check(target);
    return place(target);
  };

  const body = outside(program);
  if (!found) return code;
  return (
    `import * as __runarScript from '${runtime}'; ` +
    code.slice(0, program.start) + body + code.slice(program.end)
  );
}
