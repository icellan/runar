/**
 * F-0199: derive a native-operator vector by EXECUTING the compiled script.
 *
 * A row is a small postfix program over integers, e.g. `["1","1","shr"]` or
 * `["127","not","not"]`. `deriveRow` turns it into a one-method contract whose
 * operands are method PARAMETERS (so constant folding sees no literal),
 * compiles it, and runs it on the `@bsv/sdk` `Spend` engine:
 *
 *   - `bytes`: the expression's raw stack item, read just before the final
 *     comparison opcode. `"abort"` when the script failed before that.
 *   - `num`: the number the final OP_NUMEQUAL reads. `"abort"` when the bytes
 *     are not a minimally encoded script number. `Spend.validate` must accept
 *     `num` and reject `num + 1`, so the value is a consensus verdict and not
 *     only a stack observation. Absent for a ByteString result.
 */
import { ScriptExecutionContract } from '../../script-execution.js';
import { ScriptVM } from '../../vm/script-vm.js';
import { bytesToHex, decodeScriptNumber } from '../../vm/utils.js';

export interface Row {
  rpn: string[];
  bytes: string;
  num?: string;
}

type Kind = 'bigint' | 'boolean' | 'ByteString';

/** name -> [arity, source text of the operation, result type] */
export const OPS: Record<string, [number, (...a: string[]) => string, Kind]> = {
  add: [2, (a, b) => `(${a} + ${b})`, 'bigint'],
  sub: [2, (a, b) => `(${a} - ${b})`, 'bigint'],
  mul: [2, (a, b) => `(${a} * ${b})`, 'bigint'],
  div: [2, (a, b) => `(${a} / ${b})`, 'bigint'],
  mod: [2, (a, b) => `(${a} % ${b})`, 'bigint'],
  shl: [2, (a, b) => `(${a} << ${b})`, 'bigint'],
  shr: [2, (a, b) => `(${a} >> ${b})`, 'bigint'],
  and: [2, (a, b) => `(${a} & ${b})`, 'bigint'],
  or: [2, (a, b) => `(${a} | ${b})`, 'bigint'],
  xor: [2, (a, b) => `(${a} ^ ${b})`, 'bigint'],
  not: [1, (a) => `(~${a})`, 'bigint'],
  neg: [1, (a) => `(-${a})`, 'bigint'],
  eq: [2, (a, b) => `(${a} === ${b})`, 'boolean'],
  ne: [2, (a, b) => `(${a} !== ${b})`, 'boolean'],
  lt: [2, (a, b) => `(${a} < ${b})`, 'boolean'],
  le: [2, (a, b) => `(${a} <= ${b})`, 'boolean'],
  gt: [2, (a, b) => `(${a} > ${b})`, 'boolean'],
  ge: [2, (a, b) => `(${a} >= ${b})`, 'boolean'],
  abs: [1, (a) => `abs(${a})`, 'bigint'],
  safediv: [2, (a, b) => `safediv(${a}, ${b})`, 'bigint'],
  safemod: [2, (a, b) => `safemod(${a}, ${b})`, 'bigint'],
  divmod: [2, (a, b) => `divmod(${a}, ${b})`, 'bigint'],
  num2bin: [2, (a, b) => `num2bin(${a}, ${b})`, 'ByteString'],
  pack: [1, (a) => `pack(${a})`, 'ByteString'],
};

const isInt = (t: string) => /^-?[0-9]+$/.test(t);
const probes = new Map<string, { contract: ScriptExecutionContract; kind: Kind }>();

function probeFor(rpn: string[]): { contract: ScriptExecutionContract; kind: Kind } {
  const shape = rpn.map((t) => (isInt(t) ? '#' : t)).join(' ');
  const hit = probes.get(shape);
  if (hit) return hit;
  const stack: string[] = [];
  let params = 0;
  let kind: Kind = 'bigint';
  for (const t of rpn) {
    if (isInt(t)) {
      stack.push(`p${params++}`);
      continue;
    }
    const op = OPS[t];
    if (!op) throw new Error(`unknown op ${t}`);
    const args = stack.splice(stack.length - op[0], op[0]);
    if (args.length !== op[0]) throw new Error(`stack underflow in ${rpn.join(' ')}`);
    stack.push(op[1](...args));
    kind = op[2];
  }
  if (stack.length !== 1) throw new Error(`${rpn.join(' ')} leaves ${stack.length} values`);
  const ps = Array.from({ length: params }, (_, i) => `p${i}: bigint`).join(', ');
  const contract = ScriptExecutionContract.fromSource(
    `import { SmartContract, assert, abs, safediv, safemod, divmod, num2bin, pack } from 'runar-lang';
class F0199Probe extends SmartContract {
  constructor() { super(); }
  public probe(${ps}, e: ${kind}) { assert(${stack[0]} === e); }
}`,
    {},
    'F0199Probe.runar.ts',
  );
  const made = { contract, kind };
  probes.set(shape, made);
  return made;
}

/** Read the expression's stack item right before the last opcode. */
function rawResult(contract: ScriptExecutionContract, args: unknown[]): string {
  let unlocking = '';
  contract.execute('probe', args, {
    tamperUnlocking: (pushes) => (unlocking = pushes.join('')),
  });
  const vm = new ScriptVM({ flags: { strictEncoding: true } });
  vm.loadHex(unlocking, contract.scriptHex);
  const last = contract.scriptHex.length / 2 - 1;
  while (!(vm.context === 'locking' && vm.pc === last)) {
    const s = vm.step();
    if (s === null) throw new Error('probe finished before its final comparison');
    if (s.error) return 'abort';
  }
  const stack = vm.currentStack;
  if (stack.length !== 2) throw new Error(`expected [result, e], got ${stack.length} items`);
  return bytesToHex(stack[0]!);
}

export function deriveRow(rpn: string[]): Row {
  const { contract, kind } = probeFor(rpn);
  const operands = rpn.filter(isInt).map(BigInt);
  const zero = kind === 'boolean' ? false : kind === 'bigint' ? 0n : '';
  const label = rpn.join(' ');
  const accepts = (e: unknown) => contract.execute('probe', [...operands, e]).success;

  const bytes = rawResult(contract, [...operands, zero]);
  if (bytes === 'abort') {
    if (accepts(zero)) throw new Error(`${label}: aborted when stepped but validated`);
    return { rpn, bytes };
  }
  if (kind === 'ByteString') {
    if (!accepts(bytes)) throw new Error(`${label}: Spend rejects its own result ${bytes}`);
    if (accepts(bytes + '00')) throw new Error(`${label}: Spend accepts a wrong result`);
    return { rpn, bytes };
  }
  const raw = Uint8Array.from(bytes.match(/../g) ?? [], (h) => parseInt(h, 16));
  const n = decodeScriptNumber(raw);
  const right = kind === 'boolean' ? n !== 0n : n;
  const wrong = kind === 'boolean' ? n === 0n : n + 1n;
  if (accepts(wrong)) throw new Error(`${label}: Spend accepts a wrong result`);
  return { rpn, bytes, num: accepts(right) ? n.toString() : 'abort' };
}
