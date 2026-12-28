/**
 * F-1212 (CX-DOC-050): seven MessageBoard ports said the compiler injects a state
 * continuation "at each public method exit" and, in the same block, that `burn`
 * is terminal with no continuation output. Their Script layout diagram also put
 * `<owner>` after OP_RETURN while the prose said owner is readonly and baked into
 * the locking logic.
 *
 * What the compiler emits (checked below on the compiled TypeScript artifact):
 * `post` is non-terminal and carries a state continuation (get_state_script,
 * computeStateOutput, hash256 against extractOutputHash); `burn` is
 * `isTerminal: true` and carries none. The locking script is the code part, with
 * `owner` baked in as a constructor slot, then OP_RETURN, then ONLY the mutable
 * state (`message`) as a push: owner is not in the state tail.
 *
 * Proves: (1) the compiled-artifact facts above, for a concrete message and
 * owner (`<code part containing owner> 6a 02 cafe`); (2) all seven ports
 * (ts, go, java, move, python, rust, sol) state the continuation per entry
 * point (non-terminal methods only, burn terminal), draw the layout as
 * `<contract logic, owner baked in> OP_RETURN <message>`, and no longer draw
 * `<owner>` after OP_RETURN.
 * Does not prove: layouts of other formats' artifacts byte for byte (each format
 * lowers to the same ANF; conformance covers that), the BIP-143 continuation
 * check itself, or that no emitted byte moved (comment edits keep every code line
 * where it was; IR, hex and source map are compared before and after outside
 * this test).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compile } from 'runar-compiler';
import { RunarContract } from 'runar-sdk';
import { ALICE } from 'runar-testing';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p: string) => readFileSync(join(ROOT, p), 'utf8');

/** Strip comment leaders and collapse whitespace so wording matches however a format wraps it. */
function normalize(src: string): string {
  return src
    .split('\n')
    .map((l) => l.replace(/^\s*(\/\/\/?|\/\*\*|\/\*|\*\/|\*|#)\s?/, ''))
    .join(' ')
    .replace(/\s+/g, ' ');
}

const f = (dir: string, ext: string) => `examples/${dir}/message-board/MessageBoard.runar.${ext}`;
const TS = f('ts', 'ts');
const FILES = [
  TS, f('go', 'go'), f('move', 'move'), f('python', 'py'), f('rust', 'rs'), f('sol', 'sol'),
  'examples/java/src/main/java/runar/examples/message-board/MessageBoard.runar.java',
];

describe('F-1212: the compiled MessageBoard has the documented layout and per-method continuation (executed)', () => {
  const result = compile(read(TS), { fileName: 'MessageBoard.runar.ts' });
  const artifact = result.artifact!;
  const anfKinds = (method: string) =>
    new Set(
      result.anf!.methods.find((m) => m.name === method)!.body.map((b) =>
        b.value.kind === 'call' ? `call:${b.value.func}` : b.value.kind,
      ),
    );

  it('post is non-terminal and carries a state continuation', () => {
    const post = artifact.abi.methods.find((m) => m.name === 'post')!;
    expect(post.isTerminal).toBeFalsy();
    const kinds = anfKinds('post');
    expect(kinds.has('get_state_script')).toBe(true);
    expect(kinds.has('call:computeStateOutput')).toBe(true);
    expect(kinds.has('call:extractOutputHash')).toBe(true);
  });

  it('burn is terminal and requires no continuation', () => {
    const burn = artifact.abi.methods.find((m) => m.name === 'burn')!;
    expect(burn.isTerminal).toBe(true);
    const kinds = anfKinds('burn');
    expect(kinds.has('get_state_script')).toBe(false);
    expect(kinds.has('call:computeStateOutput')).toBe(false);
    expect(kinds.has('call:extractOutputHash')).toBe(false);
  });

  it('the locking script is <code part with owner baked in> OP_RETURN <message push> <spent-outpoint field>, owner not in the state tail', () => {
    const c = new RunarContract(artifact, ['cafe', ALICE.pubKey]);
    const script = (c.getLockingScript() as string).toLowerCase();
    const codePart = c.getCodePartHex().toLowerCase();
    expect(script).toBe(`${codePart}6a02cafe${'00'.repeat(32)}`);
    expect(codePart.split(ALICE.pubKey.toLowerCase()).length - 1).toBe(1);
    expect(script.slice(codePart.length)).not.toContain(ALICE.pubKey.toLowerCase());
    // owner is the one constructor slot; message is the one state field the source declares
    expect((artifact.constructorSlots ?? []).map((s) => s.name)).toEqual(['owner']);
    expect((artifact.stateFields ?? []).map((s) => s.name)).toEqual(['message', '_spentOutpointHash']);
  });
});

describe('F-1212: the ports document the continuation per entry point and the real layout', () => {
  for (const file of FILES) {
    describe(file, () => {
      const text = normalize(read(file));

      it('does not claim a continuation at each public exit', () => {
        expect(text).not.toMatch(/State continuation at each public (method|function) exit/);
      });

      it('limits the continuation to non-terminal methods and says burn gets none', () => {
        expect(text).toMatch(/State continuation at the exit of each non-terminal (method|function) \(`?post`?\)/i);
        expect(text).toMatch(/`?burn`? is terminal and gets no continuation/i);
      });

      it('draws owner inside the contract logic, not after OP_RETURN', () => {
        expect(text).not.toMatch(/OP_RETURN (<|&lt;)message(>|&gt;) (<|&lt;)owner/);
        expect(text).toMatch(/contract logic, owner baked in(>|&gt;) OP_RETURN (<|&lt;)message(>|&gt;)(?! (<|&lt;)owner)/);
      });
    });
  }
});
