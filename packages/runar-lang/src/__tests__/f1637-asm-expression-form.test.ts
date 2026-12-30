import { describe, it, expect } from 'vitest';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { asm } from '../index.js';

// F-1637: the compiler accepts `const x: bigint = asm<bigint>({...})`, but
// runar-lang declared `asm` with no type parameter and a void result, so a
// contract that uses the form failed tsc.
//
// Proves: under tsc, `asm<bigint | boolean | ByteString>` gives a value of that
// type, the statement form still typechecks, a value taken from the untyped
// form and a type argument the compiler refuses do not, and the stub throws.
// Does not prove: that the compiler accepts these sources (see runar-compiler's
// asm-expression-form.test.ts).
const here = path.dirname(fileURLToPath(import.meta.url));
const lang = JSON.stringify(path.resolve(here, '../index.js'));

function errorsIn(body: string): string[] {
  const file = path.resolve(here, '__f1637_virtual__.ts');
  const source = `import { UnsafeSmartContract, asm, assert } from ${lang};
import type { ByteString } from ${lang};
export class C extends UnsafeSmartContract {
  constructor() { super(); }
  public unlock() { ${body} }
}
export type B = ByteString;
`;
  const options: ts.CompilerOptions = {
    noEmit: true, strict: true, skipLibCheck: true, types: [],
    target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
  };
  const host = ts.createCompilerHost(options);
  const { fileExists, readFile, getSourceFile } = host;
  host.fileExists = (f) => f === file || fileExists.call(host, f);
  host.readFile = (f) => (f === file ? source : readFile.call(host, f));
  host.getSourceFile = (f, ...rest) =>
    f === file ? ts.createSourceFile(f, source, rest[0]) : getSourceFile.call(host, f, ...rest);
  const program = ts.createProgram([file], options, host);
  return ts.getPreEmitDiagnostics(program, program.getSourceFile(file))
    .map((d) => ts.flattenDiagnosticMessageText(d.messageText, '\n'));
}

describe('F-1637: asm<T>() is declared', () => {
  for (const [name, body] of [
    ['the statement form', "asm({ body: '51', in_arity: 0, out_arity: 1 });"],
    ['bigint', "const x: bigint = asm<bigint>({ body: '52' }); assert(x === 2n);"],
    ['boolean', "assert(asm<boolean>({ body: '51' }));"],
    ['ByteString', "const x: ByteString = asm<ByteString>({ body: '51' }); assert(x === x);"],
  ] as const) {
    it(`accepts ${name}`, () => expect(errorsIn(body)).toEqual([]));
  }

  for (const [name, body] of [
    ['a value of the untyped form', "const x: bigint = asm({ body: '52' }); assert(x === 2n);"],
    ['a type argument other than the three', "const x = asm<string[]>({ body: '51' }); assert(x === x);"],
    ['a result used as another type', "const x: boolean = asm<bigint>({ body: '51' }); assert(x);"],
  ] as const) {
    it(`refuses ${name}`, () => expect(errorsIn(body)).toHaveLength(1));
  }

  it('is still a compile-time stub', () => {
    expect(() => asm<bigint>({ body: '51' })).toThrow(/asm\(\) cannot be called at runtime/);
  });
});
