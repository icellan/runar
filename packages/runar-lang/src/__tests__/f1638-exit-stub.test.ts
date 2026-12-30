import { describe, it, expect } from 'vitest';
import * as lang from '../index.js';

// F-1638: `exit(condition)` is a builtin of the language (spec/grammar.md §13),
// but runar-lang did not declare it, so a .runar.ts contract that imports it
// failed tsc.
//
// Proves: `exit` is exported, takes one boolean and is a compile-time stub; and
// `pack` / `unpack` stay unexported, as spec/grammar.md says of them.
// Does not prove: what `exit` compiles to (runar-testing's
// f072-exit-phantom-slot-spend.test.ts).
describe('F-1638: exit is exported by runar-lang', () => {
  it('is a stub that takes one argument', () => {
    // The annotation is checked by this package's tsc build.
    const exit: (condition: boolean) => void = lang.exit;
    expect(exit).toHaveLength(1);
    expect(() => exit(true)).toThrow(/exit\(\) cannot be called at runtime/);
  });

  it('pack and unpack are compiler-internal', () => {
    expect(lang).not.toHaveProperty('pack');
    expect(lang).not.toHaveProperty('unpack');
  });
});
