import { describe, it, expect } from 'vitest';

import { compareRoundTripArtifacts } from '../runner.js';

// F-0266 (CX-BUG-004): the `--ir-roundtrip` gate compared
// `JSON.stringify(sortKeys(direct[field]))` with the same for the IR-fed
// artifact. When BOTH artifacts omit `script` or `abi`, both sides are
// `undefined`, the strings are equal, and the tier passed a round trip in which
// neither path produced the fields the SDK deploys and signs from.
//
// Field rules (packages/runar-ir-schema/src/artifact.ts):
//   script       required, non-empty hex string
//   abi          required, { constructor: {...}, methods: [...] }
//   parentClass  the gate already demands a string on the --source artifact
//   stateFields  optional ("present only for stateful contracts"); a
//                StatefulSmartContract with ZERO mutable properties
//                legitimately has none. It becomes required (a non-empty
//                array) when the --emit-ir program declares a mutable
//                (readonly:false) property, and must be an array when present.
//
// What this proves: the pure comparison used by `runAllIrRoundTripChecks`
// fails, naming the tier and the field, when both artifacts omit or mistype a
// required field, while a complete matching pair (stateless, stateful, and
// stateful-with-no-mutable-property) still passes and a real divergence is
// still reported.
// What it does not prove: that every real tier's artifact satisfies these
// rules (CI's --ir-roundtrip step runs the real compilers); this file runs none.

const abi = { constructor: { params: [] }, methods: [{ name: 'unlock', params: [], isPublic: true }] };
const statelessIr = { parentClass: 'SmartContract', properties: [{ name: 'k', type: 'PubKey', readonly: true }] };
const statefulIr = { parentClass: 'StatefulSmartContract', properties: [{ name: 'count', type: 'bigint', readonly: false }] };

function artifact(over: Record<string, unknown> = {}): Record<string, unknown> {
  return { script: '51', parentClass: 'SmartContract', abi, ...over };
}

function without(a: Record<string, unknown>, field: string): Record<string, unknown> {
  const { [field]: _dropped, ...rest } = a;
  return rest;
}

describe('F-0266: round-trip equality needs the fields to exist', () => {
  it('passes a complete stateless pair', () => {
    expect(compareRoundTripArtifacts('go', statelessIr, artifact(), artifact())).toEqual([]);
  });

  it('fails when both artifacts omit abi, naming the tier and the field', () => {
    const errs = compareRoundTripArtifacts('rust', statelessIr, without(artifact(), 'abi'), without(artifact(), 'abi'));
    expect(errs.length).toBeGreaterThan(0);
    expect(errs.join('\n')).toMatch(/rust.*abi/s);
  });

  it('fails when both artifacts omit script', () => {
    const errs = compareRoundTripArtifacts('zig', statelessIr, without(artifact(), 'script'), without(artifact(), 'script'));
    expect(errs.join('\n')).toMatch(/zig.*script/s);
  });

  it('fails when script is present but empty or not a string, on both sides', () => {
    for (const bad of ['', 7, null]) {
      const errs = compareRoundTripArtifacts('python', statelessIr, artifact({ script: bad }), artifact({ script: bad }));
      expect(errs.join('\n'), `script=${JSON.stringify(bad)}`).toMatch(/python.*script/s);
    }
  });

  it('fails when abi is not { constructor, methods }', () => {
    for (const bad of [{}, { methods: [] }, { constructor: {} }, [], 'abi']) {
      const errs = compareRoundTripArtifacts('ruby', statelessIr, artifact({ abi: bad }), artifact({ abi: bad }));
      expect(errs.join('\n'), `abi=${JSON.stringify(bad)}`).toMatch(/ruby.*abi/s);
    }
  });

  it('identifies which leg is incomplete when only the IR-fed artifact lacks a field', () => {
    const errs = compareRoundTripArtifacts('java', statelessIr, artifact(), without(artifact(), 'abi'));
    expect(errs.join('\n')).toMatch(/java.*--ir.*abi|java.*abi.*--ir/s);
  });

  it('requires stateFields when the IR declares a mutable property', () => {
    const direct = artifact({ parentClass: 'StatefulSmartContract' });
    const errs = compareRoundTripArtifacts('go', statefulIr, direct, { ...direct });
    expect(errs.join('\n')).toMatch(/go.*stateFields/s);
  });

  it('accepts a stateful pair that carries matching stateFields', () => {
    const sf = [{ name: 'count', type: 'bigint', index: 0 }];
    const a = artifact({ parentClass: 'StatefulSmartContract', stateFields: sf });
    expect(compareRoundTripArtifacts('go', statefulIr, a, { ...a })).toEqual([]);
  });

  it('allows absent stateFields for a Stateful contract with no mutable property', () => {
    const ir = { parentClass: 'StatefulSmartContract', properties: [{ name: 'k', type: 'PubKey', readonly: true }] };
    const a = artifact({ parentClass: 'StatefulSmartContract' });
    expect(compareRoundTripArtifacts('go', ir, a, { ...a })).toEqual([]);
  });

  it('rejects stateFields that is present but not an array', () => {
    const a = artifact({ stateFields: 'none' });
    expect(compareRoundTripArtifacts('go', statelessIr, a, { ...a }).join('\n')).toMatch(/go.*stateFields/s);
  });

  it('still reports a genuine divergence between the two artifacts', () => {
    const errs = compareRoundTripArtifacts('go', statelessIr, artifact(), artifact({ script: '52' }));
    expect(errs.join('\n')).toMatch(/go.*script.*differs/s);
  });

  it('still reports a missing parentClass on the --source artifact', () => {
    const errs = compareRoundTripArtifacts('go', statelessIr, without(artifact(), 'parentClass'), without(artifact(), 'parentClass'));
    expect(errs.join('\n')).toMatch(/go.*parentClass/s);
  });
});
