import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestContract } from 'runar-testing';

const FILE_NAME = 'PackUnpack.runar.move';
const source = readFileSync(join(dirname(fileURLToPath(import.meta.url)), FILE_NAME), 'utf8');
const make = () => TestContract.fromSource(source, { suffix: 'aa' }, FILE_NAME);

describe('PackUnpack (.runar.move)', () => {
  it('packs to the minimal encoding and unpacks any width', () => {
    expect(make().call('checkPack', { n: 5n, expected: '05aa' }).success).toBe(true);
    expect(make().call('checkPack', { n: 0n, expected: 'aa' }).success).toBe(true);
    expect(make().call('checkPack', { n: -128n, expected: '8080aa' }).success).toBe(true);
    expect(make().call('checkUnpack', { data: '0500', expected: 5n }).success).toBe(true);
  });

  it('rejects the padded encoding', () => {
    expect(make().call('checkPack', { n: 5n, expected: '0500aa' }).success).toBe(false);
  });
});
