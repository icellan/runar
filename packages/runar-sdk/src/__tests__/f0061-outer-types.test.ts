import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyEnvelope } from '../envelope.js';
import type { SignedEnvelope } from '../envelope.js';

// F-0061: an outer envelope field with a wrong type is refused.
//
// Test proves: this SDK gives the answer in the shared vectors, and accepts a
// whole number written as N.0. Every signature is valid for the value a
// converting SDK would read, so a conversion shows as ok.
// Test does not prove: the other SDKs (each replays the same file, except Zig).

const vectors = JSON.parse(
  readFileSync(
    resolve(dirname(fileURLToPath(import.meta.url)), '../../../../conformance/sdk-envelope/outer-type-vectors.json'),
    'utf8',
  ),
) as {
  verify_now_ms: number;
  vectors: Array<{ _vector_id: string; wire_text: string; expect_ok: boolean; reason?: string }>;
};

describe('F-0061: wrong-typed outer envelope fields', () => {
  it('has vectors', () => {
    expect(vectors.vectors.length).toBeGreaterThan(0);
  });

  it.each(vectors.vectors)('$_vector_id', (v) => {
    const envelope = JSON.parse(v.wire_text) as SignedEnvelope;
    const r = verifyEnvelope({ envelope, nowMs: vectors.verify_now_ms });
    expect(r.ok, `reason=${r.reason}`).toBe(v.expect_ok);
    expect(r.reason).toBe(v.reason);
  });
});
