// Shared golden loader for the three ANF cross-interpreter suites
// (cross-interpreter.test.ts, -strict, -real-crypto).
//
// F-0234: each suite used to write a missing golden from the TS reference's
// own output and then assert that output against the file it had just
// written. Locally that is a convenient bootstrap; in CI it makes a deleted or
// never-committed golden pass vacuously. Same predicate as the driver gate
// (N-166): CI, or RUNAR_ANF_DRIVERS_STRICT=1, forbids creating goldens.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { driversRequired } from './driver-gate.js';
import type { Env } from '../env.js';

export function loadOrPinGolden<T>(expectedPath: string, actual: T, env: Env = process.env): T {
  if (!existsSync(expectedPath)) {
    if (driversRequired(env)) {
      throw new Error(
        `golden missing: ${expectedPath}. Goldens are never created in CI / strict mode; ` +
        'generate it locally, review it and commit it.',
      );
    }
    // Local bootstrap: first run pins the golden, later runs assert against it.
    writeFileSync(expectedPath, JSON.stringify(actual, null, 2) + '\n');
  }
  return JSON.parse(readFileSync(expectedPath, 'utf8')) as T;
}
