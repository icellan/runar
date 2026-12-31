// ---------------------------------------------------------------------------
// runar-cli/commands/test.ts — Run contract tests
// ---------------------------------------------------------------------------

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';

/**
 * Run contract tests.
 *
 * Runs vitest in the current directory. `pattern` is vitest's own file filter
 * (a substring of the path, not a glob); without one, vitest runs every test
 * file it finds, wherever the project keeps them (F-0475).
 */
export async function testCommand(pattern?: string): Promise<void> {
  console.log(pattern === undefined ? 'Running tests' : `Running tests matching: ${pattern}`);
  console.log('');

  const cwd = process.cwd();
  const vitestArgs = pattern === undefined ? ['run'] : ['run', pattern];

  // Determine which test runner to use. We prefer vitest (which is listed
  // as a dev dependency in runar projects), but fall back to a simple
  // node-based runner if vitest isn't available.
  const vitestPath = resolveExecutable('vitest', cwd);

  if (vitestPath) {
    runWithVitest(vitestPath, vitestArgs, cwd);
  } else {
    // Fall back: try npx vitest
    runWithNpxVitest(vitestArgs, cwd);
  }
}

/**
 * Resolve a node_modules/.bin executable, returning its path or null.
 */
function resolveExecutable(name: string, cwd: string): string | null {
  const localBin = path.join(cwd, 'node_modules', '.bin', name);
  if (fs.existsSync(localBin)) {
    return localBin;
  }
  return null;
}

/**
 * Run tests using a local vitest installation.
 */
function runWithVitest(
  vitestPath: string,
  vitestArgs: string[],
  cwd: string,
): void {
  try {
    // argv array, no shell: the pattern is user input and must never be
    // interpreted by a shell (F-166).
    execFileSync(vitestPath, vitestArgs, {
      cwd,
      stdio: 'inherit',
      env: { ...process.env },
    });
  } catch {
    // vitest sets exit code on test failure; the error is already printed
    process.exitCode = 1;
  }
}

/**
 * Run tests via npx vitest as a fallback.
 */
function runWithNpxVitest(vitestArgs: string[], cwd: string): void {
  try {
    execFileSync('npx', ['vitest', ...vitestArgs], {
      cwd,
      stdio: 'inherit',
      env: { ...process.env },
    });
  } catch {
    process.exitCode = 1;
  }
}
