/**
 * F-1319: why a child compile exited without printing a result. A workspace
 * that is not built fails before the compiler runs, so it must not be reported
 * as heap exhaustion.
 */
export function childFailureCause(stderr: string): string {
  const missing = /ERR_MODULE_NOT_FOUND[\s\S]*?Cannot find (?:module|package) '([^']+)'|Cannot find (?:module|package) '([^']+)'[\s\S]*?ERR_MODULE_NOT_FOUND/.exec(stderr);
  if (missing) return `cannot find ${missing[1] ?? missing[2]}: the workspace is not built, run \`pnpm run build\``;
  if (/heap out of memory/i.test(stderr)) return 'the heap is exhausted';
  return 'unknown cause';
}
