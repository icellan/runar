/**
 * F-0294: fail the calling test file while it is collected when a compiler is
 * missing and RUNAR_REQUIRE_ALL_COMPILERS=1 says that every one must be there.
 * Without the variable this does nothing, and the caller skips the tier.
 */
export function requireAllCompilers(
  missing: readonly string[],
  env: Record<string, string | undefined> = process.env,
): void {
  if (env.RUNAR_REQUIRE_ALL_COMPILERS !== '1' || missing.length === 0) return;
  throw new Error(
    `RUNAR_REQUIRE_ALL_COMPILERS=1 is set, but these compilers are not built: ${missing.join(', ')}`,
  );
}
