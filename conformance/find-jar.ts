// Locate a gradle-built jar whose file name embeds the release version
// (`<prefix><version><suffix>`, e.g. `runar-java-compiler-1.0.0.jar` or
// `java-sdk-driver-1.0.0-all.jar`) without hard-coding that version.
//
// F-0231: several runners spelled the version out (`...-1.0.0-rc.1.jar`),
// and `scripts/bump-version.sh` rewrites only one of them, so a version bump
// left the others pointing at a jar that no longer exists. The gradle
// `version = "..."` line is already the bump script's single source of truth;
// the jar on disk is the output of that line, so reading the directory follows
// it with nothing extra to keep in sync.
//
// Only `<semver>[-rc.N|-alpha.N|-beta.N]` is accepted between prefix and
// suffix, so `-sources`, `-javadoc` and `-plain` companions never match. When
// several versions are present (a stale rc next to a fresh release) the
// newest file wins.

import { existsSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

const VERSION = String.raw`\d+\.\d+\.\d+(?:-(?:rc|alpha|beta)\.?\d+)?`;

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function findVersionedJar(dir: string, prefix: string, suffix: string): string | null {
  if (!existsSync(dir)) return null;
  const re = new RegExp(`^${escapeRe(prefix)}${VERSION}${escapeRe(suffix)}$`);
  let best: { path: string; mtime: number } | null = null;
  for (const name of readdirSync(dir)) {
    if (!re.test(name)) continue;
    const path = join(dir, name);
    const mtime = statSync(path).mtimeMs;
    if (best === null || mtime > best.mtime) best = { path, mtime };
  }
  return best?.path ?? null;
}
