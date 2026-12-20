/**
 * F-0816 (CL-BUG-117): dependency-audit.yml ran bare `pip-audit` for
 * compilers/python and packages/runar-py. With no path and no `-r`, pip-audit
 * audits the ACTIVE ENVIRONMENT: the runner's own site-packages, i.e. pip and
 * pip-audit's dependencies. The steps were named "(pyproject)" but never read
 * either pyproject.toml, and the optional extras the project declares
 * (bsv-sdk via `crypto` / `dev` / `script-vm`) were never audited.
 *
 * What this proves: every `pip-audit` invocation in the workflow names its
 * target, either a project path (`pip-audit .`) or `-r <file>`; and the
 * runar-py extras that pull in bsv-sdk are audited through an `-r` file naming
 * the extras. It reads the YAML as text (no YAML parser is a root dependency).
 *
 * What it does not prove: that pip-audit resolves the extras as intended on the
 * runner (checked once by hand: `pip-audit -r <file containing ".[dev]">` run
 * from packages/runar-py resolved the extra and reported no findings), or that
 * the audited versions are the ones CI installs (CI installs unpinned).
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

const WF = join(resolve(__dirname, '..'), '.github/workflows/dependency-audit.yml');
const lines = readFileSync(WF, 'utf-8').split('\n');

/** `run:` lines that invoke pip-audit (not the `pip install ... pip-audit` line, not comments). */
const invocations = () =>
  lines
    .map((text, i) => ({ text, n: i + 1 }))
    .filter(({ text }) => !/^\s*#/.test(text) && /\brun:/.test(text) && /\bpip-audit\b/.test(text) && !/pip install/.test(text));

/** Arguments after the last `pip-audit` word, up to a shell separator. */
const args = (text: string) => (/\bpip-audit\b([^&|;]*)$/.exec(text)?.[1] ?? '').trim();

describe('F-0816: pip-audit is told what to audit', () => {
  it('finds the python audit invocations', () => {
    expect(invocations().length).toBeGreaterThanOrEqual(4);
  });

  it('every pip-audit invocation passes a project path or -r', () => {
    const bare = invocations().filter(({ text }) => {
      const a = args(text);
      const hasRequirements = /(^|\s)-r\s+\S+/.test(a);
      const hasPath = a.split(/\s+/).some((t) => t !== '' && !t.startsWith('-'));
      return !(hasRequirements || hasPath);
    });
    expect(
      bare.map(({ n, text }) => `${n}: ${text.trim()}`),
      'bare pip-audit audits the runner environment, not the project',
    ).toEqual([]);
  });

  it('the runar-py extras (bsv-sdk) are audited as declared', () => {
    const text = lines.join('\n');
    expect(text).toMatch(/\.\[[^\]]*dev[^\]]*\]/);
    expect(text).toMatch(/pip-audit -r "\$RUNNER_TEMP\/[^"]+"/);
  });
});
