/**
 * F-0110 (CL-GAP-439, AG-BUG-070 part 1, CDN half): the Blackjack page loaded
 * Alpine.js from jsDelivr as `alpinejs@3.x.x` with no integrity attribute. So
 * whatever 3.x the CDN served, or a compromised package, ran with full page
 * access on a page that renders server data through x-html.
 *
 * The fix vendors one pinned Alpine.js build into webapp-blackjack/static/.
 * main.go embeds that directory with go:embed and serves it from /static/.
 *
 * This file mirrors examples/end2end-example/webapp-blackjack/static_assets_test.go.
 * That Go test stays, but no CI job runs the webapp-blackjack Go module. CI does
 * run the root tests/ directory (see ci-covers-root-tests.test.ts).
 *
 * Why 3.17.5 and not 3.17.6. The 3.17.6 release (2026-12-01) says it "includes
 * security fixes for attribute binding and CSP expression evaluation". The
 * v3.17.5...v3.17.6 diff touches the standard build in exactly two places:
 * binds.js applyBindingsObject and the `_x_virtualDirectives` branch of
 * directives.js. Both quote a plain attribute value with `"${value}"` instead of
 * JSON.stringify. Both run only for a bindings OBJECT. That object comes from
 * `x-bind="expr"` (or the `:="expr"` shorthand) with no attribute name, or from
 * Alpine.bind(...). The other change is in the CSP build, which is not the file
 * vendored here. The page uses neither form; it uses only `:attr=` / `x-bind:attr=`.
 * So the fixed code is not reachable from this page, and 3.17.5 satisfies the
 * two-week cooldown rule. The no-object-binding test below enforces that
 * reasoning. Follow-up: bump to 3.17.6 or later once it is two weeks old.
 *
 * What this proves:
 * - every <script src> and <link href> in both webapps' static HTML is a
 *   same-origin `/static/` path (allowlist), and no <base> element exists;
 * - the vendored file's sha256 equals upstream alpinejs@3.17.5 dist/cdn.min.js,
 *   and index.html loads it by that pinned path;
 * - index.html has no Alpine bindings-object form (`x-bind=`, `:=`, `Alpine.bind(`);
 * - the MIT notice ships beside the vendored file.
 *
 * What this does not prove:
 * - it does not cover inline <style> url()/@import, <img>, <iframe>, or JS
 *   fetch/import at runtime;
 * - the page was not run in a browser;
 * - it says nothing about whether Alpine itself is correct;
 * - it covers none of the other AG-BUG-070 parts (XSS, bind address, CSRF,
 *   /api/tx proxy, Dockerfile, accounting).
 */
import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';

const REPO = resolve(__dirname, '..');
const BJ_STATIC = join(REPO, 'examples/end2end-example/webapp-blackjack/static');
const PB_STATIC = join(REPO, 'examples/end2end-example/webapp/static');

const ALPINE_FILE = 'alpine-3.17.5.min.js';
const ALPINE_SHA256 = 'b4036e9e9ac22fa6f6ae1ba292e015e1f3e9c85d0d79e73e4c8eb9bb139b522e';
const ALPINE_LICENSE = 'alpine-3.17.5.LICENSE.txt';

/** Resource URLs that are not same-origin `/static/` paths, plus any <base>. */
function nonStaticResources(html: string): string[] {
  const bad: string[] = [];
  if (/<base\b/i.test(html)) bad.push('<base> element');
  const tagRe = /<(script|link)\b((?:"[^"]*"|'[^']*'|[^'">])*)>/gi;
  for (const tag of html.matchAll(tagRe)) {
    const attrRe = /\b(src|href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi;
    for (const a of tag[2]!.matchAll(attrRe)) {
      const url = (a[2] ?? a[3] ?? a[4] ?? '').trim();
      if (!/^\/static\/[A-Za-z0-9._-]+$/.test(url)) bad.push(`${tag[1]} ${a[1]}=${url}`);
    }
  }
  return bad;
}

/** Alpine bindings-object forms: the only route into the code 3.17.6 fixed. */
function bindingsObjectUses(html: string): string[] {
  const re = /(?:\sx-bind\s*=|\s:=|Alpine\s*\.\s*bind\s*\()/g;
  return [...html.matchAll(re)].map((m) => m[0].trim());
}

describe('F-0110 scanners catch the forms they are meant to catch', () => {
  it('flags cross-origin, scheme-relative, backslash and <base> forms', () => {
    expect(nonStaticResources('<script defer src="https://cdn.jsdelivr.net/npm/alpinejs@3.x.x/dist/cdn.min.js"></script>')).toHaveLength(1);
    expect(nonStaticResources('<script data-x=">" src="https://x/a.js"></script>')).toHaveLength(1);
    expect(nonStaticResources('<script src="//cdn.x/a.js"></script>')).toHaveLength(1);
    expect(nonStaticResources('<script src="\\\\cdn.x\\a.js"></script>')).toHaveLength(1);
    expect(nonStaticResources('<link rel=stylesheet href=https:/cdn.x/a.css>')).toHaveLength(1);
    expect(nonStaticResources('<script src="&#104;ttps://x/a.js"></script>')).toHaveLength(1);
    expect(nonStaticResources('<base href="https://x/"><script src="/static/a.js"></script>')).toHaveLength(1);
    expect(nonStaticResources('<script src="/static/app.js"></script><link href="/static/style.css">')).toEqual([]);
  });

  it('flags x-bind objects, :="..." shorthand and Alpine.bind, not x-bind:attr', () => {
    expect(bindingsObjectUses('<div x-bind="obj"></div>')).toHaveLength(1);
    expect(bindingsObjectUses('<div :="obj"></div>')).toHaveLength(1);
    expect(bindingsObjectUses('Alpine.bind("b", () => ({}))')).toHaveLength(1);
    expect(bindingsObjectUses('<div x-bind:class="c" :disabled="d"></div>')).toEqual([]);
  });
});

describe('F-0110 webapp static assets', () => {
  const htmlFiles = [BJ_STATIC, PB_STATIC].flatMap((dir) =>
    readdirSync(dir).filter((f) => f.endsWith('.html')).map((f) => join(dir, f)),
  );

  it('scans both webapps', () => {
    expect(htmlFiles.length).toBeGreaterThanOrEqual(2);
  });

  it.each(htmlFiles.map((f) => [f.slice(REPO.length + 1), f]))(
    '%s loads only same-origin /static/ resources',
    (_rel, f) => {
      expect(nonStaticResources(readFileSync(f, 'utf-8'))).toEqual([]);
    },
  );

  it('vendored Alpine matches the pinned upstream 3.17.5 build and index.html loads it', () => {
    const bytes = readFileSync(join(BJ_STATIC, ALPINE_FILE));
    expect(createHash('sha256').update(bytes).digest('hex')).toBe(ALPINE_SHA256);
    const html = readFileSync(join(BJ_STATIC, 'index.html'), 'utf-8');
    expect(html).toContain(`src="/static/${ALPINE_FILE}"`);
  });

  it('index.html uses no Alpine bindings object (keeps the 3.17.6 fix unreachable)', () => {
    const html = readFileSync(join(BJ_STATIC, 'index.html'), 'utf-8');
    expect(bindingsObjectUses(html)).toEqual([]);
  });

  it('the Alpine MIT notice ships beside the vendored file', () => {
    const p = join(BJ_STATIC, ALPINE_LICENSE);
    expect(existsSync(p)).toBe(true);
    const text = readFileSync(p, 'utf-8');
    expect(text).toContain('MIT License');
    expect(text).toContain('Caleb Porzio and contributors');
    expect(text).toContain('The above copyright notice and this permission notice shall be included');
  });
});
