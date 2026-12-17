/**
 * F-0503 (CX-BUG-094): `examples/end2end-example/ruby/` keeps its only specs at
 * the directory root (`price_bet_spec.rb`), but its `.rspec` left RSpec's default
 * discovery in place (`spec/**{,/*}/*_spec.rb`), so a plain `bundle exec rspec`
 * from that directory finished with zero examples and a green exit.
 *
 * This test works out which files the `.rspec` configuration makes RSpec
 * discover (`--default-path` joined with `--pattern`, falling back to RSpec's
 * defaults) and requires every `*_spec.rb` in the directory to be among them.
 *
 * It does NOT run RSpec: the root vitest job has no Ruby. The equivalent
 * live check is `cd examples/end2end-example/ruby && bundle exec rspec
 * --dry-run`, which must list the PriceBet examples (nine) without arguments.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, resolve, relative } from 'node:path';

const DIR = resolve(__dirname, '..', 'examples', 'end2end-example', 'ruby');

/** Minimal glob -> RegExp: `**`, `*`, `?`, and `{a,b}` / `{,b}` alternation. */
function globToRegExp(glob: string): RegExp {
  let out = '';
  let braceDepth = 0;
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === '*' && glob[i + 1] === '*') {
      i++;
      if (glob[i + 1] === '/') {
        i++;
        out += '(?:.*/)?';
      } else {
        out += '.*';
      }
    } else if (c === '*') out += '[^/]*';
    else if (c === '?') out += '[^/]';
    else if (c === '{') {
      braceDepth++;
      out += '(?:';
    } else if (c === '}' && braceDepth > 0) {
      braceDepth--;
      out += ')';
    } else if (c === ',' && braceDepth > 0) out += '|';
    else out += c.replace(/[.+^$()|\\[\]]/g, '\\$&');
  }
  return new RegExp(`^${out}$`);
}

function rspecOption(lines: string[], name: string): string | undefined {
  for (const line of lines) {
    const m = line.match(new RegExp(`^--${name}(?:=|\\s+)(.+)$`));
    if (m) return m[1]!.trim();
  }
  return undefined;
}

function specFiles(dir: string): string[] {
  const found: string[] = [];
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name.startsWith('.')) continue;
    const full = join(dir, name);
    if (statSync(full).isDirectory()) found.push(...specFiles(full));
    else if (name.endsWith('_spec.rb')) found.push(relative(DIR, full));
  }
  return found.sort();
}

describe('F-0503: examples/end2end-example/ruby/.rspec discovers the specs in that directory', () => {
  const lines = readFileSync(join(DIR, '.rspec'), 'utf-8')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
  const defaultPath = (rspecOption(lines, 'default-path') ?? 'spec').replace(/^\.\/?/, '');
  const pattern = rspecOption(lines, 'pattern') ?? '**{,/*/**}/*_spec.rb';
  const discovery = globToRegExp(defaultPath ? `${defaultPath}/${pattern}` : pattern);

  it('has spec files to discover', () => {
    expect(specFiles(DIR)).toContain('price_bet_spec.rb');
  });

  it('configures a pattern/default path that matches every *_spec.rb here', () => {
    const missed = specFiles(DIR).filter((f) => !discovery.test(f));
    expect(missed, `.rspec discovery (${defaultPath || '.'}/${pattern}) misses these specs`).toEqual([]);
  });
});
