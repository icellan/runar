// Gives the token contracts in dist/tokens Script's operators (F-0199). Vitest
// does not run the runar-lang/vitest plugin over node_modules, so a consumer
// cannot rewrite them. Part of the build, after tsc:
//
//     node scripts/rewrite-tokens.mjs <dist directory>
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseAst } from 'vitest/node';

const dist = resolve(process.argv[2]);
const { rewriteContracts } = await import(pathToFileURL(join(dist, 'vitest.js')).href);

for (const name of ['fungible.js', 'nft.js']) {
  const file = join(dist, 'tokens', name);
  const code = readFileSync(file, 'utf8');
  const out = rewriteContracts(code, parseAst(code), '../script-operators.js');
  if (out === code) throw new Error(`${file}: no contract class to rewrite`);
  writeFileSync(file, out);
}
