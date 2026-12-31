#!/usr/bin/env node
// ---------------------------------------------------------------------------
// runar-cli/bin.ts — CLI entry point
// ---------------------------------------------------------------------------

import { createRequire } from 'node:module';
import { program } from 'commander';
import { initCommand } from './commands/init.js';
import { compileCommand } from './commands/compile.js';
import { testCommand } from './commands/test.js';
import { deployCommand } from './commands/deploy.js';
import { verifyCommand } from './commands/verify.js';
import { verifyDeployedCommand } from './commands/verify-deployed.js';
import { codegenCommand } from './commands/codegen.js';
import { debugCommand } from './commands/debug.js';
import { analyzeCommand } from './commands/analyze.js';
import { decompileCommand } from './commands/decompile.js';

// Read the published version from package.json so `runar --version` never drifts
// from the shipped artifact. `../package.json` resolves identically whether this
// module runs from src/ (tsx) or dist/ (built): both sit one level under the
// package root.
const { version } = createRequire(import.meta.url)('../package.json') as {
  version: string;
};

program
  .name('runar')
  .description('Rúnar: TypeScript-to-Bitcoin Script compiler')
  .version(version);

program
  .command('init')
  .description('Initialize a new Rúnar project')
  .argument('[name]', 'project name')
  .option('-l, --lang <lang>', 'project language (ts, zig, go, rust, python, ruby)', 'ts')
  .action(initCommand);

program
  .command('compile')
  .description('Compile Rúnar contracts')
  .argument('[files...]', 'contract files to compile (omit when --from-ir is used)')
  .option('-o, --output <dir>', 'output directory', './artifacts')
  .option('--ir', 'include IR in artifact')
  .option('--asm', 'print ASM to stdout')
  .option('--disable-constant-folding', 'disable ANF constant folding pass')
  .option('--disable-peephole', 'disable the Stack-IR peephole optimizer')
  .option('--disable-ec-optimizer', 'disable the ANF EC algebraic optimizer')
  .option('--from-ir <path>', 'compile from an ANF IR JSON file (skips parse/validate/typecheck/anf-lower); trusted input only: the checks on it do not catch every unsafe program')
  .option('--hex', 'print only the script hex to stdout (no artifact JSON)')
  .option('--parse-only', 'stop after parse + validate; print "parser ok" on success (requires source input)')
  .option('--emit-source-map <path>', 'after a successful compile, write artifact.sourceMap JSON to <path>')
  .option('--verify-lean', 'certify compiled Bitcoin Script bytes via Lean 4 runarVerify (zero-axiom CompSim/ConstantFold/EcOptimize)')
  .option('--verify-lean-direct', 'certify compiled Bitcoin Script bytes via Lean 4 runarVerify and require direct certification (implies --verify-lean; forbids canonical-ctor template fallback)')
  .action(compileCommand);

program
  .command('test')
  .description('Run contract tests')
  .argument('[pattern]', 'test file pattern')
  .action(testCommand);

program
  .command('deploy')
  .description('Deploy a compiled contract')
  .argument('<artifact>', 'path to compiled artifact JSON')
  .requiredOption('--network <network>', 'network (mainnet/testnet)')
  .requiredOption('--key <key>', 'private key (WIF format)')
  .option('--satoshis <n>', 'satoshis to lock', '10000')
  .option('--require-lean-cert', 'verify artifact.leanCertificate and exact deployed locking script via runar-sdk before broadcasting')
  .option('--allow-stateful-prefix', 'with --require-lean-cert, permit stateful OP_RETURN <state> suffix after the certified code prefix')
  .option(
    '--args <values...>',
    'constructor argument values in ABI order, spliced into the script at its constructorSlots ' +
      '(integers decimal, byte strings hex, booleans true/false). Required when the constructor ' +
      'declares parameters.',
  )
  .action(deployCommand);

program
  .command('verify')
  .description('Verify a deployed contract')
  .argument('<txid>', 'deployment transaction ID')
  .requiredOption('--artifact <path>', 'path to artifact')
  .requiredOption('--network <network>', 'network')
  .action(verifyCommand);

program
  .command('verify-deployed')
  .description('Translation-validate a concrete deployed locking script against Lean 4 runarVerify --verify-deployed')
  .argument('<artifact>', 'path to compiled artifact JSON')
  .option('--args <values...>', 'constructor argument values in ABI order')
  .option('--deployed-hex <hex>', 'external/on-chain deployed locking script hex to cross-check')
  .option('--inscription-type <mime>', '1sat ordinals inscription contentType (e.g. text/plain)')
  .option('--inscription-data <hex>', '1sat ordinals inscription payload hex')
  .option('--fold', 'enable ANF constant folding when certifying embedded template IR')
  .option('--ec-opt', 'enable EC algebraic optimizer when certifying embedded template IR')
  .option('--require-direct', 'forbid canonical-ctor fallback when certifying embedded template IR')
  .option('--allow-assembly-only', 'allow assembly-only splicing check when artifact has no embedded IR')
  .option('--json', 'emit machine-readable JSON output')
  .action(async (artifact: string, opts) => {
    await verifyDeployedCommand(artifact, opts);
  });

program
  .command('codegen')
  .description('Generate typed contract wrappers from compiled artifacts')
  .argument('<artifacts...>', 'artifact JSON files (supports globs)')
  .option('-o, --output <dir>', 'output directory (default: same as artifact)')
  .option('-l, --lang <lang>', 'target language (ts, go, rust, python, zig)', 'ts')
  .action(codegenCommand);

program
  .command('debug')
  .description('Interactive step-through Bitcoin Script debugger')
  .argument('<artifact>', 'path to compiled artifact JSON (with sourceMap)')
  .option('-m, --method <name>', 'public method to invoke')
  .option('-a, --args <json>', 'method arguments as JSON object')
  .option('-u, --unlock <hex>', 'raw unlocking script hex (alternative to --method)')
  .option('-b, --break <loc>', 'initial breakpoint (opcode# or file:line)')
  .action(debugCommand);

program
  .command('analyze')
  .description('Analyze compiled Bitcoin Script for potential issues')
  .argument('<input>', 'hex script, .hex file, or artifact JSON')
  .option('--json', 'output findings as JSON')
  .option('--verbose', 'include detailed path analysis')
  .option('--severity <level>', 'minimum severity to report (error, warning, info)', 'info')
  .action(analyzeCommand);

program
  .command('decompile')
  .description('Recover Rúnar TypeScript source from a Bitcoin Script byte stream')
  .argument('<input>', 'hex script, .hex file, artifact JSON, or "-" for stdin')
  .option('-o, --out-file <path>', 'write recovered source to file (default: stdout)')
  .option('-q, --quiet', 'suppress the round-trip status message on stderr')
  .option('--raw', 'force the raw_script path: skip templates, wrap the entire input in an asm({...}) call. Honest output for arbitrary byte streams, byte-identical round-trip.')
  .action(decompileCommand);

program.parse();
