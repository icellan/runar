/**
 * F-0028 — the loop variable is read-only inside the loop body.
 *
 * The unrolled loop takes its trip count from the loop header alone and binds
 * the iterator to `start + k*step` at the top of every lap. A write to the
 * iterator in the body (`i = e`, `i += e`, `i++`, `--i`) therefore changes
 * nothing about which laps run: the source's skipped lap is still executed.
 * With a signature or hash check in lap 0 and a permissive arm in lap 1, that
 * phantom lap makes the predicate spendable by anyone (audit probe IterSkip).
 *
 * `findLoopVariableWrites` returns the location of every such write. It is
 * scope-aware, because shadowing the iterator is legal and compiles (N-046):
 *   - a `let`/`const` of the iterator's name in a block hides it for the rest
 *     of that block (the declaration's own initializer still sees the loop
 *     variable);
 *   - a nested `for` declaring the same name hides it for that loop's
 *     condition, update and body.
 *
 * Two callers: the validator (diagnostics) and `lowerForStatement` (backstop,
 * since `lowerToANF` is a public export and cannot rely on validation).
 * The rule and the sentence are identical in all seven tiers; the sentence
 * lives in `02-validate.ts` (`loopVariableReadOnlyMessage`), inline at its
 * `makeDiagnostic` call, where the diagnostic-coverage extractor can read it.
 */

import type { Expression, SourceLocation, Statement } from '../ir/index.js';

function exprWrites(e: Expression, iter: string, loc: SourceLocation, out: SourceLocation[]): void {
  switch (e.kind) {
    case 'increment_expr':
    case 'decrement_expr':
      if (e.operand.kind === 'identifier' && e.operand.name === iter) {
        out.push(e.sourceLocation ?? loc);
      }
      exprWrites(e.operand, iter, loc, out);
      break;
    case 'binary_expr':
      exprWrites(e.left, iter, loc, out);
      exprWrites(e.right, iter, loc, out);
      break;
    case 'unary_expr':
      exprWrites(e.operand, iter, loc, out);
      break;
    case 'call_expr':
      exprWrites(e.callee, iter, loc, out);
      for (const a of e.args) exprWrites(a, iter, loc, out);
      break;
    case 'member_expr':
      exprWrites(e.object, iter, loc, out);
      break;
    case 'ternary_expr':
      exprWrites(e.condition, iter, loc, out);
      exprWrites(e.consequent, iter, loc, out);
      exprWrites(e.alternate, iter, loc, out);
      break;
    case 'index_access':
      exprWrites(e.object, iter, loc, out);
      exprWrites(e.index, iter, loc, out);
      break;
    case 'array_literal':
      for (const el of e.elements) exprWrites(el, iter, loc, out);
      break;
    default:
      break;
  }
}

function statementWrites(stmt: Statement, iter: string, out: SourceLocation[]): void {
  const loc = stmt.sourceLocation;
  switch (stmt.kind) {
    case 'variable_decl':
      exprWrites(stmt.init, iter, loc, out);
      break;
    case 'assignment':
      if (stmt.target.kind === 'identifier' && stmt.target.name === iter) out.push(loc);
      exprWrites(stmt.target, iter, loc, out);
      exprWrites(stmt.value, iter, loc, out);
      break;
    case 'if_statement':
      exprWrites(stmt.condition, iter, loc, out);
      blockWrites(stmt.then, iter, out);
      if (stmt.else) blockWrites(stmt.else, iter, out);
      break;
    case 'for_statement':
      exprWrites(stmt.init.init, iter, loc, out);
      // A nested loop declaring the same name owns it from here on.
      if (stmt.init.name === iter) break;
      exprWrites(stmt.condition, iter, loc, out);
      statementWrites(stmt.update, iter, out);
      blockWrites(stmt.body, iter, out);
      break;
    case 'return_statement':
      if (stmt.value) exprWrites(stmt.value, iter, loc, out);
      break;
    case 'expression_statement':
      exprWrites(stmt.expression, iter, loc, out);
      break;
  }
}

function blockWrites(stmts: Statement[], iter: string, out: SourceLocation[]): void {
  for (const stmt of stmts) {
    statementWrites(stmt, iter, out);
    // A declaration of the same name shadows the loop variable for the rest
    // of this block.
    if (stmt.kind === 'variable_decl' && stmt.name === iter) return;
  }
}

/** Locations of every write to the loop variable `iter` in a loop `body`. */
export function findLoopVariableWrites(body: Statement[], iter: string): SourceLocation[] {
  const out: SourceLocation[] = [];
  blockWrites(body, iter, out);
  return out;
}
