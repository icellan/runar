/**
 * Spending path analyzer — enumerates all execution paths through a Bitcoin
 * Script by following OP_IF/OP_NOTIF/OP_ELSE/OP_ENDIF branching.
 *
 * For each path, tracks which opcodes execute and what the stack depth is,
 * enabling downstream checks (signature hygiene, unconditional success, etc.).
 */

import { Opcode } from '../vm/opcodes.js';
import type { ParsedOpcode } from './script-parser.js';
import { isCheckSigOpcode } from './script-parser.js';
import { analyzeStackLinear, getStackEffect } from './stack-analyzer.js';
import type { AnalysisFinding, ExecutionPath } from './types.js';

// Opcodes that can cause a script to fail conditionally (attacker cannot
// bypass a failing check regardless of unlocking input). Presence of any of
// these in a path means the path is NOT "unconditionally successful".
const VERIFICATION_OPCODES = new Set<number>([
  Opcode.OP_VERIFY,
  Opcode.OP_RETURN,
  Opcode.OP_EQUALVERIFY,
  Opcode.OP_NUMEQUALVERIFY,
  Opcode.OP_CHECKSIG,
  Opcode.OP_CHECKSIGVERIFY,
  Opcode.OP_CHECKMULTISIG,
  Opcode.OP_CHECKMULTISIGVERIFY,
]);

const CONTROL_FLOW_OPCODES = new Set<number>([
  Opcode.OP_IF,
  Opcode.OP_NOTIF,
  Opcode.OP_ELSE,
  Opcode.OP_ENDIF,
]);

// ---------------------------------------------------------------------------
// Path enumeration
// ---------------------------------------------------------------------------

/** Maximum number of paths to enumerate before bailing. */
const MAX_PATHS = 256;

interface BranchPoint {
  /** Index into the opcode array where the OP_IF/OP_NOTIF is. */
  ifIndex: number;
  /** Index of the corresponding OP_ELSE (or -1 if no ELSE clause). */
  elseIndex: number;
  /** Index of the corresponding OP_ENDIF. */
  endifIndex: number;
  /** Whether this is OP_NOTIF (inverts the branch condition). */
  isNotIf: boolean;
}

/**
 * Build the branch structure of the script by matching IF/ELSE/ENDIF.
 */
function buildBranchStructure(
  opcodes: ParsedOpcode[],
): { branches: BranchPoint[]; findings: AnalysisFinding[] } {
  const findings: AnalysisFinding[] = [];
  const branches: BranchPoint[] = [];

  const stack: Array<{
    ifIndex: number;
    elseIndex: number;
    isNotIf: boolean;
  }> = [];

  for (let i = 0; i < opcodes.length; i++) {
    const op = opcodes[i]!;

    if (op.opcode === Opcode.OP_IF || op.opcode === Opcode.OP_NOTIF) {
      stack.push({
        ifIndex: i,
        elseIndex: -1,
        isNotIf: op.opcode === Opcode.OP_NOTIF,
      });
    } else if (op.opcode === Opcode.OP_ELSE) {
      if (stack.length === 0) {
        findings.push({
          severity: 'error',
          code: 'UNBALANCED_IF_ENDIF',
          message: 'OP_ELSE without matching OP_IF',
          offset: op.offset,
          opcode: 'OP_ELSE',
        });
      } else {
        stack[stack.length - 1]!.elseIndex = i;
      }
    } else if (op.opcode === Opcode.OP_ENDIF) {
      if (stack.length === 0) {
        findings.push({
          severity: 'error',
          code: 'UNBALANCED_IF_ENDIF',
          message: 'OP_ENDIF without matching OP_IF',
          offset: op.offset,
          opcode: 'OP_ENDIF',
        });
      } else {
        const branch = stack.pop()!;
        branches.push({
          ifIndex: branch.ifIndex,
          elseIndex: branch.elseIndex,
          endifIndex: i,
          isNotIf: branch.isNotIf,
        });
      }
    }
  }

  // Any remaining open IFs are unbalanced
  for (const open of stack) {
    const op = opcodes[open.ifIndex]!;
    findings.push({
      severity: 'error',
      code: 'UNBALANCED_IF_ENDIF',
      message: `${op.name} at offset ${op.offset} has no matching OP_ENDIF`,
      offset: op.offset,
      opcode: op.name,
    });
  }

  return { branches, findings };
}

/**
 * Build a lookup: for a given IF opcode index, get the branch structure.
 */
function buildBranchLookup(
  branches: BranchPoint[],
): Map<number, BranchPoint> {
  const map = new Map<number, BranchPoint>();
  for (const b of branches) {
    map.set(b.ifIndex, b);
  }
  return map;
}

/**
 * Collect the opcodes that execute for a given set of branch decisions.
 *
 * This walks through the opcode array, and at each OP_IF/OP_NOTIF, picks
 * the branch based on the next decision in the choices array. Returns the
 * list of opcodes that would execute on this path.
 */
function collectPathOpcodes(
  opcodes: ParsedOpcode[],
  choices: boolean[],
  branchLookup: Map<number, BranchPoint>,
): ParsedOpcode[] {
  const result: ParsedOpcode[] = [];
  let choiceIdx = 0;
  let i = 0;

  while (i < opcodes.length) {
    const op = opcodes[i]!;

    if (op.opcode === Opcode.OP_IF || op.opcode === Opcode.OP_NOTIF) {
      const branch = branchLookup.get(i);
      if (!branch) {
        // No branch info — shouldn't happen if structure is valid
        i++;
        continue;
      }

      const choice = choiceIdx < choices.length ? choices[choiceIdx]! : true;
      choiceIdx++;

      if (choice) {
        // Take the TRUE branch: execute from ifIndex+1 to elseIndex (or endifIndex)
        // Skip the IF opcode itself, continue into body
        i++;
        // The body runs until we hit ELSE or ENDIF for this branch
        // We handle this by tracking what to skip at ELSE
      } else {
        // Take the FALSE branch: skip to ELSE (or ENDIF)
        if (branch.elseIndex >= 0) {
          // Jump past the ELSE opcode
          i = branch.elseIndex + 1;
        } else {
          // No ELSE — skip to after ENDIF
          i = branch.endifIndex + 1;
        }
      }
      continue;
    }

    if (op.opcode === Opcode.OP_ELSE) {
      // We're in the TRUE branch and hit ELSE — skip to after ENDIF
      // Find the branch that owns this ELSE
      const owningBranch = findBranchByElse(branchLookup, i);
      if (owningBranch) {
        i = owningBranch.endifIndex + 1;
      } else {
        i++;
      }
      continue;
    }

    if (op.opcode === Opcode.OP_ENDIF) {
      // Just skip ENDIF — it's a structural marker
      i++;
      continue;
    }

    // Normal opcode — add to path
    result.push(op);
    i++;
  }

  return result;
}

/**
 * Find the branch that has a given ELSE index.
 */
function findBranchByElse(
  lookup: Map<number, BranchPoint>,
  elseIndex: number,
): BranchPoint | undefined {
  for (const branch of lookup.values()) {
    if (branch.elseIndex === elseIndex) return branch;
  }
  return undefined;
}

/**
 * Count the number of branch points (OP_IF/OP_NOTIF) in the script.
 */
function countBranchPoints(opcodes: ParsedOpcode[]): number {
  return opcodes.filter(
    (op) => op.opcode === Opcode.OP_IF || op.opcode === Opcode.OP_NOTIF,
  ).length;
}

/**
 * Split the script at a top-level OP_RETURN, which ends execution: what follows
 * is data the parser read as opcodes (spec §7.1). The depth rule is the one
 * Bitcoin SV nodes chunk a script by. The data keeps no control-flow opcode, so
 * it can follow any path's opcodes and be reported as unreachable.
 */
function splitAtTopLevelReturn(
  opcodes: ParsedOpcode[],
): { live: ParsedOpcode[]; data: ParsedOpcode[] } {
  let depth = 0;
  for (let i = 0; i < opcodes.length; i++) {
    const op = opcodes[i]!.opcode;
    if (op === Opcode.OP_RETURN && depth === 0) {
      const data = opcodes.slice(i + 1).filter((o) => !CONTROL_FLOW_OPCODES.has(o.opcode));
      return { live: opcodes.slice(0, i + 1), data };
    }
    // OP_IF, OP_NOTIF, OP_VERIF, OP_VERNOTIF.
    if (op >= 0x63 && op <= 0x66) depth++;
    else if (op === Opcode.OP_ENDIF) depth--;
  }
  return { live: opcodes, data: [] };
}

/**
 * Enumerate all execution paths through the script.
 */
export function analyzePaths(
  allOpcodes: ParsedOpcode[],
): { paths: ExecutionPath[]; findings: AnalysisFinding[] } {
  const { live: opcodes, data } = splitAtTopLevelReturn(allOpcodes);
  const { branches, findings } = buildBranchStructure(opcodes);

  // If there are structural errors, we can't reliably enumerate paths
  if (findings.some((f) => f.code === 'UNBALANCED_IF_ENDIF')) {
    return { paths: [], findings };
  }

  const branchLookup = buildBranchLookup(branches);
  const numBranches = countBranchPoints(opcodes);
  const paths: ExecutionPath[] = [];

  if (numBranches === 0) {
    // Linear script — single path
    const pathOpcodes = opcodes.filter((op) => !CONTROL_FLOW_OPCODES.has(op.opcode));

    const stackResult = analyzeStackLinear([...pathOpcodes, ...data]);
    for (const f of stackResult.findings) {
      findings.push({ ...f, path: 'linear (no branches)' });
    }

    const hasCheckSig = pathOpcodes.some((op) => isCheckSigOpcode(op));

    paths.push({
      id: 0,
      description: 'linear (no branches)',
      branchChoices: [],
      reachable: true,
      hasCheckSig,
      stackDepthAtEnd: stackResult.depth,
    });

    if (isUnconditionallySuccessful(pathOpcodes)) {
      findings.push({
        severity: 'warning',
        code: 'UNCONDITIONALLY_SUCCEEDS',
        message:
          'Execution path has no verification opcode — any unlocking input will satisfy it',
        path: 'linear (no branches)',
      });
    }
  } else {
    // Enumerate all 2^n combinations (up to MAX_PATHS). When we truncate,
    // emit a finding so callers aren't silently looking at an incomplete
    // analysis.
    //
    // For `numBranches >= 53`, 2^numBranches overflows JS's safe-integer
    // range, so the message renders the count symbolically as `more than
    // 2^53 paths`. For `numBranches < 53` we render the exact count.
    // Prior versions used `1 << numBranches`, which silently wrapped via
    // JS's 5-bit shift-count mask and printed nonsense (e.g. 2^785 = 131072).
    const LARGE_BRANCH_THRESHOLD = 53;
    const useExactCount = numBranches < LARGE_BRANCH_THRESHOLD;
    const exactCombinations = useExactCount ? 2 ** numBranches : Number.POSITIVE_INFINITY;
    const totalCombinations = useExactCount
      ? Math.min(exactCombinations, MAX_PATHS)
      : MAX_PATHS;
    if (exactCombinations > MAX_PATHS) {
      const pathsClause = useExactCount
        ? `2^${numBranches} = ${exactCombinations} paths`
        : `more than 2^${LARGE_BRANCH_THRESHOLD} paths`;
      findings.push({
        severity: 'warning',
        code: 'PATHS_TRUNCATED',
        message:
          `Script has ${numBranches} branch points (${pathsClause}); ` +
          `analysis truncated to the first ${MAX_PATHS}. Consider reducing branching or ` +
          `splitting the contract into smaller spending paths.`,
      });
    }

    for (let combo = 0; combo < totalCombinations; combo++) {
      // Build choices array from bit pattern. `combo` is bounded by
      // `MAX_PATHS = 256`, so bits at positions >= 8 are mathematically
      // always 0. We must explicitly clamp here because JS `>>` masks the
      // shift count to 5 bits — without the clamp, bit positions >= 32
      // would silently wrap (`combo >> 32` becomes `combo >> 0`) and
      // produce incorrect choices for branches beyond position 31.
      const choices: boolean[] = [];
      for (let b = 0; b < numBranches; b++) {
        const bit = b < 31 ? (combo >> b) & 1 : 0;
        choices.push(bit === 1);
      }

      const pathOpcodes = collectPathOpcodes(opcodes, choices, branchLookup);
      const stackResult = analyzeStackLinear([...pathOpcodes, ...data]);
      const hasCheckSig = pathOpcodes.some((op) => isCheckSigOpcode(op));

      const description = describeChoices(choices, opcodes, branches);

      // Add stack findings with path context
      for (const f of stackResult.findings) {
        findings.push({ ...f, path: description });
      }

      paths.push({
        id: paths.length,
        description,
        branchChoices: choices,
        reachable: true,
        hasCheckSig,
        stackDepthAtEnd: stackResult.depth,
      });

      if (isUnconditionallySuccessful(pathOpcodes)) {
        findings.push({
          severity: 'warning',
          code: 'UNCONDITIONALLY_SUCCEEDS',
          message:
            'Execution path has no verification opcode — any unlocking input will satisfy it',
          path: description,
        });
      }
    }
  }

  findings.push(...detectInconsistentBranchDepth(opcodes, branches));

  return { paths, findings };
}

/**
 * A path is "unconditionally successful" when it contains no opcode that can
 * fail the script (OP_VERIFY / *VERIFY / OP_CHECKSIG[VERIFY] / OP_CHECKMULTISIG[VERIFY]
 * / OP_RETURN). In such a path an attacker can always choose unlocking inputs
 * that leave a truthy value on the stack, so the script is effectively a
 * "anyone can spend" script.
 */
function isUnconditionallySuccessful(pathOpcodes: ParsedOpcode[]): boolean {
  if (pathOpcodes.length === 0) return false;
  for (const op of pathOpcodes) {
    if (VERIFICATION_OPCODES.has(op.opcode)) return false;
  }
  return true;
}

/**
 * Detect IF/ELSE pairs whose branches push/consume different numbers of items.
 * When the two branches leave different stack depths, code after OP_ENDIF sees
 * a depth that depends on which branch ran — almost always a bug.
 *
 * Conservative: only check branch pairs whose bodies contain no nested
 * OP_IF/OP_NOTIF (nested branches would fork and can't be summarized with a
 * single flat delta without enumerating sub-paths).
 */
function detectInconsistentBranchDepth(
  opcodes: ParsedOpcode[],
  branches: BranchPoint[],
): AnalysisFinding[] {
  const findings: AnalysisFinding[] = [];

  for (const branch of branches) {
    // Only consider branches with an ELSE clause — a branchless IF has no
    // counterpart to compare against. (A branchless IF does have a depth
    // ambiguity: depth differs by the THEN body's delta depending on the
    // condition, which is also flaggable. We include this below.)
    if (branch.elseIndex < 0) {
      // IF with no ELSE: delta of THEN body must be 0 for consistency.
      const thenDelta = flatBranchDelta(
        opcodes,
        branch.ifIndex + 1,
        branch.endifIndex,
      );
      if (thenDelta === null) continue;
      if (thenDelta !== 0) {
        const endifOp = opcodes[branch.endifIndex]!;
        findings.push({
          severity: 'warning',
          code: 'INCONSISTENT_BRANCH_DEPTH',
          message: `OP_IF body has net stack delta ${thenDelta}; without an OP_ELSE the depth after OP_ENDIF depends on the branch condition`,
          offset: endifOp.offset,
          opcode: endifOp.name,
        });
      }
      continue;
    }

    const thenDelta = flatBranchDelta(
      opcodes,
      branch.ifIndex + 1,
      branch.elseIndex,
    );
    const elseDelta = flatBranchDelta(
      opcodes,
      branch.elseIndex + 1,
      branch.endifIndex,
    );

    // null means the body contained a nested branch — skip (conservative).
    if (thenDelta === null || elseDelta === null) continue;

    if (thenDelta !== elseDelta) {
      const endifOp = opcodes[branch.endifIndex]!;
      findings.push({
        severity: 'warning',
        code: 'INCONSISTENT_BRANCH_DEPTH',
        message: `IF/ELSE branches leave different stack depths (THEN: ${thenDelta}, ELSE: ${elseDelta}) — code after OP_ENDIF will see a depth that depends on which branch ran`,
        offset: endifOp.offset,
        opcode: endifOp.name,
      });
    }
  }

  return findings;
}

/**
 * Compute the net stack delta of an opcode range, treating each opcode as its
 * static stack effect. Returns null if the range contains a nested IF/NOTIF
 * (which would need per-branch enumeration).
 */
function flatBranchDelta(
  opcodes: ParsedOpcode[],
  start: number,
  end: number,
): number | null {
  let delta = 0;
  for (let i = start; i < end; i++) {
    const op = opcodes[i]!;
    if (op.opcode === Opcode.OP_IF || op.opcode === Opcode.OP_NOTIF) {
      return null;
    }
    // ELSE/ENDIF inside this range shouldn't occur for well-structured scripts
    // with no nested IFs; skip them defensively.
    if (
      op.opcode === Opcode.OP_ELSE ||
      op.opcode === Opcode.OP_ENDIF
    ) {
      continue;
    }
    const [pops, pushes] = getStackEffect(op);
    delta += pushes - pops;
  }
  return delta;
}

/**
 * Create a human-readable description of the branch choices.
 */
function describeChoices(
  choices: boolean[],
  opcodes: ParsedOpcode[],
  _branches: BranchPoint[],
): string {
  if (choices.length === 0) {
    return 'linear (no branches)';
  }

  // Collect IF opcodes in order of appearance
  const ifOpcodes: Array<{ index: number; op: ParsedOpcode; isNotIf: boolean }> = [];
  for (let i = 0; i < opcodes.length; i++) {
    const op = opcodes[i]!;
    if (op.opcode === Opcode.OP_IF || op.opcode === Opcode.OP_NOTIF) {
      ifOpcodes.push({ index: i, op, isNotIf: op.opcode === Opcode.OP_NOTIF });
    }
  }

  const parts: string[] = [];
  for (let c = 0; c < choices.length && c < ifOpcodes.length; c++) {
    const choice = choices[c]!;
    const info = ifOpcodes[c]!;
    const label = info.isNotIf ? 'NOTIF' : 'IF';
    parts.push(`${label}[${choice ? 'true' : 'false'}] at ${info.op.offset}`);
  }

  return parts.join(' -> ');
}
