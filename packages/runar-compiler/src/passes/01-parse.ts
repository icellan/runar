/**
 * Pass 1: Parse
 *
 * Multi-format parser dispatcher. Detects the source format by file extension
 * and routes to the appropriate parser:
 *   - `.runar.ts`   → TypeScript (ts-morph)
 *   - `.runar.sol`  → Solidity-like syntax
 *   - `.runar.move` → Move-style resource language
 *   - `.runar.py`   → Python (hand-written tokenizer with INDENT/DEDENT + recursive descent)
 *   - `.runar.go`   → Go (hand-written tokenizer + recursive descent, extends ParserCore)
 *   - `.runar.rs`   → Rust (hand-written tokenizer + recursive descent, extends ParserCore)
 *   - `.runar.zig`  → Zig (hand-written tokenizer + recursive descent, extends ParserCore)
 *   - `.runar.java` → Java (hand-written tokenizer + recursive descent)
 */

import {
  Project,
  SyntaxKind,
  Node,
  ts,
  type VariableDeclaration,
} from 'ts-morph';
import type {
  CallExpression,
  ClassDeclaration,
  MethodDeclaration,
  ConstructorDeclaration,
  ParameterDeclaration,
  PropertyDeclaration,
} from 'ts-morph';

import type {
  ContractNode,
  PropertyNode,
  MethodNode,
  ParamNode,
  TypeNode,
  PrimitiveTypeName,
  Statement,
  Expression,
  SourceLocation,
  BinaryOp,
  UnaryOp,
  VariableDeclStatement,
  IfStatement,
  ForStatement,
  ReturnStatement,
} from '../ir/index.js';
import type { CompilerDiagnostic } from '../errors.js';
import { callInIgnoredMemberMessage, checkReturnType, declaredReturnType, DECORATOR_NOT_SUPPORTED, makeDiagnostic, missingInitializerMessage, METHOD_NAMED_CONSTRUCTOR, methodWithoutBodyMessage, NON_IDENTIFIER_MEMBER_NAME, OPTIONAL_CHAINING, publicAccessorMessage, staticMethodMessage, TS_SYNTAX_ERROR_PREFIX, unsupportedClassMemberMessage, UNTERMINATED_STRING_LITERAL } from '../errors.js';
import { invalidIntegerLiteral, isNumberContinue, parseIntLiteral } from './int-literal.js';
import { InputLimits, CanonicalJsonError } from 'runar-ir-schema';
import { parseSolSource } from './01-parse-sol.js';
import { parseMoveSource } from './01-parse-move.js';
import { parsePythonSource } from './01-parse-python.js';
import { parseGoSource } from './01-parse-go.js';
import { parseRustSource } from './01-parse-rust.js';
import { parseRubySource } from './01-parse-ruby.js';
import { parseZigSource } from './01-parse-zig.js';
import { parseJavaSource } from './01-parse-java.js';
import { extractSighashDirective, lostDirectiveMessage } from './sighash-directive.js';
import {
  BINDING_VARIANT_MARKER,
  bindingVariantUnsupportedMessage,
  extractBindingVariantDirective,
} from './bindingvariant-directive.js';
import type { BindingVariant } from '../ir/anf-ir.js';
import { normalizeLoopConditions } from './loop-condition.js';
import { checkConstReassignment } from './const-reassign.js';
import { OPCODES } from './06-emit.js';
import { loneCarriageReturnMessage, SourceNestingError, withNestingLimit } from './source-limits.js';
import {
  encodePushBigIntHex,
  encodePushBytesHex,
  byteToHex,
} from './push-encoding.js';

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

export interface ParseResult {
  contract: ContractNode | null;
  errors: CompilerDiagnostic[];
}

// ---------------------------------------------------------------------------
// Fail-closed directive guard (issues #123 / #109)
// ---------------------------------------------------------------------------

// The author-facing comment directives `@sighash <FLAGS>` (#123, per-method
// sighash type) and `@embedAlways` (#109, readonly-field DCE opt-out) are read
// from COMMENTS only on the TypeScript (.runar.ts) surface below — the default
// branch reads leading trivia / JSDoc. The eight non-TS surfaces spell both
// directives natively instead (N-093, user decision R38: a modifier mirroring
// each surface's readonly idiom — see NATIVE_DIRECTIVE_SPELLINGS), and their
// parsers drop comments, so a COMMENT directive in one of those sources would
// be silently ignored and change signing / DCE semantics. Fail closed on those
// formats rather than miscompile, and name the native spelling to use. None
// of the native spellings contains either marker, so this guard never trips
// on them. `@embedAlways` is word-boundary anchored so an identifier like
// `sighashType` does not trip the guard. `@sighash` is NOT (N-244): N-039
// made every occurrence of the marker a directive on `.runar.ts`, so a glued
// `@sighashSINGLE|FORKID` is refused here too instead of being read as prose.
// The message is identical in all seven tiers.
const SIGHASH_DIRECTIVE_RE = /@sighash/;
const EMBED_ALWAYS_DIRECTIVE_RE = /@embedAlways\b/;

// Extension → human-readable surface name, the format doc, and the native
// spelling of each directive on that surface (N-093). `.runar.ts` is
// intentionally absent: the default branch implements the comment directives.
const NON_TS_SURFACES: ReadonlyArray<readonly [string, string, string, string, string]> = [
  ['.runar.sol', 'Solidity', 'solidity', 'the function modifier sighash(<FLAGS>)', 'the property modifier embedAlways'],
  ['.runar.move', 'Move', 'move', 'the attribute #[sighash(<FLAGS>)]', 'the attribute #[embed_always]'],
  ['.runar.py', 'Python', 'python', '@public(sighash="<FLAGS>")', 'the wrapper type EmbedAlways[T]'],
  ['.runar.go', 'Go DSL', 'go', 'the directive //runar:sighash <FLAGS>', 'the struct tag option runar:"readonly,embedAlways"'],
  ['.runar.rs', 'Rust', 'rust', 'the attribute #[sighash(<FLAGS>)]', 'the attribute #[embed_always]'],
  ['.runar.rb', 'Ruby', 'ruby', "runar_sighash '<FLAGS>'", 'the prop option embed_always: true'],
  ['.runar.zig', 'Zig', 'zig', 'the return type runar.Sighash("<FLAGS>")', 'the type function runar.EmbedAlways(T)'],
  ['.runar.java', 'Java', 'java', 'the annotation @Sighash("<FLAGS>")', 'the annotation @EmbedAlways'],
];

/**
 * Return a fail-closed diagnostic message when `source` carries a `@sighash`
 * (#123) or `@embedAlways` (#109) COMMENT directive on a non-TS surface whose
 * parser ignores comments (so the directive would be silently dropped), else
 * null. The message names the surface's native spelling (N-093).
 */
function unsupportedDirectiveError(
  source: string,
  surfaceName: string,
  doc: string,
  sighashSpelling: string,
  embedSpelling: string,
): string | null {
  if (SIGHASH_DIRECTIVE_RE.test(source)) {
    return `@sighash directive (issue #123) is not supported as a comment by the ${surfaceName} surface parser; write it as ${sighashSpelling} (see docs/formats/${doc}.md)`;
  }
  if (EMBED_ALWAYS_DIRECTIVE_RE.test(source)) {
    return `@embedAlways directive (issue #109) is not supported as a comment by the ${surfaceName} surface parser; write it as ${embedSpelling} (see docs/formats/${doc}.md)`;
  }
  // `@bindingVariant` (ports #170) has no native spelling on any non-TS
  // surface: every occurrence of the marker is refused.
  if (source.includes(BINDING_VARIANT_MARKER)) {
    return bindingVariantUnsupportedMessage(surfaceName);
  }
  return null;
}

/**
 * Parse a Rúnar source string and extract the contract AST.
 *
 * Auto-detects the source format by file extension and dispatches to the
 * appropriate parser. All parsers produce the same Rúnar AST.
 */
export function parse(source: string, fileName?: string): ParseResult {
  const result = parseDispatch(source, fileName);
  // N-115: `10n > i` is `i < 10n`; every later pass sees the canonical form.
  if (result.contract) normalizeLoopConditions(result.contract);
  // F-0284: later passes drop a method named `constructor` by name.
  if (result.contract && !result.errors.some((e) => e.severity === 'error')) {
    for (const m of result.contract.methods) {
      if (m.name === 'constructor') {
        result.errors.push(makeDiagnostic(METHOD_NAMED_CONSTRUCTOR, 'error', m.sourceLocation));
      }
    }
  }
  return result;
}

/** GK-GAP-005: the diagnostic every tier gives an unrecognised suffix. */
export function unsupportedExtensionMessage(fileName: string): string {
  return (
    `unsupported file extension: ${fileName} (expected .runar.ts, .runar.sol, .runar.move, ` +
    '.runar.go, .runar.rs, .runar.py, .runar.rb, .runar.zig, or .runar.java)'
  );
}

/**
 * X-0007: the surfaces on which a lone carriage return (`\r` not followed by
 * `\n`) is refused. Most of their tokenizers ended a `//` / `#` comment at
 * `\n` only, so a lone CR after a comment hid the next statement (a
 * `checkSig` assert vanished from the script) while an editor showed it on
 * its own line; the seven tiers disagreed per format. On `.runar.go` three
 * tiers compiled the text behind the comment, a public method included; a lone
 * CR inside a backtick raw literal, which Go discards, is refused there too
 * (F-0263, user decision). `.runar.py` is absent (X-0006: a lone CR is a line
 * break there). The same list and message are in all seven tiers.
 */
const LONE_CR_SURFACES = ['.runar.ts', '.runar.sol', '.runar.move', '.runar.rs', '.runar.zig', '.runar.rb', '.runar.java', '.runar.go'];
/** X-0008: the surface where a lone CR is allowed but the separators are not. */
const LONE_CR_EXEMPT_SURFACES = ['.runar.py'];

function parseDispatch(source: string, fileName?: string): ParseResult {
  const errors: CompilerDiagnostic[] = [];
  // GK-GAP-005: no file name (undefined or '') means the TypeScript surface;
  // the nine suffixes match ignoring ASCII case; anything else is refused.
  const file = fileName || 'contract.ts';
  const lower = fileName ? file.toLowerCase() : 'contract.runar.ts';

  // DoS-bound size guard. Reject oversized source BEFORE any tokenizer /
  // AST builder touches the input — those passes are linear-or-worse in
  // input size and a pathological 100 MB blob would otherwise pin the
  // event loop. Mirrors the same guard in the other six tier compilers.
  // BUG-008 follow-up.
  const sourceBytes = Buffer.byteLength(source, 'utf8');
  if (sourceBytes > InputLimits.MAX_SOURCE_BYTES) {
    throw new CanonicalJsonError(
      'bytes',
      `parse: source exceeds MAX_SOURCE_BYTES (limit=${InputLimits.MAX_SOURCE_BYTES}, actual=${sourceBytes})`,
      { limit: InputLimits.MAX_SOURCE_BYTES, actual: sourceBytes },
    );
  }

  // X-0007: a lone CR is refused before any tokenizer sees it (see
  // loneCarriageReturnMessage). Not on `.runar.py` (X-0006 reads it as a line
  // break).
  // X-0008: the separators VT, FF, NEL, U+2028 and U+2029 are refused on
  // every surface, `.runar.py` included (same scan, same position rule; the
  // lone-CR part stays off there).
  const loneCrAllowed = LONE_CR_EXEMPT_SURFACES.some((ext) => lower.endsWith(ext));
  if (loneCrAllowed || LONE_CR_SURFACES.some((ext) => lower.endsWith(ext))) {
    const lone = loneCarriageReturnMessage(source, loneCrAllowed);
    if (lone) {
      return {
        contract: null,
        errors: [makeDiagnostic(lone.message, 'error', { file, line: lone.line, column: lone.column - 1 })],
      };
    }
  }

  // Fail-closed directive guard: reject `@sighash` / `@embedAlways` on any
  // non-TS surface (whose parser ignores comments) before dispatching. The
  // `.runar.ts` / default branch is exempt because it honours the directives.
  for (const [ext, surfaceName, doc, sighashSpelling, embedSpelling] of NON_TS_SURFACES) {
    if (lower.endsWith(ext)) {
      const directiveMsg = unsupportedDirectiveError(source, surfaceName, doc, sighashSpelling, embedSpelling);
      if (directiveMsg) {
        return {
          contract: null,
          errors: [makeDiagnostic(directiveMsg, 'error', { file, line: 1, column: 0 })],
        };
      }
      break;
    }
  }

  // Multi-format dispatch based on file extension
  if (lower.endsWith('.runar.sol')) {
    return parseSolSource(source, file);
  }
  if (lower.endsWith('.runar.move')) {
    return parseMoveSource(source, file);
  }
  if (lower.endsWith('.runar.py')) {
    return parsePythonSource(source, file);
  }
  if (lower.endsWith('.runar.go')) {
    return parseGoSource(source, file);
  }
  if (lower.endsWith('.runar.rs')) {
    // N-344: a `let` without `mut` cannot be reassigned.
    return withConstReassignment(parseRustSource(source, file));
  }
  if (lower.endsWith('.runar.rb')) {
    return parseRubySource(source, file);
  }
  if (lower.endsWith('.runar.zig')) {
    // N-344: a `const` local cannot be reassigned.
    return withConstReassignment(parseZigSource(source, file));
  }
  if (lower.endsWith('.runar.java')) {
    return parseJavaSource(source, file);
  }

  if (!lower.endsWith('.runar.ts')) {
    return {
      contract: null,
      errors: [makeDiagnostic(unsupportedExtensionMessage(file), 'error', { file, line: 1, column: 0 })],
    };
  }

  // TypeScript parser
  const result = withNestingLimit(file, () => parseTsSurface(source, file, errors));
  // N-342: `const` locals cannot be reassigned (`.runar.ts` only).
  if (result.contract) result.errors.push(...checkConstReassignment(result.contract));
  return result;
}

/** N-344: append the immutable-local reassignment diagnostics to a parse result. */
function withConstReassignment(result: ParseResult): ParseResult {
  if (result.contract) result.errors.push(...checkConstReassignment(result.contract));
  return result;
}

/** The `.runar.ts` surface: ts-morph parse, then conversion to the Rúnar AST. */
function parseTsSurface(source: string, file: string, errors: CompilerDiagnostic[]): ParseResult {

  // N-423 (user decision R163): ts-morph accepts ECMAScript's Unicode
  // identifiers and whitespace; Rúnar takes only ASCII outside comments and
  // string literals, as on every other surface.
  const nonAscii = firstNonAsciiOutsideLiterals(source);
  if (nonAscii >= 0) {
    const ch = String.fromCodePoint(source.codePointAt(nonAscii)!);
    errors.push(makeDiagnostic(`Unexpected character '${ch}'`, 'error', locFromPos(source, nonAscii, file)));
    return { contract: null, errors };
  }

  const project = new Project({
    useInMemoryFileSystem: true,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      strict: true,
      noEmit: true,
    },
  });

  const sourceFile = project.createSourceFile(file, source);

  // F-213 measure (A), before anything walks the tree recursively. ts-morph
  // has no hook inside its parser, so the counter the hand-written surfaces
  // keep is recomputed here, iteratively, from the TypeScript AST.
  const tooDeep = tsParseNestingViolation(sourceFile.compilerNode);
  if (tooDeep) {
    const lc = sourceFile.compilerNode.getLineAndCharacterOfPosition(tooDeep.getStart(sourceFile.compilerNode));
    throw new SourceNestingError({ file, line: lc.line + 1, column: lc.character });
  }

  // F-011: ts-morph ends an unterminated string literal at the line break and
  // records a syntax diagnostic that nothing here reads, so `"cafe;` used to
  // compile. Refuse it with the diagnostic every tier emits.
  reportUnterminatedLiterals(sourceFile.compilerNode, file, errors);

  // F-026: ts-morph records syntax errors (`0b102`, `0o19`, `10_`, `012`, an
  // unclosed call) in parseDiagnostics and then recovers, so the program used
  // to compile with its own reading of the broken text (`0b102` as 2). Refuse
  // every malformed integer literal with the shared diagnostic, then every
  // remaining TypeScript syntax error.
  reportInvalidNumericLiterals(sourceFile.compilerNode, source, file, errors);
  reportSyntaxDiagnostics(sourceFile.compilerNode, file, errors);

  // N-121: TypeScript parses `this?.t` / `this?.m()` / `this.m?.()` as an
  // optional chain, and the conversion below reads it as a plain access, so
  // it used to compile. Optional chaining is disallowed; refuse it.
  reportOptionalChaining(sourceFile.compilerNode, file, errors);

  // Find the class that extends SmartContract, StatefulSmartContract,
  // or UnsafeSmartContract (the asm() escape hatch).
  const VALID_BASE_CLASSES = new Set([
    'SmartContract',
    'StatefulSmartContract',
    'UnsafeSmartContract',
  ]);
  const classes = sourceFile.getClasses();
  let contractClass: ClassDeclaration | undefined;
  let detectedParentClass: 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract' = 'SmartContract';

  for (const cls of classes) {
    const ext = cls.getExtends();
    if (ext) {
      const baseText = ext.getExpression().getText();
      if (VALID_BASE_CLASSES.has(baseText)) {
        if (contractClass) {
          errors.push(makeDiagnostic(
            'Only one SmartContract subclass is allowed per file',
            'error',
            locFromNode(cls, file),
          ));
        }
        contractClass = cls;
        detectedParentClass = baseText as 'SmartContract' | 'StatefulSmartContract' | 'UnsafeSmartContract';
      }
    }
  }

  if (!contractClass) {
    errors.push(makeDiagnostic(
      'No class extending SmartContract, StatefulSmartContract, or UnsafeSmartContract found',
      'error',
      { file, line: 1, column: 0 },
    ));
    return { contract: null, errors };
  }

  const contractName = contractClass.getName() ?? 'UnnamedContract';

  // Extract properties
  const properties = parseProperties(contractClass, file, errors);

  // Extract constructor
  const ctors = contractClass.getConstructors();
  let constructorNode: MethodNode;
  if (ctors.length === 0) {
    errors.push(makeDiagnostic(
      'Contract must have a constructor',
      'error',
      locFromNode(contractClass, file),
    ));
    constructorNode = {
      kind: 'method',
      name: 'constructor',
      params: [],
      body: [],
      visibility: 'public',
      sourceLocation: locFromNode(contractClass, file),
    };
  } else {
    constructorNode = parseConstructor(ctors[0]!, file, errors);
    // F-0284: the others (`public 'constructor'()` is one too) were dropped.
    for (const extra of ctors.slice(1)) {
      errors.push(makeDiagnostic('duplicate constructor', 'error', locFromNode(extra, file)));
    }
  }

  // Extract methods
  const methods = parseMethods(contractClass, file, errors);

  // F-0269: the getters above skip every other member kind.
  reportUnsupportedMembers(contractClass, file, errors);

  // N-199 (R75): a directive in the class body that no member reads.
  reportLostDirectives(contractClass, file, errors);

  const contract: ContractNode = {
    kind: 'contract',
    name: contractName,
    parentClass: detectedParentClass,
    properties,
    constructor: constructorNode,
    methods,
    sourceFile: file,
  };

  return { contract, errors };
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

function parseProperties(
  cls: ClassDeclaration,
  file: string,
  errors: CompilerDiagnostic[],
): PropertyNode[] {
  const result: PropertyNode[] = [];

  for (const prop of cls.getProperties()) {
    // F-0176: a quoted, numeric or computed name is refused. `'count'`
    // became a second state field next to `count`. The type check refuses a
    // `#name` (F-0987), which a static property does not reach.
    const nameKind = prop.getNameNode().getKind();
    if (nameKind !== SyntaxKind.Identifier && (nameKind !== SyntaxKind.PrivateIdentifier || prop.isStatic())) {
      errors.push(makeDiagnostic(NON_IDENTIFIER_MEMBER_NAME, 'error', locFromNode(prop, file)));
      continue;
    }
    const name = prop.getName();
    const isReadonly = prop.isReadonly();
    const typeNodeTsm = prop.getTypeNode();

    let type: TypeNode;
    if (typeNodeTsm) {
      type = parseTypeNode(typeNodeTsm, file, errors);
    } else {
      errors.push(makeDiagnostic(
        `Property '${name}' must have an explicit type annotation`,
        'error',
        locFromNode(prop, file),
      ));
      type = { kind: 'custom_type', name: 'unknown' };
    }

    // Parse property initializer (e.g. `count: bigint = 0n`)
    let initializer: Expression | undefined;
    const initExpr = prop.getInitializer();
    if (initExpr) {
      initializer = parseExpression(initExpr, file, errors);
    }

    // Issue #109: `/** @embedAlways */` (or `// @embedAlways`) directive
    // immediately preceding the field opts it out of DCE elimination.
    const embedAlways = hasEmbedAlwaysDirective(prop);

    // F-0176: a `static` property is not a contract property (it lives on
    // the class, and `this.x` does not read it). It is dropped after its type
    // and initializer are checked, as the six other tiers do.
    if (prop.isStatic()) {
      if (initExpr && mayHoldCheck(initExpr)) {
        errors.push(makeDiagnostic(callInIgnoredMemberMessage(`static property '${name}'`), 'error', locFromNode(prop, file)));
      }
      continue;
    }

    result.push({
      kind: 'property',
      name,
      type,
      readonly: isReadonly,
      initializer,
      ...(embedAlways ? { embedAlways: true } : {}),
      sourceLocation: locFromNode(prop, file),
    });
  }

  return result;
}

/**
 * Detect an `@embedAlways` comment directive on a property declaration.
 *
 * Accepts the JSDoc block form `/** @embedAlways *\/` (the canonical,
 * cross-format shape shared with the sibling `@sighash` directive) as well
 * as `// @embedAlways` line comments and `/* @embedAlways *\/` block
 * comments in the field's leading trivia. ts-morph attaches JSDoc blocks
 * separately from ordinary leading comments, so both surfaces are checked.
 */
const EMBED_ALWAYS_RE = /@embedAlways\b/;
function hasEmbedAlwaysDirective(prop: PropertyDeclaration): boolean {
  for (const jsdoc of prop.getJsDocs()) {
    if (EMBED_ALWAYS_RE.test(jsdoc.getText())) return true;
  }
  for (const range of prop.getLeadingCommentRanges()) {
    if (EMBED_ALWAYS_RE.test(range.getText())) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Constructor
// ---------------------------------------------------------------------------

function parseConstructor(
  ctor: ConstructorDeclaration,
  file: string,
  errors: CompilerDiagnostic[],
): MethodNode {
  const params = parseParams(ctor.getParameters(), file, errors);
  const body = parseStatements(ctor.getBody()!, file, errors);

  return {
    kind: 'method',
    name: 'constructor',
    params,
    body,
    visibility: 'public',
    sourceLocation: locFromNode(ctor, file),
  };
}

// ---------------------------------------------------------------------------
// Methods
// ---------------------------------------------------------------------------

function parseMethods(
  cls: ClassDeclaration,
  file: string,
  errors: CompilerDiagnostic[],
): MethodNode[] {
  const result: MethodNode[] = [];

  for (const method of cls.getMethods()) {
    // As for properties. `'super'` hid from the rule on that name, and a bare
    // super(...) dropped the method's asserts.
    const nameKind = method.getNameNode().getKind();
    if (nameKind !== SyntaxKind.Identifier && nameKind !== SyntaxKind.PrivateIdentifier) {
      errors.push(makeDiagnostic(NON_IDENTIFIER_MEMBER_NAME, 'error', locFromNode(method, file)));
      continue;
    }
    result.push(parseMethod(method, file, errors));
  }

  // F-0255: get/set accessors are not contract methods and are ignored, but a
  // `public` one is refused: its author means a spending path that would
  // silently not exist.
  for (const accessor of [...cls.getGetAccessors(), ...cls.getSetAccessors()]) {
    if (accessor.hasModifier(SyntaxKind.PublicKeyword)) {
      errors.push(makeDiagnostic(publicAccessorMessage(accessor.getName()), 'error', locFromNode(accessor, file)));
    } else if (accessor.getNameNode().getKind() !== SyntaxKind.Identifier) {
      errors.push(makeDiagnostic(NON_IDENTIFIER_MEMBER_NAME, 'error', locFromNode(accessor, file)));
    } else if (mayHoldCheck(accessor)) {
      errors.push(makeDiagnostic(callInIgnoredMemberMessage(`accessor '${accessor.getName()}'`), 'error', locFromNode(accessor, file)));
    }
  }

  return result;
}

function parseMethod(
  method: MethodDeclaration,
  file: string,
  errors: CompilerDiagnostic[],
): MethodNode {
  const name = method.getName();

  // N-050: a static method is not a contract method. It used to get a
  // dispatch selector like any `public` one — an unsigned spend path.
  if (method.isStatic()) {
    errors.push(makeDiagnostic(staticMethodMessage(name), 'error', locFromNode(method, file)));
  }

  const params = parseParams(method.getParameters(), file, errors);

  // N-331: an unknown name is refused here. D12 FE-F4: the declared type is
  // kept on the method so the type checker can enforce it.
  const returnTypeNode = method.getReturnTypeNode();
  let returnType: TypeNode | undefined;
  if (returnTypeNode) {
    const rt = parseTypeNode(returnTypeNode, file, errors);
    checkReturnType(rt, name, locFromNode(method, file), errors, method.hasModifier(SyntaxKind.PublicKeyword));
    returnType = declaredReturnType(rt);
  }

  let visibility: 'public' | 'private' = 'private';
  if (method.hasModifier(SyntaxKind.PublicKeyword)) {
    visibility = 'public';
  }

  const bodyNode = method.getBody();
  const body = bodyNode ? parseStatements(bodyNode, file, errors) : [];

  // Issue #123: `/** @sighash <FLAGS> */` directive → per-method sighash type.
  const sighashType = parseSighashOnMethod(method, name, visibility, file, errors);
  // `/** @bindingVariant <lowS|all> */` → per-method binding construction (ports #170).
  const bindingVariant = parseBindingVariantOnMethod(method, name, visibility, file, errors);

  return {
    kind: 'method',
    name,
    params,
    body,
    visibility,
    ...(sighashType !== undefined ? { sighashType } : {}),
    ...(bindingVariant !== undefined ? { bindingVariant } : {}),
    ...(returnType !== undefined ? { returnType } : {}),
    sourceLocation: locFromNode(method, file),
  };
}

/**
 * Detect + parse a `/** @sighash <FLAGS> *\/` (or `// @sighash ...`) directive on
 * a method. Uses the same two-surface trivia scan as `@embedAlways` (#109):
 * ts-morph attaches JSDoc blocks separately from ordinary leading comments, so
 * both are checked. Returns the numeric sighash type, or `undefined` when no
 * directive is present. Pushes an error diagnostic for a malformed flag list or
 * a directive on a non-public method (only public methods are spending entry
 * points, so a `@sighash` on a private helper is meaningless).
 */
function parseSighashOnMethod(
  method: MethodDeclaration,
  name: string,
  visibility: 'public' | 'private',
  file: string,
  errors: CompilerDiagnostic[],
): number | undefined {
  // Collect EVERY leading comment (JSDoc blocks and ordinary trivia, deduped
  // by position — ts-morph reports a JSDoc on both surfaces) so a second
  // directive is seen and refused rather than silently ignored (F-039).
  const comments = new Map<number, string>();
  for (const jsdoc of method.getJsDocs()) comments.set(jsdoc.getStart(), jsdoc.getText());
  for (const range of method.getLeadingCommentRanges()) {
    if (!comments.has(range.getPos())) comments.set(range.getPos(), range.getText());
  }
  const text = [...comments.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]).join('\n');
  if (!SIGHASH_TOKEN_RE.test(text)) return undefined;

  if (visibility !== 'public') {
    errors.push(makeDiagnostic(
      `@sighash directive on non-public method '${name}' has no effect — only public methods are spending entry points`,
      'error',
      locFromNode(method, file),
    ));
    return undefined;
  }

  // Non-null: the marker is present (checked above). A malformed or
  // duplicated directive comes back as an error, never as "no directive".
  const result = extractSighashDirective(text)!;
  if ('error' in result) {
    errors.push(makeDiagnostic(
      `Method '${name}': ${result.error}`,
      'error',
      locFromNode(method, file),
    ));
    return undefined;
  }
  return result.value;
}

/**
 * Detect + parse a `/** @bindingVariant <lowS|all> *\/` directive on a method,
 * with the same comment collection and fail-closed rules as `@sighash`: a
 * marker on a non-public method, a second marker, or a malformed / unknown
 * value is a compile error. Returns `undefined` when no marker is present.
 */
function parseBindingVariantOnMethod(
  method: MethodDeclaration,
  name: string,
  visibility: 'public' | 'private',
  file: string,
  errors: CompilerDiagnostic[],
): BindingVariant | undefined {
  const comments = new Map<number, string>();
  for (const jsdoc of method.getJsDocs()) comments.set(jsdoc.getStart(), jsdoc.getText());
  for (const range of method.getLeadingCommentRanges()) {
    if (!comments.has(range.getPos())) comments.set(range.getPos(), range.getText());
  }
  const text = [...comments.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]).join('\n');
  const result = extractBindingVariantDirective(text);
  if (result === null) return undefined;

  if (visibility !== 'public') {
    errors.push(makeDiagnostic(
      `@bindingVariant directive on non-public method '${name}' has no effect — only public methods are spending entry points`,
      'error',
      locFromNode(method, file),
    ));
    return undefined;
  }
  if ('error' in result) {
    errors.push(makeDiagnostic(`Method '${name}': ${result.error}`, 'error', locFromNode(method, file)));
    return undefined;
  }
  return result.value;
}

// N-039 (R85): no word boundary. `@sighashSINGLE|FORKID` / `@sighashType` reach
// extractSighashDirective and are refused as malformed, not ignored as prose.
const SIGHASH_TOKEN_RE = /@sighash/;

/**
 * N-199 (user decision R75): refuse a `@sighash` / `@embedAlways` marker inside
 * the contract class body that is not in the leading comments of a member of
 * the kind that reads it — `@sighash` of a method, `@embedAlways` of a
 * property. ts-morph never attaches a comment that shares a line with the
 * preceding token (it is that token's trailing trivia), so before this check
 * `foo(): void {} // @sighash SINGLE|FORKID` above a public method compiled
 * under the default ALL|FORKID with no diagnostic; a directive above the
 * constructor, at the end of the body, inside a method body or on the wrong
 * member kind was dropped the same way. Markers are matched in the raw text
 * with the same rules as the non-TS guard (`@sighash` anywhere,
 * `@embedAlways` word-bounded). Text outside the class braces (file and class
 * doc comments) is prose and is not scanned.
 */
function reportLostDirectives(cls: ClassDeclaration, file: string, errors: CompilerDiagnostic[]): void {
  const open = cls.getFirstChildByKind(SyntaxKind.OpenBraceToken);
  const close = cls.getLastChildByKind(SyntaxKind.CloseBraceToken);
  if (!open || !close) return;
  const text = cls.getSourceFile().getFullText();
  const bodyStart = open.getEnd();
  const body = text.slice(bodyStart, close.getStart());
  const spansOf = (members: Array<MethodDeclaration | PropertyDeclaration>): Array<[number, number]> =>
    members.flatMap((m) => [
      ...m.getJsDocs().map((j): [number, number] => [j.getStart(), j.getEnd()]),
      ...m.getLeadingCommentRanges().map((r): [number, number] => [r.getPos(), r.getEnd()]),
    ]);
  const lost: Array<{ pos: number; directive: '@sighash' | '@embedAlways' | '@bindingVariant' }> = [];
  for (const [re, directive, spans] of [
    [/@sighash/g, '@sighash', spansOf(cls.getMethods())],
    [/@bindingVariant/g, '@bindingVariant', spansOf(cls.getMethods())],
    [/@embedAlways\b/g, '@embedAlways', spansOf(cls.getProperties())],
  ] as const) {
    for (const m of body.matchAll(re)) {
      const pos = bodyStart + m.index!;
      if (!spans.some(([s, e]) => s <= pos && pos < e)) lost.push({ pos, directive });
    }
  }
  lost.sort((a, b) => a.pos - b.pos);
  for (const { pos, directive } of lost) {
    errors.push(makeDiagnostic(lostDirectiveMessage(directive), 'error', locFromPos(text, pos, file)));
  }
}

/** Whether `node` is or contains a call, `new`, tagged template or `throw`. */
function mayHoldCheck(node: Node): boolean {
  return [node, ...node.getDescendants()].some((n) =>
    n.isKind(SyntaxKind.CallExpression) || n.isKind(SyntaxKind.NewExpression) ||
    n.isKind(SyntaxKind.TaggedTemplateExpression) || n.isKind(SyntaxKind.ThrowStatement));
}

/**
 * F-0269: refuse every member kind the contract AST has no place for (a
 * `static { }` block, an index signature), so no code is dropped in silence.
 * Likewise a method without a body, which `getMethods` leaves out, and a decorator.
 * Default-deny over the raw member list. Accessors are handled by
 * `parseMethods` (F-0255); a lone `;` is not a member.
 */
function reportUnsupportedMembers(cls: ClassDeclaration, file: string, errors: CompilerDiagnostic[]): void {
  const sf = cls.getSourceFile();
  const refuse = (message: string, node: ts.Node) =>
    errors.push(makeDiagnostic(message, 'error', locFromPos(sf.getFullText(), node.getStart(sf.compilerNode), file)));
  // By node kind: `ts.getDecorators` reads none where a decorator is not valid
  // (a constructor), but the parser keeps it there without a syntax error.
  for (const d of cls.getDescendantsOfKind(SyntaxKind.Decorator)) refuse(DECORATOR_NOT_SUPPORTED, d.compilerNode);
  for (const member of cls.compilerNode.members) {
    if (ts.isMethodDeclaration(member) && !member.body) {
      refuse(methodWithoutBodyMessage(member.name.getText(sf.compilerNode)), member);
    }
    if (
      ts.isPropertyDeclaration(member) || ts.isConstructorDeclaration(member) ||
      ts.isMethodDeclaration(member) || ts.isAccessor(member) || ts.isSemicolonClassElement(member)
    ) continue;
    const kind = ts.isClassStaticBlockDeclaration(member) ? 'static initializer block'
      : ts.isIndexSignatureDeclaration(member) ? 'index signature'
      : ts.SyntaxKind[member.kind]!;
    refuse(unsupportedClassMemberMessage(kind), member);
  }
}

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

function parseParams(
  params: ParameterDeclaration[],
  file: string,
  errors: CompilerDiagnostic[],
): ParamNode[] {
  const result: ParamNode[] = [];

  for (const param of params) {
    const name = param.getName();
    const typeNodeTsm = param.getTypeNode();

    // F-0108: spec/grammar.md §7 allows only `Identifier ':' Type`. Refuse
    // every other parameter form at the parameter instead of normalising it
    // to a plain required parameter (which silently reshapes the ABI or the
    // constructor).
    const paramLoc = locFromNode(param, file);
    if (!Node.isIdentifier(param.getNameNode())) {
      errors.push(makeDiagnostic(
        `Parameter '${name}': destructuring (binding pattern) parameters are not supported in Rúnar contracts`,
        'error',
        paramLoc,
      ));
    }
    if (name === 'this') {
      // A TypeScript `this: T` parameter is not a real argument; it used to
      // become an ABI parameter named `this`.
      errors.push(makeDiagnostic(
        `'this' parameter is not supported in Rúnar contracts`,
        'error',
        paramLoc,
      ));
    }
    if (param.isRestParameter()) {
      errors.push(makeDiagnostic(
        `Parameter '${name}': rest parameters are not supported in Rúnar contracts`,
        'error',
        paramLoc,
      ));
    }
    if (param.hasQuestionToken()) {
      errors.push(makeDiagnostic(
        `Parameter '${name}': optional parameters ('?') are not supported in Rúnar contracts`,
        'error',
        paramLoc,
      ));
    }
    if (param.hasInitializer()) {
      errors.push(makeDiagnostic(
        `Parameter '${name}': default parameter values are not supported in Rúnar contracts`,
        'error',
        paramLoc,
      ));
    }
    const modifiers = param.getModifiers();
    if (modifiers.length > 0) {
      errors.push(makeDiagnostic(
        `Parameter '${name}': parameter modifiers (${modifiers.map((m) => m.getText()).join(' ')}) are not supported in Rúnar contracts; declare the property and assign it in the constructor`,
        'error',
        paramLoc,
      ));
    }

    let type: TypeNode;
    if (typeNodeTsm) {
      type = parseTypeNode(typeNodeTsm, file, errors);
    } else {
      errors.push(makeDiagnostic(
        `Parameter '${name}' must have an explicit type annotation`,
        'error',
        locFromNode(param, file),
      ));
      type = { kind: 'custom_type', name: 'unknown' };
    }

    result.push({ kind: 'param', name, type });
  }

  return result;
}

// ---------------------------------------------------------------------------
// Type nodes
// ---------------------------------------------------------------------------

const PRIMITIVE_TYPES = new Set<string>([
  'bigint', 'boolean', 'ByteString', 'PubKey', 'Sig', 'Sha256',
  'Ripemd160', 'Addr', 'SigHashPreimage', 'RabinSig', 'RabinPubKey', 'Point',
  'P256Point', 'P384Point', 'void',
]);

/**
 * Type-name aliases recognised by the TS parser. `Sha256Digest` is the
 * cross-language spelling exposed by runar-lang (`packages/runar-lang/src/types.ts`),
 * and the parser has to map it to the canonical `Sha256` primitive so
 * contracts can use the alias in field/param annotations.
 *
 * N-104: this comment used to claim "Go, Rust, Python, Zig, and Ruby parsers
 * already map it". That was true of those tiers' OTHER surface parsers and
 * false of the two that matter here. Go's `.runar.ts` frontend
 * (`compilers/go/frontend/parser.go`) resolved type identifiers through
 * `IsPrimitiveType` with no alias table, and Rust's went through
 * `PrimitiveTypeName::from_str`, which had no `Sha256Digest` arm — so on a
 * `.runar.ts` source both tiers carried the alias through as an opaque custom
 * type and refused `readonly digest: Sha256Digest` at the VALIDATOR, while
 * TypeScript, Zig, Python, Ruby and Java compiled it. Both now resolve it;
 * `conformance/subtype-parity/Sha256DigestAlias.runar.ts` is the gate.
 *
 * The lesson worth keeping: a cross-tier claim in a comment is not evidence.
 * This one had been true of five surfaces and was written as if it were true
 * of all of them.
 */
// F-0738: a Map, not a plain object. Indexing an object literal also finds
// the members every object inherits, so a type named `toString` or
// `constructor` used to come back as a function and was emitted as the `name`
// of a primitive_type.
const TYPE_ALIASES: ReadonlyMap<string, PrimitiveTypeName> = new Map([
  ['Sha256Digest', 'Sha256'],
]);

function parseTypeNode(
  typeNode: Node,
  file: string,
  errors: CompilerDiagnostic[],
): TypeNode {
  const text = typeNode.getText().trim();
  const nodeKind = typeNode.getKind();

  // Keyword types (bigint, boolean, void)
  if (nodeKind === SyntaxKind.BigIntKeyword) {
    return { kind: 'primitive_type', name: 'bigint' };
  }
  if (nodeKind === SyntaxKind.BooleanKeyword) {
    return { kind: 'primitive_type', name: 'boolean' };
  }
  if (nodeKind === SyntaxKind.VoidKeyword) {
    return { kind: 'primitive_type', name: 'void' };
  }

  // `number` is not a Rúnar type (R-301). It used to fall through to the
  // "Unsupported type" WARNING at the bottom of this function and compile as an
  // opaque custom type, which downstream treated as bigint — so a contract
  // declaring `x: number` emitted the same script as one declaring `x: bigint`,
  // with a warning nobody had to read. The go and rust tiers have always
  // refused it here; ts, python, ruby, zig and java did not.
  //
  // The check has to live in the parser: by the time the validator sees a type
  // it is a `PrimitiveTypeName`, and `number` is excluded from that union, so
  // the validator's `checkNoNumberType` stub could never fire. That stub is
  // gone; this is the check it was meant to be.
  if (nodeKind === SyntaxKind.NumberKeyword || text === 'number') {
    errors.push(makeDiagnostic(
      "'number' type is not allowed in Rúnar contracts; use 'bigint' instead",
      'error',
      locFromNode(typeNode, file),
    ));
    return { kind: 'primitive_type', name: 'bigint' };
  }

  // Check for primitive types by text (covers TypeReference nodes like Sha256, PubKey, etc.)
  if (PRIMITIVE_TYPES.has(text)) {
    return { kind: 'primitive_type', name: text as PrimitiveTypeName };
  }
  const alias = TYPE_ALIASES.get(text);
  if (alias !== undefined) {
    return { kind: 'primitive_type', name: alias };
  }

  // Check for FixedArray<T, N> and other type references
  if (nodeKind === SyntaxKind.TypeReference) {
    const typeRef = typeNode.asKindOrThrow(SyntaxKind.TypeReference);
    const typeName = typeRef.getTypeName().getText();

    if (typeName === 'FixedArray') {
      const typeArgs = typeRef.getTypeArguments();
      if (typeArgs.length !== 2) {
        errors.push(makeDiagnostic(
          'FixedArray requires exactly 2 type arguments: FixedArray<T, N>',
          'error',
          locFromNode(typeNode, file),
        ));
        return { kind: 'custom_type', name: text };
      }

      const elementType = parseTypeNode(typeArgs[0]!, file, errors);
      const sizeNode = typeArgs[1]!;
      const sizeText = sizeNode.getText().trim();

      // N-307: a bigint suffix (`2n`) or a numeric separator (`1_0`) is
      // refused outright; parseInt would read `1_0` as 1 while every other
      // tier reads 10.
      // F-0737: the size must be ONE numeric literal type whose whole text is
      // decimal digits. `parseInt` over the whole argument kept the leading
      // literal of `3 | 4` or `3 & 4` and compiled it as length 3, which the
      // other six tiers refuse. A size a JavaScript number cannot hold exactly
      // is refused rather than rounded.
      const sizeLiteral = sizeNode.isKind(SyntaxKind.LiteralType) ? sizeNode.getLiteral() : undefined;
      const size =
        sizeLiteral !== undefined && sizeLiteral.isKind(SyntaxKind.NumericLiteral) && /^[0-9]+$/.test(sizeText)
          ? Number(sizeText)
          : NaN;
      if (!Number.isSafeInteger(size) || size <= 0) {
        errors.push(makeDiagnostic(
          `FixedArray size must be a positive integer literal, got '${sizeText}'`,
          'error',
          locFromNode(typeArgs[1]!, file),
        ));
        return { kind: 'custom_type', name: text };
      }

      return { kind: 'fixed_array_type', element: elementType, length: size };
    }

    // Other type references -- might be a primitive like Sha256 used as a reference
    if (PRIMITIVE_TYPES.has(typeName)) {
      return { kind: 'primitive_type', name: typeName as PrimitiveTypeName };
    }
    const refAlias = TYPE_ALIASES.get(typeName);
    if (refAlias !== undefined) {
      return { kind: 'primitive_type', name: refAlias };
    }

    // Unknown type reference
    return { kind: 'custom_type', name: typeName };
  }

  // Fallback
  errors.push(makeDiagnostic(
    `Unsupported type: '${text}'`,
    'warning',
    locFromNode(typeNode, file),
  ));
  return { kind: 'custom_type', name: text };
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

function parseStatements(
  blockOrBody: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Statement[] {
  const result: Statement[] = [];

  // F-064: a Block's own statements come first. Probing for a child Block
  // before checking `isKind(Block)` picked a NESTED bare block `{ ... }` inside
  // the body and used its statements AS the body, silently dropping the rest.
  const stmts = blockOrBody.isKind(SyntaxKind.Block)
    ? blockOrBody.getStatements()
    : (blockOrBody.getChildrenOfKind(SyntaxKind.Block).length > 0
        ? blockOrBody.getFirstChildByKindOrThrow(SyntaxKind.Block).getStatements()
        : []);

  for (const stmt of stmts) {
    const parsed = parseStatement(stmt, file, errors);
    if (parsed) {
      result.push(parsed);
    }
  }

  return result;
}

function parseBlockStatements(
  block: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Statement[] {
  if (block.isKind(SyntaxKind.Block)) {
    const result: Statement[] = [];
    for (const stmt of block.getStatements()) {
      const parsed = parseStatement(stmt, file, errors);
      if (parsed) {
        result.push(parsed);
      }
    }
    return result;
  }
  // Single statement (no braces)
  const parsed = parseStatement(block, file, errors);
  return parsed ? [parsed] : [];
}

function parseStatement(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Statement | null {
  const kind = node.getKind();

  switch (kind) {
    case SyntaxKind.VariableStatement:
      return parseVariableStatement(node, file, errors);

    case SyntaxKind.ExpressionStatement:
      return parseExpressionStatement(node, file, errors);

    case SyntaxKind.IfStatement:
      return parseIfStatement(node, file, errors);

    case SyntaxKind.ForStatement:
      return parseForStatement(node, file, errors);

    case SyntaxKind.ReturnStatement:
      return parseReturnStatement(node, file, errors);

    default:
      errors.push(makeDiagnostic(
        `Unsupported statement kind: ${node.getKindName()}`,
        'error',
        locFromNode(node, file),
      ));
      return null;
  }
}

/**
 * The diagnostic for a declaration list that declares more than one variable
 * (W5 / LoopYoink). Shared verbatim by both sites that can see one.
 *
 * Both sites used to take `decls[0]` and discard the rest. In statement
 * position that came with a WARNING, which `compile()` does not stop on; in a
 * for-initializer it came with NO diagnostic at all, which makes the loop
 * header the strictly worse of the two.
 *
 * What is lost is not always a value. Measured on the reference tier, a private
 * helper carrying the contract's guard, called from a for-initializer's second
 * declarator, compiled to nothing:
 *
 *   for (let i = 0n, k = this.guard(x); i < 2n; i++)   hex 008b519c77
 *   for (let i = 0n;                    i < 2n; i++)   hex 008b519c77
 *
 * Byte-identical. `guard` asserts `x > 100n`, and `@bsv/sdk` `Spend.validate()`
 * ACCEPTED `verify(5n)`; written as its own statement the same guard compiles
 * to 23 bytes and `Spend.validate()` REJECTS it. `k` is never named again, so
 * no pass downstream can catch this as an undeclared variable -- only the
 * effect is lost.
 *
 * Failing closed rather than lowering every declarator: the subset is one
 * declarator per statement, which is what `spec/grammar.md`'s
 * VariableDeclaration production already says. Four of the seven tiers
 * (python, zig, ruby, java) already refuse the shape at the comma, because
 * their hand-written parsers have no production for it; only the three tiers
 * driving a full TypeScript parser (ts-morph here, tree-sitter in go, swc in
 * rust) could SEE the extra declarators, and all three dropped them.
 */
function extraDeclaratorError(count: number): string {
  return `Multiple variable declarations in a single statement are not supported `
    + `(${count} declared). Declare one variable per statement: every declarator after `
    + `the first is discarded before the AST is built, so anything it calls -- a guard, `
    + `an assert reached through a private helper -- is silently absent from the `
    + `emitted script.`;
}

function parseVariableStatement(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): VariableDeclStatement | null {
  const varStmt = node.asKindOrThrow(SyntaxKind.VariableStatement);
  const declList = varStmt.getDeclarationList();
  const decls = declList.getDeclarations();

  if (decls.length === 0) {
    return null;
  }

  // W5: a declaration list declares exactly one variable, and extra
  // declarators are an ERROR rather than a warning.
  //
  // This used to be a warning, and `compile()` stops only on
  // `severity === 'error'` -- so the warning stopped nothing. The contract
  // compiled, every declarator after the first was gone, and the caller got
  // `success === true`. See `extraDeclaratorError` for the measurement.
  if (decls.length > 1) {
    errors.push(makeDiagnostic(
      extraDeclaratorError(decls.length),
      'error',
      locFromNode(node, file),
    ));
  }

  // We only handle single-declaration variable statements
  const decl = decls[0]!;
  refuseBindingPattern(decl, file, errors); // F-0804
  const name = decl.getName();

  const flags = declList.getFlags();
  const isConst = (flags & ts.NodeFlags.Const) !== 0;

  const initExpr = decl.getInitializer();
  let init: Expression;
  if (initExpr) {
    init = parseExpression(initExpr, file, errors);
  } else {
    errors.push(makeDiagnostic(
      `Variable '${name}' must have an initializer`,
      'error',
      locFromNode(decl, file),
    ));
    init = { kind: 'bigint_literal', value: 0n };
  }

  let type: TypeNode | undefined;
  const typeNodeTsm = decl.getTypeNode();
  if (typeNodeTsm) {
    type = parseTypeNode(typeNodeTsm, file, errors);
  }

  return {
    kind: 'variable_decl',
    name,
    type,
    mutable: !isConst,
    init,
    sourceLocation: locFromNode(node, file),
  };
}

function parseExpressionStatement(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Statement | null {
  const exprStmt = node.asKindOrThrow(SyntaxKind.ExpressionStatement);
  const expr = exprStmt.getExpression();

  // Check if this is an assignment expression (a = b, this.x = b)
  if (expr.isKind(SyntaxKind.BinaryExpression)) {
    const binExpr = expr.asKindOrThrow(SyntaxKind.BinaryExpression);
    const opToken = binExpr.getOperatorToken().getKind();

    if (opToken === SyntaxKind.EqualsToken) {
      const target = parseExpression(binExpr.getLeft(), file, errors);
      const value = parseExpression(binExpr.getRight(), file, errors);
      return {
        kind: 'assignment',
        target,
        value,
        sourceLocation: locFromNode(node, file),
      };
    }

    // Compound assignments: +=, -=, *=, /=, %=
    const compoundOps: Record<number, BinaryOp> = {
      [SyntaxKind.PlusEqualsToken]: '+',
      [SyntaxKind.MinusEqualsToken]: '-',
      [SyntaxKind.AsteriskEqualsToken]: '*',
      [SyntaxKind.SlashEqualsToken]: '/',
      [SyntaxKind.PercentEqualsToken]: '%',
    };

    const compoundOp = compoundOps[opToken];
    if (compoundOp) {
      const target = parseExpression(binExpr.getLeft(), file, errors);
      const right = parseExpression(binExpr.getRight(), file, errors);
      const value: Expression = {
        kind: 'binary_expr',
        op: compoundOp,
        left: target,
        right,
        sourceLocation: locFromNode(node, file),
      };
      return {
        kind: 'assignment',
        target,
        value,
        sourceLocation: locFromNode(node, file),
      };
    }
  }

  const expression = parseExpression(expr, file, errors);
  return {
    kind: 'expression_statement',
    expression,
    sourceLocation: locFromNode(node, file),
  };
}

function parseIfStatement(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): IfStatement {
  const ifStmt = node.asKindOrThrow(SyntaxKind.IfStatement);
  const condition = parseExpression(ifStmt.getExpression(), file, errors);
  const thenBlock = ifStmt.getThenStatement();
  const thenStmts = parseBlockStatements(thenBlock, file, errors);

  let elseStmts: Statement[] | undefined;
  const elseBlock = ifStmt.getElseStatement();
  if (elseBlock) {
    elseStmts = parseBlockStatements(elseBlock, file, errors);
  }

  return {
    kind: 'if_statement',
    condition,
    then: thenStmts,
    else: elseStmts,
    sourceLocation: locFromNode(node, file),
  };
}

function parseForStatement(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): ForStatement {
  const forStmt = node.asKindOrThrow(SyntaxKind.ForStatement);
  const loc = locFromNode(node, file);

  // Parse initializer: let i: bigint = 0n
  const initNode = forStmt.getInitializer();
  let init: VariableDeclStatement;

  if (initNode && initNode.isKind(SyntaxKind.VariableDeclarationList)) {
    const declList = initNode.asKindOrThrow(SyntaxKind.VariableDeclarationList);
    const decls = declList.getDeclarations();
    // W5: same rule as statement position, and this site used to emit nothing
    // at all -- see `extraDeclaratorError`.
    if (decls.length > 1) {
      errors.push(makeDiagnostic(
        extraDeclaratorError(decls.length),
        'error',
        locFromNode(initNode, file),
      ));
    }
    if (decls.length > 0) {
      const decl = decls[0]!;
      refuseBindingPattern(decl, file, errors); // F-0804
      const name = decl.getName();
      const initExpr = decl.getInitializer();

      let initVal: Expression;
      if (initExpr) {
        initVal = parseExpression(initExpr, file, errors);
      } else {
        // F-0260: refused, as in statement position; the loop used to start
        // silently from 0. The zero placeholder only keeps the AST well-formed.
        errors.push(makeDiagnostic(missingInitializerMessage(name), 'error', locFromNode(decl, file)));
        initVal = { kind: 'bigint_literal', value: 0n };
      }

      let type: TypeNode | undefined;
      const typeNodeTsm = decl.getTypeNode();
      if (typeNodeTsm) {
        type = parseTypeNode(typeNodeTsm, file, errors);
      }

      const flags = declList.getFlags();
      const isConst = (flags & ts.NodeFlags.Const) !== 0;

      init = {
        kind: 'variable_decl',
        name,
        type,
        mutable: !isConst,
        init: initVal,
        sourceLocation: locFromNode(initNode, file),
      };
    } else {
      init = makeDefaultForInit(loc);
    }
  } else {
    errors.push(makeDiagnostic(
      'For loop must have a variable declaration initializer',
      'error',
      loc,
    ));
    init = makeDefaultForInit(loc);
  }

  // Parse condition
  const condNode = forStmt.getCondition();
  let condition: Expression;
  if (condNode) {
    condition = parseExpression(condNode, file, errors);
  } else {
    errors.push(makeDiagnostic(
      'For loop must have a condition',
      'error',
      loc,
    ));
    condition = { kind: 'bool_literal', value: false };
  }

  // Parse update (incrementor)
  const updateNode = forStmt.getIncrementor();
  let update: Statement;
  if (updateNode) {
    update = parseForUpdate(updateNode, file, errors);
  } else {
    errors.push(makeDiagnostic(
      'For loop must have an update expression',
      'error',
      loc,
    ));
    update = {
      kind: 'expression_statement',
      expression: { kind: 'bigint_literal', value: 0n },
      sourceLocation: loc,
    };
  }

  // Parse body
  const bodyNode = forStmt.getStatement();
  const body = parseBlockStatements(bodyNode, file, errors);

  return {
    kind: 'for_statement',
    init,
    condition,
    update,
    body,
    sourceLocation: loc,
  };
}

function parseForUpdate(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Statement {
  const loc = locFromNode(node, file);

  // Every update form goes through the ordinary expression converter, which
  // tells `++` / `--` apart from the non-mutating operators (F-0270). The
  // validator then refuses an update the loop model cannot represent.
  const expr = parseExpression(node, file, errors);
  return {
    kind: 'expression_statement',
    expression: expr,
    sourceLocation: loc,
  };
}

function parseReturnStatement(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): ReturnStatement {
  const retStmt = node.asKindOrThrow(SyntaxKind.ReturnStatement);
  const exprNode = retStmt.getExpression();

  let value: Expression | undefined;
  if (exprNode) {
    value = parseExpression(exprNode, file, errors);
  }

  return {
    kind: 'return_statement',
    value,
    sourceLocation: locFromNode(node, file),
  };
}

function makeDefaultForInit(loc: SourceLocation): VariableDeclStatement {
  return {
    kind: 'variable_decl',
    name: '_i',
    mutable: true,
    init: { kind: 'bigint_literal', value: 0n },
    sourceLocation: loc,
  };
}

// ---------------------------------------------------------------------------
// Expressions
// ---------------------------------------------------------------------------

function parseExpression(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Expression {
  const kind = node.getKind();

  switch (kind) {
    case SyntaxKind.BinaryExpression:
      return parseBinaryExpression(node, file, errors);

    case SyntaxKind.PrefixUnaryExpression:
      return parsePrefixUnaryExpression(node, file, errors);

    case SyntaxKind.PostfixUnaryExpression:
      return parsePostfixUnaryExpression(node, file, errors);

    case SyntaxKind.CallExpression:
      return parseCallExpression(node, file, errors);

    case SyntaxKind.PropertyAccessExpression:
      return parsePropertyAccessExpression(node, file, errors);

    case SyntaxKind.ElementAccessExpression:
      return parseElementAccessExpression(node, file, errors);

    case SyntaxKind.Identifier:
      return { kind: 'identifier', name: node.getText(), sourceLocation: locFromNode(node, file) };

    case SyntaxKind.BigIntLiteral:
    case SyntaxKind.NumericLiteral: {
      // `42n` and plain `42` are both Rúnar bigints. A malformed literal was
      // already refused by reportInvalidNumericLiterals (F-026).
      return { kind: 'bigint_literal', value: tsLiteralValue(node.getText()) ?? 0n };
    }

    case SyntaxKind.TrueKeyword:
      return { kind: 'bool_literal', value: true };

    case SyntaxKind.FalseKeyword:
      return { kind: 'bool_literal', value: false };

    case SyntaxKind.StringLiteral: {
      // String literals are used for hex-encoded ByteString values
      const text = node.getText();
      // Remove quotes
      const raw = text.slice(1, -1);
      return { kind: 'bytestring_literal', value: raw, sourceLocation: locFromNode(node, file) };
    }

    case SyntaxKind.NoSubstitutionTemplateLiteral: {
      const text = node.getText();
      const raw = text.slice(1, -1);
      return { kind: 'bytestring_literal', value: raw, sourceLocation: locFromNode(node, file) };
    }

    case SyntaxKind.ConditionalExpression:
      return parseTernaryExpression(node, file, errors);

    case SyntaxKind.ParenthesizedExpression: {
      const paren = node.asKindOrThrow(SyntaxKind.ParenthesizedExpression);
      return parseExpression(paren.getExpression(), file, errors);
    }

    case SyntaxKind.ThisKeyword:
      return { kind: 'identifier', name: 'this' };

    case SyntaxKind.SuperKeyword:
      return { kind: 'identifier', name: 'super' };

    case SyntaxKind.AsExpression: {
      // Type assertions: ignore the type part and just parse the expression
      const asExpr = node.asKindOrThrow(SyntaxKind.AsExpression);
      // N-359: `number` is not a Rúnar type, so an assertion may not smuggle it
      // past the declaration-site refusal. Every other asserted type (including
      // `const`) stays erased, as in all seven tiers.
      let assertedType = asExpr.getTypeNode();
      // F-0806: `x as (number)` used to skip the check; unwrap parentheses.
      while (assertedType && Node.isParenthesizedTypeNode(assertedType)) {
        assertedType = assertedType.getTypeNode();
      }
      if (assertedType && (assertedType.getKind() === SyntaxKind.NumberKeyword || assertedType.getText().trim() === 'number')) {
        parseTypeNode(assertedType, file, errors);
      }
      return parseExpression(asExpr.getExpression(), file, errors);
    }

    case SyntaxKind.NonNullExpression: {
      // Non-null assertion: just parse the inner expression
      const nnExpr = node.asKindOrThrow(SyntaxKind.NonNullExpression);
      return parseExpression(nnExpr.getExpression(), file, errors);
    }

    case SyntaxKind.ArrayLiteralExpression: {
      const arrayLit = node.asKindOrThrow(SyntaxKind.ArrayLiteralExpression);
      const elements = arrayLit.getElements().map(elem => parseExpression(elem, file, errors));
      return { kind: 'array_literal', elements, sourceLocation: locFromNode(node, file) };
    }

    default:
      errors.push(makeDiagnostic(
        `Unsupported expression kind: ${node.getKindName()} ('${node.getText().slice(0, 50)}')`,
        'error',
        locFromNode(node, file),
      ));
      return { kind: 'bigint_literal', value: 0n };
  }
}

function parseBinaryExpression(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Expression {
  const binExpr = node.asKindOrThrow(SyntaxKind.BinaryExpression);
  const left = parseExpression(binExpr.getLeft(), file, errors);
  const right = parseExpression(binExpr.getRight(), file, errors);
  const opToken = binExpr.getOperatorToken();
  const opKind = opToken.getKind();

  const OP_MAP: Record<number, BinaryOp> = {
    [SyntaxKind.PlusToken]: '+',
    [SyntaxKind.MinusToken]: '-',
    [SyntaxKind.AsteriskToken]: '*',
    [SyntaxKind.SlashToken]: '/',
    [SyntaxKind.PercentToken]: '%',
    [SyntaxKind.EqualsEqualsEqualsToken]: '===',
    [SyntaxKind.ExclamationEqualsEqualsToken]: '!==',
    [SyntaxKind.LessThanToken]: '<',
    [SyntaxKind.LessThanEqualsToken]: '<=',
    [SyntaxKind.GreaterThanToken]: '>',
    [SyntaxKind.GreaterThanEqualsToken]: '>=',
    [SyntaxKind.AmpersandAmpersandToken]: '&&',
    [SyntaxKind.BarBarToken]: '||',
    [SyntaxKind.AmpersandToken]: '&',
    [SyntaxKind.BarToken]: '|',
    [SyntaxKind.CaretToken]: '^',
    [SyntaxKind.LessThanLessThanToken]: '<<',
    [SyntaxKind.GreaterThanGreaterThanToken]: '>>',
  };

  // Handle == and != (loose equality) -- map to === and !== with a warning
  if (opKind === SyntaxKind.EqualsEqualsToken) {
    errors.push(makeDiagnostic(
      'Use === instead of == for equality comparison',
      'warning',
      locFromNode(opToken, file),
    ));
    return { kind: 'binary_expr', op: '===', left, right, sourceLocation: locFromNode(node, file) };
  }
  if (opKind === SyntaxKind.ExclamationEqualsToken) {
    errors.push(makeDiagnostic(
      'Use !== instead of != for inequality comparison',
      'warning',
      locFromNode(opToken, file),
    ));
    return { kind: 'binary_expr', op: '!==', left, right, sourceLocation: locFromNode(node, file) };
  }

  const op = OP_MAP[opKind];
  if (op) {
    return { kind: 'binary_expr', op, left, right, sourceLocation: locFromNode(node, file) };
  }

  errors.push(makeDiagnostic(
    `Unsupported binary operator: '${opToken.getText()}'`,
    'error',
    locFromNode(opToken, file),
  ));
  return { kind: 'binary_expr', op: '+', left, right, sourceLocation: locFromNode(node, file) };
}

function parsePrefixUnaryExpression(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Expression {
  const prefix = node.asKindOrThrow(SyntaxKind.PrefixUnaryExpression);
  const operand = parseExpression(prefix.getOperand(), file, errors);
  const opToken = prefix.getOperatorToken();

  const UNARY_MAP: Record<number, UnaryOp> = {
    [SyntaxKind.ExclamationToken]: '!',
    [SyntaxKind.MinusToken]: '-',
    [SyntaxKind.TildeToken]: '~',
  };

  // ++ and --
  if (opToken === SyntaxKind.PlusPlusToken) {
    return { kind: 'increment_expr', operand, prefix: true, sourceLocation: locFromNode(node, file) };
  }
  if (opToken === SyntaxKind.MinusMinusToken) {
    return { kind: 'decrement_expr', operand, prefix: true, sourceLocation: locFromNode(node, file) };
  }

  const op = UNARY_MAP[opToken];
  if (op) {
    return { kind: 'unary_expr', op, operand, sourceLocation: locFromNode(node, file) };
  }

  errors.push(makeDiagnostic(
    `Unsupported unary prefix operator`,
    'error',
    locFromNode(node, file),
  ));
  return { kind: 'unary_expr', op: '-', operand, sourceLocation: locFromNode(node, file) };
}

function parsePostfixUnaryExpression(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Expression {
  const postfix = node.asKindOrThrow(SyntaxKind.PostfixUnaryExpression);
  const operand = parseExpression(postfix.getOperand(), file, errors);
  const opToken = postfix.getOperatorToken();

  if (opToken === SyntaxKind.PlusPlusToken) {
    return { kind: 'increment_expr', operand, prefix: false, sourceLocation: locFromNode(node, file) };
  }
  if (opToken === SyntaxKind.MinusMinusToken) {
    return { kind: 'decrement_expr', operand, prefix: false, sourceLocation: locFromNode(node, file) };
  }

  errors.push(makeDiagnostic(
    `Unsupported postfix operator`,
    'error',
    locFromNode(node, file),
  ));
  return operand;
}

function parseCallExpression(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Expression {
  const callExpr = node.asKindOrThrow(SyntaxKind.CallExpression);
  const calleeNode = callExpr.getExpression();
  const calleeText = calleeNode.getText();
  const loc = locFromNode(node, file);

  // Special-case asm({ body, in_arity?, out_arity? }) — convert the
  // object-literal argument into a synthetic call_expr with positional
  // args (body, in_arity, out_arity) so downstream passes only have to
  // know how to walk call_expr. Both the string-literal body form and
  // the array-form body (e.g. [OP_DUP, push(0x42), OP_EQUALVERIFY])
  // are supported; the array form is encoded to a hex string at parse
  // time so all downstream passes see identical IR shape. The optional
  // generic type argument `asm<T>(...)` flags the expression form,
  // where the asm return value flows into a let-binding.
  if (calleeNode.isKind(SyntaxKind.Identifier) && calleeText === 'asm') {
    return parseAsmCall(callExpr, file, errors, loc);
  }

  const callee = parseExpression(calleeNode, file, errors);
  const args: Expression[] = [];

  for (const arg of callExpr.getArguments()) {
    args.push(parseExpression(arg, file, errors));
  }

  return { kind: 'call_expr', callee, args, sourceLocation: locFromNode(node, file) };
}

/**
 * Decode an `asm({ body, in_arity?, out_arity? })` call into a synthetic
 * `call_expr` whose positional args are
 *   [bytestring_literal(body), bigint_literal(in_arity), bigint_literal(out_arity)].
 *
 * Two surface body shapes are accepted:
 *  - Hex string literal: `body: '76a90088ac'` (v0)
 *  - Array of opcode names / push-literals:
 *      `body: [OP_DUP, OP_HASH160, push('1234abcd'), OP_EQUALVERIFY]`
 *    Each element is encoded to its byte representation at parse time
 *    using the same encoder the emit pass uses, so the resulting IR
 *    is byte-identical to the equivalent hex string body. All
 *    downstream passes only ever see a `bytestring_literal` body.
 *
 * The optional generic type argument `asm<T>({...})` marks the
 * expression form. Captured `T` is stashed on `asmReturnType` of the
 * returned `call_expr` so the typechecker / validator can scope their
 * rules. `T` must be one of `bigint`, `boolean`, or `ByteString`.
 *
 * On any malformed input we still return a syntactically valid call_expr
 * so later passes can produce additional diagnostics without crashing.
 */
function parseAsmCall(
  callExpr: CallExpression,
  file: string,
  errors: CompilerDiagnostic[],
  loc: SourceLocation,
): Expression {
  // Re-typed callee identifier — fixed by the caller's check.
  const calleeExpr: Expression = { kind: 'identifier', name: 'asm', sourceLocation: loc };

  // Capture the generic type argument `asm<T>({...})` if present. We
  // need this BEFORE arg-shape diagnostics so the expression form
  // still records its return type even when other args are malformed.
  const asmReturnType = parseAsmGenericTypeArg(callExpr, file, errors);

  const callArgs = callExpr.getArguments();
  if (callArgs.length !== 1) {
    errors.push(makeDiagnostic(
      `asm() expects exactly one object-literal argument { body, in_arity?, out_arity? }, got ${callArgs.length} arguments`,
      'error',
      loc,
    ));
    const errExpr: Extract<Expression, { kind: 'call_expr' }> = {
      kind: 'call_expr', callee: calleeExpr, args: [], sourceLocation: loc,
    };
    if (asmReturnType) errExpr.asmReturnType = asmReturnType;
    return errExpr;
  }

  const argNode = callArgs[0]!;
  if (!argNode.isKind(SyntaxKind.ObjectLiteralExpression)) {
    errors.push(makeDiagnostic(
      `asm() argument must be an object literal { body: '<hex>', in_arity?: <int>, out_arity?: <int> }, got '${argNode.getKindName()}'`,
      'error',
      locFromNode(argNode, file),
    ));
    const errExpr: Extract<Expression, { kind: 'call_expr' }> = {
      kind: 'call_expr', callee: calleeExpr, args: [], sourceLocation: loc,
    };
    if (asmReturnType) errExpr.asmReturnType = asmReturnType;
    return errExpr;
  }

  const objLit = argNode.asKindOrThrow(SyntaxKind.ObjectLiteralExpression);
  const objLoc = locFromNode(objLit, file);

  let bodyExpr: Expression | undefined;
  let inArityExpr: Expression | undefined;
  let outArityExpr: Expression | undefined;

  for (const prop of objLit.getProperties()) {
    if (!prop.isKind(SyntaxKind.PropertyAssignment)) {
      errors.push(makeDiagnostic(
        `asm() object-literal entries must be plain property assignments (got '${prop.getKindName()}'). Shorthand, spread, and method shorthand are not supported.`,
        'error',
        locFromNode(prop, file),
      ));
      continue;
    }
    const propAssign = prop.asKindOrThrow(SyntaxKind.PropertyAssignment);
    const nameNode = propAssign.getNameNode();
    const key = nameNode.getText();
    const initNode = propAssign.getInitializerOrThrow();
    const propLoc = locFromNode(prop, file);

    switch (key) {
      case 'body': {
        // Accept either:
        //  - a hex string literal, OR
        //  - an array literal of opcode identifiers and `push(<literal>)`
        //    calls, which we encode to the same hex bytes at parse time.
        if (
          initNode.isKind(SyntaxKind.StringLiteral) ||
          initNode.isKind(SyntaxKind.NoSubstitutionTemplateLiteral)
        ) {
          const raw = initNode.getText().slice(1, -1);
          bodyExpr = { kind: 'bytestring_literal', value: raw, sourceLocation: locFromNode(initNode, file) };
        } else if (initNode.isKind(SyntaxKind.ArrayLiteralExpression)) {
          const encoded = encodeAsmArrayBody(initNode, file, errors);
          bodyExpr = { kind: 'bytestring_literal', value: encoded, sourceLocation: locFromNode(initNode, file) };
        } else {
          errors.push(makeDiagnostic(
            `asm() body must be a hex string literal or an array of opcode names / push() calls; got '${initNode.getKindName()}'.`,
            'error',
            propLoc,
          ));
          // Stamp a placeholder so downstream passes see a body and don't
          // emit a duplicate "missing body" diagnostic.
          bodyExpr = { kind: 'bytestring_literal', value: '', sourceLocation: propLoc };
        }
        break;
      }

      case 'in_arity': {
        const parsed = parseArityLiteral(initNode, 'in_arity', errors, propLoc);
        if (parsed !== null) {
          inArityExpr = { kind: 'bigint_literal', value: parsed, sourceLocation: propLoc };
        }
        break;
      }

      case 'out_arity': {
        const parsed = parseArityLiteral(initNode, 'out_arity', errors, propLoc);
        if (parsed !== null) {
          outArityExpr = { kind: 'bigint_literal', value: parsed, sourceLocation: propLoc };
        }
        break;
      }

      default:
        errors.push(makeDiagnostic(
          `asm() does not accept the '${key}' field; valid fields are 'body', 'in_arity', 'out_arity'.`,
          'error',
          propLoc,
        ));
        break;
    }
  }

  if (!bodyExpr) {
    errors.push(makeDiagnostic(
      `asm() requires a 'body' field with a hex string literal value`,
      'error',
      objLoc,
    ));
    bodyExpr = { kind: 'bytestring_literal', value: '', sourceLocation: objLoc };
  }

  // Defaults: in_arity=0, out_arity=1. The out_arity=1 default reflects
  // the public-method-must-terminate-truthy invariant — every public
  // method ends with a single truthy stack value, so a terminal arity-1
  // asm is the script's exit value.
  if (!inArityExpr) {
    inArityExpr = { kind: 'bigint_literal', value: 0n, sourceLocation: objLoc };
  }
  if (!outArityExpr) {
    outArityExpr = { kind: 'bigint_literal', value: 1n, sourceLocation: objLoc };
  }

  const result: Extract<Expression, { kind: 'call_expr' }> = {
    kind: 'call_expr',
    callee: calleeExpr,
    args: [bodyExpr, inArityExpr, outArityExpr],
    sourceLocation: loc,
  };
  if (asmReturnType) {
    result.asmReturnType = asmReturnType;
  }
  return result;
}

/**
 * Parse the optional generic type argument on `asm<T>({...})`. Returns
 * the captured primitive type name when present and valid, or
 * `undefined` if the call has no type argument. Pushes a diagnostic
 * (and returns `undefined`) when the type argument is present but not
 * a primitive value type (`bigint` / `boolean` / `ByteString`).
 */
function parseAsmGenericTypeArg(
  callExpr: CallExpression,
  file: string,
  errors: CompilerDiagnostic[],
): PrimitiveTypeName | undefined {
  const typeArgs = callExpr.getTypeArguments();
  if (typeArgs.length === 0) return undefined;
  if (typeArgs.length > 1) {
    errors.push(makeDiagnostic(
      `asm<T>() takes at most one type argument, got ${typeArgs.length}`,
      'error',
      locFromNode(callExpr, file),
    ));
    return undefined;
  }
  const typeArg = typeArgs[0]!;
  const text = typeArg.getText().trim();
  // Only the primitive value types are allowed. Aggregate / opaque
  // types (FixedArray, PubKey, Sig, ...) can't flow through a
  // load_const ANF binding, so we reject them up-front to keep the
  // user error close to the source.
  if (text === 'bigint' || text === 'boolean' || text === 'ByteString') {
    return text as PrimitiveTypeName;
  }
  errors.push(makeDiagnostic(
    `asm<T>() return type must be 'bigint', 'boolean', or 'ByteString'; got '${text}'`,
    'error',
    locFromNode(typeArg, file),
  ));
  return undefined;
}

/**
 * Encode an `asm({ body: [OP_DUP, push(0x42), OP_EQUALVERIFY] })` array
 * literal to its hex byte representation. Uses the same push-encoding
 * helpers as the emit pass so the resulting bytes are byte-identical
 * to what the emitter would produce for the equivalent literal.
 *
 * Each element must be either:
 *  - An Identifier matching a known opcode (e.g. `OP_DUP`), encoded
 *    to that opcode's single byte, OR
 *  - A CallExpression `push(<literal>)` where the literal is either a
 *    BigInt literal (or numeric literal), a Boolean literal, or a
 *    hex string literal (ByteString). Encodes as a length-prefixed
 *    push using MINIMALDATA rules.
 *
 * Diagnostics are pushed for unknown opcode identifiers, malformed
 * push() calls, and unrecognised element shapes. The returned hex
 * is best-effort — even on errors, well-formed elements still produce
 * their bytes so downstream passes can keep walking.
 */
function encodeAsmArrayBody(
  arrayNode: Node,
  file: string,
  errors: CompilerDiagnostic[],
): string {
  const arrayLit = arrayNode.asKindOrThrow(SyntaxKind.ArrayLiteralExpression);
  let hex = '';
  for (const elem of arrayLit.getElements()) {
    if (elem.isKind(SyntaxKind.Identifier)) {
      const name = elem.getText();
      // F-0796: own keys only. OPCODES is a plain object, so `constructor`,
      // `toString` or `__proto__` used to resolve to Object.prototype members.
      const byte = Object.prototype.hasOwnProperty.call(OPCODES, name) ? OPCODES[name] : undefined;
      if (byte === undefined) {
        errors.push(makeDiagnostic(
          `Unknown opcode '${name}' in asm() body array. Expected an OP_* identifier (e.g. OP_DUP, OP_HASH160) or a push(...) call.`,
          'error',
          locFromNode(elem, file),
        ));
        continue;
      }
      hex += byteToHex(byte);
      continue;
    }

    if (elem.isKind(SyntaxKind.CallExpression)) {
      const callee = elem.getExpression();
      if (!callee.isKind(SyntaxKind.Identifier) || callee.getText() !== 'push') {
        errors.push(makeDiagnostic(
          `asm() body array call must be 'push(<literal>)', got '${callee.getText()}(...)'`,
          'error',
          locFromNode(elem, file),
        ));
        continue;
      }
      const pushArgs = elem.getArguments();
      if (pushArgs.length !== 1) {
        errors.push(makeDiagnostic(
          `push() takes exactly one literal argument, got ${pushArgs.length}`,
          'error',
          locFromNode(elem, file),
        ));
        continue;
      }
      const pushed = encodeAsmPushLiteral(pushArgs[0]!, file, errors);
      if (pushed !== undefined) hex += pushed;
      continue;
    }

    // Anything else is a hard error — we don't silently accept it.
    errors.push(makeDiagnostic(
      `asm() body array element must be an opcode identifier (e.g. OP_DUP) or a push(<literal>) call; got '${elem.getKindName()}'`,
      'error',
      locFromNode(elem, file),
    ));
  }
  return hex;
}

/**
 * Encode a literal argument passed to `push(...)` inside an asm() body
 * array. Returns the encoded hex string for the literal, or `undefined`
 * if the literal is unrecognised (with a diagnostic pushed).
 *
 * Accepted shapes:
 *  - BigIntLiteral (`42n`): encoded via `encodePushBigIntHex` (small-int
 *    opcode where possible, else length-prefixed script-number push)
 *  - NumericLiteral (`42`): same as BigIntLiteral after coercion
 *  - PrefixUnaryExpression(-, NumericLiteral|BigIntLiteral): negative push
 *  - TrueKeyword / FalseKeyword: OP_TRUE / OP_FALSE
 *  - StringLiteral / NoSubstitutionTemplateLiteral: hex bytes -> push-data
 */
function encodeAsmPushLiteral(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): string | undefined {
  if (node.isKind(SyntaxKind.BigIntLiteral)) {
    const text = node.getText();
    const v = tsLiteralValue(text);
    if (v === null) {
      errors.push(makeDiagnostic(
        `push() argument is not a valid BigInt literal: '${text}'`,
        'error',
        locFromNode(node, file),
      ));
      return undefined;
    }
    return encodePushBigIntHex(v);
  }

  if (node.isKind(SyntaxKind.NumericLiteral)) {
    const text = node.getText();
    const v = tsLiteralValue(text);
    if (v === null) {
      errors.push(makeDiagnostic(
        `push() numeric argument must be an integer, got '${text}'`,
        'error',
        locFromNode(node, file),
      ));
      return undefined;
    }
    return encodePushBigIntHex(v);
  }

  if (node.isKind(SyntaxKind.PrefixUnaryExpression)) {
    const prefix = node.asKindOrThrow(SyntaxKind.PrefixUnaryExpression);
    if (prefix.getOperatorToken() === SyntaxKind.MinusToken) {
      const operand = prefix.getOperand();
      const inner = encodeAsmPushLiteral(operand, file, errors);
      if (inner === undefined) return undefined;
      // Re-encode as negative by reparsing — simplest way to keep the
      // script-number sign-bit logic in one place.
      if (operand.isKind(SyntaxKind.BigIntLiteral) || operand.isKind(SyntaxKind.NumericLiteral)) {
        const v = tsLiteralValue(operand.getText());
        // null was already diagnosed by the recursive call above
        return v === null ? undefined : encodePushBigIntHex(-v);
      }
    }
    errors.push(makeDiagnostic(
      `push() argument must be a literal value (bigint, number, boolean, or hex string), got prefix expression`,
      'error',
      locFromNode(node, file),
    ));
    return undefined;
  }

  if (node.getKind() === SyntaxKind.TrueKeyword) {
    return '51'; // OP_TRUE
  }
  if (node.getKind() === SyntaxKind.FalseKeyword) {
    return '00'; // OP_FALSE (alias of OP_0)
  }

  if (
    node.isKind(SyntaxKind.StringLiteral) ||
    node.isKind(SyntaxKind.NoSubstitutionTemplateLiteral)
  ) {
    const raw = node.getText().slice(1, -1);
    if (raw.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(raw)) {
      errors.push(makeDiagnostic(
        `push() ByteString argument must be even-length hex (got '${raw}')`,
        'error',
        locFromNode(node, file),
      ));
      return undefined;
    }
    const bytes = new Uint8Array(raw.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(raw.substr(i * 2, 2), 16);
    }
    return encodePushBytesHex(bytes);
  }

  errors.push(makeDiagnostic(
    `push() argument must be a literal value (bigint, number, boolean, or hex string), got '${node.getKindName()}'`,
    'error',
    locFromNode(node, file),
  ));
  return undefined;
}

/**
 * Decode a non-negative integer literal arity field for asm(). Returns
 * null and pushes a diagnostic on error.
 *
 * F-0739: the value stays a bigint from the source text to the AST. It used
 * to pass through `Number(...)`, so `in_arity: 9007199254740993n` reached the
 * AST as 9007199254740992. An arity above 2147483647 is refused here, the
 * bound the Go and Zig tiers already apply to every compile-time integer.
 */
const MAX_ASM_ARITY = 2147483647n;
function parseArityLiteral(
  initNode: Node,
  fieldName: string,
  errors: CompilerDiagnostic[],
  loc: SourceLocation,
): bigint | null {
  // BigInt literal (`0n`, `1n`, ...) or plain numeric literal (`0`, `1`, ...).
  if (initNode.isKind(SyntaxKind.BigIntLiteral) || initNode.isKind(SyntaxKind.NumericLiteral)) {
    const text = initNode.getText();
    const n = tsLiteralValue(text);
    if (n === null || n < 0n) {
      errors.push(makeDiagnostic(
        `asm() ${fieldName} must be a non-negative integer literal, got '${text}'`,
        'error',
        loc,
      ));
      return null;
    }
    if (n > MAX_ASM_ARITY) {
      errors.push(makeDiagnostic(
        `asm() ${fieldName} is out of range for a compile-time integer (maximum 2147483647), got '${text}'`,
        'error',
        loc,
      ));
      return null;
    }
    return n;
  }

  // Negative number literal: `PrefixUnaryExpression(-, <num>)`.
  if (initNode.isKind(SyntaxKind.PrefixUnaryExpression)) {
    errors.push(makeDiagnostic(
      `asm() ${fieldName} must be a non-negative integer literal`,
      'error',
      loc,
    ));
    return null;
  }

  errors.push(makeDiagnostic(
    `asm() ${fieldName} must be a non-negative integer literal, got '${initNode.getKindName()}'`,
    'error',
    loc,
  ));
  return null;
}

function parsePropertyAccessExpression(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Expression {
  const propAccess = node.asKindOrThrow(SyntaxKind.PropertyAccessExpression);
  const objExpr = propAccess.getExpression();
  const propName = propAccess.getName();

  // `this.x` -> PropertyAccessExpr
  if (objExpr.isKind(SyntaxKind.ThisKeyword)) {
    return { kind: 'property_access', property: propName, sourceLocation: locFromNode(node, file) };
  }

  // General member access: obj.method
  const object = parseExpression(objExpr, file, errors);
  // F-0039: `(this).x`, `(this as T).x`, `this!.x`. parseExpression erases
  // parentheses, `as` and `!`, so a receiver that comes back as `this` IS the
  // contract receiver. Left as a member_expr, a write through it was not a
  // property write and every rule that names a property access (readonly,
  // affine use) did not see the read.
  if (object.kind === 'identifier' && object.name === 'this') {
    return { kind: 'property_access', property: propName, sourceLocation: locFromNode(node, file) };
  }
  return { kind: 'member_expr', object, property: propName, sourceLocation: locFromNode(node, file) };
}

function parseElementAccessExpression(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Expression {
  const elemAccess = node.asKindOrThrow(SyntaxKind.ElementAccessExpression);
  const object = parseExpression(elemAccess.getExpression(), file, errors);
  const argExpr = elemAccess.getArgumentExpression();

  let index: Expression;
  if (argExpr) {
    index = parseExpression(argExpr, file, errors);
  } else {
    errors.push(makeDiagnostic(
      'Element access must have an index expression',
      'error',
      locFromNode(node, file),
    ));
    index = { kind: 'bigint_literal', value: 0n };
  }

  return { kind: 'index_access', object, index, sourceLocation: locFromNode(node, file) };
}

function parseTernaryExpression(
  node: Node,
  file: string,
  errors: CompilerDiagnostic[],
): Expression {
  const condExpr = node.asKindOrThrow(SyntaxKind.ConditionalExpression);
  const condition = parseExpression(condExpr.getCondition(), file, errors);
  const consequent = parseExpression(condExpr.getWhenTrue(), file, errors);
  const alternate = parseExpression(condExpr.getWhenFalse(), file, errors);

  return { kind: 'ternary_expr', condition, consequent, alternate, sourceLocation: locFromNode(node, file) };
}

// ---------------------------------------------------------------------------
// Source location helpers
// ---------------------------------------------------------------------------

/** F-026: the exact value of a .runar.ts numeric literal, or null. */
function tsLiteralValue(text: string): bigint | null {
  return parseIntLiteral('ts', text)?.value ?? null;
}

/**
 * F-026: every NumericLiteral / BigIntLiteral, extended over the
 * [0-9A-Za-z_] characters glued to it (TypeScript ends `0b102` at `0b10` and
 * starts a new literal at `2`), must be a TypeScript integer literal.
 */
function reportInvalidNumericLiterals(
  sf: ts.SourceFile,
  source: string,
  file: string,
  errors: CompilerDiagnostic[],
): void {
  let coveredTo = -1;
  const visit = (node: ts.Node): void => {
    if (node.kind === ts.SyntaxKind.NumericLiteral || node.kind === ts.SyntaxKind.BigIntLiteral) {
      const start = node.getStart(sf);
      if (start >= coveredTo) {
        let end = node.getEnd();
        while (end < source.length && isNumberContinue(source[end])) end++;
        coveredTo = end;
        const text = source.slice(start, end);
        if (parseIntLiteral('ts', text) === null) {
          const { line, character } = sf.getLineAndCharacterOfPosition(start);
          errors.push(makeDiagnostic(invalidIntegerLiteral('ts', text), 'error', { file, line: line + 1, column: character }));
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

/** F-026: TypeScript's own syntax errors, which ts-morph records and recovers from. */
function reportSyntaxDiagnostics(sf: ts.SourceFile, file: string, errors: CompilerDiagnostic[]): void {
  const diags = (sf as unknown as { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics ?? [];
  for (const d of diags) {
    const { line, character } = sf.getLineAndCharacterOfPosition(d.start ?? 0);
    errors.push(makeDiagnostic(
      TS_SYNTAX_ERROR_PREFIX + ts.flattenDiagnosticMessageText(d.messageText, ' '),
      'error',
      { file, line: line + 1, column: character },
    ));
  }
}

/** N-121: the first `?.` (a QuestionDotToken), located at its `?`. */
function reportOptionalChaining(sf: ts.SourceFile, file: string, errors: CompilerDiagnostic[]): void {
  let found: ts.Node | undefined;
  const visit = (node: ts.Node): void => {
    if (found) return;
    if (node.kind === ts.SyntaxKind.QuestionDotToken) {
      found = node;
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  if (found) {
    const { line, character } = sf.getLineAndCharacterOfPosition(found.getStart(sf));
    errors.push(makeDiagnostic(OPTIONAL_CHAINING, 'error', { file, line: line + 1, column: character }));
  }
}

function reportUnterminatedLiterals(
  sf: ts.SourceFile,
  file: string,
  errors: CompilerDiagnostic[],
): void {
  const visit = (node: ts.Node): void => {
    if ((node as ts.Node & Partial<ts.LiteralLikeNode>).isUnterminated === true) {
      const { line, character } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
      errors.push(makeDiagnostic(UNTERMINATED_STRING_LITERAL, 'error', { file, line: line + 1, column: character }));
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

/**
 * N-423: the offset of the first non-ASCII code unit of `src` outside a
 * comment or a string / template literal, or -1. `//` comments end at a line
 * break (`\n`, `\r`, U+2028, U+2029), `/* *\/` at its close or end of file;
 * `'` / `"` strings at the matching quote or a `\n` / `\r`; templates at the
 * matching backtick (they may span lines, and `${` is not tracked). A
 * backslash in a string or template skips the next character (or `\r\n`).
 * Go (parser.go) and Rust (parser.rs) port this scan exactly.
 */
function firstNonAsciiOutsideLiterals(src: string): number {
  const n = src.length;
  let i = 0;
  while (i < n) {
    const c = src.charCodeAt(i);
    if (c === 0x2f && src.charCodeAt(i + 1) === 0x2f) {
      i += 2;
      while (i < n) {
        const d = src.charCodeAt(i);
        if (d === 0x0a || d === 0x0d || d === 0x2028 || d === 0x2029) break;
        i++;
      }
    } else if (c === 0x2f && src.charCodeAt(i + 1) === 0x2a) {
      const end = src.indexOf('*/', i + 2);
      i = end < 0 ? n : end + 2;
    } else if (c === 0x27 || c === 0x22 || c === 0x60) {
      i++;
      while (i < n) {
        const d = src.charCodeAt(i);
        if (d === c) { i++; break; }
        if (c !== 0x60 && (d === 0x0a || d === 0x0d)) break;
        if (d === 0x5c) i += src.startsWith('\r\n', i + 1) ? 3 : 2;
        else i++;
      }
    } else if (c >= 0x80) {
      return i;
    } else {
      i++;
    }
  }
  return -1;
}

/**
 * F-0804: a destructuring declaration (`const [a, b] = ...`, `const { a } =
 * ...`) is not supported. `getName()` on a binding pattern returns the
 * pattern's text, so it used to bind one variable literally named "[a, b]".
 * The wording is the Rust tier's; every native tier refuses at parse.
 */
function refuseBindingPattern(decl: VariableDeclaration, file: string, errors: CompilerDiagnostic[]): void {
  const nameNode = decl.getNameNode();
  if (!Node.isIdentifier(nameNode)) {
    errors.push(makeDiagnostic(
      'Destructuring patterns are not supported in variable declarations',
      'error',
      locFromNode(nameNode, file),
    ));
  }
}

function locFromNode(node: Node, file: string): SourceLocation {
  return locFromPos(node.getSourceFile().getFullText(), node.getStart(), file);
}

/** `locFromNode` for a raw offset into the source text. */
function locFromPos(text: string, pos: number, file: string): SourceLocation {
  const breaks = lineBreaksOf(text);
  // N-180: the same numbers ts-morph's getStartLineNumber() / getLineAndColumnAtPos()
  // give (line = 1 + count of '\n' before pos; column = distance from the last
  // '\n' or '\r' before pos), but by binary search over a per-text index —
  // ts-morph rescans the text from offset 0 on every call, which made parsing
  // quadratic in file size (a 20 000-method file ran past 200 s of CPU).
  return {
    file,
    line: 1 + countBelow(breaks.nl, pos),
    column: pos - (breaks.any[countBelow(breaks.any, pos) - 1] ?? -1) - 1, // 0-based
  };
}

const lineBreakCache = new Map<string, { nl: number[]; any: number[] }>();

/** Ascending offsets of every '\n', and of every '\n' or '\r', in `text`. */
function lineBreaksOf(text: string): { nl: number[]; any: number[] } {
  let hit = lineBreakCache.get(text);
  if (!hit) {
    hit = { nl: [], any: [] };
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c === 10) hit.nl.push(i);
      if (c === 10 || c === 13) hit.any.push(i);
    }
    lineBreakCache.clear(); // one source at a time; never grows past one entry
    lineBreakCache.set(text, hit);
  }
  return hit;
}

/** Number of entries of the ascending array `xs` that are < `pos`. */
function countBelow(xs: number[], pos: number): number {
  let lo = 0;
  let hi = xs.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (xs[mid]! < pos) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

// ---------------------------------------------------------------------------
// F-213 measure (A) for the .runar.ts surface
// ---------------------------------------------------------------------------

function isStatementKind(k: ts.SyntaxKind): boolean {
  return k === ts.SyntaxKind.Block
    || (k >= ts.SyntaxKind.FirstStatement && k <= ts.SyntaxKind.LastStatement);
}

/**
 * The parse-nesting counter (measure A) of `child`, given its parent's.
 * Mirrors what the hand-written surface parsers count: a statement inside a
 * body (+1; a block is free unless it is itself a nested statement), each
 * expression slot of a statement / declaration, a parenthesised group, a call
 * or `new` argument, an element-access index, an array element, a ternary arm,
 * a prefix-unary operand, a nested type argument, an operand of an
 * intersection / union type. Binary operands, member objects and callees add
 * nothing.
 */
function tsChildNesting(parent: ts.Node, child: ts.Node, level: number): number {
  const pk = parent.kind;
  if (isStatementKind(child.kind) && (pk === ts.SyntaxKind.Block || isStatementKind(pk))) {
    if (child.kind === ts.SyntaxKind.Block && pk !== ts.SyntaxKind.Block) return level;
    return level + 1;
  }
  switch (pk) {
    case ts.SyntaxKind.ExpressionStatement:
    case ts.SyntaxKind.IfStatement:
    case ts.SyntaxKind.ReturnStatement:
    case ts.SyntaxKind.ThrowStatement:
    case ts.SyntaxKind.WhileStatement:
    case ts.SyntaxKind.DoStatement:
    case ts.SyntaxKind.SwitchStatement:
      return child === (parent as ts.ExpressionStatement).expression ? level + 1 : level;
    case ts.SyntaxKind.ForStatement: {
      const f = parent as ts.ForStatement;
      return child === f.condition || child === f.incrementor
        || (child === f.initializer && child.kind !== ts.SyntaxKind.VariableDeclarationList)
        ? level + 1 : level;
    }
    case ts.SyntaxKind.VariableDeclaration:
    case ts.SyntaxKind.PropertyDeclaration:
    case ts.SyntaxKind.Parameter:
      return child === (parent as ts.VariableDeclaration).initializer ? level + 1 : level;
    case ts.SyntaxKind.ParenthesizedExpression:
    case ts.SyntaxKind.PrefixUnaryExpression:
    case ts.SyntaxKind.ArrayLiteralExpression:
      return level + 1;
    case ts.SyntaxKind.CallExpression:
    case ts.SyntaxKind.NewExpression: {
      const args = (parent as ts.CallExpression).arguments;
      return args !== undefined && args.includes(child as ts.Expression) ? level + 1 : level;
    }
    case ts.SyntaxKind.ElementAccessExpression:
      return child === (parent as ts.ElementAccessExpression).argumentExpression ? level + 1 : level;
    case ts.SyntaxKind.ConditionalExpression:
      return child === (parent as ts.ConditionalExpression).condition ? level : level + 1;
    case ts.SyntaxKind.TypeReference: {
      const typeArgs = (parent as ts.TypeReferenceNode).typeArguments;
      return typeArgs !== undefined && typeArgs.includes(child as ts.TypeNode) ? level + 1 : level;
    }
    // N-311: each operand of an intersection / union type. TypeScript keeps
    // `A & B & C` as one flat list, so its operands share a level.
    case ts.SyntaxKind.IntersectionType:
    case ts.SyntaxKind.UnionType:
      return level + 1;
    default:
      return level;
  }
}

/** The first node whose parse nesting exceeds the limit, or null. Iterative. */
function tsParseNestingViolation(sf: ts.SourceFile): ts.Node | null {
  const limit = InputLimits.MAX_SOURCE_NESTING;
  const work: Array<[ts.Node, number]> = [[sf, 0]];
  while (work.length > 0) {
    const [node, level] = work.pop()!;
    if (level > limit) return node;
    ts.forEachChild(node, (child) => {
      work.push([child, tsChildNesting(node, child, level)]);
    });
  }
  return null;
}
