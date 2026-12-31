package runar.compiler.frontend;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import runar.compiler.passes.BuiltinArity;
import runar.compiler.ir.ast.ArrayLiteralExpr;
import runar.compiler.ir.ast.AssignmentStatement;
import runar.compiler.ir.ast.BigIntLiteral;
import runar.compiler.ir.ast.BinaryExpr;
import runar.compiler.ir.ast.BoolLiteral;
import runar.compiler.ir.ast.ByteStringLiteral;
import runar.compiler.ir.ast.CallExpr;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.CustomType;
import runar.compiler.ir.ast.DecrementExpr;
import runar.compiler.ir.ast.Expression;
import runar.compiler.ir.ast.ExpressionStatement;
import runar.compiler.ir.ast.FixedArrayType;
import runar.compiler.ir.ast.ForStatement;
import runar.compiler.ir.ast.Identifier;
import runar.compiler.ir.ast.IfStatement;
import runar.compiler.ir.ast.IncrementExpr;
import runar.compiler.ir.ast.IndexAccessExpr;
import runar.compiler.ir.ast.MemberExpr;
import runar.compiler.ir.ast.MethodNode;
import runar.compiler.ir.ast.ParamNode;
import runar.compiler.ir.ast.ParentClass;
import runar.compiler.ir.ast.PrimitiveType;
import runar.compiler.ir.ast.PrimitiveTypeName;
import runar.compiler.ir.ast.PropertyAccessExpr;
import runar.compiler.ir.ast.PropertyNode;
import runar.compiler.ir.ast.ReturnStatement;
import runar.compiler.ir.ast.SourceLocation;
import runar.compiler.ir.ast.Statement;
import runar.compiler.ir.ast.TypeNode;
import runar.compiler.ir.ast.UnaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;
import runar.compiler.ir.ast.Visibility;
import runar.compiler.passes.SighashDirective;

/**
 * Parses {@code .runar.go} source into a Rúnar {@link ContractNode}.
 *
 * <p>Hand-written tokenizer + recursive-descent parser that mirrors the
 * Python reference parser at {@code compilers/python/runar_compiler/frontend/parser_go.py},
 * the Go reference parser at {@code compilers/go/frontend/parser_gocontract.go},
 * and the Ruby port at {@code compilers/ruby/lib/runar_compiler/frontend/parser_go.rb}.
 * All produce byte-identical Rúnar AST for the same {@code .runar.go} source.
 *
 * <p>Recognises the Rúnar subset of Go:
 * <ul>
 *   <li>{@code package <name>} declaration (skipped)</li>
 *   <li>{@code import} declarations (skipped)</li>
 *   <li>{@code type Name struct { ... }} carrying optional struct tags
 *       (e.g. {@code `runar:"readonly"`})</li>
 *   <li>{@code func (c *Name) Method(...)} method declarations</li>
 *   <li>{@code func (c *Name) init()} as the property-initializer source —
 *       its assignments to {@code c.Field} are folded into the matching
 *       {@link PropertyNode#initializer()}</li>
 *   <li>statements: {@code if}/{@code else}, {@code for}, {@code return},
 *       {@code var}, {@code const}, {@code :=} short declarations,
 *       {@code =} and compound assignments, {@code ++}/{@code --}</li>
 *   <li>full Go expression operator set (arithmetic, comparison,
 *       logical, bitwise, shift) lowered into the canonical Rúnar binary
 *       operators</li>
 * </ul>
 */
public final class GoParser {

    private GoParser() {}

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /** Parse Go contract source into a Rúnar contract AST. */
    public static ContractNode parse(String source, String filename) throws ParseException {
        // DoS-bound size guard, enforced at every exported parser entry, not
        // just ParserDispatch.parse. N-136.
        try {
            InputLimits.assertSourceBytesUnderLimit(source);
        } catch (ParserDispatch.ParseException e) {
            throw new ParseException(e.getMessage());
        }
        // X-0007 / X-0008: the dispatcher's lone-CR and separator refusal, here too.
        String loneCr = ParserDispatch.loneCarriageReturnMessage(source);
        if (loneCr != null) {
            throw new ParseException(loneCr);
        }
        List<String> lex = new ArrayList<>();
        List<GoDirective> directives = new ArrayList<>();
        List<Token> tokens = tokenize(source, filename, lex, directives);
        // F-011: refuse an unterminated literal before parsing what follows it.
        if (!lex.isEmpty()) throw new ParseException(String.join("; ", lex));
        ParserState state = new ParserState(filename, tokens);
        state.directives.addAll(directives);
        // F-213: measures (A) and (B).
        ContractNode contract = SourceNesting.guard(state::parseFile, ParseException::new);
        String collision = state.idents.message();
        if (contract != null && collision != null) state.errors.add(collision);
        if (contract == null) {
            if (state.errors.isEmpty()) {
                throw new ParseException(GO_NO_CONTRACT_MESSAGE);
            }
            throw new ParseException(String.join("; ", state.errors));
        }
        if (!state.errors.isEmpty()) {
            throw new ParseException(String.join("; ", state.errors));
        }
        return contract;
    }

    // F-010 diagnostics -- emitted verbatim by every tier's .runar.go parser
    // (TS reference: goNoContractMessage / goMultipleContractsMessage /
    // goForeignReceiverMessage in packages/runar-compiler/src/passes/01-parse-go.ts).
    static final String GO_NO_CONTRACT_MESSAGE = "no Rúnar contract struct found in Go source";

    static String goMultipleContractsMessage(String first, String second) {
        return "multiple Rúnar contract structs found in Go source: '" + first + "' and '" + second + "'; "
            + "exactly one struct may embed runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract";
    }

    /** F-0277 -- emitted for a slice type in .runar.go source. */
    static String goSliceTypeMessage(String spelled) {
        return "slice type '" + spelled + "' is not supported in .runar.go source; use a fixed-length array [N]T";
    }

    /** F-0276 -- emitted where a .runar.go for-loop initializer is not a declaration. */
    static final String GO_FOR_INIT_MESSAGE =
        "for-loop initializer must declare the loop variable with := (an assignment or other statement there is not supported)";

    /** F-0274 -- every tier's .runar.go parser emits this verbatim. */
    static String goPredeclaredShadowMessage(String name) {
        return "'" + name + "' shadows the predeclared constant '" + name + "'; "
            + "shadowing true or false is not supported in .runar.go source, rename it";
    }

    /** F-0272 -- every tier's .runar.go parser emits this verbatim. */
    static String goReceiverShadowMessage(String name, String receiver) {
        return "'" + name + "' shadows the method receiver '" + receiver + "' (names are compared after camelCase conversion); "
            + "shadowing the receiver is not supported in .runar.go source, rename it";
    }

    /**
     * F-0271 / F-0278 / F-0280 -- the type of an array composite literal is
     * checked against its elements, then dropped ({@code ArrayLiteralExpr}
     * holds the elements only). Every tier's .runar.go parser emits these
     * verbatim (TS reference: goArrayLiteral*Message in 01-parse-go.ts).
     */
    static String goArrayLiteralCountMessage(BigInteger declared, int listed) {
        return "array literal type declares length " + declared + " but the literal lists " + listed + "; "
            + "list every element in .runar.go source (Go fills omitted elements with zero values, Rúnar does not)";
    }

    static final String GO_ARRAY_LITERAL_NESTING_MESSAGE =
        "array literal nesting does not match its type; each [N] of the type needs one level of { } in the literal";

    static String goArrayLiteralElementTypeMessage(String spelled) {
        return "unsupported array literal element type '" + spelled + "' in .runar.go source";
    }

    /**
     * The first mismatch between a composite literal and the lengths its type
     * declares, outermost first, or null ({@code null} length: {@code []T}).
     */
    private static String goArrayLiteralMismatch(ArrayLiteralExpr lit, List<BigInteger> dims) {
        BigInteger declared = dims.get(0);
        int listed = lit.elements().size();
        if (declared != null && !declared.equals(BigInteger.valueOf(listed))) {
            return goArrayLiteralCountMessage(declared, listed);
        }
        for (Expression el : lit.elements()) {
            if (el instanceof ArrayLiteralExpr != dims.size() > 1) return GO_ARRAY_LITERAL_NESTING_MESSAGE;
            if (el instanceof ArrayLiteralExpr inner) {
                String problem = goArrayLiteralMismatch(inner, dims.subList(1, dims.size()));
                if (problem != null) return problem;
            }
        }
        return null;
    }

    /** F-0743 -- every tier's .runar.go parser emits this verbatim. */
    static String goElseNewlineMessage() {
        return "'else' must directly follow the closing '}' of the if block on the same line in .runar.go source "
            + "(Go ends the if statement at a line break or ';')";
    }

    /** F-0742 -- every tier's .runar.go parser emits this verbatim. */
    static String goSecondBaseMessage(String first, String second) {
        return "a second Rúnar base embedding 'runar." + second + "' (after 'runar." + first + "'); "
            + "a contract struct embeds exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract";
    }

    /** F-0273 -- every tier's .runar.go parser emits this verbatim. */
    static final String GO_EMBEDDED_FIELD =
        "embedded field in a contract struct is not supported in .runar.go source; "
        + "embed exactly one of runar.SmartContract, runar.StatefulSmartContract or runar.UnsafeSmartContract, by value and under the import name runar";

    /** F-0273 -- every tier's .runar.go parser emits this verbatim. */
    static String goPointerBaseMessage(String base) {
        return "pointer embedding '*runar." + base + "' is not supported in .runar.go source; "
            + "embed the base by value: runar." + base;
    }

    static String goForeignReceiverMessage(String method, String receiverType, String contract) {
        return "method '" + method + "' has receiver type '" + receiverType + "', not the contract type '"
            + contract + "'; methods on other types are not allowed";
    }

    /**
     * F-0187: the refusal for a contract function spelled like a
     * {@code runar.}-qualified call. The same sentence in all seven tiers.
     */
    static String runarQualifiedCaptureMessage(String func, String member) {
        return "Contract function '" + func + "' is spelled like 'runar." + member + "' (ignoring case and underscores); "
            + "a runar.-qualified call always names the runar package, never a contract function, "
            + "so the call is ambiguous; rename the function.";
    }

    /** A parsed {@code func}: the method, its Go name, and its receiver type or null. */
    private record FuncDecl(MethodNode method, String goName, String receiverType) {}

    /**
     * N-093: a Go DSL directive comment {@code //runar:<name> <args>} (Go's own
     * {@code //go:} convention: no space after {@code //}). {@code tokenIndex}
     * is the index of the first token after the comment, so a directive
     * attaches to the declaration that follows it, with only comments and
     * blank lines in between. Mirrors GoDirective in the TS reference
     * (01-parse-go.ts).
     */
    private record GoDirective(String name, String args, int tokenIndex) {}

    /** Checked exception for parse-time problems. */
    public static class ParseException extends Exception {
        public ParseException(String message) {
            super(message);
        }
    }

    // ------------------------------------------------------------------
    // Token kinds
    // ------------------------------------------------------------------

    private enum Tok {
        EOF, IDENT, NUMBER, STRING, BACKTICK_STRING,
        LBRACE, RBRACE, LPAREN, RPAREN, LBRACKET, RBRACKET,
        SEMICOLON, COMMA, DOT, COLON,
        ASSIGN, EQEQ, NOTEQ,
        LT, LTEQ, GT, GTEQ,
        PLUS, MINUS, STAR, SLASH, PERCENT,
        BANG, TILDE,
        AMP, PIPE, CARET,
        AMPAMP, PIPEPIPE,
        PLUSEQ, MINUSEQ, STAREQ, SLASHEQ, PERCENTEQ,
        PLUSPLUS, MINUSMINUS,
        COLONEQ,
        LSHIFT, RSHIFT
    }

    private static final class Token {
        final Tok kind;
        final String value;
        final int line;
        final int col;
        /** Tok.STRING only (N-435): the Go string's bytes, one per char (latin-1 style). */
        String raw;
        /** F-0743: a {@code ;} the lexer inserted at a line break, not a source {@code ;}. */
        boolean inserted;

        Token(Tok kind, String value, int line, int col) {
            this.kind = kind;
            this.value = value;
            this.line = line;
            this.col = col;
        }
    }

    // ------------------------------------------------------------------
    // Type / builtin maps (mirrors Python parser)
    // ------------------------------------------------------------------

    private static final Map<String, String> GO_TYPE_MAP = new HashMap<>();
    private static final Map<String, String> GO_NATIVE_TYPE_MAP = new HashMap<>();
    private static final Map<String, String> GO_BUILTIN_MAP = new HashMap<>();

    /**
     * The Rúnar binary operator each {@code BigintBig} helper stands for.
     *
     * <p>{@code runar.BigintBig} is {@code *big.Int} in packages/runar-go and Go has no
     * operator overloading, so a {@code .runar.go} contract carrying arbitrary-precision
     * values spells {@code a === b} as {@code runar.BigintBigEqual(a, b)} -- and it has to
     * emit the script the operator emits. Mirrors {@code bigintBigOpFor} in
     * compilers/go/frontend/parser_gocontract.go and its peers in the TS, Rust, Python, Zig
     * and Ruby tiers, plus the eleven helpers in packages/runar-go/runar.go. The rewrite
     * lived only in compilers/go until R-Bigint, although all seven tiers parse
     * {@code .runar.go} -- a frontend-parity break no fixture exercised.
     */
    private static final Map<String, Expression.BinaryOp> GO_BIGINTBIG_OPS = new HashMap<>();

    static {
        GO_BIGINTBIG_OPS.put("BigintBigLess", Expression.BinaryOp.LT);
        GO_BIGINTBIG_OPS.put("BigintBigLessEq", Expression.BinaryOp.LE);
        GO_BIGINTBIG_OPS.put("BigintBigGreater", Expression.BinaryOp.GT);
        GO_BIGINTBIG_OPS.put("BigintBigGreaterEq", Expression.BinaryOp.GE);
        GO_BIGINTBIG_OPS.put("BigintBigEqual", Expression.BinaryOp.EQ);
        GO_BIGINTBIG_OPS.put("BigintBigNotEqual", Expression.BinaryOp.NEQ);
        GO_BIGINTBIG_OPS.put("BigintBigAdd", Expression.BinaryOp.ADD);
        GO_BIGINTBIG_OPS.put("BigintBigSub", Expression.BinaryOp.SUB);
        GO_BIGINTBIG_OPS.put("BigintBigMul", Expression.BinaryOp.MUL);
        GO_BIGINTBIG_OPS.put("BigintBigMod", Expression.BinaryOp.MOD);
        GO_BIGINTBIG_OPS.put("BigintBigDiv", Expression.BinaryOp.DIV);
    }

    static {
        GO_TYPE_MAP.put("Int", "bigint");
        GO_TYPE_MAP.put("Bigint", "bigint");
        GO_TYPE_MAP.put("BigintBig", "bigint");
        GO_TYPE_MAP.put("Bool", "boolean");
        GO_TYPE_MAP.put("ByteString", "ByteString");
        GO_TYPE_MAP.put("PubKey", "PubKey");
        GO_TYPE_MAP.put("Sig", "Sig");
        GO_TYPE_MAP.put("Sha256", "Sha256");
        GO_TYPE_MAP.put("Sha256Digest", "Sha256");
        GO_TYPE_MAP.put("Ripemd160", "Ripemd160");
        GO_TYPE_MAP.put("Ripemd160Hash", "Ripemd160");
        GO_TYPE_MAP.put("Addr", "Addr");
        GO_TYPE_MAP.put("SigHashPreimage", "SigHashPreimage");
        GO_TYPE_MAP.put("RabinSig", "RabinSig");
        GO_TYPE_MAP.put("RabinPubKey", "RabinPubKey");
        GO_TYPE_MAP.put("Point", "Point");
        GO_TYPE_MAP.put("P256Point", "P256Point");
        GO_TYPE_MAP.put("P384Point", "P384Point");

        GO_NATIVE_TYPE_MAP.put("int64", "bigint");
        GO_NATIVE_TYPE_MAP.put("bool", "boolean");

        GO_BUILTIN_MAP.put("Assert", "assert");
        GO_BUILTIN_MAP.put("Hash160", "hash160");
        GO_BUILTIN_MAP.put("Hash256", "hash256");
        GO_BUILTIN_MAP.put("Sha256", "sha256");
        GO_BUILTIN_MAP.put("Sha256Hash", "sha256");
        GO_BUILTIN_MAP.put("Ripemd160", "ripemd160");
        GO_BUILTIN_MAP.put("CheckSig", "checkSig");
        GO_BUILTIN_MAP.put("CheckMultiSig", "checkMultiSig");
        GO_BUILTIN_MAP.put("CheckPreimage", "checkPreimage");
        GO_BUILTIN_MAP.put("VerifyRabinSig", "verifyRabinSig");
        GO_BUILTIN_MAP.put("VerifyWOTS", "verifyWOTS");
        GO_BUILTIN_MAP.put("VerifyWOTSPlus", "verifyWOTSPlus");
        GO_BUILTIN_MAP.put("VerifySLHDSA_SHA2_128s", "verifySLHDSA_SHA2_128s");
        GO_BUILTIN_MAP.put("VerifySLHDSA_SHA2_128f", "verifySLHDSA_SHA2_128f");
        GO_BUILTIN_MAP.put("VerifySLHDSA_SHA2_192s", "verifySLHDSA_SHA2_192s");
        GO_BUILTIN_MAP.put("VerifySLHDSA_SHA2_192f", "verifySLHDSA_SHA2_192f");
        GO_BUILTIN_MAP.put("VerifySLHDSA_SHA2_256s", "verifySLHDSA_SHA2_256s");
        GO_BUILTIN_MAP.put("VerifySLHDSA_SHA2_256f", "verifySLHDSA_SHA2_256f");
        GO_BUILTIN_MAP.put("Num2Bin", "num2bin");
        GO_BUILTIN_MAP.put("Bin2Num", "bin2num");
        // the *Big peers of num2bin / bin2num. They lower to the SAME builtins as
        // Num2Bin / Bin2Num, exactly as compilers/go has always done: the suffix names
        // a different Go RUNTIME type (*big.Int, so the Go-side mock does not truncate),
        // not a different Script operation. Six tiers fell through to the default rule
        // and produced `num2BinBig` / `bin2NumBig`, names no builtin registry has
        // (R-Bigint).
        GO_BUILTIN_MAP.put("Num2BinBig", "num2bin");
        GO_BUILTIN_MAP.put("Bin2NumBig", "bin2num");

        // the *Big peers of abs / gcd. Same rule as Num2BinBig / Bin2NumBig above: the
        // suffix names a different Go RUNTIME type (*big.Int, so the Go-side mock does
        // not narrow at MinInt64), not a different Script operation -- OP_ABS and the
        // gcd builtin are arbitrary-width after Genesis. These were mapped in ZERO
        // tiers while `Abs(math.MinInt64)` and `Gcd(math.MinInt64, 0)` in
        // packages/runar-go panic telling the author to use them, naming the .runar.go
        // parser as the thing that lowers them.
        GO_BUILTIN_MAP.put("AbsBig", "abs");
        GO_BUILTIN_MAP.put("GcdBig", "gcd");
        // `Int2Str` is the spelling docs/formats/go.md documents. Without it the
        // default rule camel-cases the leading character to `int2Str`, which is
        // registered nowhere — the call is rejected as an unknown function.
        GO_BUILTIN_MAP.put("Int2Str", "int2str");
        GO_BUILTIN_MAP.put("ExtractLocktime", "extractLocktime");
        GO_BUILTIN_MAP.put("ExtractOutputHash", "extractOutputHash");
        // Intent sub-covenant intrinsics (BSVM Phase 13).
        GO_BUILTIN_MAP.put("ExtractPrevOutputScript", "extractPrevOutputScript");
        GO_BUILTIN_MAP.put("RequireOutputP2PKH", "requireOutputP2PKH");
        GO_BUILTIN_MAP.put("CurrentBlockHeight", "currentBlockHeight");
        GO_BUILTIN_MAP.put("ContinuationAmount", "continuationAmount");
        GO_BUILTIN_MAP.put("ExtractSequence", "extractSequence");
        GO_BUILTIN_MAP.put("ExtractVersion", "extractVersion");
        GO_BUILTIN_MAP.put("ExtractAmount", "extractAmount");
        GO_BUILTIN_MAP.put("ExtractHashPrevouts", "extractHashPrevouts");
        GO_BUILTIN_MAP.put("ExtractHashSequence", "extractHashSequence");
        GO_BUILTIN_MAP.put("ExtractOutpoint", "extractOutpoint");
        GO_BUILTIN_MAP.put("ExtractScriptCode", "extractScriptCode");
        GO_BUILTIN_MAP.put("ExtractInputIndex", "extractInputIndex");
        GO_BUILTIN_MAP.put("ExtractSigHashType", "extractSigHashType");
        GO_BUILTIN_MAP.put("ExtractOutputs", "extractOutputs");
        GO_BUILTIN_MAP.put("AddOutput", "addOutput");
        GO_BUILTIN_MAP.put("AddRawOutput", "addRawOutput");
        GO_BUILTIN_MAP.put("AddDataOutput", "addDataOutput");
        GO_BUILTIN_MAP.put("GetStateScript", "getStateScript");
        GO_BUILTIN_MAP.put("Safediv", "safediv");
        GO_BUILTIN_MAP.put("Safemod", "safemod");
        GO_BUILTIN_MAP.put("Clamp", "clamp");
        GO_BUILTIN_MAP.put("Sign", "sign");
        GO_BUILTIN_MAP.put("Pow", "pow");
        GO_BUILTIN_MAP.put("MulDiv", "mulDiv");
        GO_BUILTIN_MAP.put("PercentOf", "percentOf");
        GO_BUILTIN_MAP.put("Sqrt", "sqrt");
        GO_BUILTIN_MAP.put("Gcd", "gcd");
        GO_BUILTIN_MAP.put("Divmod", "divmod");
        GO_BUILTIN_MAP.put("Log2", "log2");
        GO_BUILTIN_MAP.put("ToBool", "bool");
        GO_BUILTIN_MAP.put("ReverseBytes", "reverseBytes");
        GO_BUILTIN_MAP.put("EcAdd", "ecAdd");
        GO_BUILTIN_MAP.put("EcMul", "ecMul");
        GO_BUILTIN_MAP.put("EcMulGen", "ecMulGen");
        GO_BUILTIN_MAP.put("EcNegate", "ecNegate");
        GO_BUILTIN_MAP.put("EcOnCurve", "ecOnCurve");
        GO_BUILTIN_MAP.put("EcModReduce", "ecModReduce");
        GO_BUILTIN_MAP.put("EcEncodeCompressed", "ecEncodeCompressed");
        GO_BUILTIN_MAP.put("EcMakePoint", "ecMakePoint");
        GO_BUILTIN_MAP.put("EcPointX", "ecPointX");
        GO_BUILTIN_MAP.put("EcPointY", "ecPointY");
        GO_BUILTIN_MAP.put("EC_P", "EC_P");
        GO_BUILTIN_MAP.put("EC_N", "EC_N");
        GO_BUILTIN_MAP.put("EC_G", "EC_G");
        GO_BUILTIN_MAP.put("VerifyECDSAP256", "verifyECDSA_P256");
        GO_BUILTIN_MAP.put("P256Add", "p256Add");
        GO_BUILTIN_MAP.put("P256Mul", "p256Mul");
        GO_BUILTIN_MAP.put("P256MulGen", "p256MulGen");
        GO_BUILTIN_MAP.put("P256Negate", "p256Negate");
        GO_BUILTIN_MAP.put("P256OnCurve", "p256OnCurve");
        GO_BUILTIN_MAP.put("P256EncodeCompressed", "p256EncodeCompressed");
        GO_BUILTIN_MAP.put("VerifyECDSAP384", "verifyECDSA_P384");
        GO_BUILTIN_MAP.put("P384Add", "p384Add");
        GO_BUILTIN_MAP.put("P384Mul", "p384Mul");
        GO_BUILTIN_MAP.put("P384MulGen", "p384MulGen");
        GO_BUILTIN_MAP.put("P384Negate", "p384Negate");
        GO_BUILTIN_MAP.put("P384OnCurve", "p384OnCurve");
        GO_BUILTIN_MAP.put("P384EncodeCompressed", "p384EncodeCompressed");
    }

    private static TypeNode mapGoType(String name) {
        String mapped = GO_TYPE_MAP.get(name);
        if (mapped != null) {
            return primitiveOrCustom(mapped);
        }
        mapped = GO_NATIVE_TYPE_MAP.get(name);
        if (mapped != null) {
            return primitiveOrCustom(mapped);
        }
        try {
            return new PrimitiveType(PrimitiveTypeName.fromCanonical(name));
        } catch (IllegalArgumentException ignored) {
            return new CustomType(name);
        }
    }

    private static TypeNode primitiveOrCustom(String canonical) {
        try {
            return new PrimitiveType(PrimitiveTypeName.fromCanonical(canonical));
        } catch (IllegalArgumentException ignored) {
            return new CustomType(canonical);
        }
    }

    private static String mapGoBuiltin(String name) {
        String mapped = GO_BUILTIN_MAP.get(name);
        if (mapped != null) return mapped;
        return goFieldToCamel(name);
    }

    private static String goFieldToCamel(String name) {
        if (name == null || name.isEmpty()) return name;
        char first = name.charAt(0);
        if (Character.isLowerCase(first)) return name;
        return Character.toLowerCase(first) + name.substring(1);
    }

    // ------------------------------------------------------------------
    // Tokenizer
    // ------------------------------------------------------------------

    private static List<Token> tokenize(
        String source, String filename, List<String> lex, List<GoDirective> directives
    ) {
        List<Token> tokens = new ArrayList<>();
        int line = 1;
        int col = 0;
        int i = 0;
        int n = source.length();

        while (i < n) {
            char ch = source.charAt(i);

            // Newlines — Go automatic semicolon insertion.
            if (ch == '\n' || ch == '\r') {
                int curLine = line;
                int curCol = col;
                if (ch == '\r') {
                    i++;
                    if (i < n && source.charAt(i) == '\n') i++;
                } else {
                    i++;
                }
                line++;
                col = 0;
                Tok last = lastSignificantKind(tokens);
                if (last == Tok.IDENT || last == Tok.NUMBER || last == Tok.STRING
                    || last == Tok.BACKTICK_STRING || last == Tok.RPAREN
                    || last == Tok.RBRACKET || last == Tok.RBRACE
                    || last == Tok.PLUSPLUS || last == Tok.MINUSMINUS) {
                    Token semi = new Token(Tok.SEMICOLON, ";", curLine, curCol);
                    semi.inserted = true;
                    tokens.add(semi);
                }
                continue;
            }

            if (ch == ' ' || ch == '\t') {
                i++;
                col++;
                continue;
            }

            // Line comment
            if (ch == '/' && i + 1 < n && source.charAt(i + 1) == '/') {
                int start = i;
                while (i < n && source.charAt(i) != '\n' && source.charAt(i) != '\r') i++;
                // N-093: `//runar:<name> <args>` is a directive, not prose.
                String text = source.substring(start, i);
                if (text.startsWith("//runar:")) {
                    String body = text.substring("//runar:".length());
                    int nameEnd = 0;
                    while (nameEnd < body.length() && body.charAt(nameEnd) != ' ' && body.charAt(nameEnd) != '\t') {
                        nameEnd++;
                    }
                    directives.add(new GoDirective(body.substring(0, nameEnd), body.substring(nameEnd), tokens.size()));
                }
                continue;
            }

            // Block comment
            if (ch == '/' && i + 1 < n && source.charAt(i + 1) == '*') {
                int openLine = line;
                int openCol = col;
                i += 2;
                col += 2;
                boolean closed = false;
                while (i < n) {
                    if (source.charAt(i) == '*' && i + 1 < n && source.charAt(i + 1) == '/') {
                        i += 2;
                        col += 2;
                        closed = true;
                        break;
                    }
                    if (source.charAt(i) == '\n') {
                        line++;
                        col = 0;
                    } else {
                        col++;
                    }
                    i++;
                }
                // F-0741: an unclosed comment is reported at its opening `/*`,
                // as Go does. Go block comments do not nest.
                if (!closed) {
                    lex.add(LexDiag.at(filename, openLine, openCol, LexDiag.UNTERMINATED_BLOCK_COMMENT));
                }
                // F-0749: a general comment that contains a line break acts
                // like a newline in Go, so the usual `;` insertion applies
                // after it. It used to be skipped, and
                // `c.add(x, x /* a\nb */)` compiled. Go inserts no `;` after a
                // keyword other than break / continue / fallthrough / return,
                // which this lexer keeps as identifiers, so
                // `if /* a\nb */ x > 5 {` stays one statement.
                Token lastTok = tokens.isEmpty() ? null : tokens.get(tokens.size() - 1);
                boolean afterKeyword = lastTok != null && lastTok.kind == Tok.IDENT
                    && GO_KEYWORDS_WITHOUT_SEMICOLON.contains(lastTok.value);
                if (closed && line != openLine && !afterKeyword) {
                    Tok last = lastSignificantKind(tokens);
                    if (last == Tok.IDENT || last == Tok.NUMBER || last == Tok.STRING
                        || last == Tok.BACKTICK_STRING || last == Tok.RPAREN
                        || last == Tok.RBRACKET || last == Tok.RBRACE
                        || last == Tok.PLUSPLUS || last == Tok.MINUSMINUS) {
                        Token semi = new Token(Tok.SEMICOLON, ";", openLine, openCol);
                        semi.inserted = true;
                        tokens.add(semi);
                    }
                }
                continue;
            }

            int startCol = col;

            // Backtick raw string (struct tags)
            if (ch == '`') {
                int tickLine = line;
                i++;
                col++;
                int start = i;
                while (i < n && source.charAt(i) != '`') {
                    if (source.charAt(i) == '\n') {
                        line++;
                        col = 0;
                    } else {
                        col++;
                    }
                    i++;
                }
                String val = source.substring(start, i);
                // F-011: this literal may span lines; only end of file leaves
                // it unterminated.
                if (i < n) {
                    i++;
                    col++;
                } else {
                    lex.add(LexDiag.at(filename, tickLine, startCol, LexDiag.UNTERMINATED_STRING_LITERAL));
                }
                tokens.add(new Token(Tok.BACKTICK_STRING, val, line, startCol));
                continue;
            }

            // Double-quoted string
            if (ch == '"') {
                i++;
                col++;
                int start = i;
                // F-011: a literal that reaches a line break (escaped or not) or end
                // of file is unterminated; it must never run on into the next lines.
                while (i < n && source.charAt(i) != '"' && source.charAt(i) != '\n' && source.charAt(i) != '\r') {
                    if (source.charAt(i) == '\\') {
                        if (i + 1 >= n || source.charAt(i + 1) == '\n' || source.charAt(i + 1) == '\r') break;
                        i++;
                        col++;
                    }
                    i++;
                    col++;
                }
                String val = source.substring(start, Math.min(i, n));
                if (i < n && source.charAt(i) == '"') {
                    i++;
                    col++;
                } else {
                    lex.add(LexDiag.at(filename, line, startCol, LexDiag.UNTERMINATED_STRING_LITERAL));
                }
                // N-437: decode with Go's string-literal rules; an escape Go
                // refuses is refused here too.
                GoString dec = decodeGoString(val);
                if (dec.error() != null) {
                    lex.add(LexDiag.at(filename, line, startCol, dec.error()));
                }
                Token stringTok = new Token(Tok.STRING, dec.val(), line, startCol);
                stringTok.raw = dec.raw();
                tokens.add(stringTok);
                continue;
            }

            // Numbers (F-026): the whole glued [0-9A-Za-z_] run is one literal.
            if (ch >= '0' && ch <= '9') {
                IntLiteral.Scan sc = IntLiteral.lex("go", source, i, lex, filename, line, startCol);
                col += sc.end() - i;
                i = sc.end();
                tokens.add(new Token(Tok.NUMBER, sc.value(), line, startCol));
                continue;
            }

            // Identifier
            if (isIdentStart(ch)) {
                int start = i;
                while (i < n && isIdentPart(source.charAt(i))) {
                    i++;
                    col++;
                }
                tokens.add(new Token(Tok.IDENT, source.substring(start, i), line, startCol));
                continue;
            }

            // Two-character operators
            if (i + 1 < n) {
                String two = source.substring(i, i + 2);
                Tok twoKind = twoCharOp(two);
                if (twoKind != null) {
                    tokens.add(new Token(twoKind, two, line, startCol));
                    i += 2;
                    col += 2;
                    continue;
                }
            }

            // Single-character operators
            Tok oneKind = oneCharOp(ch);
            if (oneKind != null) {
                tokens.add(new Token(oneKind, String.valueOf(ch), line, startCol));
                i++;
                col++;
                continue;
            }

            // N-214: an unrecognised character is refused, as the TS reference
            // does, rather than skipped: skipping compiled `a + § b` as `a + b`.
            lex.add(LexDiag.at(filename, line, startCol, "Unexpected character '" + ch + "'"));
            i++;
            col++;
        }

        tokens.add(new Token(Tok.EOF, "", line, col));
        return tokens;
    }

    /**
     * F-0749: Go keywords after which a line break inserts no {@code ;} (the
     * spec's rule names only break, continue, fallthrough and return among
     * keywords).
     */
    private static final java.util.Set<String> GO_KEYWORDS_WITHOUT_SEMICOLON = java.util.Set.of(
        "case", "chan", "const", "default", "defer", "else", "for", "func", "go",
        "goto", "if", "import", "interface", "map", "package", "range", "select",
        "struct", "switch", "type", "var");

    private static Tok lastSignificantKind(List<Token> tokens) {
        for (int j = tokens.size() - 1; j >= 0; j--) {
            return tokens.get(j).kind;
        }
        return Tok.EOF;
    }

    private static boolean isIdentStart(char c) {
        // N-407: ASCII only, as the TS reference; a non-ASCII letter is
        // refused as an unexpected character.
        return LexDiag.isAsciiLetter(c) || c == '_';
    }

    private static boolean isIdentPart(char c) {
        return LexDiag.isAsciiLetter(c) || (c >= '0' && c <= '9') || c == '_';
    }

    private static boolean isHexDigit(char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    private static Tok twoCharOp(String s) {
        switch (s) {
            case "==": return Tok.EQEQ;
            case "!=": return Tok.NOTEQ;
            case "<=": return Tok.LTEQ;
            case ">=": return Tok.GTEQ;
            case "+=": return Tok.PLUSEQ;
            case "-=": return Tok.MINUSEQ;
            case "*=": return Tok.STAREQ;
            case "/=": return Tok.SLASHEQ;
            case "%=": return Tok.PERCENTEQ;
            case "&&": return Tok.AMPAMP;
            case "||": return Tok.PIPEPIPE;
            case "++": return Tok.PLUSPLUS;
            case "--": return Tok.MINUSMINUS;
            case ":=": return Tok.COLONEQ;
            case "<<": return Tok.LSHIFT;
            case ">>": return Tok.RSHIFT;
            default: return null;
        }
    }

    private static Tok oneCharOp(char c) {
        switch (c) {
            case '(': return Tok.LPAREN;
            case ')': return Tok.RPAREN;
            case '[': return Tok.LBRACKET;
            case ']': return Tok.RBRACKET;
            case '{': return Tok.LBRACE;
            case '}': return Tok.RBRACE;
            case ',': return Tok.COMMA;
            case '.': return Tok.DOT;
            case ':': return Tok.COLON;
            case ';': return Tok.SEMICOLON;
            case '=': return Tok.ASSIGN;
            case '<': return Tok.LT;
            case '>': return Tok.GT;
            case '+': return Tok.PLUS;
            case '-': return Tok.MINUS;
            case '*': return Tok.STAR;
            case '/': return Tok.SLASH;
            case '%': return Tok.PERCENT;
            case '!': return Tok.BANG;
            case '~': return Tok.TILDE;
            case '&': return Tok.AMP;
            case '|': return Tok.PIPE;
            case '^': return Tok.CARET;
            default: return null;
        }
    }

    /**
     * N-437: the decoded body of a Go interpreted string literal, per
     * https://go.dev/ref/spec#String_literals. {@code raw} is the Go string's
     * BYTES, one latin-1 char per byte: literal text and {@code \}u / {@code \}U
     * escapes are UTF-8 encoded, {@code \}xNN and octal {@code \}NNN (at most
     * 255) are the single byte (what {@code []byte(s)} yields in Go).
     * {@code val} keeps one char per escape for the bare-literal (hex) path.
     * {@code error} is the shared invalid-escape diagnostic for an escape Go
     * refuses, or null.
     */
    private record GoString(String val, String raw, String error) {}

    private static void appendUtf8(StringBuilder raw, int cp) {
        for (byte bt : new String(Character.toChars(cp)).getBytes(java.nio.charset.StandardCharsets.UTF_8)) {
            raw.append((char) (bt & 0xff));
        }
    }

    private static GoString decodeGoString(String s) {
        StringBuilder val = new StringBuilder(s.length());
        StringBuilder raw = new StringBuilder(s.length());
        int i = 0;
        int len = s.length();
        while (i < len) {
            char c = s.charAt(i);
            if (c != '\\') {
                int cp = s.codePointAt(i);
                val.appendCodePoint(cp);
                appendUtf8(raw, cp);
                i += Character.charCount(cp);
                continue;
            }
            char e = i + 1 < len ? s.charAt(i + 1) : 0;
            int simple = switch (e) {
                case 'a' -> 0x07;
                case 'b' -> 0x08;
                case 'f' -> 0x0c;
                case 'n' -> 0x0a;
                case 'r' -> 0x0d;
                case 't' -> 0x09;
                case 'v' -> 0x0b;
                case '\\' -> '\\';
                case '"' -> '"';
                default -> -1;
            };
            if (simple >= 0) {
                val.append((char) simple);
                raw.append((char) simple);
                i += 2;
            } else if (e == 'x') {
                if (i + 4 > len || !isHexDigit(s.charAt(i + 2)) || !isHexDigit(s.charAt(i + 3))) {
                    return new GoString(val.toString(), raw.toString(), LexDiag.invalidEscapeSequence("\\x"));
                }
                int b = Integer.parseInt(s.substring(i + 2, i + 4), 16);
                val.append((char) b);
                raw.append((char) b);
                i += 4;
            } else if (e == 'u' || e == 'U') {
                int width = e == 'u' ? 4 : 8;
                boolean ok = i + 2 + width <= len;
                for (int k = 0; ok && k < width; k++) ok = isHexDigit(s.charAt(i + 2 + k));
                long cp = ok ? Long.parseLong(s.substring(i + 2, i + 2 + width), 16) : -1;
                if (cp < 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
                    return new GoString(val.toString(), raw.toString(), LexDiag.invalidEscapeSequence("\\" + e));
                }
                val.appendCodePoint((int) cp);
                appendUtf8(raw, (int) cp);
                i += 2 + width;
            } else if (e >= '0' && e <= '7') {
                int j = i + 1;
                while (j < len && j < i + 4 && s.charAt(j) >= '0' && s.charAt(j) <= '7') j++;
                String run = s.substring(i + 1, j);
                if (run.length() < 3 || Integer.parseInt(run, 8) > 0xff) {
                    return new GoString(val.toString(), raw.toString(), LexDiag.invalidEscapeSequence("\\" + run));
                }
                int b = Integer.parseInt(run, 8);
                val.append((char) b);
                raw.append((char) b);
                i += 4;
            } else {
                String esc = e == 0 ? "\\" : "\\" + new String(Character.toChars(s.codePointAt(i + 1)));
                return new GoString(val.toString(), raw.toString(), LexDiag.invalidEscapeSequence(esc));
            }
        }
        return new GoString(val.toString(), raw.toString(), null);
    }

    // ------------------------------------------------------------------
    // Parser state
    // ------------------------------------------------------------------

    // ------------------------------------------------------------------
    // N-056 -- ambiguous operator precedence (mirrors 01-parse-go.ts)
    // ------------------------------------------------------------------
    //
    // Go: `* / % << >> & &^` > `+ - | ^` > comparisons > `&&` > `||`. C
    // ladder (this parser): MulDiv > AddSub > Shift > Comparison > Equality >
    // BitAnd > BitXor > BitOr > And > Or. For `x OP1 y OP2 z` a scheme groups
    // left iff prec(OP1) >= prec(OP2). The ordered (OP1 class, OP2 class)
    // pairs on which the schemes disagree: 23 class pairs, 72 operator pairs.
    // `&^` lexes as `&` over a prefix `^`, i.e. `&`.

    static final Set<String> GO_AMBIGUOUS_PRECEDENCE_PAIRS = Set.of(
        "shift mul", "shift add",
        "and mul", "and shift", "and add", "and rel", "and eq",
        "add shift", "add and",
        "or add", "or xor", "or rel", "or eq",
        "xor add", "xor rel", "xor eq",
        "rel and", "rel or", "rel xor",
        "eq and", "eq or", "eq xor", "eq rel"
    );

    private static String goPrecedenceClass(Expression.BinaryOp op) {
        return switch (op) {
            case MUL, DIV, MOD -> "mul";
            case SHL, SHR -> "shift";
            case BIT_AND -> "and";
            case ADD, SUB -> "add";
            case BIT_OR -> "or";
            case BIT_XOR -> "xor";
            case LT, LE, GT, GE -> "rel";
            case EQ, NEQ -> "eq";
            case AND -> "land";
            case OR -> "lor";
        };
    }

    static boolean isGoAmbiguousPrecedence(Expression.BinaryOp first, Expression.BinaryOp second) {
        return GO_AMBIGUOUS_PRECEDENCE_PAIRS.contains(goPrecedenceClass(first) + " " + goPrecedenceClass(second));
    }

    static String goAmbiguousPrecedenceMessage(Expression.BinaryOp first, Expression.BinaryOp second) {
        return "ambiguous operator precedence in .runar.go: `a " + goSpelling(first) + " b "
            + goSpelling(second) + " c` groups differently under Go precedence than in "
            + "Rúnar's other surfaces; add parentheses";
    }

    private static String goSpelling(Expression.BinaryOp op) {
        return switch (op) {
            case EQ -> "==";
            case NEQ -> "!=";
            default -> op.canonical();
        };
    }

    /**
     * N-093: a contract field's struct tag, one {@code runar} key. F-0425: any
     * other tag is refused. A misspelled key or option used to be dropped,
     * which made the field mutable state.
     */
    private static final java.util.regex.Pattern RUNAR_TAG =
        java.util.regex.Pattern.compile("\\s*runar:\"([^\"]*)\"\\s*");

    /**
     * N-093: the segment rule of extractSighashDirective: the flag text
     * starts with a space/tab and holds only flag-name characters, {@code |},
     * spaces and tabs.
     */
    private static final java.util.regex.Pattern GO_SIGHASH_ARGS =
        java.util.regex.Pattern.compile("[ \t][A-Za-z0-9_| \t]*");

    private static final class ParserState {
        final String fileName;
        final List<Token> tokens;
        int pos = 0;
        final List<String> errors = new ArrayList<>();
        /** N-448: token indexes of string literals whose bare use is legal (a runar.Asm body). */
        final Set<Integer> bareLiteralOk = new java.util.HashSet<>();
        /** F-213 measure (A): parse nesting. */
        final SourceNesting.Counter nest = new SourceNesting.Counter();
        /** N-056: expression operands (primaries, calls, parenthesised groups). */
        final Set<Expression> goAtoms = Collections.newSetFromMap(new IdentityHashMap<>());
        /**
         * N-233: operand -> location of its first token, so the N-056 refusal
         * is anchored where the TS reference anchors it (the ambiguous
         * expression's leftmost operand).
         */
        final Map<Expression, SourceLocation> goStarts = new IdentityHashMap<>();
        String receiverName = "";
        /** F-017: declared (spelling, Rúnar name) pairs. */
        final IdentifierCollision.Declared idents = new IdentifierCollision.Declared();
        /** N-093: every {@code //runar:} directive in the file, in source order. */
        final List<GoDirective> directives = new ArrayList<>();
        final Set<GoDirective> consumedDirectives = Collections.newSetFromMap(new IdentityHashMap<>());

        ParserState(String fileName, List<Token> tokens) {
            this.fileName = fileName;
            this.tokens = tokens;
        }

        // -- Token helpers ------------------------------------------------

        Token peek() {
            if (pos < tokens.size()) return tokens.get(pos);
            return new Token(Tok.EOF, "", 0, 0);
        }

        Token peekAt(int offset) {
            int idx = pos + offset;
            if (idx >= 0 && idx < tokens.size()) return tokens.get(idx);
            return new Token(Tok.EOF, "", 0, 0);
        }

        Token advance() {
            Token t = peek();
            if (pos < tokens.size()) pos++;
            return t;
        }

        boolean check(Tok kind) {
            return peek().kind == kind;
        }

        boolean checkIdent(String value) {
            Token t = peek();
            return t.kind == Tok.IDENT && t.value.equals(value);
        }

        boolean match(Tok kind) {
            if (check(kind)) {
                advance();
                return true;
            }
            return false;
        }

        boolean matchIdent(String value) {
            if (checkIdent(value)) {
                advance();
                return true;
            }
            return false;
        }

        Token expect(Tok kind) {
            Token t = advance();
            if (t.kind != kind) {
                addError(LexDiag.expected(fileName, t.line, t.col, kind.name(), t.value));
            }
            return t;
        }

        Token expectIdent(String value) {
            Token t = advance();
            if (t.kind != Tok.IDENT || !t.value.equals(value)) {
                addError("line " + t.line + ": expected '" + value + "', got " + t.value);
            }
            return t;
        }

        void addError(String msg) {
            errors.add(msg);
        }

        /**
         * F-0272: refuse, at the binding, a parameter or local whose camelCase
         * name equals the receiver's. Selector resolution compares against one
         * method-wide receiver name, so a selector on such a binding would
         * otherwise be read as a contract property.
         */
        void checkReceiverShadow(Token tok) {
            // F-0274: `true` / `false` are predeclared constants in Go, not
            // keywords; a binding that shadows one is refused in every func.
            if (tok.value.equals("true") || tok.value.equals("false")) {
                addError(LexDiag.at(fileName, tok.line, tok.col, goPredeclaredShadowMessage(tok.value)));
            }
            if (receiverName.isEmpty() || receiverName.equals("_") || tok.value.equals("_")) return;
            if (goFieldToCamel(tok.value).equals(goFieldToCamel(receiverName))) {
                addError(LexDiag.at(fileName, tok.line, tok.col, goReceiverShadowMessage(tok.value, receiverName)));
            }
        }

        SourceLocation loc() {
            Token t = peek();
            return new SourceLocation(fileName, t.line, t.col);
        }

        void skipSemicolons() {
            while (check(Tok.SEMICOLON)) advance();
        }

        // -- Top-level ----------------------------------------------------

        /**
         * F-0274 round 2: a package-scope {@code const} / {@code var} /
         * {@code type} / {@code func} whose name is {@code true} or
         * {@code false} shadows the predeclared constant for the whole file,
         * and every later {@code true} / {@code false} would still be read as
         * the literal. The parser skips package-scope {@code const} /
         * {@code var}, so they are found here by a token scan at brace depth
         * 0. Inside a {@code ( ... )} group a spec starts at the group's first
         * token, after {@code ;}, and at the first token of a line when Go
         * would have inserted a semicolon there.
         */
        void checkPackageScopePredeclared() {
            int depth = 0;
            for (int i = 0; i < tokens.size(); i++) {
                Token t = tokens.get(i);
                if (t.kind == Tok.LBRACE) depth++;
                else if (t.kind == Tok.RBRACE) depth--;
                if (depth != 0 || t.kind != Tok.IDENT) continue;
                if (t.value.equals("func") && isNameAt(i + 1)) {
                    checkPredeclaredNames(i + 1);
                } else if (t.value.equals("const") || t.value.equals("var") || t.value.equals("type")) {
                    if (i + 1 < tokens.size() && tokens.get(i + 1).kind == Tok.LPAREN) {
                        int pd = 1;
                        boolean specStart = true;
                        for (int j = i + 2; j < tokens.size() && pd > 0; j++) {
                            Token u = tokens.get(j);
                            Token prev = tokens.get(j - 1);
                            if (pd == 1 && (specStart || (u.line > prev.line && endsStatement(prev)))) checkPredeclaredNames(j);
                            specStart = false;
                            if (u.kind == Tok.LPAREN) pd++;
                            else if (u.kind == Tok.RPAREN) pd--;
                            else if (u.kind == Tok.SEMICOLON && pd == 1) specStart = true;
                            i = j;
                        }
                    } else {
                        checkPredeclaredNames(i + 1);
                    }
                }
            }
        }

        private boolean isNameAt(int j) {
            return j < tokens.size() && tokens.get(j).kind == Tok.IDENT;
        }

        private static boolean endsStatement(Token t) {
            return switch (t.kind) {
                case IDENT, NUMBER, STRING, BACKTICK_STRING, RPAREN, RBRACKET, RBRACE -> true;
                default -> false;
            };
        }

        private void checkPredeclaredNames(int j) {
            if (!isNameAt(j)) return;
            while (true) {
                Token n = tokens.get(j);
                if (n.value.equals("true") || n.value.equals("false")) {
                    addError(LexDiag.at(fileName, n.line, n.col, goPredeclaredShadowMessage(n.value)));
                }
                if (j + 2 < tokens.size() && tokens.get(j + 1).kind == Tok.COMMA && isNameAt(j + 2)) j += 2;
                else break;
            }
        }

        /**
         * F-0717: refuse a line that starts by continuing the line above, and
         * a statement on the line of the {@code }} before it. F-0793, F-0038:
         * refuse {@code const} and {@code var (} inside a method.
         */
        void checkLineBreaks() {
            int depth = 0;
            for (int i = 1; i < tokens.size(); i++) {
                Token before = tokens.get(i - 1);
                Token tok = tokens.get(i);
                boolean word = tok.kind == Tok.IDENT;
                String message = null;
                if (before.inserted && i > 1 && tokens.get(i - 2).kind == Tok.IDENT
                    && tokens.get(i - 2).value.equals("return") && tok.kind != Tok.RBRACE && tok.kind != Tok.EOF) {
                    message = LexDiag.GO_RETURN_LINE_BREAK;
                } else if (before.inserted && List.of(Tok.PLUS, Tok.MINUS, Tok.STAR, Tok.AMP, Tok.CARET,
                    Tok.LPAREN, Tok.LBRACKET).contains(tok.kind)) {
                    message = LexDiag.GO_LINE_BREAK;
                } else if (depth > 0 && word && tok.value.equals("const")) {
                    message = LexDiag.GO_LOCAL_CONST;
                } else if (depth > 0 && before.kind == Tok.IDENT && before.value.equals("var") && tok.kind == Tok.LPAREN) {
                    message = LexDiag.GO_VAR_GROUP;
                } else if (before.kind == Tok.RBRACE && word && !tok.value.equals("else")) {
                    message = LexDiag.GO_GLUED_STATEMENTS;
                }
                if (message != null) addError(LexDiag.at(fileName, tok.line, tok.col, message));
                if (tok.kind == Tok.LBRACE) depth++;
                else if (tok.kind == Tok.RBRACE) depth--;
            }
        }

        ContractNode parseFile() {
            checkPackageScopePredeclared();
            checkLineBreaks();
            skipSemicolons();
            if (matchIdent("package")) {
                expect(Tok.IDENT);
                skipSemicolons();
            }
            while (checkIdent("import")) {
                skipImport();
                skipSemicolons();
            }

            String contractName = "";
            String parentClass = "";
            List<PropertyNode> properties = new ArrayList<>();
            List<FuncDecl> funcs = new ArrayList<>();
            boolean structFound = false;
            // N-490: the synthesized constructor is anchored at the contract's
            // `struct` keyword, not a fake 1:1.
            SourceLocation ctorLoc = new SourceLocation(fileName, 1, 0);

            while (!check(Tok.EOF)) {
                skipSemicolons();
                if (check(Tok.EOF)) break;

                if (checkIdent("type")) {
                    TypeDeclResult result = parseTypeDecl();
                    if (result != null) {
                        if (structFound) {
                            // F-010: exactly one contract struct; never merged.
                            addError(goMultipleContractsMessage(contractName, result.name));
                            continue;
                        }
                        contractName = result.name;
                        parentClass = result.parent;
                        properties = result.properties;
                        ctorLoc = result.structLoc;
                        structFound = true;
                    }
                } else if (checkIdent("func")) {
                    FuncDecl f = parseFuncDecl();
                    if (f != null) funcs.add(f);
                } else if (checkIdent("const") || checkIdent("var")) {
                    skipIgnoredDecl(advance());
                } else {
                    refuseNonDeclaration();
                }
            }
            reportStrayDirectives();
            checkRunarQualifiedCapture(funcs);

            if (!structFound) return null;

            // F-010: a method whose receiver (value or pointer) is not the
            // contract type is refused -- checked once the whole file is read,
            // so a method declared before the contract struct is judged the same way.
            List<MethodNode> methods = new ArrayList<>();
            for (FuncDecl f : funcs) {
                if (f.receiverType() != null && !f.receiverType().equals(contractName)) {
                    addError(goForeignReceiverMessage(f.goName(), f.receiverType(), contractName));
                    continue;
                }
                MethodNode m = f.method();
                if (m.name().equals("init") && !f.goName().equals("init") && m.params().isEmpty()) {
                    addError(LexDiag.at(m.sourceLocation().file(), m.sourceLocation().line(), m.sourceLocation().column(),
                        ConstructorWrites.INIT_EXPORTED_MESSAGE));
                    continue;
                }
                methods.add(m);
            }

            // Fold init() into property initializers.
            List<MethodNode> finalMethods = new ArrayList<>();
            for (MethodNode m : methods) {
                if (m.name().equals("init") && m.params().isEmpty()) {
                    for (Statement stmt : m.body()) {
                        boolean applied = false;
                        if (stmt instanceof AssignmentStatement as
                            && as.target() instanceof PropertyAccessExpr pae) {
                            for (int i = 0; i < properties.size(); i++) {
                                PropertyNode prop = properties.get(i);
                                if (prop.name().equals(pae.property())) {
                                    properties.set(i, new PropertyNode(
                                        prop.name(),
                                        prop.type(),
                                        prop.readonly(),
                                        as.value(),
                                        prop.sourceLocation(),
                                        prop.syntheticArrayChain(),
                                        prop.embedAlways()
                                    ));
                                    applied = true;
                                    break;
                                }
                            }
                        }
                        if (!applied) {
                            addError(LexDiag.at(stmt.sourceLocation().file(), stmt.sourceLocation().line(), stmt.sourceLocation().column(),
                                ConstructorWrites.INIT_STATEMENT_MESSAGE));
                        }
                    }
                } else {
                    finalMethods.add(m);
                }
            }
            methods = finalMethods;

            // Auto-generated constructor (only non-initialised properties).
            List<ParamNode> constructorParams = new ArrayList<>();
            List<Expression> superArgs = new ArrayList<>();
            for (PropertyNode p : properties) {
                if (p.initializer() != null) continue;
                constructorParams.add(new ParamNode(p.name(), p.type()));
                superArgs.add(new Identifier(p.name()));
            }
            SourceLocation synthLoc = ctorLoc;
            List<Statement> constructorBody = new ArrayList<>();
            constructorBody.add(new ExpressionStatement(
                new CallExpr(new Identifier("super"), superArgs),
                synthLoc
            ));
            for (PropertyNode p : properties) {
                if (p.initializer() != null) continue;
                constructorBody.add(new AssignmentStatement(
                    new PropertyAccessExpr(p.name()),
                    new Identifier(p.name()),
                    synthLoc
                ));
            }

            ParentClass parent = ParentClass.fromCanonical(parentClass);
            MethodNode constructor = new MethodNode(
                "constructor",
                constructorParams,
                constructorBody,
                Visibility.PUBLIC,
                synthLoc
            );
            return new ContractNode(contractName, parent, properties, constructor, methods, fileName);
        }

        void skipImport() {
            expectIdent("import");
            if (check(Tok.LPAREN)) {
                advance();
                int depth = 1;
                while (depth > 0 && !check(Tok.EOF)) {
                    if (check(Tok.LPAREN)) {
                        depth++;
                    } else if (check(Tok.RPAREN)) {
                        depth--;
                        if (depth == 0) {
                            advance();
                            break;
                        }
                    }
                    advance();
                }
            } else {
                if (check(Tok.IDENT) || check(Tok.DOT)) advance();
                if (check(Tok.STRING)) advance();
            }
        }

        // -- Type declaration --------------------------------------------

        static final class TypeDeclResult {
            final String name;
            final String parent;
            final List<PropertyNode> properties;
            /** N-490: the {@code struct} keyword, where the synthesized constructor is anchored. */
            final SourceLocation structLoc;

            TypeDeclResult(String name, String parent, List<PropertyNode> properties, SourceLocation structLoc) {
                this.name = name;
                this.parent = parent;
                this.properties = properties;
                this.structLoc = structLoc;
            }
        }

        /** Whether {@code runar.<Base>} starts {@code at} tokens ahead. */
        private boolean isBaseAt(int at) {
            return "runar".equals(peekAt(at).value) && peekAt(at + 1).kind == Tok.DOT
                && Set.of("SmartContract", "StatefulSmartContract", "UnsafeSmartContract").contains(peekAt(at + 2).value);
        }

        /** Whether Go puts a {@code ;} at the line break before the token {@code at} ahead. */
        private boolean breaksAt(int at) {
            return peekAt(at).line > peekAt(at - 1).line && endsStatement(peekAt(at - 1));
        }

        private boolean endsFieldAt(int at) {
            Tok k = peekAt(at).kind;
            return k == Tok.EOF || k == Tok.SEMICOLON || k == Tok.RBRACE || k == Tok.STRING || k == Tok.BACKTICK_STRING
                || breaksAt(at);
        }

        /**
         * F-0273: refuse every embedded field of a contract struct that is not
         * exactly {@code runar.<Base>} by value. A stateful base under a second
         * import name compiled as a stateless contract. The parser is at the
         * first token of the body and does not move. A struct without a base is
         * left alone: it is not the contract (F-010).
         */
        private void refuseOtherEmbeds() {
            List<Token> refused = new ArrayList<>();
            boolean hasBase = false;
            int i = 0;
            while (peekAt(i).kind != Tok.RBRACE && peekAt(i).kind != Tok.EOF) {
                Token t = peekAt(i);
                if (t.kind == Tok.SEMICOLON) {
                    i++;
                    continue;
                }
                boolean embedded = true; // or no field at all
                if (t.kind == Tok.STRING || t.kind == Tok.BACKTICK_STRING) {
                    embedded = false; // the tag of an embedded base
                } else if (t.kind == Tok.STAR && isBaseAt(i + 1)) {
                    hasBase = true;
                    embedded = false; // goPointerBaseMessage
                } else if (t.kind == Tok.IDENT && peekAt(i + 1).kind == Tok.DOT) {
                    hasBase |= isBaseAt(i);
                    embedded = !isBaseAt(i) || !endsFieldAt(i + 3);
                } else if (t.kind == Tok.IDENT) {
                    // `Name[int]` is embedded, `Name [2]int` is not.
                    int end = i + 1;
                    if (peekAt(end).kind == Tok.LBRACKET && !breaksAt(end)) {
                        while (!Set.of(Tok.RBRACKET, Tok.RBRACE, Tok.EOF).contains(peekAt(end).kind)) end++;
                        if (peekAt(end).kind == Tok.RBRACKET) end++;
                    }
                    embedded = endsFieldAt(end);
                }
                if (embedded) refused.add(t);
                int depth = 0;
                while (peekAt(i).kind != Tok.EOF) {
                    if (embedded && isBaseAt(i)) hasBase = true; // `(runar.<Base>)`
                    Tok k = peekAt(i).kind;
                    if (k == Tok.LPAREN || k == Tok.LBRACKET || k == Tok.LBRACE) depth++;
                    else if (k == Tok.RPAREN || k == Tok.RBRACKET || k == Tok.RBRACE) depth--;
                    i++;
                    Tok next = peekAt(i).kind;
                    if (depth <= 0 && (next == Tok.SEMICOLON || next == Tok.RBRACE || next == Tok.EOF || breaksAt(i))) break;
                }
            }
            if (!hasBase) return;
            for (Token t : refused) addError(LexDiag.at(fileName, t.line, t.col, GO_EMBEDDED_FIELD));
        }

        TypeDeclResult parseTypeDecl() {
            Token typeTok = advance();
            if (check(Tok.LPAREN)) {
                skipIgnoredDecl(typeTok);
                return null;
            }
            Token nameTok = expect(Tok.IDENT);
            String typeName = nameTok.value;

            SourceLocation structLoc = loc();
            if (!matchIdent("struct")) {
                skipIgnoredDecl(typeTok);
                return null;
            }

            expect(Tok.LBRACE);

            refuseOtherEmbeds();
            String parentClass = "";
            String firstBase = null; // F-0742
            List<PropertyNode> properties = new ArrayList<>();

            while (!check(Tok.RBRACE) && !check(Tok.EOF)) {
                skipSemicolons();
                if (check(Tok.RBRACE)) break;

                SourceLocation fieldLoc = loc();

                if (check(Tok.IDENT) && isEmbedField()) {
                    String embedName = parseEmbeddedType();
                    // F-0742: a second recognized base embedding is refused.
                    if ("SmartContract".equals(embedName) || "StatefulSmartContract".equals(embedName)
                        || "UnsafeSmartContract".equals(embedName)) {
                        if (firstBase != null) {
                            addError(LexDiag.at(fileName, fieldLoc.line(), fieldLoc.column(),
                                goSecondBaseMessage(firstBase, embedName)));
                        } else {
                            firstBase = embedName;
                        }
                    }
                    if ("SmartContract".equals(embedName)) {
                        parentClass = "SmartContract";
                    } else if ("StatefulSmartContract".equals(embedName)) {
                        parentClass = "StatefulSmartContract";
                    } else if ("UnsafeSmartContract".equals(embedName)) {
                        parentClass = "UnsafeSmartContract";
                    }
                    skipSemicolons();
                    continue;
                }

                // F-0273: a pointer embedding of a base is refused, not read as
                // the base with its `*` skipped. It counts as the base from here
                // on, so the refusal is the only diagnostic for it.
                if (check(Tok.STAR) && peekAt(1).kind == Tok.IDENT && "runar".equals(peekAt(1).value)
                    && peekAt(2).kind == Tok.DOT && peekAt(3).kind == Tok.IDENT
                    && Set.of("SmartContract", "StatefulSmartContract", "UnsafeSmartContract").contains(peekAt(3).value)) {
                    parentClass = peekAt(3).value;
                    addError(LexDiag.at(fileName, fieldLoc.line(), fieldLoc.column(), goPointerBaseMessage(parentClass)));
                    for (int i = 0; i < 4; i++) advance();
                    continue;
                }

                if (check(Tok.IDENT)) {
                    List<String> fieldNames = new ArrayList<>();
                    fieldNames.add(advance().value);
                    while (match(Tok.COMMA)) {
                        Token nt = expect(Tok.IDENT);
                        fieldNames.add(nt.value);
                    }
                    TypeNode fieldType = parseType();

                    // Struct tag. The `runar` key holds comma-separated options
                    // (N-093): `readonly`, and `embedAlways` — the native
                    // spelling of the `@embedAlways` directive — in any order.
                    boolean readonly = false;
                    boolean embedAlways = false;
                    if (check(Tok.STRING)) {
                        // F-0425: a double-quoted tag is refused: the compilers read it differently.
                        Token tagTok = advance();
                        addError(LexDiag.at(fileName, tagTok.line, tagTok.col,
                            "unsupported struct tag: a contract field's tag must be written in backquotes"));
                    } else if (check(Tok.BACKTICK_STRING)) {
                        Token tagTok = advance();
                        java.util.regex.Matcher runarTag = RUNAR_TAG.matcher(tagTok.value);
                        boolean known = runarTag.matches();
                        // `runar:""` spells a mutable field.
                        if (known && !runarTag.group(1).isBlank()) {
                            for (String o : runarTag.group(1).split(",", -1)) {
                                String option = o.trim();
                                if (option.equals("readonly")) readonly = true;
                                else if (option.equals("embedAlways")) embedAlways = true;
                                else known = false;
                            }
                        }
                        if (!known) {
                            addError(LexDiag.at(fileName, tagTok.line, tagTok.col, "unsupported struct tag `" + tagTok.value
                                + "` (expected runar:\"readonly\", runar:\"embedAlways\" or both in one tag)"));
                        }
                    }

                    for (String fname : fieldNames) {
                        String propName = idents.declare(fname, goFieldToCamel(fname));
                        properties.add(new PropertyNode(
                            propName,
                            fieldType,
                            readonly,
                            null,
                            fieldLoc,
                            null,
                            embedAlways
                        ));
                    }

                    skipSemicolons();
                    continue;
                }

                advance();
                skipSemicolons();
            }

            expect(Tok.RBRACE);

            if (parentClass.isEmpty()) return null;
            return new TypeDeclResult(typeName, parentClass, properties, structLoc);
        }

        boolean isEmbedField() {
            Token tok1 = peekAt(0);
            Token tok2 = peekAt(1);
            Token tok3 = peekAt(2);
            Token tok4 = peekAt(3);

            if (tok1.kind == Tok.IDENT && tok2.kind == Tok.DOT
                && tok3.kind == Tok.IDENT
                && (tok4.kind == Tok.SEMICOLON || tok4.kind == Tok.RBRACE
                    || tok4.kind == Tok.EOF || tok4.kind == Tok.BACKTICK_STRING)) {
                if (!tok1.value.isEmpty() && Character.isLowerCase(tok1.value.charAt(0))) {
                    return true;
                }
            }
            return false;
        }

        String parseEmbeddedType() {
            Token pkgTok = advance();
            expect(Tok.DOT);
            Token selTok = expect(Tok.IDENT);
            if (check(Tok.BACKTICK_STRING)) advance();
            if ("runar".equals(pkgTok.value)) return selTok.value;
            return pkgTok.value + "." + selTok.value;
        }

        // -- Type parsing -------------------------------------------------

        TypeNode parseType() {
            if (check(Tok.LBRACKET)) {
                Token openTok = advance();
                if (check(Tok.NUMBER)) {
                    Token sizeTok = advance();
                    int size;
                    try {
                        size = Integer.parseInt(sizeTok.value);
                    } catch (NumberFormatException ex) {
                        size = 0;
                        addError("line " + sizeTok.line + ": array size must be integer");
                    }
                    expect(Tok.RBRACKET);
                    TypeNode elem = nest.nested(this::parseType);
                    return new FixedArrayType(elem, size);
                }
                // F-0277: a slice is refused; it used to be typed as its
                // element, so `[]runar.Bigint` compiled as a bigint.
                expect(Tok.RBRACKET);
                int elemStart = pos;
                nest.nested(this::parseType);
                StringBuilder spelled = new StringBuilder("[]");
                for (int i = elemStart; i < pos && i < tokens.size(); i++) spelled.append(tokens.get(i).value);
                addError(LexDiag.at(fileName, openTok.line, openTok.col, goSliceTypeMessage(spelled.toString())));
                return new CustomType("unknown");
            }

            if (check(Tok.STAR)) {
                advance();
                return nest.nested(this::parseType);
            }

            Token tok = peek();
            if (tok.kind != Tok.IDENT) {
                addError("line " + tok.line + ": expected type name, got " + tok.value);
                advance();
                return new CustomType("unknown");
            }

            String name = tok.value;
            advance();

            if (check(Tok.DOT)) {
                advance();
                Token selTok = expect(Tok.IDENT);
                if ("runar".equals(name)) return mapGoType(selTok.value);
                return new CustomType(name + "." + selTok.value);
            }

            return mapGoType(name);
        }

        // -- Func declaration --------------------------------------------

        /**
         * Parse one {@code func}. The receiver type ({@code *} stripped, or null
         * for a free function) is checked against the contract in parseFile (F-010).
         */
        FuncDecl parseFuncDecl() {
            SourceLocation location = loc();
            // N-093: the `//runar:sighash` directives directly above this func.
            int funcTokenIndex = pos;
            expectIdent("func");

            boolean hasReceiver = false;
            String receiverType = null;
            String localReceiverName = "";

            if (check(Tok.LPAREN)) {
                int saved = pos;
                if (looksLikeReceiver()) {
                    hasReceiver = true;
                    pos = saved;
                    expect(Tok.LPAREN);
                    Token recvTok = expect(Tok.IDENT);
                    if (check(Tok.RPAREN)) {
                        // N-018: unnamed receiver `(Type)` -- the only
                        // identifier is the type. Real Go forbids
                        // referencing it in the method body at all, so no
                        // name is bound.
                        localReceiverName = "";
                        receiverType = recvTok.value;
                    } else {
                        localReceiverName = recvTok.value;
                        match(Tok.STAR);
                        Token typeTok = expect(Tok.IDENT);
                        receiverType = typeTok.value;
                    }
                    expect(Tok.RPAREN);
                } else {
                    pos = saved;
                }
            }

            Token nameTok = expect(Tok.IDENT);
            String funcName = nameTok.value;

            this.receiverName = hasReceiver ? localReceiverName : "";

            Visibility visibility;
            if (hasReceiver) {
                visibility = Character.isUpperCase(funcName.charAt(0)) ? Visibility.PUBLIC : Visibility.PRIVATE;
            } else {
                // Standalone functions: skip init and main. F-010: an exported
                // standalone function is a private helper, as in the TS reference.
                if ("init".equals(funcName) || "main".equals(funcName)) {
                    // N-093: refused as on a private func, as the TS
                    // reference (which parses these as private helpers) does.
                    SighashDirective.Result skipped = SighashDirective.resolveNativeSighash(
                        goFieldToCamel(funcName), false, takeSighashDirectives(funcTokenIndex));
                    if (skipped != null && skipped.isError()) addError(skipped.error());
                    skipFuncBody();
                    return null;
                }
                visibility = Visibility.PRIVATE;
            }

            String methodName = idents.declare(funcName, goFieldToCamel(funcName));
            List<ParamNode> params = parseFuncParams();

            TypeNode declaredReturn = null;
            if (!check(Tok.LBRACE)) {
                // D12 FE-F4: the declared type is kept on the method.
                declaredReturn = checkReturnType(methodName, visibility == Visibility.PUBLIC);
                skipReturnType();
            }
            List<Statement> body = parseBlock();

            SighashDirective.Result sighash = SighashDirective.resolveNativeSighash(
                methodName, visibility == Visibility.PUBLIC, takeSighashDirectives(funcTokenIndex));
            if (sighash != null && sighash.isError()) addError(sighash.error());

            return new FuncDecl(new MethodNode(methodName, params, body, visibility, location,
                sighash == null || sighash.isError() ? null : sighash.value(), null, declaredReturn),
                funcName, receiverType);
        }

        /**
         * N-093: the flag specs of the {@code //runar:sighash} directives
         * attached to the declaration starting at token {@code tokenIndex}
         * ({@code null} for a malformed one).
         */
        List<String> takeSighashDirectives(int tokenIndex) {
            List<String> specs = new ArrayList<>();
            for (GoDirective d : directives) {
                if (d.tokenIndex() != tokenIndex || !d.name().equals("sighash")) continue;
                consumedDirectives.add(d);
                specs.add(d.args().isEmpty() || GO_SIGHASH_ARGS.matcher(d.args()).matches() ? d.args() : null);
            }
            return specs;
        }

        /** N-093: refuse every directive that is unknown or attached to no func. */
        /** F-0187: every {@code runar.<member>} expression reference, in source order. */
        final List<Token> runarRefs = new ArrayList<>();

        /**
         * F-0187: a {@code runar.}-qualified call never binds a contract
         * function. In Go, {@code runar.X} can only be the runar package's
         * {@code X}, but the parsers drop the qualifier, so a contract function
         * spelled {@code X} captured the call in some tiers
         * ({@code runar.PubKey(a)} next to {@code func PubKey},
         * {@code runar.Bn254FieldNegP} next to {@code func Bn254FieldNegP}) and
         * not in others. Refuse every such pair, comparing names ignoring case
         * and underscores. A name spelled like a built-in is left to F-0033's
         * validator rule, which already refuses it.
         */
        void checkRunarQualifiedCapture(List<FuncDecl> funcs) {
            Map<String, String> byKey = new HashMap<>();
            for (FuncDecl f : funcs) byKey.putIfAbsent(BuiltinArity.lookalikeKey(f.goName()), f.goName());
            Set<String> reported = new java.util.HashSet<>();
            for (Token ref : runarRefs) {
                String key = BuiltinArity.lookalikeKey(ref.value);
                String fn = byKey.get(key);
                if (fn == null || BuiltinArity.isBuiltinLookalikeName(ref.value) || !reported.add(key)) continue;
                addError(fileName + ":" + ref.line + ":" + ref.col + ": " + runarQualifiedCaptureMessage(fn, ref.value));
            }
        }

        void reportStrayDirectives() {
            for (GoDirective d : directives) {
                if (consumedDirectives.contains(d)) continue;
                addError(d.name().equals("sighash")
                    ? SighashDirective.lostDirectiveMessage("@sighash")
                    : SighashDirective.unknownGoDirectiveMessage(d.name() + d.args()));
            }
        }

        boolean looksLikeReceiver() {
            int saved = pos;
            advance();
            if (!check(Tok.IDENT)) {
                pos = saved;
                return false;
            }
            advance();
            if (check(Tok.STAR)) {
                advance();
                if (check(Tok.IDENT)) {
                    advance();
                    if (check(Tok.RPAREN)) {
                        advance();
                        boolean result = check(Tok.IDENT);
                        pos = saved;
                        return result;
                    }
                }
            } else if (check(Tok.IDENT)) {
                advance();
                if (check(Tok.RPAREN)) {
                    advance();
                    boolean result = check(Tok.IDENT);
                    pos = saved;
                    return result;
                }
            } else if (check(Tok.RPAREN)) {
                // N-018: unnamed receiver `(Type)` -- only the type, no
                // receiver name.
                advance();
                boolean result = check(Tok.IDENT);
                pos = saved;
                return result;
            }
            pos = saved;
            return false;
        }

        List<ParamNode> parseFuncParams() {
            expect(Tok.LPAREN);
            List<ParamNode> params = new ArrayList<>();

            while (!check(Tok.RPAREN) && !check(Tok.EOF)) {
                List<String> names = new ArrayList<>();
                Token nameTok = expect(Tok.IDENT);
                checkReceiverShadow(nameTok);
                names.add(nameTok.value);

                while (match(Tok.COMMA)) {
                    if (isParamNameBeforeType()) {
                        Token nt = expect(Tok.IDENT);
                        checkReceiverShadow(nt);
                        names.add(nt.value);
                    } else {
                        break;
                    }
                }

                TypeNode paramType = parseType();
                for (String pname : names) {
                    params.add(new ParamNode(idents.declare(pname, goFieldToCamel(pname)), paramType));
                }

                if (!match(Tok.COMMA)) break;
            }

            expect(Tok.RPAREN);
            return params;
        }

        boolean isParamNameBeforeType() {
            if (!check(Tok.IDENT)) return false;
            Token tok = peekAt(0);
            Token tok2 = peekAt(1);

            if ("runar".equals(tok.value)
                || GO_TYPE_MAP.containsKey(tok.value)
                || GO_NATIVE_TYPE_MAP.containsKey(tok.value)) {
                return false;
            }
            if (tok2.kind == Tok.DOT) return false;
            if (Character.isUpperCase(tok.value.charAt(0)) && tok2.kind != Tok.COMMA) {
                return false;
            }
            if (tok2.kind == Tok.COMMA || tok2.kind == Tok.RPAREN) {
                return Character.isLowerCase(tok.value.charAt(0));
            }
            return Character.isLowerCase(tok.value.charAt(0));
        }

        /**
         * N-331: the AST keeps no return type, so a result type that is not a
         * Rúnar type is refused where it is spelled: a single type, or each
         * entry of a parenthesised result list (named or not). The rest is
         * left to {@link #skipReturnType()}. D12 FE-F4: returns the declared
         * type of a single (unparenthesised) result, else null.
         */
        TypeNode checkReturnType(String methodName, boolean isPublic) {
            if (check(Tok.LPAREN)) {
                advance();
                while (!check(Tok.RPAREN) && !check(Tok.LBRACE) && !check(Tok.EOF)) {
                    Token next = peekAt(1);
                    if (check(Tok.IDENT) && next.kind != Tok.DOT && next.kind != Tok.COMMA && next.kind != Tok.RPAREN) {
                        // result name. F-0272 / F-0274 round 2: a named result is
                        // a binding like a parameter, so the same checks apply.
                        checkReceiverShadow(advance());
                    }
                    String unknownReturn = LexDiag.unknownReturnType(parseType(), methodName, isPublic);
                    if (unknownReturn != null) addError(unknownReturn);
                    if (!match(Tok.COMMA)) break;
                }
                match(Tok.RPAREN);
                return null;
            } else {
                TypeNode returnType = parseType();
                String unknownReturn = LexDiag.unknownReturnType(returnType, methodName, isPublic);
                if (unknownReturn != null) addError(unknownReturn);
                return MethodNode.declaredReturnType(returnType);
            }
        }

        void skipReturnType() {
            if (check(Tok.LPAREN)) {
                advance();
                int depth = 1;
                while (depth > 0 && !check(Tok.EOF)) {
                    if (check(Tok.LPAREN)) depth++;
                    else if (check(Tok.RPAREN)) depth--;
                    advance();
                }
            } else {
                while (!check(Tok.LBRACE) && !check(Tok.EOF)) advance();
            }
        }

        void skipFuncBody() {
            if (check(Tok.LPAREN)) {
                advance();
                int depth = 1;
                while (depth > 0 && !check(Tok.EOF)) {
                    if (check(Tok.LPAREN)) depth++;
                    else if (check(Tok.RPAREN)) depth--;
                    advance();
                }
            }
            if (!check(Tok.LBRACE)) skipReturnType();
            if (check(Tok.LBRACE)) {
                advance();
                int depth = 1;
                while (depth > 0 && !check(Tok.EOF)) {
                    if (check(Tok.LBRACE)) depth++;
                    else if (check(Tok.RBRACE)) depth--;
                    advance();
                }
            }
            skipSemicolons();
        }

        /**
         * F-0256: consume the rest of one package-scope {@code const} /
         * {@code var} / non-contract {@code type} declaration ({@code first}
         * is its keyword), up to a {@code ;} or a line break where Go inserts
         * one. A declaration that starts inside it means that it is
         * unfinished: that is refused, or the declaration would vanish with it.
         */
        void skipIgnoredDecl(Token first) {
            Token prev = first;
            int depth = 0;
            while (true) {
                Token t = peek();
                boolean complete = prev != first && endsStatement(prev);
                if (depth == 0 && complete && t.line > prev.line) return;
                boolean closes = t.kind == Tok.RPAREN || t.kind == Tok.RBRACKET || t.kind == Tok.RBRACE;
                if (t.kind == Tok.EOF || (depth == 0 && (closes || t.kind == Tok.SEMICOLON))) {
                    if (depth > 0 || !complete) refuseUnfinishedDecl(first);
                    return;
                }
                if (startsFuncDecl() || (depth == 0 && t.kind == Tok.IDENT
                    && List.of("type", "const", "var", "import", "package").contains(t.value))) {
                    refuseUnfinishedDecl(first);
                    return;
                }
                if (t.kind == Tok.LPAREN || t.kind == Tok.LBRACKET || t.kind == Tok.LBRACE) depth++;
                else if (closes) depth--;
                prev = advance();
            }
        }

        /** F-0256: at {@code func Name} or {@code func (...) Name(}, which only a declaration has. */
        private boolean startsFuncDecl() {
            if (!checkIdent("func")) return false;
            int i = pos + 1;
            if (i < tokens.size() && tokens.get(i).kind == Tok.LPAREN) {
                int depth = 0;
                do {
                    if (i >= tokens.size() || tokens.get(i).kind == Tok.EOF) return false;
                    if (tokens.get(i).kind == Tok.LPAREN) depth++;
                    else if (tokens.get(i).kind == Tok.RPAREN) depth--;
                    i++;
                } while (depth > 0);
                return isNameAt(i) && i + 1 < tokens.size() && tokens.get(i + 1).kind == Tok.LPAREN;
            }
            return isNameAt(i);
        }

        private void refuseUnfinishedDecl(Token first) {
            Token t = peek();
            addError(LexDiag.at(fileName, t.line, t.col, "unexpected " + (t.kind == Tok.EOF ? "end of file" : t.value)
                + " in the " + first.value + " declaration at line " + first.line));
        }

        /**
         * F-0256: the current token begins no top-level declaration. Report
         * it, as go/parser does, and resume at the next one. It used to be
         * skipped, so a stray {@code }} ended a method early and the
         * statements after it, a signature check included, vanished.
         */
        void refuseNonDeclaration() {
            Token t = peek();
            addError(LexDiag.at(fileName, t.line, t.col, "expected declaration, found " + t.value));
            do {
                advance();
            } while (!check(Tok.EOF) && !checkIdent("func") && !checkIdent("type") && !checkIdent("const") && !checkIdent("var"));
        }

        // -- Block / statements ------------------------------------------

        List<Statement> parseBlock() {
            expect(Tok.LBRACE);
            List<Statement> stmts = new ArrayList<>();
            while (!check(Tok.RBRACE) && !check(Tok.EOF)) {
                skipStatementSeparators();
                if (check(Tok.RBRACE) || check(Tok.EOF)) break;
                // N-153: a `{` cannot start a statement (no block statement,
                // and not a brace composite literal). Refuse it, as the TS
                // reference does, and skip the balanced braces.
                if (check(Tok.LBRACE)) {
                    addError("Unexpected token in expression: '{'");
                    int depth = 0;
                    do {
                        Tok kind = advance().kind;
                        if (kind == Tok.LBRACE) depth++;
                        else if (kind == Tok.RBRACE) depth--;
                    } while (depth > 0 && !check(Tok.EOF));
                    continue;
                }
                Statement s = parseStatement();
                if (s != null) stmts.add(s);
            }
            expect(Tok.RBRACE);
            skipStatementSeparators();
            return stmts;
        }

        /**
         * N-153: a {@code ;} that ends a statement on the same line separates
         * it from the next one (what go/parser accepts; an inserted newline
         * {@code ;} always does). Any other {@code ;} -- at the start of a
         * block, after another {@code ;}, or on a later line than the token
         * before it -- is an EMPTY statement, which the TS reference and the
         * Go tier refuse.
         */
        void skipStatementSeparators() {
            Token before = pos > 0 ? tokens.get(pos - 1) : null;
            if (before != null && before.line == peek().line
                && before.kind != Tok.LBRACE && before.kind != Tok.RBRACE && before.kind != Tok.SEMICOLON
                && !check(Tok.RBRACE) && !check(Tok.SEMICOLON) && !check(Tok.EOF)) {
                errors.add(LexDiag.at(fileName, peek().line, peek().col, LexDiag.GO_GLUED_STATEMENTS));
            }
            while (check(Tok.SEMICOLON)) {
                Token prev = pos > 0 ? tokens.get(pos - 1) : null;
                boolean separates = prev != null
                    && prev.kind != Tok.LBRACE && prev.kind != Tok.SEMICOLON
                    && prev.line == peek().line;
                if (!separates) addError("Unexpected token in expression: ';'");
                advance();
            }
        }

        Statement parseStatement() {
            return nest.nested(this::parseStatementInner);
        }

        Statement parseStatementInner() {
            SourceLocation location = loc();
            if (checkIdent("if")) return parseIf(location);
            if (checkIdent("for")) return parseFor(location);
            if (checkIdent("return")) return parseReturn(location);
            // A `const` was refused by checkLineBreaks and is read as a `var`.
            if (checkIdent("var") || checkIdent("const")) return parseVarDecl(location);
            return parseExprStatement(location, true);
        }

        Statement parseIf(SourceLocation loc) {
            expectIdent("if");
            Expression condition = parseExpression();
            List<Statement> thenBlock = parseBlock();
            List<Statement> elseBlock = null;
            // F-0743: Go ends the if statement at a line break after `}` (an
            // inserted `;`, if any, sits between them) or at a source `;`, so
            // an `else` after either is not this statement's branch.
            if (checkIdent("else")) {
                int j = pos - 1;
                boolean explicitSemi = false;
                while (j > 0 && tokens.get(j).kind == Tok.SEMICOLON) {
                    explicitSemi |= !tokens.get(j).inserted;
                    j--;
                }
                Token elseTok = peek();
                if (explicitSemi || elseTok.line != tokens.get(j).line) {
                    addError(LexDiag.at(fileName, elseTok.line, elseTok.col, goElseNewlineMessage()));
                }
            }
            if (matchIdent("else")) {
                if (checkIdent("if")) {
                    SourceLocation elifLoc = loc();
                    // F-213 A1: an else-if is a statement of the else branch.
                    Statement elif = nest.nested(() -> parseIf(elifLoc));
                    elseBlock = new ArrayList<>();
                    elseBlock.add(elif);
                } else {
                    elseBlock = parseBlock();
                }
            }
            return new IfStatement(condition, thenBlock, elseBlock, loc);
        }

        Statement parseFor(SourceLocation loc) {
            expectIdent("for");
            if (check(Tok.LBRACE)) {
                List<Statement> body = parseBlock();
                return new ForStatement(null, null, null, body, loc);
            }

            if (hasSemicolonBeforeBrace()) {
                // F-0276: a present initializer must be a declaration; any
                // other statement used to be dropped (a null init is also how
                // an omitted one is spelled).
                Token initTok = peek();
                int before = errors.size();
                Statement initStmt = parseSimpleStatement(loc);
                VariableDeclStatement initDecl = (initStmt instanceof VariableDeclStatement v) ? v : null;
                if (initDecl == null && (initStmt != null || errors.size() == before)) {
                    addError(LexDiag.at(fileName, initTok.line, initTok.col, GO_FOR_INIT_MESSAGE));
                }
                expect(Tok.SEMICOLON);

                Expression cond = parseExpression();
                expect(Tok.SEMICOLON);

                Statement update = parseSimpleStatement(loc);
                List<Statement> body = parseBlock();
                return new ForStatement(initDecl, cond, update, body, loc);
            } else {
                Expression cond = parseExpression();
                List<Statement> body = parseBlock();
                return new ForStatement(null, cond, null, body, loc);
            }
        }

        boolean hasSemicolonBeforeBrace() {
            int saved = pos;
            int depth = 0;
            while (saved < tokens.size()) {
                Token tok = tokens.get(saved);
                if (tok.kind == Tok.LPAREN) depth++;
                else if (tok.kind == Tok.RPAREN) depth--;
                else if (tok.kind == Tok.SEMICOLON && depth == 0) return true;
                else if (tok.kind == Tok.LBRACE && depth == 0) return false;
                else if (tok.kind == Tok.EOF) return false;
                saved++;
            }
            return false;
        }

        Statement parseSimpleStatement(SourceLocation loc) {
            return parseExprStatement(loc, false);
        }

        Statement parseReturn(SourceLocation loc) {
            expectIdent("return");
            Expression value = null;
            if (!check(Tok.SEMICOLON) && !check(Tok.RBRACE) && !check(Tok.EOF)) {
                value = parseExpression();
            }
            match(Tok.SEMICOLON);
            return new ReturnStatement(value, loc);
        }

        Statement parseVarDecl(SourceLocation loc) {
            advance(); // var
            Token nameTok = expect(Tok.IDENT);
            checkReceiverShadow(nameTok);
            String varName = idents.declare(nameTok.value, goFieldToCamel(nameTok.value));

            TypeNode typeNode = null;
            if (!check(Tok.ASSIGN)) typeNode = parseType();

            Expression init = null;
            if (match(Tok.ASSIGN)) init = parseExpression();
            if (init == null) {
                // F-0260: `var x T` is refused (spec/grammar.md requires an
                // initializer; the Go reference refuses `var` without one); the
                // zero placeholder only keeps the AST well-formed after the error.
                addError(LexDiag.missingInitializer(loc, nameTok.value));
                init = new BigIntLiteral(BigInteger.ZERO);
            }

            match(Tok.SEMICOLON);
            return new VariableDeclStatement(varName, typeNode, init, loc);
        }

        Statement parseExprStatement(SourceLocation loc, boolean consumeSemis) {
            Token targetTok = peek();
            int targetPos = pos;
            Expression expr = parseExpression();
            if (expr == null) {
                advance();
                if (consumeSemis) match(Tok.SEMICOLON);
                return null;
            }

            // Short variable declaration: name := expr
            if (match(Tok.COLONEQ)) {
                // F-0718: only a name may stand on the left. `c.Count := x`
                // became a declaration with an empty name, dropping the state
                // write.
                if (pos - 1 != targetPos + 1 || targetTok.kind != Tok.IDENT) {
                    addError(LexDiag.at(fileName, targetTok.line, targetTok.col,
                        "the left side of := must be an identifier"));
                }
                Expression init = parseExpression();
                String name = "";
                if (expr instanceof Identifier id) {
                    name = id.name();
                    if (targetTok.kind == Tok.IDENT) {
                        checkReceiverShadow(targetTok);
                        idents.declare(targetTok.value, name);
                    }
                } else if (targetTok.kind == Tok.IDENT && (targetTok.value.equals("true") || targetTok.value.equals("false"))) {
                    // F-0274: `true := x` declares a name in Go; refused.
                    checkReceiverShadow(targetTok);
                    name = targetTok.value;
                }
                if (consumeSemis) match(Tok.SEMICOLON);
                return new VariableDeclStatement(name, null, init, loc);
            }

            // Plain assignment
            if (match(Tok.ASSIGN)) {
                Expression value = parseExpression();
                if (consumeSemis) match(Tok.SEMICOLON);
                return new AssignmentStatement(expr, value, loc);
            }

            // Compound assignments
            Tok[] compoundTokens = {Tok.PLUSEQ, Tok.MINUSEQ, Tok.STAREQ, Tok.SLASHEQ, Tok.PERCENTEQ};
            Expression.BinaryOp[] compoundOps = {
                Expression.BinaryOp.ADD, Expression.BinaryOp.SUB,
                Expression.BinaryOp.MUL, Expression.BinaryOp.DIV, Expression.BinaryOp.MOD
            };
            for (int i = 0; i < compoundTokens.length; i++) {
                if (match(compoundTokens[i])) {
                    Expression right = parseExpression();
                    if (consumeSemis) match(Tok.SEMICOLON);
                    Expression value = new BinaryExpr(compoundOps[i], expr, right);
                    return new AssignmentStatement(expr, value, loc);
                }
            }

            // Postfix increment/decrement
            if (match(Tok.PLUSPLUS)) {
                if (consumeSemis) match(Tok.SEMICOLON);
                return new ExpressionStatement(new IncrementExpr(expr, false), loc);
            }
            if (match(Tok.MINUSMINUS)) {
                if (consumeSemis) match(Tok.SEMICOLON);
                return new ExpressionStatement(new DecrementExpr(expr, false), loc);
            }

            if (consumeSemis) match(Tok.SEMICOLON);
            return new ExpressionStatement(expr, loc);
        }

        // -- Expressions --------------------------------------------------

        Expression parseExpression() {
            return nest.nested(this::parseExpressionInner);
        }

        Expression parseExpressionInner() {
            Expression expr = parseOr();
            // N-056: refuse an unparenthesised operand edge that groups
            // differently under Go precedence; nested ( ... ) groups were
            // checked by their own parseExpression call and are atoms here.
            Deque<Expression> work = new ArrayDeque<>();
            work.push(expr);
            while (!work.isEmpty()) {
                if (!(work.pop() instanceof BinaryExpr e) || goAtoms.contains(e)) continue;
                if (e.left() instanceof BinaryExpr l && !goAtoms.contains(l)) {
                    if (isGoAmbiguousPrecedence(l.op(), e.op())) {
                        addError(atLeftmost(e, goAmbiguousPrecedenceMessage(l.op(), e.op())));
                        return expr;
                    }
                    work.push(l);
                }
                if (e.right() instanceof BinaryExpr r && !goAtoms.contains(r)) {
                    if (isGoAmbiguousPrecedence(e.op(), r.op())) {
                        addError(atLeftmost(e, goAmbiguousPrecedenceMessage(e.op(), r.op())));
                        return expr;
                    }
                    work.push(r);
                }
            }
            return expr;
        }

        /** N-233: {@code message} located at the first token of {@code e}. */
        String atLeftmost(BinaryExpr e, String message) {
            Expression leftmost = e;
            while (leftmost instanceof BinaryExpr b && !goAtoms.contains(b)) leftmost = b.left();
            SourceLocation start = goStarts.get(leftmost);
            return start == null ? message : LexDiag.at(fileName, start.line(), start.column(), message);
        }

        Expression parseOr() {
            SourceLocation start = loc();
            Expression left = parseAnd();
            while (match(Tok.PIPEPIPE)) {
                Expression right = parseAnd();
                left = new BinaryExpr(Expression.BinaryOp.OR, left, right, start);
            }
            return left;
        }

        Expression parseAnd() {
            SourceLocation start = loc();
            Expression left = parseBitwiseOr();
            while (match(Tok.AMPAMP)) {
                Expression right = parseBitwiseOr();
                left = new BinaryExpr(Expression.BinaryOp.AND, left, right, start);
            }
            return left;
        }

        Expression parseBitwiseOr() {
            SourceLocation start = loc();
            Expression left = parseBitwiseXor();
            while (match(Tok.PIPE)) {
                Expression right = parseBitwiseXor();
                left = new BinaryExpr(Expression.BinaryOp.BIT_OR, left, right, start);
            }
            return left;
        }

        Expression parseBitwiseXor() {
            SourceLocation start = loc();
            Expression left = parseBitwiseAnd();
            while (match(Tok.CARET)) {
                Expression right = parseBitwiseAnd();
                left = new BinaryExpr(Expression.BinaryOp.BIT_XOR, left, right, start);
            }
            return left;
        }

        Expression parseBitwiseAnd() {
            SourceLocation start = loc();
            Expression left = parseEquality();
            while (match(Tok.AMP)) {
                Expression right = parseEquality();
                left = new BinaryExpr(Expression.BinaryOp.BIT_AND, left, right, start);
            }
            return left;
        }

        Expression parseEquality() {
            SourceLocation start = loc();
            Expression left = parseComparison();
            while (true) {
                if (match(Tok.EQEQ)) {
                    Expression right = parseComparison();
                    left = new BinaryExpr(Expression.BinaryOp.EQ, left, right, start);
                } else if (match(Tok.NOTEQ)) {
                    Expression right = parseComparison();
                    left = new BinaryExpr(Expression.BinaryOp.NEQ, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseComparison() {
            SourceLocation start = loc();
            Expression left = parseShift();
            while (true) {
                if (match(Tok.LT)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.LT, left, right, start);
                } else if (match(Tok.LTEQ)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.LE, left, right, start);
                } else if (match(Tok.GT)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.GT, left, right, start);
                } else if (match(Tok.GTEQ)) {
                    Expression right = parseShift();
                    left = new BinaryExpr(Expression.BinaryOp.GE, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseShift() {
            SourceLocation start = loc();
            Expression left = parseAdditive();
            while (true) {
                if (match(Tok.LSHIFT)) {
                    Expression right = parseAdditive();
                    left = new BinaryExpr(Expression.BinaryOp.SHL, left, right, start);
                } else if (match(Tok.RSHIFT)) {
                    Expression right = parseAdditive();
                    left = new BinaryExpr(Expression.BinaryOp.SHR, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseAdditive() {
            SourceLocation start = loc();
            Expression left = parseMultiplicative();
            while (true) {
                if (match(Tok.PLUS)) {
                    Expression right = parseMultiplicative();
                    left = new BinaryExpr(Expression.BinaryOp.ADD, left, right, start);
                } else if (match(Tok.MINUS)) {
                    Expression right = parseMultiplicative();
                    left = new BinaryExpr(Expression.BinaryOp.SUB, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseMultiplicative() {
            SourceLocation start = loc();
            Expression left = parseUnary();
            while (true) {
                if (match(Tok.STAR)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.MUL, left, right, start);
                } else if (match(Tok.SLASH)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.DIV, left, right, start);
                } else if (match(Tok.PERCENT)) {
                    Expression right = parseUnary();
                    left = new BinaryExpr(Expression.BinaryOp.MOD, left, right, start);
                } else {
                    break;
                }
            }
            return left;
        }

        Expression parseUnary() {
            SourceLocation start = loc();
            Expression expr = parseUnaryOperand();
            goStarts.put(expr, start);
            return expr;
        }

        Expression parseUnaryOperand() {
            SourceLocation opLoc = loc();
            if (match(Tok.MINUS)) {
                return new UnaryExpr(Expression.UnaryOp.NEG, nest.nested(this::parseUnary), opLoc);
            }
            if (match(Tok.BANG)) {
                return new UnaryExpr(Expression.UnaryOp.NOT, nest.nested(this::parseUnary), opLoc);
            }
            if (match(Tok.CARET)) {
                // Go uses ^ as unary bitwise NOT.
                return new UnaryExpr(Expression.UnaryOp.BIT_NOT, nest.nested(this::parseUnary), opLoc);
            }
            Expression expr = parsePostfix();
            goAtoms.add(expr); // N-056: an operand is an atom
            return expr;
        }

        Expression parsePostfix() {
            Expression expr = parsePrimary();
            while (true) {
                if (match(Tok.DOT)) {
                    Token propTok = expect(Tok.IDENT);
                    String propName = goFieldToCamel(propTok.value);

                    if (check(Tok.LPAREN)) {
                        List<Expression> args = parseCallArgs();
                        if (expr instanceof Identifier id && isReceiver(id.name())) {
                            expr = new CallExpr(
                                new MemberExpr(new Identifier("this"), propName),
                                args
                            );
                        } else {
                            expr = new CallExpr(new MemberExpr(expr, propName), args);
                        }
                    } else {
                        if (expr instanceof Identifier id && isReceiver(id.name())) {
                            expr = new PropertyAccessExpr(propName);
                        } else {
                            expr = new MemberExpr(expr, propName);
                        }
                    }
                } else if (check(Tok.LBRACKET)) {
                    advance();
                    Expression index = parseExpression();
                    expect(Tok.RBRACKET);
                    expr = new IndexAccessExpr(expr, index);
                } else if (check(Tok.LPAREN)) {
                    List<Expression> args = parseCallArgs();
                    expr = new CallExpr(expr, args);
                } else {
                    break;
                }
            }
            return expr;
        }

        boolean isReceiver(String name) {
            // N-018: this must be an exact match on the actual declared
            // receiver name, never a hardcoded "c"/"self" -- that wrongly
            // turned ANY same-spelled parameter or local into a
            // self-reference even when the receiver was named something
            // else, or unnamed (receiverName == "", which real Go forbids
            // referencing at all).
            return !receiverName.isEmpty() && name.equals(receiverName);
        }

        Expression parsePrimary() {
            Token tok = peek();

            if (tok.kind == Tok.NUMBER) {
                advance();
                return parseNumberLiteral(tok.value);
            }
            // N-448: a bare non-empty literal is refused (natively ASCII text, to
            // the compiler hex). Exempt: "" and a runar.Asm body.
            // N-439: a raw (backtick) literal is its text verbatim with carriage
            // returns discarded (Go spec), then goes through the hex check.
            if (tok.kind == Tok.STRING || tok.kind == Tok.BACKTICK_STRING) {
                int idx = pos;
                advance();
                String value = tok.kind == Tok.STRING ? tok.value : tok.value.replace("\r", "");
                if (!value.isEmpty() && !bareLiteralOk.contains(idx)) {
                    addError(LexDiag.at(fileName, tok.line, tok.col, LexDiag.goBareStringLiteral(value)));
                }
                return new ByteStringLiteral(value, new SourceLocation(fileName, tok.line, tok.col));
            }
            if (tok.kind == Tok.IDENT) {
                advance();
                String name = tok.value;

                if ("true".equals(name)) return new BoolLiteral(true);
                if ("false".equals(name)) return new BoolLiteral(false);

                if ("runar".equals(name) && check(Tok.DOT)) {
                    advance();
                    Token selTok = expect(Tok.IDENT);
                    String selName = selTok.value;
                    runarRefs.add(selTok);

                    if (("Int".equals(selName) || "Bigint".equals(selName)
                        || "BigintBig".equals(selName) || "Bool".equals(selName))
                        && check(Tok.LPAREN)) {
                        List<Expression> args = parseCallArgs();
                        if (args.size() == 1) return args.get(0);
                        // F-0749: a wrong-arity conversion used to become the
                        // literal 0 with no diagnostic, so
                        // `runar.Int(x, x) == c.K` compiled to a script that
                        // never reads K.
                        addError(LexDiag.at(fileName, tok.line, tok.col,
                            "runar." + selName + "() expects exactly 1 argument, got " + args.size()));
                        return new BigIntLiteral(BigInteger.ZERO);
                    }

                    Expression.BinaryOp bigOp = GO_BIGINTBIG_OPS.get(selName);
                    if (bigOp != null && check(Tok.LPAREN)) {
                        List<Expression> args = parseCallArgs();
                        if (args.size() == 2) {
                            return new BinaryExpr(bigOp, args.get(0), args.get(1));
                        }
                    }

                    // N-448: runar.HexToBytes("deadbeef") is the explicit hex spelling.
                    if ("HexToBytes".equals(selName) && check(Tok.LPAREN)) {
                        Token argTok = pos + 1 < tokens.size() ? tokens.get(pos + 1) : null;
                        Token closeTok = pos + 2 < tokens.size() ? tokens.get(pos + 2) : null;
                        if (argTok != null && (argTok.kind == Tok.STRING || argTok.kind == Tok.BACKTICK_STRING)
                            && closeTok != null && closeTok.kind == Tok.RPAREN) {
                            advance(); // '('
                            advance(); // literal
                            advance(); // ')'
                            return new ByteStringLiteral(argTok.kind == Tok.STRING
                                ? argTok.value : argTok.value.replace("\r", ""),
                                new SourceLocation(fileName, argTok.line, argTok.col));
                        }
                        addError(LexDiag.at(fileName, tok.line, tok.col,
                            "runar.HexToBytes expects a single string literal argument"));
                    }

                    // N-448: the first argument of runar.Asm(...) is an opcode body.
                    if ("Asm".equals(selName) && check(Tok.LPAREN) && pos + 1 < tokens.size()
                        && (tokens.get(pos + 1).kind == Tok.STRING || tokens.get(pos + 1).kind == Tok.BACKTICK_STRING)) {
                        bareLiteralOk.add(pos + 1);
                    }

                    if ("ByteString".equals(selName) && check(Tok.LPAREN)) {
                        int savedPos = pos;
                        advance(); // consume '('
                        if (check(Tok.STRING) || check(Tok.BACKTICK_STRING)) {
                            Token strTok = advance();
                            if (check(Tok.RPAREN)) {
                                advance();
                                // N-437: a raw string is its text verbatim as UTF-8,
                                // carriage returns discarded (Go spec).
                                String bytes = strTok.kind == Tok.BACKTICK_STRING
                                    ? new String(strTok.value.replace("\r", "").getBytes(java.nio.charset.StandardCharsets.UTF_8),
                                        java.nio.charset.StandardCharsets.ISO_8859_1)
                                    : (strTok.raw != null ? strTok.raw : strTok.value);
                                String hex = bytesToHex(bytes);
                                return new ByteStringLiteral(hex);
                            }
                        }
                        pos = savedPos;
                        List<Expression> args = parseCallArgs();
                        if (args.size() == 1) return args.get(0);
                        return new CallExpr(new Identifier("byteString"), args);
                    }

                    String builtinName = mapGoBuiltin(selName);

                    if (("EC_P".equals(selName) || "EC_N".equals(selName) || "EC_G".equals(selName))
                        && !check(Tok.LPAREN)) {
                        return new Identifier(builtinName);
                    }

                    if ("TxPreimage".equals(selName)) {
                        return new PropertyAccessExpr("txPreimage");
                    }

                    if (check(Tok.LPAREN)) {
                        List<Expression> args = parseCallArgs();
                        return new CallExpr(new Identifier(builtinName), args);
                    }
                    return new Identifier(builtinName);
                }

                if (isReceiver(name)) {
                    return new Identifier(name);
                }

                String converted = goFieldToCamel(name);

                if (check(Tok.LPAREN)) {
                    List<Expression> args = parseCallArgs();
                    return new CallExpr(new Identifier(converted, new SourceLocation(fileName, tok.line, tok.col)), args);
                }
                return new Identifier(converted, new SourceLocation(fileName, tok.line, tok.col));
            }

            if (tok.kind == Tok.LPAREN) {
                advance();
                Expression e = parseExpression();
                expect(Tok.RPAREN);
                return e;
            }

            if (tok.kind == Tok.LBRACKET) {
                return parseArrayOrCompositeLiteral();
            }

            if (tok.kind == Tok.LBRACE) {
                // Nested composite-literal body for multi-dim arrays.
                return parseBraceLiteral();
            }

            addError("line " + tok.line + ": unexpected token " + tok.value);
            advance();
            return new BigIntLiteral(BigInteger.ZERO);
        }

        // Parse either a bare `[a, b, …]` array literal or a Go composite
        // literal `[N]T{a, b, …}` (also `[]T{...}` and multi-dim variants).
        // Both surfaces emit an ArrayLiteralExpr so all 7 tiers lower to
        // the same `array_literal` ANF node.
        Expression parseArrayOrCompositeLiteral() {
            int saved = pos;
            Token openTok = expect(Tok.LBRACKET);
            boolean composite = false;
            if (check(Tok.NUMBER) || check(Tok.RBRACKET)) {
                List<BigInteger> dims = new ArrayList<>();
                dims.add(takeArrayDim());
                if (check(Tok.RBRACKET)) {
                    advance(); // consume ']'
                    // Multi-dim arrays: consume additional `[N]` dims.
                    while (check(Tok.LBRACKET)) {
                        int dimSaved = pos;
                        advance();
                        BigInteger dim = takeArrayDim();
                        if (!check(Tok.RBRACKET)) { pos = dimSaved; break; }
                        advance();
                        dims.add(dim);
                    }
                    // Consume element type: `*T`, `T`, or `runar.T`.
                    int elemStart = pos;
                    if (check(Tok.STAR)) advance();
                    if (check(Tok.IDENT)) {
                        advance();
                        while (check(Tok.DOT)) {
                            advance();
                            if (check(Tok.IDENT)) advance();
                            else break;
                        }
                    }
                    if (check(Tok.LBRACE)) {
                        composite = true;
                        StringBuilder elem = new StringBuilder();
                        for (int i = elemStart; i < pos; i++) elem.append(tokens.get(i).value);
                        String spelled = elem.toString();
                        ArrayLiteralExpr lit = parseBraceLiteral();
                        // Go spellings only: a Rúnar name (`bigint`) or `runar.int64` is not Go.
                        String bare = spelled.startsWith("runar.") ? spelled.substring(6) : spelled;
                        String problem = GO_TYPE_MAP.containsKey(bare) || GO_NATIVE_TYPE_MAP.containsKey(spelled)
                            ? goArrayLiteralMismatch(lit, dims)
                            : goArrayLiteralElementTypeMessage(spelled);
                        if (problem != null) addError(LexDiag.at(fileName, openTok.line, openTok.col, problem));
                        return lit;
                    }
                }
            }
            if (!composite) {
                pos = saved;
                expect(Tok.LBRACKET);
            }
            List<Expression> elements = new ArrayList<>();
            while (!check(Tok.RBRACKET) && !check(Tok.EOF)) {
                elements.add(parseExpression());
                if (!match(Tok.COMMA)) {
                    break;
                }
            }
            expect(Tok.RBRACKET);
            return new ArrayLiteralExpr(elements);
        }

        // The length in a composite literal's `[N]`, consumed; null for `[]`.
        private BigInteger takeArrayDim() {
            return check(Tok.NUMBER) ? ((BigIntLiteral) parseNumberLiteral(advance().value)).value() : null;
        }

        // Parse `{e, e, …}` — the body of a Go composite literal. Nested
        // braces recurse for multi-dim arrays.
        ArrayLiteralExpr parseBraceLiteral() {
            expect(Tok.LBRACE);
            List<Expression> elements = new ArrayList<>();
            while (!check(Tok.RBRACE) && !check(Tok.EOF)) {
                if (check(Tok.LBRACE)) {
                    // F-213 A2: a nested brace element is an array element.
                    elements.add(nest.nested(this::parseBraceLiteral));
                } else {
                    elements.add(parseExpression());
                }
                if (!match(Tok.COMMA)) break;
            }
            expect(Tok.RBRACE);
            return new ArrayLiteralExpr(elements);
        }

        List<Expression> parseCallArgs() {
            expect(Tok.LPAREN);
            List<Expression> args = new ArrayList<>();
            while (!check(Tok.RPAREN) && !check(Tok.EOF)) {
                args.add(parseExpression());
                if (!match(Tok.COMMA)) break;
            }
            expect(Tok.RPAREN);
            return args;
        }
    }

    private static Expression parseNumberLiteral(String s) {
        try {
            BigInteger v;
            if (s.startsWith("0x") || s.startsWith("0X")) {
                v = new BigInteger(s.substring(2), 16);
            } else {
                v = new BigInteger(s);
            }
            return new BigIntLiteral(v);
        } catch (NumberFormatException ex) {
            return new BigIntLiteral(BigInteger.ZERO);
        }
    }

    /** Hex-encode a string's raw bytes as latin-1 (mirrors Python's {@code .encode("latin-1")}). */
    private static String bytesToHex(String s) {
        StringBuilder out = new StringBuilder(s.length() * 2);
        for (int i = 0; i < s.length(); i++) {
            int c = s.charAt(i) & 0xff;
            out.append(Character.forDigit((c >> 4) & 0xf, 16));
            out.append(Character.forDigit(c & 0xf, 16));
        }
        return out.toString();
    }
}
