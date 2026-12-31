package runar.compiler.frontend;

/**
 * F-011 — the tokenizer diagnostics every hand-written surface shares with the
 * TS reference ({@code packages/runar-compiler/src/errors.ts}).
 */
final class LexDiag {

    private LexDiag() {}

    /**
     * N-407: the letter class of the TS reference tokenizers' identifier rule
     * ([A-Za-z]). {@code Character.isLetter} also takes {@code é}, which the
     * reference refuses as an unexpected character.
     */
    static boolean isAsciiLetter(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    }

    /**
     * A quoted literal that reaches a line break or end of file before its
     * closing quote (only end of file on .runar.rs, for Python triple-quoted
     * strings, .runar.go backtick raw strings and .runar.ts template literals).
     */
    static final String UNTERMINATED_STRING_LITERAL = "unterminated string literal";

    /**
     * F-0183: a .runar.rs or .runar.move block comment still open at end of
     * file (those block comments nest), reported at the outermost {@code /*}.
     */
    static final String UNTERMINATED_BLOCK_COMMENT = "unterminated block comment";

    /**
     * N-121 (user decision R85; the TS reference's OPTIONAL_CHAINING): a
     * .runar.ts {@code ?.}, located at the {@code ?}. Only the first
     * {@code ?.} in a file is reported.
     */
    static final String OPTIONAL_CHAINING = "optional chaining '?.' is not supported";

    /**
     * F-203: a .runar.py string or bytes literal escape CPython does not define
     * for that literal kind, a {@code \x} not followed by two hex digits, an
     * octal escape above 0o377, or (in a plain string) a {@code \N} /
     * backslash-u / backslash-U escape the surface does not support (the TS
     * reference's invalidEscapeSequenceMessage). {@code escape} is the
     * backslash plus the escape letter, or the whole octal escape.
     */
    static String invalidEscapeSequence(String escape) {
        return "invalid escape sequence '" + escape + "'";
    }

    /** F-203: CPython's refusal of a non-ASCII character inside b'..' / b"..". */
    static final String PY_BYTES_NON_ASCII = "bytes can only contain ASCII literal characters";

    /**
     * F-026: a .runar.zig call argument list or array literal whose elements are
     * not separated by commas (the TS reference's ZIG_LIST_COMMA).
     */
    static final String ZIG_LIST_COMMA = "expected ',' between list elements";

    /**
     * N-410: a .runar.zig struct-body token that is not a {@code pub const
     * Contract} marker, a method or a {@code name:} field (the TS reference's
     * unexpectedStructBodyTokenMessage). It used to be skipped.
     */
    static String unexpectedStructBodyToken(String token) {
        return "Unexpected token in struct body: '" + token + "'";
    }

    /**
     * N-410: a .runar.zig struct-init field without its leading {@code .}
     * (the TS reference's ZIG_STRUCT_INIT_DOT).
     */
    static final String ZIG_STRUCT_INIT_DOT = "expected '.' before struct-init field name";

    /**
     * F-026: a second .runar.py statement on the same line (the TS reference's
     * PY_STATEMENT_LINE_BREAK).
     */
    static final String PY_STATEMENT_LINE_BREAK = "expected a line break between statements";

    /** A Java char literal, which Rúnar does not support. */
    static final String JAVA_CHAR_LITERAL = "char literals are unsupported in Rúnar Java contracts";

    /**
     * N-053: a .runar.rb / .runar.py statement whose first token can begin
     * neither a statement nor an expression (the TS reference's
     * unsupportedStatementMessage). {@code token} is the token's source text.
     */
    static String unsupportedStatement(String token) {
        return "Unsupported statement starting with '" + token + "'";
    }

    /** F-0916: a second comparison operator in one .runar.py comparison. */
    static final String PY_CHAINED_COMPARISON =
        "chained comparison: Python reads `a == b == c` as `a == b and b == c`; add parentheses or `and`";

    /**
     * F-0296: an unparenthesised expression that the host language of a surface
     * groups differently than the shared precedence ladder does (the TS
     * reference's hostPrecedenceMessage).
     */
    static String hostPrecedence(String ext, String host, String expr) {
        return "ambiguous operator precedence in " + ext + ": `" + expr + "` groups differently in " + host
            + " than in Rúnar's other surfaces; add parentheses";
    }

    /**
     * N-004: a .runar.rb class-body token that is not {@code prop},
     * {@code runar_public}, {@code params}, {@code def} or a bare
     * {@code private} / {@code public} marker (the TS reference's
     * unexpectedClassBodyTokenMessage). It used to be skipped, so an indented
     * {@code =begin} (lexed as {@code =}, {@code begin}) let a
     * "commented-out" method become the only spend path.
     */
    static String unexpectedClassBodyToken(String token) {
        return "Unexpected token in class body: '" + token + "'";
    }

    /**
     * N-004: the first token after a .runar.rb class's {@code end} (the TS
     * reference's unexpectedTokenAfterClassMessage).
     */
    static String unexpectedTokenAfterClass(String token) {
        return "Unexpected token after class end: '" + token + "'";
    }

    /**
     * F-0035 (the TS reference's parameterRebindInBlockMessage).
     * {@code .runar.py} and {@code .runar.rb} have no declaration keyword, so
     * a plain {@code name = expr} whose name is not yet a local of the method
     * declares one. When the name is a parameter and the statement sits in an
     * if branch or a loop body, that declaration is block-local and reads
     * after the block see the caller's argument. {@code name} is the
     * parameter as written in the source.
     */
    static String parameterRebindInBlock(String name) {
        return "'" + name + "' is a method parameter, and this format has no declaration keyword: "
            + "assigning to it inside an if branch or loop body would declare a new block-local variable "
            + "and leave the parameter unchanged after the block. "
            + "Copy the parameter into a local variable before the block and assign to that instead.";
    }

    /**
     * F-0432 (the TS reference's PY_FROMHEX_STRING_LITERAL):
     * {@code .runar.py} {@code bytes.fromhex(...)} takes exactly one str
     * literal; a bytes literal (CPython raises TypeError) or any other
     * argument is refused.
     */
    static final String PY_FROMHEX_STRING_LITERAL = "expected a string literal in bytes.fromhex()";

    /**
     * F-0429 (the TS reference's danglingRubyMethodDirectiveMessage). A
     * {@code .runar.rb} {@code runar_public} or {@code params} line that is
     * not followed by the {@code def} it describes: kept pending across a
     * {@code prop}, a bare {@code private} / {@code public} marker or the end
     * of the class, it made a later helper a public spending path.
     * {@code directive} is {@code runar_public} or {@code params}.
     */
    static String danglingRubyMethodDirective(String directive) {
        return "'" + directive + "' must be followed directly by the 'def' of the method it describes "
            + "(only 'runar_public', 'params' or 'runar_sighash' may come between); "
            + "a 'prop', a 'private' or 'public' marker, or the end of the class in between leaves it attached to no method. "
            + "Move it to the line above the method it describes.";
    }

    /**
     * F-0428 (the TS reference's loopVariableRebindMessage). A
     * {@code .runar.py} / {@code .runar.rb} {@code for} loop whose variable
     * already names a parameter or a local of the method: Python and Ruby keep
     * the last iterated value bound after the loop, while Rúnar scopes the
     * loop variable to the unrolled body, so a read after the loop saw the old
     * value. {@code name} is the loop variable as written in the source.
     */
    static String loopVariableRebind(String name) {
        return "for-loop variable '" + name + "' already names a parameter or local variable of this method, or a property of the contract: "
            + "Python and Ruby keep the last iterated value in it after the loop, but Rúnar scopes the loop variable "
            + "to the loop body, so a read after the loop would see the old value. "
            + "Give the loop variable a name of its own.";
    }

    /**
     * N-050: a static or class-level method (the TS reference's
     * staticMethodMessage): {@code static} on .runar.ts / .runar.java,
     * {@code @staticmethod} / {@code @classmethod} on .runar.py,
     * {@code def self.m} on .runar.rb, and a {@code pub fn} without a self
     * receiver on .runar.rs / .runar.zig. {@code name} is the method name as
     * written in the source.
     */
    static String staticMethod(String name) {
        return "static methods are not allowed in Rúnar contracts; method '" + name + "' is declared static";
    }

    /**
     * F-0340 / F-0359: a {@code static} field on .runar.java. A static field
     * lives on the class, not the instance, so it is not a contract property
     * (it used to become a synthesized constructor parameter or state field).
     * {@code name} is the field name as written in the source.
     */
    /**
     * F-0358: an ordinary .runar.java method named {@code constructor}.
     * {@code constructor} is the AST name of the real constructor, so such a
     * method was installed as the constructor (Go, Python) or silently
     * dropped from the method list (TS, Rust, Ruby, Java), while Zig kept it
     * as a method. The constructor is declared with the class name.
     */
    /**
     * F-0363: a .runar.java {@code x.fromHex("...")} whose receiver is not a
     * Rúnar byte-string type ({@code T} or {@code runar.lang.types.T}). The
     * literal fold used to erase any receiver.
     */
    /**
     * F-0362 (round 2): type arguments after {@code new} in .runar.java.
     * Generic array creation is not legal Java (javac: "generic array
     * creation"), and the arguments used to be skipped.
     */
    static final String JAVA_GENERIC_NEW =
        "type arguments are not supported after 'new' (generic array creation is not legal Java)";

    static final String JAVA_FROM_HEX_RECEIVER =
        "fromHex(\"...\") is only supported on a Rúnar byte-string type, e.g. ByteString.fromHex(\"...\")";

    /**
     * F-0284: a method whose AST name is {@code constructor} on any surface but
     * .runar.java (which has its own sentence, F-0358). {@code constructor} is the AST
     * name of the real constructor, so stack lowering and emit dropped the method
     * by name (an empty script when it was the only one), or the parser installed
     * it in place of the real constructor.
     */
    static final String METHOD_NAMED_CONSTRUCTOR =
        "a method named 'constructor' is not allowed: the name is reserved for the contract constructor";

    static final String JAVA_METHOD_NAMED_CONSTRUCTOR =
        "a method named 'constructor' is not allowed in .runar.java; declare the constructor with the class name";

    /**
     * F-0758: a top-level declaration after the contract class. A .runar.java
     * file declares exactly one class; the extra declaration used to be
     * silently discarded.
     */
    static final String JAVA_EXTRA_TOP_LEVEL_DECLARATION =
        "only one class declaration is allowed in a .runar.java file; nothing may follow the contract class";

    /** F-0789: the Java {@code assert} keyword statement in a .runar.java
     *  method body. The Rúnar Java subset has no assertion statement
     *  (docs/formats/java.md); assertions are assertThat(...). */
    static final String JAVA_ASSERT_STATEMENT =
        "the Java 'assert' statement is not supported in Rúnar contracts; use assertThat(...)";

    /** F-0760: a .runar.java method declared without a body (`void f(...);`,
     * abstract or not). It used to be given an empty body by TS, Go, Zig and Java. */
    static String javaMethodWithoutBody(String name) {
        return "method '" + name + "' has no body; a .runar.java method must be declared with a body";
    }

    /**
     * F-0764: the radix of {@code new BigInteger(s, radix)} is not an integer
     * literal from 2 to 36 (java.math.BigInteger's Character.MIN_RADIX ..
     * MAX_RADIX).
     */
    static final String JAVA_BIGINTEGER_RADIX =
        "the radix of new BigInteger(\"...\", radix) must be an integer literal from 2 to 36";

    static String staticField(String name) {
        return "static fields are not allowed in Rúnar contracts; field '" + name + "' is declared static";
    }

    /**
     * F-0255: a {@code public} get/set accessor on .runar.ts (the TS
     * reference's publicAccessorMessage). An accessor is never a contract
     * method; a {@code public} one reads as a spending path that would not
     * exist.
     */
    static String publicAccessor(String name) {
        return "accessor '" + name + "' is declared public: a get/set accessor is not a contract method "
            + "and never a spending entry point; declare a public method instead";
    }

    /**
     * F-0193: a class member keyword ({@code public} / {@code private} /
     * {@code protected} followed by a name) inside a .runar.ts get/set
     * accessor's brackets: the accessor was not closed before the next member.
     */
    static String memberInAccessor(String word) {
        return "'" + word + "' inside a get/set accessor starts a class member; "
            + "close the accessor's brackets before it";
    }

    /**
     * F-0176: a .runar.ts class member whose name is quoted, numeric or
     * computed. Shared wording with the six other tiers.
     */
    static final String NON_IDENTIFIER_MEMBER_NAME =
        "a class member name must be an identifier: quoted, numeric and computed member names are not supported";

    /**
     * A get/set accessor or a static property of a .runar.ts contract that
     * may hold a check (a call, throw or new): it is ignored. {@code what}:
     * "accessor 'n'" or "static property 'n'". Shared wording, all seven tiers.
     */
    static String callInIgnoredMember(String what) {
        return what + " may hold a check (a call, throw or new), but it is not part of the contract and never runs: "
            + "the check would be dropped. Declare a method instead";
    }

    /**
     * F-0193: a .runar.ts class member of no shape the hand-written parser
     * reads (a property, a method or the constructor).
     */
    static String unsupportedMember(String name) {
        return "unsupported class member '" + name + "': expected a property, a method or the constructor";
    }

    /**
     * N-331: a method whose RETURN-type annotation names a type that is not a
     * Rúnar type (the TS reference's checkReturnType). The AST keeps no return
     * type, so every surface parser calls this where the annotation is
     * spelled. Returns the diagnostic, or {@code null} for any other type;
     * {@code unknown} is the missing-annotation placeholder, diagnosed
     * elsewhere.
     */
    static String unknownReturnType(runar.compiler.ir.ast.TypeNode t, String methodName) {
        return unknownReturnType(t, methodName, false);
    }

    /**
     * As {@link #unknownReturnType(runar.compiler.ir.ast.TypeNode, String)},
     * and N-332: when {@code isPublic}, any non-void return type is also
     * refused, because public methods are spending entry points and return
     * void (spec/grammar.md:161).
     */
    static String unknownReturnType(runar.compiler.ir.ast.TypeNode t, String methodName, boolean isPublic) {
        // This tier's PrimitiveTypeName has no VOID member, so the .runar.ts /
        // .runar.zig parsers carry `void` as a CustomType; it is "returns nothing".
        if (t instanceof runar.compiler.ir.ast.CustomType ct) {
            if (ct.name().equals("unknown") || ct.name().equals("void")) return null;
            return "Type '" + ct.name() + "' of the return value of method '" + methodName
                + "' is not a Rúnar type";
        }
        return isPublic ? publicReturnType(methodName) : null;
    }

    /**
     * N-332: a PUBLIC method that declares a non-void return type (the TS
     * reference's publicReturnTypeMessage).
     */
    static String publicReturnType(String methodName) {
        return "Public method '" + methodName + "' must not declare a return type: "
            + "public methods are spending entry points and return void (spec/grammar.md:161)";
    }

    /**
     * N-023 (R49): an assignment ({@code =}, op=, {@code ++}, {@code --}) on
     * the .runar.java surface to a bare property name that no local or
     * parameter shadows (the TS reference's
     * bareJavaPropertyAssignmentMessage). In Java that bare name IS the field.
     */
    static String bareJavaPropertyAssignment(String name) {
        return "bare assignment to property '" + name + "' is not allowed; write `this." + name + " = ...`";
    }

    /**
     * N-448 (user decision R174): a bare, non-empty string literal used as a
     * ByteString value on .runar.go / .runar.zig is refused -- natively it is
     * ASCII text but the compiler reads it as hex. Every tier emits these
     * verbatim, at the literal's opening quote.
     */
    static String goBareStringLiteral(String lit) {
        return "bare string literal \"" + lit + "\" is ambiguous in .runar.go source: natively it is ASCII text "
            + "but the compiler reads it as hex \u2014 write runar.HexToBytes(\"" + lit + "\") for hex bytes "
            + "or runar.ByteString(\"" + lit + "\") for the text";
    }

    static String zigBareStringLiteral(String lit) {
        return "bare string literal \"" + lit + "\" is ambiguous in .runar.zig source: natively it is ASCII text "
            + "but the compiler reads it as hex \u2014 write runar.hexToBytes(\"" + lit + "\") for hex bytes";
    }

    /**
     * F-0260: a local declaration with no initializer ({@code let fee: bigint;},
     * Move {@code let fee;}, Solidity {@code int fee;}, Go {@code var fee runar.Int},
     * Python {@code fee: Bigint}) is refused. spec/grammar.md's
     * VariableDeclaration production requires {@code = Expression}; the text is
     * the TS reference's verbatim. Defaulting the local to 0 instead turned
     * {@code assert(paid >= fee)} into {@code paid >= 0}. {@code name} is the
     * variable name as written in the source.
     */
    static String missingInitializer(runar.compiler.ir.ast.SourceLocation loc, String name) {
        return at(loc.file(), loc.line(), loc.column(), "Variable '" + name + "' must have an initializer");
    }

    /**
     * F-0775: `true` or `false` read as a value in .runar.py. Python has only
     * `True` and `False`; four tiers took the lowercase name for the literal
     * and three left it undefined.
     */
    static final String PY_LOWERCASE_BOOL =
        "true and false are not Python names: write True or False";

    /**
     * F-0723: `vector<T>` in .runar.move. A script value has no dynamic
     * length: one tier read the type as T, five as ByteString for any T, and
     * one refused it.
     */
    static final String MOVE_NO_VECTOR =
        "vector<T> is not supported in .runar.move: use ByteString for bytes or FixedArray<T, N> for an array";

    /**
     * F-0723: type arguments on a .runar.py type that takes none
     * (`Bigint[3]`, `List[Bigint]`). Four tiers skipped the brackets and read
     * `Bigint[3]` as one Bigint.
     */
    static final String PY_NO_TYPE_ARGS =
        "only FixedArray[T, N], Readonly[T] and EmbedAlways[T] take type arguments in .runar.py";

    /**
     * F-0717: `/*` in .runar.zig. Zig has no block comments, and an unclosed
     * one hid the rest of the file.
     */
    static final String ZIG_BLOCK_COMMENT =
        "Zig has no block comments: use // on each line";

    /**
     * F-0717: a token that continues an expression at the start of a line in
     * .runar.go. Go ends the statement at the line break, so `b := a` with `+
     * 1` below is not `a + 1`. The four tiers without automatic semicolons
     * read it as one statement.
     */
    static final String GO_LINE_BREAK =
        "Go ends the statement at the line break before this token: put the operator at the end of the line above";

    /**
     * F-0717: two statements on one line of .runar.go without a `;` between
     * them.
     */
    static final String GO_GLUED_STATEMENTS =
        "expected ';' or a line break between statements";

    /** F-0717: a `return` in .runar.go with its value on a later line. */
    static final String GO_RETURN_LINE_BREAK =
        "Go ends the return statement at the line break: put the value on the same line as return";

    /** F-0793: a `const` declaration inside a .runar.go method. */
    static final String GO_LOCAL_CONST =
        "const is not supported in a .runar.go method: declare the value with := or var";

    /** F-0038: `var ( ... )` inside a .runar.go method. */
    static final String GO_VAR_GROUP =
        "var ( ... ) is not supported in a .runar.go method: write one var statement per name";

    /** F-0717: a `,` before the closing `)` or `]` in .runar.sol. Solidity refuses it. */
    static final String SOL_TRAILING_COMMA =
        "a trailing comma is not allowed in .runar.sol";

    /** F-0793: `for (let i = ...`, `for (let int i = ...` or `for (const i = ...` in .runar.sol. */
    static final String SOL_FOR_TYPE =
        "declare the loop variable with its type, as in for (int i = 0; ...)";

    /**
     * X-0014: {@code None} used as a value in .runar.py ({@code fee = None},
     * {@code f(None)}, {@code return None}, {@code x == None}, a property
     * {@code = None}) is refused. Rúnar has no null value; mapping {@code None}
     * to 0 turned {@code fee = None; assert(paid >= fee)} into {@code paid >= 0}.
     * The {@code -> None} return annotation is not a value and stays legal.
     */
    static final String PY_NONE_VALUE =
        "None is not supported: R\u00fanar has no null value; initialise with an explicit value";

    /**
     * F-0424: source before or after the one contract of a .runar.zig, .runar.sol
     * or .runar.move file, and a stray closing bracket at the top level of a
     * .runar.rs file, used to be skipped, so a method written there was lost.
     */
    static final String OUTSIDE_CONTRACT =
        "unexpected source outside the contract: a contract file holds exactly one contract";

    /** F-0424: a second struct in a .runar.move module added its fields to the constructor. */
    static final String MOVE_SECOND_STRUCT =
        "more than one struct in the module: a contract module holds exactly one struct";

    /**
     * F-0483: a second visibility keyword on a .runar.sol function was skipped, so a
     * function also marked private became a spending entry point.
     */
    static final String SOL_SECOND_VISIBILITY =
        "more than one visibility on a function: write exactly one of public, private, external or internal";

    /**
     * F-0484: the second argument of a .runar.sol require was parsed and dropped, so
     * a checkSig written there was not in the script.
     */
    static final String SOL_REQUIRE_ARGS =
        "require takes one argument: a second one, such as an error message, is not supported";

    /**
     * F-0455: &mut on a value parameter of a .runar.move function was dropped, and the
     * TypeScript and Go tiers made the contract stateful for it.
     */
    static final String MOVE_MUT_PARAM =
        "&mut on a parameter that is not the contract receiver: a method gets a copy, so its writes do not reach the caller";

    /**
     * F-0484: the error code of a .runar.move assert is not compiled. Any expression
     * was accepted there, so a check_sig written there was not in the script.
     */
    static final String MOVE_ASSERT_CODE = "the error code of a Move assert must be an integer literal";

    /** F-0484: assert_eq! has no error code; four tiers accepted one. */
    static final String MOVE_ASSERT_EQ_CODE = "assert_eq! takes two arguments, without an error code";

    /**
     * F-0424: anything else in a .runar.move module, such as a misspelled public,
     * was skipped, so a method written there was lost.
     */
    static final String MOVE_UNKNOWN_ITEM =
        "unexpected source in the module: a contract module holds only use lines, one struct and functions";

    /**
     * F-0424: a function outside the contract's impl block in a .runar.rs file was
     * skipped, so a method written there was lost.
     */
    static final String RUST_OUTSIDE_FUNCTION =
        "function outside the contract's impl block: a method written there would not be part of the contract";

    /** F-0424: a .runar.zig struct without the marker is not a contract. */
    static final String ZIG_MISSING_CONTRACT_MARKER =
        "missing 'pub const Contract = runar.SmartContract;' or 'runar.StatefulSmartContract;'";

    /**
     * F-0427: {@code as} on a .runar.py import line is refused unless both names
     * mean the same built-in (pyImportAliasRenames). Import lines are otherwise
     * not read, so {@code from runar import sha256 as hash160} compiled
     * {@code hash160(x)} to OP_HASH160 while Python calls sha256.
     */
    static final String PY_IMPORT_ALIAS =
        "import aliases that rename what they import are not supported: R\u00fanar resolves built-ins by name, "
            + "so the alias would not mean the imported name; import it without 'as'";

    /**
     * False for {@code require_output_p2pkh as requireOutputP2PKH} (one name in
     * two spellings) and for {@code bool_cast as bool}, the Python package's
     * name for {@code bool}. The first letters must agree in case:
     * {@code Sha256} is a type and {@code sha256} a hash.
     */
    static boolean pyImportAliasRenames(String name, String alias) {
        String n = name.replace("_", "");
        String a = alias.replace("_", "");
        return (!n.equalsIgnoreCase(a) || !n.regionMatches(0, a, 0, Math.min(1, n.length())))
            && !(name.equals("bool_cast") && alias.equals("bool"));
    }

    /** {@code file:line:col: message}. */
    /**
     * A parser's "wanted this token, found that one" (F-0944), in the TS
     * reference's words. {@code kind} is the wanted kind's name.
     */
    static String expected(String file, int line, int col, String kind, String got) {
        String want = switch (kind) {
            case "LPAREN" -> "(";
            case "RPAREN" -> ")";
            case "LBRACE" -> "{";
            case "RBRACE" -> "}";
            case "LBRACKET" -> "[";
            case "RBRACKET" -> "]";
            case "SEMICOLON", "SEMI" -> ";";
            case "COMMA" -> ",";
            case "DOT" -> ".";
            case "DOTDOT" -> "..";
            case "COLON" -> ":";
            case "ASSIGN", "EQ" -> "=";
            case "GT" -> ">";
            case "IDENT" -> "identifier";
            default -> kind.toLowerCase(java.util.Locale.ROOT);
        };
        String found = got == null || got.isEmpty() ? "end of file" : got.equals("\n") ? "end of line" : got;
        return at(file, line, col, "Expected '" + want + "', got '" + found + "'");
    }

    /**
     * F-1450: the refusal of an unsigned integer type name on the .runar.rs and
     * .runar.zig surfaces, or null for any other name. Every Script integer is
     * signed and nothing checks its range, so a {@code u64} would accept -1.
     */
    static String unsignedType(String name) {
        return switch (name) {
            case "u8", "u16", "u32", "u64", "u128", "u256", "usize" -> "unsigned integer type '" + name
                + "' is not supported: Script integers are signed, so a negative value would pass; "
                + "use i64 or Bigint and assert the range";
            default -> null;
        };
    }

    static String at(String file, int line, int col, String message) {
        return file + ":" + line + ":" + col + ": " + message;
    }
}
