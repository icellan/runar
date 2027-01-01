package runar.lang.sdk;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import runar.compiler.frontend.ParserDispatch;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.passes.AnfLoader;
import runar.compiler.passes.AnfLower;
import runar.compiler.passes.ContinuationBinding;
import runar.compiler.passes.ExpandFixedArrays;
import runar.compiler.passes.Typecheck;
import runar.compiler.passes.Validate;

/**
 * Runs the Rúnar compiler up to ANF lowering (parse → validate → typecheck →
 * expand-fixed-arrays → ANF) on a Rúnar contract. Mirrors the Go {@code runar.CompileCheck},
 * Rust {@code runar::compile_check}, and Python {@code runar.compile_check}
 * APIs. Stack lowering does not run: its few refusals (a stack deeper than the
 * limit, or a proof-system builtin this tier has no codegen for) only a full
 * compile sees.
 *
 * <p>Use in JUnit tests alongside business-logic tests to ensure a contract
 * will compile to Bitcoin Script:
 *
 * <pre>{@code
 * @Test
 * void testCompile() throws Exception {
 *     CompileCheck.run(Path.of("Counter.runar.java"));
 * }
 * }</pre>
 */
public final class CompileCheck {

    private CompileCheck() {}

    /**
     * Run the Rúnar frontend on a contract source string. Dispatches by
     * the file extension carried in {@code fileName} (must end in one of
     * {@code .runar.{ts,sol,move,go,rs,py,zig,rb,java}}).
     *
     * @throws CompileException if any frontend pass reports errors
     */
    public static void check(String source, String fileName) {
        checkWithWarnings(source, fileName);
    }

    /**
     * Same frontend run as {@link #check(String, String)}, but returns the
     * validator's warnings (e.g. a readonly field DCE'd out of the on-chain
     * script because no method body references it) instead of discarding
     * them. {@code check}/{@code run} keep their void signature and
     * behaviour unchanged; this is the way to see what they otherwise log
     * nowhere (N-131).
     *
     * @throws CompileException if any frontend pass reports errors
     */
    public static List<String> checkWithWarnings(String source, String fileName) {
        ContractNode contract;
        try {
            contract = ParserDispatch.parse(source, fileName);
        } catch (ParserDispatch.ParseException e) {
            throw new CompileException(
                "parse errors in " + fileName,
                List.of(e.getMessage()),
                e
            );
        } catch (RuntimeException e) {
            throw new CompileException(
                "parse errors in " + fileName,
                List.of(e.getMessage() == null ? e.toString() : e.getMessage()),
                e
            );
        }

        List<String> warnings;
        try {
            warnings = Validate.run(contract);
        } catch (Validate.ValidationException e) {
            throw new CompileException(
                "validation errors in " + fileName,
                e.errors(),
                e
            );
        }

        // N-106: Typecheck BEFORE the expansion, matching Cli.compileSource and
        // the other six tiers. CompileCheck is the frontend the Java contract
        // tests run, so an order that differs from the compiler's would let a
        // contract pass its own test suite and then fail to compile.
        try {
            Typecheck.run(contract);
        } catch (Typecheck.TypeCheckException e) {
            throw new CompileException(
                "type-check errors in " + fileName,
                e.errors(),
                e
            );
        }

        try {
            contract = ExpandFixedArrays.run(ContinuationBinding.apply(contract));
        } catch (ExpandFixedArrays.ExpandException e) {
            throw new CompileException(
                "expand-fixed-arrays errors in " + fileName,
                e.errors(),
                e
            );
        }

        // F-1191: ANF lowering refuses contracts that every pass above accepts.
        String loweringError;
        try {
            loweringError = AnfLoader.terminalAssertError(AnfLower.run(contract).methods());
        } catch (RuntimeException e) {
            throw new CompileException(
                "anf-lower errors in " + fileName,
                List.of(e.getMessage() == null ? e.toString() : e.getMessage()),
                e
            );
        }
        if (loweringError != null) {
            throw new CompileException("anf-lower errors in " + fileName, List.of(loweringError), null);
        }

        return warnings;
    }

    /**
     * Read a Rúnar contract from disk and run the frontend on it.
     * Equivalent to {@code check(Files.readString(file), file.toString())}.
     *
     * @throws IOException      if the file cannot be read
     * @throws CompileException if any frontend pass reports errors
     */
    public static void run(Path file) throws IOException {
        String source = Files.readString(file);
        check(source, file.toString());
    }

    /**
     * Same frontend run as {@link #run(Path)}, but returns the validator's
     * warnings instead of discarding them. See {@link #checkWithWarnings}.
     *
     * @throws IOException      if the file cannot be read
     * @throws CompileException if any frontend pass reports errors
     */
    public static List<String> runWithWarnings(Path file) throws IOException {
        String source = Files.readString(file);
        return checkWithWarnings(source, file.toString());
    }
}
