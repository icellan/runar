package runar.compiler;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.UnaryOperator;
import runar.compiler.canonical.Jcs;
import runar.compiler.frontend.ParserDispatch;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfProgram;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.CheckPreimage;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.SourceLocation;
import runar.compiler.ir.stack.StackProgram;
import runar.compiler.passes.AnfLoader;
import runar.compiler.passes.AnfLower;
import runar.compiler.passes.AnfOptimize;
import runar.compiler.passes.ConstantFold;
import runar.compiler.passes.Emit;
import runar.compiler.passes.ExpandFixedArrays;
import runar.compiler.passes.SighashDirective;
import runar.compiler.passes.Peephole;
import runar.compiler.passes.PassLocation;
import runar.compiler.passes.StackLower;
import runar.compiler.passes.ContinuationBinding;
import runar.compiler.passes.IRInputLimits;
import runar.compiler.passes.IrRefScope;
import runar.compiler.passes.MethodCallTargets;
import runar.compiler.passes.StatefulScaffold;
import runar.compiler.passes.Typecheck;
import runar.compiler.passes.Validate;

/**
 * Command-line entry point for the Runar Java compiler.
 *
 * <p>Flag surface (matches the conformance-runner contract defined at
 * {@code conformance/runner/runner.ts}):
 *
 * <ul>
 *   <li>{@code --source <path> --emit-ir --disable-constant-folding} &rarr; canonical ANF JSON on stdout</li>
 *   <li>{@code --source <path> --hex --disable-constant-folding} &rarr; Bitcoin Script hex on stdout (M5)</li>
 *   <li>{@code --ir <path> --hex} &rarr; compile ANF JSON to hex (M5)</li>
 *   <li>{@code --version} &rarr; print {@code runar-java x.y.z}</li>
 * </ul>
 *
 * <p>The full pipeline (parse → validate → expand-fixed-arrays →
 * typecheck → ANF lower → optional constant-fold → ANF cleanup → stack
 * lower → peephole → emit) is wired end-to-end. {@code --emit-ir}
 * produces canonical ANF JSON; {@code --hex} produces Bitcoin Script
 * hex; both accept either a {@code --source} input in any of the 9
 * supported formats or a pre-generated {@code --ir} ANF JSON.
 */
public final class Cli {

    public static void main(String[] args) {
        int exit = new Cli(System.out, System.err).run(args);
        if (exit != 0) {
            System.exit(exit);
        }
    }

    private final PrintStream out;
    private final PrintStream err;
    /**
     * F-0164: set by {@link #compileIr}. Every stack lowering of an IR-input
     * program then runs S1 (unique property names) right after
     * {@code StackLower.run}, so a refusal lowering raises (an unknown builtin
     * such as bn254MultiPairing3) keeps its own message.
     */
    private boolean irInput;

    public Cli(PrintStream out, PrintStream err) {
        this.out = out;
        this.err = err;
    }

    public int run(String[] args) {
        Args parsed;
        try {
            parsed = Args.parse(args);
        } catch (CliError e) {
            err.println("runar-java: " + e.getMessage());
            return 2;
        }

        if (parsed.version) {
            out.println("runar-java " + Version.VALUE);
            return 0;
        }

        if (parsed.daemon) {
            return runDaemon();
        }

        if (parsed.help || (parsed.source == null && parsed.ir == null)) {
            printUsage(out);
            return parsed.help ? 0 : 2;
        }

        // N-220: --source and --ir are mutually exclusive input modes (Go F-183,
        // Ruby F-335). This used to run --ir and silently ignore --source.
        if (parsed.source != null && parsed.ir != null) {
            err.println("Error: --source and --ir are mutually exclusive; pass exactly one");
            return 2;
        }

        if (parsed.ir != null) {
            // F-0590: these flags only act on a source compile. They used to be
            // accepted on --ir and ignored (--parse-only printed the IR, exit 0;
            // --emit-ir-to wrote nothing). Same sentences as the Go, Rust,
            // Python and Ruby CLIs.
            if (parsed.parseOnly) {
                err.println("--parse-only requires --source");
                return 2;
            }
            if (parsed.emitIrTo != null) {
                err.println("--emit-ir-to requires --source");
                return 2;
            }
            return guardCanonicalJson(() -> compileIr(parsed));
        }

        if (parsed.source != null) {
            return guardCanonicalJson(() -> compileSource(parsed));
        }

        printUsage(out);
        return 2;
    }

    /**
     * F-0591: canonical JSON refuses an unpaired surrogate and over-size
     * strings / output. Report that as a diagnostic (exit 65, like the other
     * input refusals) instead of an uncaught stack trace.
     */
    private int guardCanonicalJson(java.util.function.IntSupplier compile) {
        try {
            return compile.getAsInt();
        } catch (Jcs.CanonicalJsonException e) {
            err.println("runar-java: " + e.getMessage());
            return 65;
        }
    }

    // ---------------------------------------------------------------
    // Pipeline orchestration
    // ---------------------------------------------------------------

    private int compileSource(Args parsed) {
        String filename = parsed.source;
        String source;
        try {
            source = Files.readString(Path.of(filename));
        } catch (IOException e) {
            err.println("runar-java: failed to read " + filename + ": " + e.getMessage());
            return 74;
        }

        ContractNode contract;
        try {
            contract = ParserDispatch.parse(source, filename);
        } catch (ParserDispatch.ParseException e) {
            err.println("runar-java: parse error: " + e.getMessage());
            return 65;
        } catch (RuntimeException e) {
            err.println("runar-java: parse error: " + e.getMessage());
            return 65;
        }

        try {
            // CL-BUG-104: Validate.run returns its warnings; this used to
            // discard them, so every advisory diagnostic the validator
            // produced died here. They ride stderr, one per line, prefixed
            // "warning: " — matching the Rust (`eprintln!("warning: {}", w)`)
            // and Zig (printDiagnostics) tiers. Advisory only: the exit code
            // stays 0 and stdout still carries nothing but the artifact bytes.
            for (String w : Validate.run(contract)) {
                err.println("warning: " + w);
            }
        } catch (Validate.ValidationException e) {
            for (String msg : e.errors()) {
                err.println("runar-java: " + msg);
            }
            return 65;
        }

        // --parse-only: stop after parse + validate. Used by the conformance
        // runner's --parser-only universal-frontend coverage check.
        if (parsed.parseOnly) {
            out.println("parser ok");
            return 0;
        }

        // N-106: Typecheck BEFORE ExpandFixedArrays, as the other six tiers do
        // (TS `index.ts`: parse -> validate -> typecheck -> expandFixedArrays;
        // Go `compiler.go`, Rust `lib.rs`, Python `compiler.py`, Zig
        // `compiler_api.zig`, Ruby `compiler.rb` all the same). This tier ran
        // the expansion first, which made a whole class of type errors
        // unreachable: the expansion rewrites `this.cells[expr]` into a ternary
        // dispatch over the scalar siblings, so no `IndexAccessExpr` survived to
        // reach the index-type guard, and Java alone ACCEPTED
        // `this.cells[this.helperReturningPubKey()]` — a `<unknown>` array index
        // the other six refuse with "array index must be bigint".
        //
        // Moving it is only safe together with N-107: Typecheck's addOutput
        // arity rule needs the POST-expansion state slot count, which this tier
        // used to get for free from the wrong pass order. Typecheck now computes
        // it (`expandedStateSlots`), so the order can be corrected without the
        // count regressing. The two findings are one root cause.
        try {
            Typecheck.run(contract);
        } catch (Typecheck.TypeCheckException e) {
            for (String msg : e.errors()) {
                err.println("runar-java: " + msg);
            }
            return 65;
        }

        try {
            // D25: a bound contract gains its hidden spent-outpoint state
            // field here (after typecheck, so user-facing arity rules never see
            // it), and a mutate-only contract's continuation methods their
            // effective SINGLE sighash. See ContinuationBinding.
            contract = ExpandFixedArrays.run(ContinuationBinding.apply(contract));
        } catch (ExpandFixedArrays.ExpandException e) {
            for (String msg : e.errors()) {
                err.println("runar-java: " + msg);
            }
            return 65;
        }

        AnfProgram anf;
        // R-144: clear before, read after. A pass that publishes no position
        // reports exactly what it reported before; one that does gets the
        // file:line:column shape Validate and Typecheck already use.
        PassLocation.clear();
        try {
            anf = AnfLower.run(contract);
        } catch (RuntimeException e) {
            err.println("runar-java: "
                + PassLocation.formatAt("anf-lower error: " + e.getMessage(), PassLocation.take()));
            return 70;
        }
        // N-071 on the source path too (Go's F-004 checks both paths); see
        // AnfLoader.terminalAssertError. Checked before folding, as Go does.
        String terminalError = AnfLoader.terminalAssertError(anf.methods());
        if (terminalError != null) {
            err.println("runar-java: " + terminalError);
            return 65;
        }

        // Pass 4.25: constant folding (gated by --disable-constant-folding).
        // Pass 4.5:  general ANF cleanup (always on, matches Python pipeline).
        PassLocation.clear();
        try {
            anf = withSourceNames(optimizeAnf(anf, parsed.disableConstantFolding), Cli::sourceFileName);
        } catch (RuntimeException e) {
            err.println("runar-java: "
                + PassLocation.formatAt("anf-optimize error: " + e.getMessage(), PassLocation.take()));
            return 70;
        }

        // --emit-ir-to writes the SAME bytes --emit-ir prints to a file and
        // then CONTINUES (like --emit-source-map below), so `--source X --hex
        // --emit-ir-to Y` yields both artefacts from one process. The
        // conformance runner uses this to halve its compiler spawns. F-0590: it
        // runs before the --emit-artifact and --emit-ir early returns, which
        // used to skip it.
        if (parsed.emitIrTo != null) {
            int rc = writeIrTo(anf, parsed.emitIrTo);
            if (rc != 0) return rc;
        }

        // GAP-002: --emit-source-map writes {"mappings":[...]} to the path.
        // Runs INDEPENDENTLY of --emit-ir / --hex so a single invocation
        // can produce both artefacts (e.g. `--hex --emit-source-map=...`).
        if (parsed.emitSourceMap != null) {
            int rc = writeSourceMap(anf, parsed.emitSourceMap);
            if (rc != 0) return rc;
        }

        // R-007: --emit-artifact writes the deployable artifact JSON (script +
        // constructorSlots + codeSep offsets + ABI). Like --emit-source-map it
        // runs independently of --emit-ir / --hex, so one invocation can produce
        // several artefacts; with no other output flag it is the sole output.
        if (parsed.emitArtifact != null) {
            int rc = writeArtifact(anf, parentClassName(contract), parsed.emitArtifact, parsed.noSourceMap,
                parsed.verifyLean, parsed.verifyLeanDirect, parsed.disableConstantFolding);
            if (rc != 0) return rc;
            if (!parsed.emitIr && !parsed.hex) return 0;
        }

        if (parsed.emitIr) {
            out.println(Jcs.stringify(anf));
            return 0;
        }

        if (parsed.hex) {
            return emitHex(anf, parsed.verifyLean, parsed.verifyLeanDirect, parsed.disableConstantFolding);
        }

        // No output flag specified; default to IR emission for parity with
        // the other compilers' behaviour when --emit-ir is implied.
        out.println(Jcs.stringify(anf));
        return 0;
    }

    /**
     * Write the canonical ANF JSON (identical to what {@code --emit-ir}
     * prints) to {@code path}. The path's parent directory is created on
     * demand. Returns 0 on success, non-zero on failure.
     */
    private int writeIrTo(AnfProgram anf, String path) {
        try {
            Path irPath = Path.of(path);
            Path parent = irPath.getParent();
            if (parent != null) Files.createDirectories(parent);
            Files.writeString(irPath, Jcs.stringify(anf) + "\n");
            return 0;
        } catch (IOException e) {
            err.println("runar-java: cannot write IR to " + path + ": " + e.getMessage());
            return 74;
        }
    }

    /**
     * GAP-002: lower ANF through stack + peephole + emit and write the
     * source map JSON to {@code path}. The path's parent directory is
     * created on demand. Returns 0 on success, non-zero on failure.
     */
    /**
     * The name an artifact or IR gives its source file: POSIX, never absolute, and
     * never climbing out of the project, so it is the same on every machine
     * (GAP-011, F-0445). Relative to the nearest directory above the source with a
     * pnpm-workspace.yaml, else the nearest with a package.json or .git. Without
     * either: the path as typed when it is relative and stays below the working
     * directory, else the file name.
     */
    static String sourceFileName(String typed) {
        Path path = Path.of(typed);
        Path abs = path.toAbsolutePath().normalize();
        Path project = null;
        for (Path dir = abs.getParent(); dir != null; dir = dir.getParent()) {
            if (Files.exists(dir.resolve("pnpm-workspace.yaml"))) {
                project = dir;
                break;
            }
            if (project == null && (Files.exists(dir.resolve("package.json")) || Files.exists(dir.resolve(".git")))) {
                project = dir;
            }
        }
        Path name = abs.getFileName();
        if (project != null) name = project.relativize(abs);
        else if (!path.isAbsolute() && !path.normalize().startsWith("..")) name = path.normalize();
        return name.toString().replace(java.io.File.separatorChar, '/');
    }

    /** The name of a source path found in an IR. A relative one already is a name. */
    static String repoRelativeFileName(String srcPath) {
        if (srcPath == null || srcPath.isEmpty() || !Path.of(srcPath).isAbsolute()) return srcPath;
        return sourceFileName(srcPath);
    }

    /** {@code anf} with {@code name} applied to the file of every source location. */
    private static AnfProgram withSourceNames(AnfProgram anf, UnaryOperator<String> name) {
        Map<String, String> seen = new HashMap<>();
        UnaryOperator<String> cached = file -> seen.computeIfAbsent(file, name);
        List<AnfMethod> methods = new ArrayList<>();
        for (AnfMethod m : anf.methods()) methods.add(m.withBody(withSourceNames(m.body(), cached)));
        return anf.withMethods(methods);
    }

    private static List<AnfBinding> withSourceNames(List<AnfBinding> body, UnaryOperator<String> name) {
        if (body == null) return null;
        List<AnfBinding> out = new ArrayList<>(body.size());
        for (AnfBinding b : body) {
            AnfValue v = b.value();
            if (v instanceof If i) {
                v = new If(i.cond(), withSourceNames(i.thenBranch(), name),
                    withSourceNames(i.elseBranch(), name), i.results());
            } else if (v instanceof Loop l) {
                v = new Loop(l.count(), withSourceNames(l.body(), name), l.iterVar(), l.start(), l.step());
            }
            SourceLocation loc = b.sourceLoc();
            if (loc != null) {
                loc = new SourceLocation(
                    name.apply(loc.file()), loc.line(), loc.column());
            }
            out.add(new AnfBinding(b.name(), v, loc));
        }
        return out;
    }

    private int writeSourceMap(AnfProgram anf, String path) {
        try {
            StackProgram stack = lowerChecked(anf);
            StackProgram optimised = Peephole.run(stack);
            Emit.EmitResultWithSourceMap result = Emit.runResultWithSourceMap(optimised);
            StringBuilder b = new StringBuilder(64 + 80 * result.sourceMap().size());
            b.append("{\n  \"mappings\": [");
            for (int i = 0; i < result.sourceMap().size(); i++) {
                Emit.SourceMapping m = result.sourceMap().get(i);
                if (i > 0) b.append(',');
                // GAP-011: normalize sourceFile to repo-relative POSIX so
                // goldens stay stable across worktree paths.
                b.append("\n    {\"opcodeIndex\": ").append(m.opcodeIndex())
                    .append(", \"sourceFile\": ").append(jsonString(repoRelativeFileName(m.sourceFile())))
                    .append(", \"line\": ").append(m.line())
                    .append(", \"column\": ").append(m.column())
                    .append('}');
            }
            if (!result.sourceMap().isEmpty()) b.append("\n  ");
            b.append("]\n}\n");
            Path target = Path.of(path);
            if (target.getParent() != null) {
                Files.createDirectories(target.getParent());
            }
            Files.writeString(target, b.toString());
            err.println("runar-java: source map written to " + path);
            return 0;
        } catch (IOException e) {
            err.println("runar-java: failed to write source map to " + path + ": " + e.getMessage());
            return 74;
        } catch (RuntimeException e) {
            err.println("runar-java: source-map emit error: " + e.getMessage());
            return 70;
        }
    }

    private int compileIr(Args parsed) {
        String irPath = parsed.ir;
        String json;
        try {
            // F-0673: bound the READ, not just the parse. AnfLoader.parse runs the
            // same guard, but only after the whole file is already on the heap.
            long size = Files.size(Path.of(irPath));
            if (size > IRInputLimits.MAX_IR_BYTES) {
                err.println("runar-java: ir parse error: "
                    + IRInputLimits.sizeExceededMessage(IRInputLimits.MAX_IR_BYTES, size));
                return 65;
            }
            json = Files.readString(Path.of(irPath));
        } catch (IOException e) {
            err.println("runar-java: failed to read " + irPath + ": " + e.getMessage());
            return 74;
        }

        AnfProgram anf;
        try {
            anf = AnfLoader.parse(json);
        } catch (RuntimeException e) {
            err.println("runar-java: ir parse error: " + e.getMessage());
            return 65;
        }
        // F-0164 S2: every operand names an earlier binding on its path. Run
        // here, after the loader's own rules (the last of which is D25), and
        // not inside AnfLoader.parse, whose unit tests parse semantically
        // incomplete fragments. S1 runs after stack lowering (lowerChecked),
        // or below for the branches that never lower.
        irInput = true;
        try {
            // F-0173: a method_call must name a private method (or
            // getStateScript); see MethodCallTargets. Here, beside F-0164 S2,
            // for the same reason: AnfLoader's unit tests parse fragments.
            MethodCallTargets.check(anf.methods());
            // F-0409 S3: a private method's parameter named like a property.
            IrRefScope.checkHelperParamNames(anf.properties(), anf.methods());
            IrRefScope.checkRefScope(anf.methods());
            IrRefScope.checkMethodCallObjects(anf.properties(), anf.methods());
        } catch (RuntimeException e) {
            err.println("runar-java: ir validation error: " + e.getMessage());
            return 65;
        }

        // Constant folding is a source-pipeline optimization; never re-run it on
        // already-lowered ANF IR. Re-folding pre-lowered IR rewrites bin_ops to
        // constants but leaves the now-dead operand bindings, which stack-lowering
        // emits as wasteful push+drop sequences — diverging from the fold-OFF
        // goldens and from the Zig tier, whose compileFromIR never folds IR input.
        // So force folding off here regardless of the flag; peephole still folds.
        PassLocation.clear();
        try {
            anf = optimizeAnf(anf, /* disableConstantFolding */ true);
        } catch (RuntimeException e) {
            err.println("runar-java: "
                + PassLocation.formatAt("anf-optimize error: " + e.getMessage(), PassLocation.take()));
            return 70;
        }

        // GAP-002: --emit-source-map also runs on the IR path.
        if (parsed.emitSourceMap != null) {
            int rc = writeSourceMap(anf, parsed.emitSourceMap);
            if (rc != 0) return rc;
        }

        // R-007: --emit-artifact also runs on the IR path. F-038: parentClass is
        // wire data in the ANF IR (every tier emits it), so the IR-path artifact
        // carries the same parentClass as the source-path one. IR written before
        // F-038 has none; the field is then omitted and the SDK falls back to
        // `stateFields non-empty` (RunarArtifact#parentStateful).
        if (parsed.emitArtifact != null) {
            int rc = writeArtifact(anf, anf.parentClass(), parsed.emitArtifact, parsed.noSourceMap,
                parsed.verifyLean, parsed.verifyLeanDirect, /* disableConstantFolding */ true);
            if (rc != 0) return rc;
            if (!parsed.emitIr && !parsed.hex) return 0;
        }

        if (parsed.emitIr || !parsed.hex) {
            // F-0164 S1 for the branches that echo the IR without lowering it.
            // --emit-ir wins over --hex below, so `--emit-ir --hex` (either
            // order) echoes too and must be checked here; --hex alone lowers
            // first (lowerChecked), keeping lowering's own refusals ahead.
            try {
                IrRefScope.checkUniquePropertyNames(anf.properties());
                IrRefScope.checkLocalNames(anf.properties(), anf.methods());
                IrRefScope.checkIfResults(anf.properties(), anf.methods());
            } catch (RuntimeException e) {
                err.println("runar-java: ir validation error: " + e.getMessage());
                return 65;
            }
        }

        if (parsed.emitIr) {
            out.println(Jcs.stringify(anf));
            return 0;
        }

        if (parsed.hex) {
            return emitHex(anf, parsed.verifyLean, parsed.verifyLeanDirect, /* disableConstantFolding */ true);
        }

        out.println(Jcs.stringify(anf));
        return 0;
    }

    /**
     * The base class the source contract extends, as the artifact's
     * {@code parentClass} string ("SmartContract" | "StatefulSmartContract" |
     * "UnsafeSmartContract"). Authoritative stateful signal for the SDK's
     * issue-#42/#44 terminal sighash subscript trim.
     */
    private static String parentClassName(ContractNode contract) {
        return contract.parentClass() == null ? null : contract.parentClass().canonical();
    }

    /**
     * R-007: lower ANF through stack + peephole + emit and write the deployable
     * artifact JSON to {@code path}.
     *
     * <p>Field names and JSON shape follow the Go reference assembler
     * ({@code compilers/go/compiler/compiler.go#assembleArtifact}) and are what
     * {@code packages/runar-java}'s {@code RunarArtifact.fromJson} reads.
     *
     * <p>N-152: {@code asm} (the emitter's disassembly column, byte-for-byte the
     * TS spelling) and {@code sourceMap} are written like every other tier writes
     * them. Both used to be omitted.
     *
     * <p>{@code fixedArray} regrouping on both {@code stateFields} (N-086) and
     * {@code abi.constructor.params} (N-229) is handled by
     * {@link StateFieldRegroup}.
     *
     * <p>Returns 0 on success, non-zero on failure.
     */
    private int writeArtifact(AnfProgram anf, String parentClass, String path, boolean noSourceMap,
            boolean verifyLean, boolean verifyLeanDirect, boolean disableConstantFolding) {
        PassLocation.clear();
        try {
            StackProgram stack = lowerChecked(anf);
            StackProgram optimised = Peephole.run(stack);
            Emit.EmitResultFull emit = Emit.runResultFull(optimised);

            // Constructor params: every property WITHOUT a compile-time default
            // (initialised properties are not constructor arguments). N-229: a
            // FixedArray property's expanded scalar leaves (pass 3b) are
            // regrouped back into one `fixedArray`-tagged entry here, the way
            // every other tier's assembler does — see StateFieldRegroup#runCtor.
            List<StateFieldRegroup.Grouped> ctorProps = StateFieldRegroup.runCtor(anf.properties());
            // State fields: the mutable properties. `index` is the property's
            // declaration position among ALL (expanded) properties, initialized
            // ones included — ordering only, NOT a constructor-argument
            // position. The constructor-argument position is `ctorParamIndex`
            // (F-0182), emitted right after `index` exactly when the field has
            // no initialValue: the number of earlier properties without an
            // initialValue, the leaves of one FixedArray counted once (ctorParamIndexOf).
            // N-086: a FixedArray property's expanded scalar leaves (pass 3b)
            // are regrouped back into one `fixedArray`-tagged entry here, the
            // way every other tier's assembler does — see StateFieldRegroup.
            List<String> stateFieldJson = new ArrayList<>();
            for (StateFieldRegroup.Grouped sf : StateFieldRegroup.run(anf.properties())) {
                StringBuilder sb = new StringBuilder();
                sb.append("{\"name\": ").append(jsonString(sf.name()))
                    .append(", \"type\": ").append(jsonString(sf.type()))
                    .append(", \"index\": ").append(sf.index());
                if (sf.initialValue() == null) {
                    sb.append(", \"ctorParamIndex\": ").append(ctorParamIndexOf(anf.properties(), sf.index()));
                }
                if (sf.initialValue() != null) {
                    sb.append(", \"initialValue\": ").append(Jcs.stringify(sf.initialValue()));
                }
                if (sf.fixedArray() != null) {
                    sb.append(", \"fixedArray\": {\"elementType\": ")
                        .append(jsonString(sf.fixedArray().elementType()))
                        .append(", \"length\": ").append(sf.fixedArray().length())
                        .append(", \"syntheticNames\": [");
                    List<String> names = sf.fixedArray().syntheticNames();
                    for (int k = 0; k < names.size(); k++) {
                        if (k > 0) sb.append(", ");
                        sb.append(jsonString(names.get(k)));
                    }
                    sb.append("]}");
                }
                sb.append('}');
                stateFieldJson.add(sb.toString());
            }
            boolean hasStateFields = !stateFieldJson.isEmpty();
            // N-139: statefulness follows parentClass (the TS reference rule for
            // isTerminal and anf), so a StatefulSmartContract with zero mutable
            // fields keeps both. An IR input without parentClass falls back to
            // the state fields (the loader requires parentClass for any of those).
            boolean isStateful = (parentClass == null || parentClass.isEmpty())
                ? hasStateFields
                : "StatefulSmartContract".equals(parentClass);

            Map<String, AnfMethod> privateMethods = StackLower.privateMethodMap(anf);
            List<String> methodJson = new ArrayList<>();
            for (AnfMethod m : anf.methods()) {
                if ("constructor".equals(m.name())) continue; // lives in abi.constructor
                StringBuilder mb = new StringBuilder();
                mb.append("{\"name\": ").append(jsonString(m.name())).append(", \"params\": [");
                for (int i = 0; i < m.params().size(); i++) {
                    if (i > 0) mb.append(", ");
                    // N-360: a reassigned property-named public param is bound in
                    // the ANF under its `<name>@local` slot; the ABI keeps the
                    // source name the caller passes.
                    String abiName = m.params().get(i).name();
                    if (m.isPublic() && abiName.endsWith("@local")) {
                        abiName = abiName.substring(0, abiName.length() - "@local".length());
                    }
                    mb.append("{\"name\": ").append(jsonString(abiName))
                        .append(", \"type\": ").append(jsonString(m.params().get(i).type()))
                        .append('}');
                }
                mb.append("], \"isPublic\": ").append(m.isPublic());
                // Stateful public methods without a _changePKH param are terminal
                // (they do not build a state continuation output) — except under
                // a SIGHASH_SINGLE base, where a continuing method takes no
                // change params either (N-038), so the continuation is read off
                // the body.
                if (isStateful && m.isPublic() && !hasParam(m, "_changePKH")
                    && (StatefulScaffold.includesChange(true, m.sighashType())
                        || !StatefulScaffold.hasContinuation(anf.methods(), m))) {
                    mb.append(", \"isTerminal\": true");
                }
                // Issue #100: authoritative _codePart decision from stack lowering.
                if (m.isPublic()
                    && StackLower.methodRequiresCodePart(m, anf.properties(), privateMethods)) {
                    mb.append(", \"usesCodePart\": true");
                }
                // F-079 / issue #123: publish a non-default @sighash mode so the
                // SDK builds the BIP-143 preimage under the flags the covenant
                // asserts. Omitted for the default (0x41), after usesCodePart —
                // Go's ABIMethod key order.
                if (m.isPublic() && m.sighashType() != null
                    && m.sighashType() != SighashDirective.SIGHASH_DEFAULT) {
                    mb.append(", \"sigHashType\": ").append(m.sighashType());
                }
                // F-0901: only a transaction with nVersion > 1 can satisfy the
                // `all` construction, so the SDK builds version 2 for it.
                if (m.isPublic() && usesAllVariant(anf, m.body())) {
                    mb.append(", \"bindingVariant\": \"all\"");
                }
                mb.append('}');
                methodJson.add(mb.toString());
            }

            StringBuilder b = new StringBuilder(1024 + emit.scriptHex().length());
            b.append("{\n");
            b.append("  \"version\": ").append(jsonString(SCHEMA_VERSION)).append(",\n");
            b.append("  \"compilerVersion\": ").append(jsonString(Version.VALUE + "-java")).append(",\n");
            b.append("  \"contractName\": ").append(jsonString(anf.contractName())).append(",\n");
            if (parentClass != null) {
                b.append("  \"parentClass\": ").append(jsonString(parentClass)).append(",\n");
            }
            b.append("  \"abi\": {\n    \"constructor\": {\n      \"params\": [");
            for (int i = 0; i < ctorProps.size(); i++) {
                if (i > 0) b.append(", ");
                StateFieldRegroup.Grouped cp = ctorProps.get(i);
                b.append("{\"name\": ").append(jsonString(cp.name()))
                    .append(", \"type\": ").append(jsonString(cp.type()));
                if (cp.fixedArray() != null) {
                    b.append(", \"fixedArray\": {\"elementType\": ")
                        .append(jsonString(cp.fixedArray().elementType()))
                        .append(", \"length\": ").append(cp.fixedArray().length())
                        .append(", \"syntheticNames\": [");
                    List<String> names = cp.fixedArray().syntheticNames();
                    for (int k = 0; k < names.size(); k++) {
                        if (k > 0) b.append(", ");
                        b.append(jsonString(names.get(k)));
                    }
                    b.append("]}");
                }
                b.append('}');
            }
            b.append("]\n    },\n    \"methods\": [");
            appendJoined(b, methodJson);
            b.append("]\n  },\n");
            b.append("  \"script\": ").append(jsonString(emit.scriptHex())).append(",\n");
            b.append("  \"asm\": ").append(jsonString(emit.scriptAsm())).append(",\n");
            if (hasStateFields) {
                b.append("  \"stateFields\": [");
                appendJoined(b, stateFieldJson);
                b.append("],\n");
            }
            if (!emit.constructorSlots().isEmpty()) {
                List<String> slots = new ArrayList<>();
                for (Emit.ConstructorSlot s : emit.constructorSlots()) {
                    slots.add("{\"paramIndex\": " + s.paramIndex()
                        + ", \"byteOffset\": " + s.byteOffset() + "}");
                }
                b.append("  \"constructorSlots\": [");
                appendJoined(b, slots);
                b.append("],\n");
            }
            if (!emit.codeSepIndexSlots().isEmpty()) {
                List<String> slots = new ArrayList<>();
                for (Emit.CodeSepIndexSlot s : emit.codeSepIndexSlots()) {
                    slots.add("{\"byteOffset\": " + s.byteOffset()
                        + ", \"codeSepIndex\": " + s.codeSepIndex() + "}");
                }
                b.append("  \"codeSepIndexSlots\": [");
                appendJoined(b, slots);
                b.append("],\n");
            }
            // N-051: deploy-time SIZE(_codePart) length fields, omitted when empty.
            if (!emit.codePartLenSlots().isEmpty()) {
                List<String> slots = new ArrayList<>();
                for (Emit.CodePartLenSlot s : emit.codePartLenSlots()) {
                    slots.add("{\"byteOffset\": " + s.byteOffset() + "}");
                }
                b.append("  \"codePartLenSlots\": [");
                appendJoined(b, slots);
                b.append("],\n");
            }
            // -1 is the "no OP_CODESEPARATOR emitted" sentinel; omit the field.
            if (emit.codeSeparatorIndex() >= 0) {
                b.append("  \"codeSeparatorIndex\": ").append(emit.codeSeparatorIndex()).append(",\n");
            }
            if (!emit.codeSeparatorIndices().isEmpty()) {
                b.append("  \"codeSeparatorIndices\": [");
                for (int i = 0; i < emit.codeSeparatorIndices().size(); i++) {
                    if (i > 0) b.append(", ");
                    b.append(emit.codeSeparatorIndices().get(i));
                }
                b.append("],\n");
            }
            // N-151: asm() raw-bytes spans for the analyzer, omitted when empty
            // (matches the TS assembler).
            if (!emit.rawScriptSpans().isEmpty()) {
                List<String> spans = new ArrayList<>();
                for (Emit.RawScriptSpan s : emit.rawScriptSpans()) {
                    spans.add("{\"offset\": " + s.offset()
                        + ", \"length\": " + s.length()
                        + ", \"inArity\": " + s.inArity()
                        + ", \"outArity\": " + s.outArity() + "}");
                }
                b.append("  \"rawScriptSpans\": [");
                appendJoined(b, spans);
                b.append("],\n");
            }
            // PQ-F1: constructor params that are a post-quantum verifier's
            // public key, omitted when empty (matches the TS assembler).
            List<String> ctorNames = new ArrayList<>();
            for (StateFieldRegroup.Grouped cp : ctorProps) ctorNames.add(cp.name());
            List<PqPubKeyParams.Entry> pq = PqPubKeyParams.compute(anf, ctorNames);
            if (!pq.isEmpty()) {
                List<String> entries = new ArrayList<>();
                for (PqPubKeyParams.Entry e : pq) {
                    entries.add("{\"index\": " + e.index()
                        + ", \"name\": " + jsonString(e.name())
                        + ", \"scheme\": " + jsonString(e.scheme())
                        + ", \"length\": " + e.length() + "}");
                }
                b.append("  \"pqPubKeyParams\": [");
                appendJoined(b, entries);
                b.append("],\n");
            }
            // F-0204: which part of the locking script each Sig /
            // SigHashPreimage param is checked against, omitted when empty.
            ScriptCodeParams.Result scriptCode =
                ScriptCodeParams.compute(anf, emit.codeSeparatorIndices().size());
            if (!scriptCode.params().isEmpty()) {
                List<String> entries = new ArrayList<>();
                for (ScriptCodeParams.Entry e : scriptCode.params()) {
                    entries.add("{\"method\": " + jsonString(e.method())
                        + ", \"param\": " + jsonString(e.param())
                        + ", \"separator\": " + e.separator() + "}");
                }
                b.append("  \"scriptCodeParams\": [");
                appendJoined(b, entries);
                b.append("],\n");
            }
            // F-0204: which Sig params one path checks together, omitted when empty.
            if (!scriptCode.paths().isEmpty()) {
                List<String> entries = new ArrayList<>();
                for (ScriptCodeParams.Path p : scriptCode.paths()) {
                    List<String> names = p.params().stream().map(Cli::jsonString).toList();
                    entries.add("{\"method\": " + jsonString(p.method())
                        + ", \"params\": [" + String.join(", ", names) + "]}");
                }
                b.append("  \"scriptCodePaths\": [");
                appendJoined(b, entries);
                b.append("],\n");
            }
            // N-152: opcode-to-source mappings, omitted when empty (matches Go).
            // sourceFile is repo-relative POSIX, as in the --emit-source-map file.
            if (!noSourceMap && !emit.sourceMap().isEmpty()) {
                List<String> maps = new ArrayList<>();
                for (Emit.SourceMapping m : emit.sourceMap()) {
                    maps.add("{\"opcodeIndex\": " + m.opcodeIndex()
                        + ", \"sourceFile\": " + jsonString(repoRelativeFileName(m.sourceFile()))
                        + ", \"line\": " + m.line()
                        + ", \"column\": " + m.column() + "}");
                }
                b.append("  \"sourceMap\": {\"mappings\": [");
                appendJoined(b, maps);
                b.append("]},\n");
            }
            b.append("  \"buildTimestamp\": ").append(jsonString(buildTimestamp()));
            // Stateful artifacts always carry the ANF so the SDK can auto-compute
            // state transitions without a hand-written newState (matches Go).
            if (isStateful) {
                b.append(",\n  \"anf\": ").append(Jcs.stringify(withSourceNames(anf, Cli::repoRelativeFileName)));
            }
            if (verifyLean) {
                String certJson = LeanVerifier.verify(anf, emit.scriptHex(), disableConstantFolding, verifyLeanDirect);
                b.append(",\n  \"leanCertificate\": ").append(certJson);
            }
            b.append("\n}\n");

            Path target = Path.of(path);
            if (target.getParent() != null) {
                Files.createDirectories(target.getParent());
            }
            Files.writeString(target, b.toString());
            return 0;
        } catch (IOException e) {
            err.println("runar-java: failed to write artifact to " + path + ": " + e.getMessage());
            return 74;
        } catch (RuntimeException e) {
            err.println("runar-java: "
                + PassLocation.formatAt(
                    "artifact emit error: " + e.getMessage(), PassLocation.take()));
            return 70;
        }
    }

    /** Artifact schema version. Matches the Go tier's {@code schemaVersion}. */
    private static final String SCHEMA_VERSION = "runar-v" + Version.VALUE;

    /**
     * Whether a check_preimage in {@code body}, or in a private helper it calls,
     * has the {@code @bindingVariant all} construction (F-0901).
     */
    private static boolean usesAllVariant(AnfProgram anf, List<AnfBinding> body) {
        Set<String> seen = new HashSet<>();
        // N-264: nesting adds up across the helpers, so keep a work list instead of recursing.
        List<List<AnfBinding>> pending = new ArrayList<>(List.of(body));
        while (!pending.isEmpty()) {
            for (AnfBinding b : pending.remove(pending.size() - 1)) {
                AnfValue v = b.value();
                if (v instanceof CheckPreimage cp && "all".equals(cp.bindingVariant())) return true;
                if (v instanceof If i) {
                    pending.add(i.thenBranch());
                    pending.add(i.elseBranch());
                }
                if (v instanceof Loop l) pending.add(l.body());
                if (v instanceof MethodCall call && seen.add(call.method())) {
                    for (AnfMethod h : anf.methods()) {
                        if (h.name().equals(call.method()) && !h.isPublic()) pending.add(h.body());
                    }
                }
            }
        }
        return false;
    }

    private static boolean hasParam(AnfMethod m, String name) {
        for (var p : m.params()) {
            if (name.equals(p.name())) return true;
        }
        return false;
    }

    private static void appendJoined(StringBuilder b, List<String> parts) {
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) b.append(", ");
            b.append(parts.get(i));
        }
    }

    /**
     * The artifact build time, as an ISO-8601 second-resolution UTC string.
     *
     * <p>Honours SOURCE_DATE_EPOCH
     * (https://reproducible-builds.org/specs/source-date-epoch/): when it holds
     * a Unix seconds value, that instant is stamped instead of the clock, so two
     * builds of the same source produce byte-identical artifacts. Without it,
     * the wall clock, exactly as before.
     *
     * <p>R-212: the Go tier honoured this and the other six did not, so six of
     * seven artifacts could not be reproduced — and reproducing the artifact is
     * how someone other than the author checks that a published locking script
     * is what the published source compiles to. A malformed value is ignored
     * rather than failing the build: the variable is an environment convention,
     * not input.
     */
    private static String buildTimestamp() {
        java.time.Instant instant = java.time.Instant.now();
        String raw = System.getenv("SOURCE_DATE_EPOCH");
        if (raw != null && raw.trim().matches("\\d+")) {
            try {
                instant = java.time.Instant.ofEpochSecond(Long.parseLong(raw.trim()));
            } catch (NumberFormatException | java.time.DateTimeException ignored) {
                // Out of range for an Instant: fall through to the clock.
            }
        }
        return instant
            .truncatedTo(java.time.temporal.ChronoUnit.SECONDS)
            .toString()
            .replace("Z", "") + "Z";
    }

    /**
     * Apply the post-ANF optimization passes (constant folding + general
     * cleanup), respecting the {@code --disable-constant-folding} flag.
     * Public so tests can drive the optimizer end-to-end without spinning
     * up the whole CLI.
     */
    public static AnfProgram optimizeAnf(AnfProgram anf, boolean disableConstantFolding) {
        if (!disableConstantFolding) {
            anf = ConstantFold.runAndPrune(anf);
        }
        // AnfOptimize delegates internally to {@link Dce#eliminateDead} for
        // dead-binding cleanup, but only as part of the EC rewrite: no path
        // here calls Dce.run on its own, so a program with no EC call is not
        // DCE'd (F-275).
        anf = AnfOptimize.run(anf);
        return anf;
    }

    /** StackLower.run, then F-0164 S1, F-0408 and F-0987 when the program came from {@code --ir}. */
    private StackProgram lowerChecked(AnfProgram anf) {
        StackProgram stack = StackLower.run(anf);
        if (irInput) {
            IrRefScope.checkUniquePropertyNames(anf.properties());
            StackLower.checkIrPubKeyWidthGates(anf);
            // F-0987: no local stands in for a property.
            IrRefScope.checkLocalNames(anf.properties(), anf.methods());
            IrRefScope.checkMethodCallObjects(anf.properties(), anf.methods());
            // S5: no property write is missing from its if's results.
            IrRefScope.checkIfResults(anf.properties(), anf.methods());
        }
        return stack;
    }

    private int emitHex(AnfProgram anf, boolean verifyLean, boolean verifyLeanDirect, boolean disableConstantFolding) {
        PassLocation.clear();
        try {
            StackProgram stack = lowerChecked(anf);
            StackProgram optimised = Peephole.run(stack);
            String hex = Emit.run(optimised);
            if (verifyLean) {
                LeanVerifier.verify(anf, hex, disableConstantFolding, verifyLeanDirect);
            }
            out.println(hex);
            return 0;
        } catch (RuntimeException e) {
            err.println("runar-java: "
                + PassLocation.formatAt("emit error: " + e.getMessage(), PassLocation.take()));
            return 70;
        }
    }

    static void printUsage(PrintStream stream) {
        stream.println("Usage: runar-java [options]");
        stream.println();
        stream.println("Options:");
        stream.println("  --source <path>              source file (.runar.{ts,sol,move,py,go,rs,zig,rb,java})");
        stream.println("  --ir <path>                  pre-generated ANF JSON; trusted input only: the checks on it do not catch every unsafe program");
        stream.println("  --parse-only                 run passes 1-2 only and print \"parser ok\"");
        stream.println("  --emit-ir                    emit canonical ANF JSON on stdout");
        stream.println("  --emit-ir-to <path>          write canonical ANF JSON to <path> and keep compiling");
        stream.println("  --hex                        emit Bitcoin Script hex on stdout");
        stream.println("  --disable-constant-folding   disable the constant-folding optimizer (required for conformance)");
        stream.println("  --emit-source-map <path>     write the artifact's sourceMap JSON to <path>");
        stream.println("  --no-source-map              omit the sourceMap key from the artifact");
        stream.println("  --emit-artifact <path>       write the deployable artifact JSON to <path>");
        stream.println("  --verify-lean                verify compiled script against Lean 4 runarVerify and attach leanCertificate");
        stream.println("  --verify-lean-direct         verify with Lean 4 runarVerify --direct (no canonical-ctor fallback)");
        stream.println("  --daemon                     run in daemon mode (line-delimited JSON RPC on stdin/stdout)");
        stream.println("  --version                    print version and exit");
        stream.println("  -h, --help                   print this help and exit");
    }

    // -----------------------------------------------------------------
    // Daemon mode
    // -----------------------------------------------------------------
    //
    // Avoids paying ~1.5s of JVM cold-start on every conformance compile.
    // Reads line-delimited JSON requests from stdin, writes line-delimited
    // JSON responses to stdout. All compile state is request-local — the
    // process holds no contract state between requests.
    //
    // Request shape (one JSON object per line):
    //   {"id": <int>, "source": "<path>", "emitIr": <bool>, "hex": <bool>,
    //    "disableConstantFolding": <bool>}
    // Or to terminate: {"id": <int>, "shutdown": true}
    //
    // Response shape (one JSON object per line):
    //   {"id": <int>, "ok": true, "ir": "<canonical-json>", "hex": "<hex>",
    //    "warnings": ["<message>", ...]}
    //   {"id": <int>, "ok": false, "error": "<message>"}
    // "warnings" (F-187 / CX-BUG-048) carries Validate.run's advisory
    // messages verbatim (no "warning: " prefix — that's a CLI stderr-line
    // convention, not part of the message). Omitted entirely when there are
    // none; present on the --parse-only response shape too.
    //
    // The daemon uses ONLY ASCII / UTF-8 in JSON values; strings are escaped
    // with the minimal set required by RFC 8259 (\\, \", \n, \r, \t, control
    // chars). Pulling in Jackson / Gson would inflate the runtime, so we
    // hand-roll a tiny single-line JSON parser scoped to this RPC shape.
    //
    // Output convention: each response is exactly ONE LINE; embedded
    // newlines in IR / hex strings are escaped. The peer reads a line, parses
    // it, dispatches by id.

    private int runDaemon() {
        // Print a small banner so the parent runner can sync on startup.
        out.println("{\"daemon\": \"runar-java\", \"version\": \"" + Version.VALUE + "\"}");
        out.flush();

        BufferedReader r = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        try {
            String line;
            while ((line = r.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;
                DaemonRequest req;
                try {
                    req = DaemonRequest.parseLine(line);
                } catch (RuntimeException e) {
                    out.println("{\"id\":-1,\"ok\":false,\"error\":" + jsonString(
                        "request parse error: " + e.getMessage()) + "}");
                    out.flush();
                    continue;
                }
                if (req.shutdown) {
                    out.println("{\"id\":" + req.id + ",\"ok\":true,\"shutdown\":true}");
                    out.flush();
                    return 0;
                }
                String response = serveRequest(req);
                out.println(response);
                out.flush();
            }
        } catch (IOException e) {
            err.println("runar-java daemon: stdin read failed: " + e.getMessage());
            return 74;
        }
        return 0;
    }

    // Package-private (not private) so CliWarningsTest can drive it directly
    // with a hand-built DaemonRequest instead of a real stdin/stdout round
    // trip through runDaemon()'s hardcoded System.in.
    String serveRequest(DaemonRequest req) {
        if (req.source == null || req.source.isEmpty()) {
            return "{\"id\":" + req.id + ",\"ok\":false,\"error\":"
                + jsonString("missing source path") + "}";
        }
        try {
            String src = Files.readString(Path.of(req.source));
            ContractNode contract = ParserDispatch.parse(src, req.source);
            // F-187 (CX-BUG-048): Validate.run returns its warnings the same
            // way the CLI path above (CL-BUG-104) already consumes them; this
            // call used to discard the return value, so a daemon client had
            // no way to see e.g. a "StatefulSmartContract has no mutable
            // properties" advisory. Carried through to both response shapes
            // below via the "warnings" field.
            List<String> warnings = Validate.run(contract);
            // parseOnly short-circuit: skip everything past validate. Used
            // by the conformance runner's --parser-only mode so the
            // universal frontend coverage check doesn't pay for the full
            // pipeline.
            if (req.parseOnly) {
                StringBuilder b = new StringBuilder(96);
                b.append("{\"id\":").append(req.id).append(",\"ok\":true,\"parsed\":true");
                appendWarnings(b, warnings);
                b.append('}');
                return b.toString();
            }
            // N-106: same order as compileSource above — Typecheck first, then
            // the expansion. The daemon is a second entry point into the same
            // pipeline, and a daemon that type-checks a different tree from the
            // CLI is its own divergence.
            Typecheck.run(contract);
            contract = ExpandFixedArrays.run(ContinuationBinding.apply(contract));
            AnfProgram anf = AnfLower.run(contract);
            String terminalError = AnfLoader.terminalAssertError(anf.methods());
            if (terminalError != null) {
                throw new RuntimeException(terminalError);
            }
            anf = withSourceNames(optimizeAnf(anf, req.disableConstantFolding), Cli::sourceFileName);

            String irJson = req.emitIr || (!req.hex && !req.emitIr) ? Jcs.stringify(anf) : "";
            String hexStr = "";
            if (req.hex) {
                StackProgram stack = StackLower.run(anf);
                StackProgram opt = Peephole.run(stack);
                hexStr = Emit.run(opt);
            }
            StringBuilder b = new StringBuilder(256);
            b.append("{\"id\":").append(req.id).append(",\"ok\":true");
            if (req.emitIr || (!req.hex)) b.append(",\"ir\":").append(jsonString(irJson));
            if (req.hex) b.append(",\"hex\":").append(jsonString(hexStr));
            appendWarnings(b, warnings);
            b.append('}');
            return b.toString();
        } catch (Throwable t) {
            String msg = t.getClass().getSimpleName() + ": " + (t.getMessage() == null ? "(no message)" : t.getMessage());
            return "{\"id\":" + req.id + ",\"ok\":false,\"error\":" + jsonString(msg) + "}";
        }
    }

    /**
     * Appends a {@code ,"warnings":[...]} field to a daemon response being
     * built, or nothing if there are no warnings — so existing consumers
     * that don't look for the field see no change in shape. Strings are the
     * raw {@link Validate#run} messages, with no "warning: " prefix: that
     * prefix is a stderr-line convention from the CLI path (matching the
     * Rust/Zig tiers' log output), not part of the message text itself.
     */
    private static void appendWarnings(StringBuilder b, List<String> warnings) {
        if (warnings.isEmpty()) {
            return;
        }
        b.append(",\"warnings\":[");
        for (int i = 0; i < warnings.size(); i++) {
            if (i > 0) {
                b.append(',');
            }
            b.append(jsonString(warnings.get(i)));
        }
        b.append(']');
    }

    /** Minimal JSON string escaper. */
    static String jsonString(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder(s.length() + 8);
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> b.append("\\\"");
                case '\\' -> b.append("\\\\");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                case '\b' -> b.append("\\b");
                case '\f' -> b.append("\\f");
                default -> {
                    if (c < 0x20) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
                }
            }
        }
        b.append('"');
        return b.toString();
    }

    /** Single-line JSON request decoder. Only handles the request shape. */
    static final class DaemonRequest {
        int id = -1;
        String source;
        boolean emitIr;
        boolean hex;
        boolean parseOnly;
        boolean disableConstantFolding;
        boolean shutdown;

        static DaemonRequest parseLine(String line) {
            DaemonRequest r = new DaemonRequest();
            // Accept any subset of these top-level keys. Naive but safe for
            // our well-formed peer.
            r.id = parseIntField(line, "id", -1);
            r.source = parseStringField(line, "source");
            r.emitIr = parseBoolField(line, "emitIr", false);
            r.hex = parseBoolField(line, "hex", false);
            r.parseOnly = parseBoolField(line, "parseOnly", false);
            r.disableConstantFolding = parseBoolField(line, "disableConstantFolding", false);
            r.shutdown = parseBoolField(line, "shutdown", false);
            return r;
        }
    }

    private static int parseIntField(String json, String key, int defaultValue) {
        String token = "\"" + key + "\"";
        int idx = json.indexOf(token);
        if (idx < 0) return defaultValue;
        int colon = json.indexOf(':', idx + token.length());
        if (colon < 0) return defaultValue;
        int p = colon + 1;
        while (p < json.length() && Character.isWhitespace(json.charAt(p))) p++;
        int start = p;
        if (p < json.length() && (json.charAt(p) == '-' || json.charAt(p) == '+')) p++;
        while (p < json.length() && Character.isDigit(json.charAt(p))) p++;
        if (p == start) return defaultValue;
        try {
            return Integer.parseInt(json.substring(start, p));
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    private static boolean parseBoolField(String json, String key, boolean defaultValue) {
        String token = "\"" + key + "\"";
        int idx = json.indexOf(token);
        if (idx < 0) return defaultValue;
        int colon = json.indexOf(':', idx + token.length());
        if (colon < 0) return defaultValue;
        int p = colon + 1;
        while (p < json.length() && Character.isWhitespace(json.charAt(p))) p++;
        if (p + 4 <= json.length() && json.startsWith("true", p)) return true;
        if (p + 5 <= json.length() && json.startsWith("false", p)) return false;
        return defaultValue;
    }

    private static String parseStringField(String json, String key) {
        String token = "\"" + key + "\"";
        int idx = json.indexOf(token);
        if (idx < 0) return null;
        int colon = json.indexOf(':', idx + token.length());
        if (colon < 0) return null;
        int p = colon + 1;
        while (p < json.length() && Character.isWhitespace(json.charAt(p))) p++;
        if (p >= json.length() || json.charAt(p) != '"') return null;
        p++;
        StringBuilder b = new StringBuilder();
        while (p < json.length()) {
            char c = json.charAt(p);
            if (c == '\\' && p + 1 < json.length()) {
                char esc = json.charAt(p + 1);
                switch (esc) {
                    case '"' -> b.append('"');
                    case '\\' -> b.append('\\');
                    case '/' -> b.append('/');
                    case 'n' -> b.append('\n');
                    case 'r' -> b.append('\r');
                    case 't' -> b.append('\t');
                    case 'b' -> b.append('\b');
                    case 'f' -> b.append('\f');
                    case 'u' -> {
                        if (p + 5 < json.length()) {
                            try {
                                b.append((char) Integer.parseInt(json.substring(p + 2, p + 6), 16));
                            } catch (NumberFormatException ignored) {}
                            p += 4;
                        }
                    }
                    default -> b.append(esc);
                }
                p += 2;
            } else if (c == '"') {
                return b.toString();
            } else {
                b.append(c);
                p++;
            }
        }
        return null;
    }

    static final class Args {
        String source;
        String ir;
        boolean emitIr;
        boolean hex;
        boolean parseOnly;
        boolean disableConstantFolding;
        boolean version;
        boolean help;
        boolean daemon;
        // GAP-002: when non-null, after compile finishes write the
        // sourceMap object ({"mappings":[...]}) to this path.
        String emitSourceMap;
        // N-445: omit the artifact's sourceMap key. Mutually exclusive with
        // --emit-source-map.
        boolean noSourceMap;
        // When non-null, write the canonical ANF JSON (the same bytes
        // --emit-ir prints) to this path and CONTINUE, so a single process
        // can hand back both the IR and the script hex. Used by the
        // conformance runner's single-spawn mode.
        String emitIrTo;
        // R-007: when non-null, write the deployable artifact JSON (script +
        // constructorSlots + codeSep offsets + ABI) to this path.
        String emitArtifact;
        boolean verifyLean;
        boolean verifyLeanDirect;

        static Args parse(String[] argv) {
            Args out = new Args();
            List<String> list = new ArrayList<>(List.of(argv));
            while (!list.isEmpty()) {
                String arg = list.remove(0);
                if (arg.startsWith("--emit-source-map=")) {
                    out.emitSourceMap = arg.substring("--emit-source-map=".length());
                    continue;
                }
                if (arg.startsWith("--emit-ir-to=")) {
                    out.emitIrTo = arg.substring("--emit-ir-to=".length());
                    continue;
                }
                if (arg.startsWith("--emit-artifact=")) {
                    out.emitArtifact = arg.substring("--emit-artifact=".length());
                    continue;
                }
                switch (arg) {
                    case "--source" -> out.source = requireValue(list, "--source");
                    case "--ir" -> out.ir = requireValue(list, "--ir");
                    case "--emit-ir" -> out.emitIr = true;
                    case "--emit-ir-to" -> out.emitIrTo = requireValue(list, "--emit-ir-to");
                    case "--hex" -> out.hex = true;
                    case "--parse-only" -> out.parseOnly = true;
                    case "--disable-constant-folding" -> out.disableConstantFolding = true;
                    case "--emit-source-map" -> out.emitSourceMap = requireValue(list, "--emit-source-map");
                    case "--no-source-map" -> out.noSourceMap = true;
                    case "--emit-artifact" -> out.emitArtifact = requireValue(list, "--emit-artifact");
                    case "--verify-lean" -> out.verifyLean = true;
                    case "--verify-lean-direct" -> {
                        out.verifyLean = true;
                        out.verifyLeanDirect = true;
                    }
                    case "--daemon" -> out.daemon = true;
                    case "--version" -> out.version = true;
                    case "-h", "--help" -> out.help = true;
                    default -> throw new CliError("unknown flag: " + arg);
                }
            }
            if (out.noSourceMap && out.emitSourceMap != null) {
                throw new CliError("--no-source-map and --emit-source-map are mutually exclusive");
            }
            return out;
        }

        private static String requireValue(List<String> list, String flag) {
            if (list.isEmpty()) {
                throw new CliError("missing value for " + flag);
            }
            return list.remove(0);
        }
    }

    static final class CliError extends RuntimeException {
        CliError(String msg) {
            super(msg);
        }
    }

    /**
     * F-0182: the {@code abi.constructor.params} position of the argument that
     * seeds the property at {@code index}: the deploy-time properties (no
     * initialValue) declared before it, counting the expanded leaves of one
     * FixedArray (consecutive properties whose outermost chain level names the
     * same base) as ONE grouped parameter. No source frontend makes a
     * FixedArray deploy-time, so the grouping only matters for a hand-built IR.
     */
    static int ctorParamIndexOf(java.util.List<runar.compiler.ir.anf.AnfProperty> props, int index) {
        int n = 0;
        for (int j = 0; j < Math.min(index, props.size()); j++) {
            if (props.get(j).initialValue() != null) continue;
            String b = chainBase(props.get(j));
            if (b != null && j > 0 && props.get(j - 1).initialValue() == null && b.equals(chainBase(props.get(j - 1)))) {
                continue;
            }
            n++;
        }
        return n;
    }

    private static String chainBase(runar.compiler.ir.anf.AnfProperty p) {
        var chain = p.syntheticArrayChain();
        return chain == null || chain.isEmpty() ? null : chain.get(0).base();
    }
}
