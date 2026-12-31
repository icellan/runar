package runar.compiler.passes;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import runar.compiler.builtins.BuiltinRegistry;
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
import runar.compiler.ir.ast.TernaryExpr;
import runar.compiler.ir.ast.TypeNode;
import runar.compiler.ir.ast.UnaryExpr;
import runar.compiler.ir.ast.VariableDeclStatement;
import runar.compiler.ir.ast.Visibility;

/**
 * Validation pass for the Rúnar Java frontend.
 *
 * <p>Direct analog of {@code compilers/python/runar_compiler/frontend/validator.py}
 * and {@code packages/runar-compiler/src/passes/02-validate.ts}. Checks the
 * AST produced by {@link runar.compiler.frontend.JavaParser} against the
 * Rúnar language subset constraints without mutating it.
 *
 * <p>Errors are accumulated and reported together, so a single run surfaces
 * every problem in a source file rather than bailing on the first one.
 */
public final class Validate {

    private Validate() {}

    // Valid property primitive types (mirrors Python _VALID_PROP_TYPES).
    private static final Set<String> VALID_PROP_TYPES = Set.of(
        "bigint", "boolean", "ByteString", "PubKey", "Sig", "Sha256",
        "Ripemd160", "Addr", "SigHashPreimage", "RabinSig", "RabinPubKey",
        "Point", "P256Point", "P384Point"
    );

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /** Result of a validation run. */
    public record Result(List<String> errors, List<String> warnings) {
        public Result {
            errors = List.copyOf(errors);
            warnings = List.copyOf(warnings);
        }
    }

    /**
     * Throws {@link ValidationException} with the aggregated list of errors
     * if the contract violates the Rúnar subset. Returns the collected
     * warnings on success (possibly empty).
     */
    public static List<String> run(ContractNode contract) {
        Result r = runCollecting(contract);
        if (!r.errors().isEmpty()) {
            throw new ValidationException(r.errors());
        }
        return r.warnings();
    }

    /** Collect both errors and warnings without throwing. */
    public static Result runCollecting(ContractNode contract) {
        Ctx ctx = new Ctx(contract);

        if (contract.name() == null || contract.name().isEmpty()) {
            ctx.error("Contract name must not be empty", null);
            return new Result(ctx.errors, ctx.warnings);
        }

        ctx.validateProperties();
        ctx.validateConstructor();
        ctx.validateMethods();
        ctx.checkInjectedParamWrites();
        boolean callDepthExceeded = ctx.checkNoRecursion();
        ctx.checkReservedNames();
        ctx.checkRedeclarations();
        ctx.checkDuplicateMethods();
        ctx.checkDuplicatePropertiesAndParams();
        ctx.checkBuiltinCapturedByPrivateMethod();
        ctx.warnStrippedReadonlyFields();
        // N-180: the Rabin-provenance and sighash passes walk the private-method
        // call graph; past MAX_CALL_DEPTH that walk is the very depth the limit
        // refuses, so stop here.
        if (callDepthExceeded) {
            return new Result(ctx.errors, ctx.warnings);
        }
        RabinPubKeyProvenance.check(ctx);

        // Issue #123: reject preimage-field reads / output bindings that are
        // unsound under a method's declared @sighash mode (security core). Emits
        // both errors (unsound usages) and warnings (e.g. an explicit single-output
        // SINGLE covenant whose same-index value cannot be pinned statically).
        // D25: classify the contract's continuation binding and resolve the
        // effective sighash of a mutate-only contract's continuation methods
        // (SINGLE) BEFORE the field checks, so they see the effective mode.
        // The AST is immutable: the pipeline lowers ContinuationBinding.apply's
        // contract, which carries the same resolution. See ContinuationBinding.
        ContinuationBinding.Resolution d25 = ContinuationBinding.resolve(contract);
        for (SighashValidate.Diag d : d25.diagnostics()) {
            if (d.isWarning()) {
                ctx.warn(d.message(), d.loc());
            } else {
                ctx.error(d.message(), d.loc());
            }
        }

        for (SighashValidate.Diag d : SighashValidate.validate(d25.contract())) {
            if (d.isWarning()) {
                ctx.warn(d.message(), d.loc());
            } else {
                ctx.error(d.message(), d.loc());
            }
        }

        // #199: a stateful contract none of whose public methods is terminal or
        // sizes its own outputs can never release its satoshis (advisory only;
        // see ContinuationRules). Contract-level: no source location.
        String releaseTrap = ContinuationRules.releaseTrapWarning(contract);
        if (releaseTrap != null) ctx.warn(releaseTrap, null);

        // F-0935: a key listed twice in one checkMultiSig list counts twice (advisory only).
        for (String text : MultiSigRepeatedKey.warnings(contract)) ctx.warn(text, null);

        return new Result(ctx.errors, ctx.warnings);
    }

    /** Unchecked exception carrying every aggregated validation error. */
    public static final class ValidationException extends RuntimeException {
        private final List<String> errors;

        public ValidationException(List<String> errors) {
            super(String.join("; ", errors));
            this.errors = List.copyOf(errors);
        }

        public List<String> errors() {
            return errors;
        }
    }

    // ------------------------------------------------------------------
    // Internal state
    // ------------------------------------------------------------------

    /**
     * The R-127 diagnostic, shared verbatim with the other six tiers and with
     * the pass-4 backstop in {@code AnfLower.lowerForStatement} (N-006).
     */
    static String loopOutputIntrinsicMessage(String intrinsic, String via) {
        String viaClause =
            via == null ? "" : " (reached through private method '" + via + "')";
        return "Output intrinsic '" + intrinsic + "'" + viaClause
            + " cannot be called inside a loop body. A loop body lowers into its own scope"
            + " whose declared outputs never reach the method's output list, so the"
            + " continuation hash would commit to fewer outputs than the transaction actually"
            + " creates: the spend is rejected by every shipped SDK and any successor it"
            + " produces is unspendable. Move the call out of the loop.";
    }

    /**
     * The N-049 diagnostic, shared verbatim with the other six tiers (TS
     * reference: {@code ternaryOutputIntrinsicDiagnostic} in 02-validate.ts) and
     * with the pass-4 backstop in {@code AnfLower.lowerTernaryExpr}.
     */
    static String ternaryOutputIntrinsicMessage(String intrinsic, String via) {
        String viaClause =
            via == null ? "" : " (reached through private method '" + via + "')";
        return "Output intrinsic '" + intrinsic + "'" + viaClause
            + " cannot be called inside a conditional (ternary) expression arm. A ternary arm"
            + " lowers into its own scope whose declared outputs never reach the method's output"
            + " list, so the continuation hash would commit to fewer outputs than the transaction"
            + " actually creates: a spender can drop the output and the honest spend is rejected."
            + " Use an if/else statement instead.";
    }

    /**
     * The F-0172 diagnostic, shared verbatim with the other six tiers (TS
     * reference: {@code localWriteInConditionalArmDiagnostic} in
     * 02-validate.ts). AnfLower lowers a ternary arm (and the right operand of
     * {@code &&} / {@code ||}, which desugars to one) into its own sub-scope
     * and, unlike the if-statement lowering, does not merge a local rebound
     * there back into the enclosing scope.
     */
    static String localWriteInConditionalArmMessage(String name) {
        return "Local variable '" + name + "' cannot be changed by ++/-- inside a conditional (ternary)"
            + " expression arm or the right operand of && / ||: a write there is not merged back into"
            + " the enclosing scope, so the code after the expression would not see it. Use an if/else"
            + " statement instead";
    }

    /**
     * The F-286 diagnostic, shared verbatim with the other six tiers (TS
     * reference: {@code RABIN_PUBKEY_PROVENANCE_MESSAGE} in 02-validate.ts).
     */
    /**
     * N-205 (a): the diagnostic every tier emits when a mutable key property is
     * written, outside the constructor, with a value the F-286 rule does not
     * trust (TS reference: {@code rabinKeyWriteMessage} in 02-validate.ts).
     */
    static String rabinKeyWriteMessage(String prop) {
        return "verifyRabinSig public key property '" + prop + "' may only be assigned a contract property or a literal "
            + "outside the constructor; a spender-supplied Rabin modulus lets anyone forge a signature";
    }

    static final String RABIN_PUBKEY_PROVENANCE_MESSAGE =
        "verifyRabinSig public key (4th argument) must be a contract property or a literal; "
            + "a spender-supplied Rabin modulus lets anyone forge a signature";

    /**
     * F-286: {@code verifyRabinSig(msg, sig, padding, n)} checks
     * {@code (sig^2 + padding) mod n == SHA256(msg) mod n}. A spender who
     * chooses {@code n} forges any message, so the modulus must be fixed by the
     * deployer. Port of {@code checkRabinPubKeyProvenance} (TS reference).
     *
     * <p>Trusted 4th arguments: a property read ({@code PropertyAccessExpr}, a
     * {@code MemberExpr} on {@code this}, or a bare identifier naming a
     * property that no parameter or local shadows — the Java surface's bare
     * field); a bigint literal; a local whose initialiser and every assignment
     * are trusted (never one that is {@code ++}/{@code --}'d); a parameter of a
     * PRIVATE method that every call site (at least one) binds to a trusted
     * value (least fixed point). Everything else is refused.
     */
    private static final class RabinPubKeyProvenance {
        private static final class Scope {
            final MethodNode method;
            final boolean isConstructor;
            final Set<String> params = new HashSet<>();
            final Map<String, List<Expression>> bindings = new LinkedHashMap<>();
            final Set<String> mutated = new HashSet<>();
            /** N-205: names declared as locals (a bare property write also lands in {@code bindings}). */
            final Set<String> declared = new HashSet<>();

            Scope(MethodNode method, boolean isConstructor) {
                this.method = method;
                this.isConstructor = isConstructor;
                for (ParamNode p : method.params()) params.add(p.name());
                visit(method.body());
            }

            private void bind(String name, Expression value) {
                bindings.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
            }

            private void visitExpr(Expression e) {
                Ctx.walkExpression(e, x -> {
                    if (x instanceof IncrementExpr ie && ie.operand() instanceof Identifier id) {
                        mutated.add(id.name());
                    } else if (x instanceof DecrementExpr de && de.operand() instanceof Identifier id) {
                        mutated.add(id.name());
                    }
                });
            }

            private void visit(List<Statement> stmts) {
                if (stmts == null) return;
                for (Statement s : stmts) {
                    if (s instanceof VariableDeclStatement v) {
                        declared.add(v.name());
                        bind(v.name(), v.init());
                        visitExpr(v.init());
                    } else if (s instanceof AssignmentStatement a) {
                        if (a.target() instanceof Identifier id) bind(id.name(), a.value());
                        visitExpr(a.target());
                        visitExpr(a.value());
                    } else if (s instanceof ExpressionStatement es) {
                        visitExpr(es.expression());
                    } else if (s instanceof IfStatement i) {
                        visitExpr(i.condition());
                        visit(i.thenBody());
                        visit(i.elseBody());
                    } else if (s instanceof ForStatement f) {
                        if (f.init() != null) visit(List.of(f.init()));
                        visitExpr(f.condition());
                        if (f.update() != null) visit(List.of(f.update()));
                        visit(f.body());
                    } else if (s instanceof ReturnStatement r) {
                        if (r.value() != null) visitExpr(r.value());
                    }
                }
            }
        }

        private record Site(List<Expression> args, Scope scope) {}

        private final Set<String> propertyNames = new HashSet<>();
        private final Map<String, MethodNode> privateMethods = new LinkedHashMap<>();
        private final Map<String, Set<Integer>> trustedParams = new HashMap<>();

        static void check(Ctx ctx) {
            new RabinPubKeyProvenance().run(ctx);
        }

        private void run(Ctx ctx) {
            ContractNode contract = ctx.contract;
            for (PropertyNode p : contract.properties()) propertyNames.add(p.name());
            for (MethodNode m : contract.methods()) {
                if (m.visibility() == Visibility.PRIVATE) {
                    privateMethods.put(m.name(), m);
                    trustedParams.put(m.name(), new HashSet<>());
                }
            }

            List<Scope> scopes = new ArrayList<>();
            if (contract.constructor() != null) scopes.add(new Scope(contract.constructor(), true));
            for (MethodNode m : contract.methods()) scopes.add(new Scope(m, false));

            Map<String, List<Site>> callSites = new HashMap<>();
            for (String name : privateMethods.keySet()) callSites.put(name, new ArrayList<>());
            for (Scope scope : scopes) {
                walkDeep(scope.method.body(), e -> {
                    String callee = privateCallee(e);
                    if (callee != null) callSites.get(callee).add(new Site(((CallExpr) e).args(), scope));
                });
            }

            // Least fixed point: monotone, so it terminates.
            boolean changed = true;
            while (changed) {
                changed = false;
                for (Map.Entry<String, MethodNode> entry : privateMethods.entrySet()) {
                    List<Site> sites = callSites.get(entry.getKey());
                    if (sites.isEmpty()) continue;
                    Set<Integer> trusted = trustedParams.get(entry.getKey());
                    for (int i = 0; i < entry.getValue().params().size(); i++) {
                        if (trusted.contains(i)) continue;
                        final int idx = i;
                        boolean all = sites.stream().allMatch(site ->
                            idx < site.args().size()
                                && isTrusted(site.args().get(idx), site.scope(), new HashSet<>()));
                        if (all) {
                            trusted.add(i);
                            changed = true;
                        }
                    }
                }
            }

            for (Scope scope : scopes) {
                walkDeep(scope.method.body(), e -> {
                    if (e instanceof CallExpr c
                        && c.callee() instanceof Identifier id
                        && "verifyRabinSig".equals(id.name())
                        && c.args().size() >= 4
                        && !isTrusted(c.args().get(3), scope, new HashSet<>())) {
                        // N-464 (user decision R186): anchored at the 4th
                        // argument itself; the method only when it has no location.
                        var argLoc = Typecheck.exprLoc(c.args().get(3));
                        ctx.error(RABIN_PUBKEY_PROVENANCE_MESSAGE,
                            argLoc != null ? argLoc : scope.method.sourceLocation());
                    }
                });
            }

            // N-205 (a): a MUTABLE key property is state the previous spend
            // chose, so outside the constructor it may only be written with a
            // value isTrusted accepts. KEY properties: those whose value
            // reaches a 4th argument, closed under "is written into a key
            // property". Port of the TS reference.
            Set<String> keyProps = new HashSet<>();
            for (Scope scope : scopes) {
                walkDeep(scope.method.body(), e -> {
                    if (e instanceof CallExpr c
                        && c.callee() instanceof Identifier id
                        && "verifyRabinSig".equals(id.name())
                        && c.args().size() >= 4) {
                        sourcesOf(c.args().get(3), scope, keyProps, new HashSet<>(), callSites);
                    }
                });
            }

            List<String> mutableProps = new ArrayList<>();
            for (PropertyNode p : contract.properties()) if (!p.readonly()) mutableProps.add(p.name());
            // F-0075: addOutput values are positional over the EXPANDED state
            // slots (pass 3b turns `arr: FixedArray<T, N>` into N leaves,
            // recursively), so each slot carries its declared property's name.
            List<String> addOutputSlots = new ArrayList<>();
            for (PropertyNode p : contract.properties()) {
                if (p.readonly()) continue;
                int leaves = 1;
                TypeNode t = p.type();
                while (t instanceof FixedArrayType fa && fa.length() > 0) {
                    leaves *= fa.length();
                    t = fa.element();
                }
                for (int k = 0; k < leaves; k++) addOutputSlots.add(p.name());
            }
            List<PropWrite> writes = new ArrayList<>();
            for (Scope scope : scopes) {
                if (scope.isConstructor) continue;
                collectAssignments(scope.method.body(), scope, writes);
                walkDeep(scope.method.body(), e -> {
                    SourceLocation loc = scope.method.sourceLocation();
                    if (e instanceof IncrementExpr ie) {
                        String prop = writtenProp(ie.operand(), scope);
                        if (prop != null) writes.add(new PropWrite(prop, null, scope, loc));
                    } else if (e instanceof DecrementExpr de) {
                        String prop = writtenProp(de.operand(), scope);
                        if (prop != null) writes.add(new PropWrite(prop, null, scope, loc));
                    } else if (e instanceof CallExpr c && "addOutput".equals(calleeProperty(c))) {
                        // addOutput(satoshis, ...values): positional over the
                        // expanded mutable state slots in declaration order. A single
                        // array-literal value list (the Zig tuple form) is
                        // unpacked, as AnfLower.flattenAddOutputArgs does.
                        List<Expression> args = c.args();
                        if (args.size() == 2 && args.get(1) instanceof ArrayLiteralExpr al) {
                            args = new ArrayList<>(args.subList(0, 1));
                            args.addAll(al.elements());
                        }
                        for (int i = 1; i < args.size(); i++) {
                            if (i - 1 < addOutputSlots.size()) {
                                writes.add(new PropWrite(addOutputSlots.get(i - 1), args.get(i), scope, loc));
                            }
                        }
                    }
                });
            }

            boolean grew = true;
            while (grew) {
                int before = keyProps.size();
                for (PropWrite w : writes) {
                    if (keyProps.contains(w.prop()) && w.value() != null
                        && isTrusted(w.value(), w.scope(), new HashSet<>())) {
                        sourcesOf(w.value(), w.scope(), keyProps, new HashSet<>(), callSites);
                    }
                }
                grew = keyProps.size() != before;
            }

            Set<String> mutable = new HashSet<>(mutableProps);
            for (PropWrite w : writes) {
                if (!keyProps.contains(w.prop()) || !mutable.contains(w.prop())) continue;
                if (w.value() != null && isTrusted(w.value(), w.scope(), new HashSet<>())) continue;
                ctx.error(rabinKeyWriteMessage(w.prop()), w.loc());
            }
        }

        private record PropWrite(String prop, Expression value, Scope scope, SourceLocation loc) {}

        private static String calleeProperty(CallExpr c) {
            if (c.callee() instanceof PropertyAccessExpr pa) return pa.property();
            if (c.callee() instanceof MemberExpr me) return me.property();
            return null;
        }

        private String writtenProp(Expression target, Scope scope) {
            if (target instanceof PropertyAccessExpr pa) return pa.property();
            if (target instanceof MemberExpr me && me.object() instanceof Identifier obj && "this".equals(obj.name())) {
                return me.property();
            }
            if (target instanceof Identifier id
                && propertyNames.contains(id.name())
                && !scope.params.contains(id.name())
                && !scope.declared.contains(id.name())) {
                return id.name();
            }
            return null;
        }

        private void collectAssignments(List<Statement> stmts, Scope scope, List<PropWrite> out) {
            if (stmts == null) return;
            for (Statement s : stmts) {
                if (s instanceof AssignmentStatement a) {
                    String prop = writtenProp(a.target(), scope);
                    if (prop != null) out.add(new PropWrite(prop, a.value(), scope, a.sourceLocation()));
                } else if (s instanceof IfStatement i) {
                    collectAssignments(i.thenBody(), scope, out);
                    collectAssignments(i.elseBody(), scope, out);
                } else if (s instanceof ForStatement f) {
                    List<Statement> header = new ArrayList<>();
                    if (f.init() != null) header.add(f.init());
                    if (f.update() != null) header.add(f.update());
                    collectAssignments(header, scope, out);
                    collectAssignments(f.body(), scope, out);
                }
            }
        }

        /** The properties a trusted value can come from (aliases and private-helper call sites followed). */
        private void sourcesOf(Expression expr, Scope scope, Set<String> out, Set<String> visiting,
                               Map<String, List<Site>> callSites) {
            if (expr instanceof PropertyAccessExpr pa) {
                out.add(pa.property());
                return;
            }
            if (expr instanceof MemberExpr me) {
                if (me.object() instanceof Identifier obj && "this".equals(obj.name())) out.add(me.property());
                return;
            }
            if (!(expr instanceof Identifier id)) return;
            String name = id.name();
            boolean isParam = scope.params.contains(name);
            List<Expression> locals = scope.bindings.get(name);
            if (!isParam && locals == null) {
                if (propertyNames.contains(name)) out.add(name);
                return;
            }
            String key = scope.method.name() + "\0" + name;
            if (!visiting.add(key)) return;
            if (locals != null) for (Expression v : locals) sourcesOf(v, scope, out, visiting, callSites);
            MethodNode m = scope.method;
            if (isParam && !scope.isConstructor && m.visibility() == Visibility.PRIVATE) {
                int idx = -1;
                for (int i = 0; i < m.params().size(); i++) {
                    if (m.params().get(i).name().equals(name)) {
                        idx = i;
                        break;
                    }
                }
                for (Site site : callSites.getOrDefault(m.name(), List.of())) {
                    if (idx >= 0 && idx < site.args().size()) {
                        sourcesOf(site.args().get(idx), site.scope(), out, visiting, callSites);
                    }
                }
            }
        }

        private String privateCallee(Expression e) {
            if (!(e instanceof CallExpr c)) return null;
            String name = null;
            if (c.callee() instanceof PropertyAccessExpr pa) {
                name = pa.property();
            } else if (c.callee() instanceof MemberExpr me
                && me.object() instanceof Identifier obj
                && "this".equals(obj.name())) {
                name = me.property();
            } else if (c.callee() instanceof Identifier id) {
                // F-0025: ANF lowering resolves a bare `f(...)` naming a private
                // method to that method, so a bare site is a call site too.
                name = id.name();
            }
            return name != null && privateMethods.containsKey(name) ? name : null;
        }

        private boolean isTrusted(Expression expr, Scope scope, Set<String> visiting) {
            if (expr instanceof PropertyAccessExpr) return true;
            if (expr instanceof MemberExpr me) {
                return me.object() instanceof Identifier obj && "this".equals(obj.name());
            }
            if (expr instanceof BigIntLiteral) return true;
            if (expr instanceof Identifier id) {
                String name = id.name();
                boolean isParam = scope.params.contains(name);
                List<Expression> locals = scope.bindings.get(name);
                if (!isParam && locals == null) return propertyNames.contains(name);
                if (scope.mutated.contains(name)) return false;
                if (isParam) {
                    MethodNode m = scope.method;
                    if (scope.isConstructor || m.visibility() != Visibility.PRIVATE) return false;
                    int idx = -1;
                    for (int i = 0; i < m.params().size(); i++) {
                        if (m.params().get(i).name().equals(name)) {
                            idx = i;
                            break;
                        }
                    }
                    Set<Integer> trusted = trustedParams.get(m.name());
                    if (trusted == null || !trusted.contains(idx)) return false;
                }
                if (locals != null) {
                    if (visiting.contains(name)) return false;
                    visiting.add(name);
                    boolean ok = true;
                    for (Expression v : locals) {
                        if (!isTrusted(v, scope, visiting)) {
                            ok = false;
                            break;
                        }
                    }
                    visiting.remove(name);
                    if (!ok) return false;
                }
                return true;
            }
            return false;
        }

        /** Visits every expression, including every for loop's init and update at any depth. */
        private static void walkDeep(List<Statement> stmts, Ctx.ExprSink sink) {
            if (stmts == null) return;
            for (Statement s : stmts) {
                if (s instanceof IfStatement i) {
                    Ctx.walkExpression(i.condition(), sink);
                    walkDeep(i.thenBody(), sink);
                    walkDeep(i.elseBody(), sink);
                } else if (s instanceof ForStatement f) {
                    if (f.init() != null) walkDeep(List.of(f.init()), sink);
                    Ctx.walkExpression(f.condition(), sink);
                    if (f.update() != null) walkDeep(List.of(f.update()), sink);
                    walkDeep(f.body(), sink);
                } else {
                    Ctx.walkExpressionsInStmt(s, sink);
                }
            }
        }
    }

    private static final class Ctx {
        final ContractNode contract;
        final List<String> errors = new ArrayList<>();
        final List<String> warnings = new ArrayList<>();
        /**
         * F-0172: how many conditional-expression arms (a ternary's consequent
         * or alternate, the right operand of {@code &&} / {@code ||}) enclose
         * the expression being validated.
         */
        int conditionalArmDepth = 0;

        Ctx(ContractNode contract) {
            this.contract = contract;
        }

        void error(String msg, SourceLocation loc) {
            errors.add(formatAt(msg, loc));
        }

        void warn(String msg, SourceLocation loc) {
            warnings.add(formatAt(msg, loc));
        }

        private static String formatAt(String msg, SourceLocation loc) {
            if (loc == null) {
                return msg;
            }
            if (loc.file() != null && !loc.file().isEmpty() && loc.line() > 0) {
                return loc.file() + ":" + loc.line() + ":" + loc.column() + ": " + msg;
            }
            if (loc.file() != null && !loc.file().isEmpty()) {
                return loc.file() + ": " + msg;
            }
            return msg;
        }

        // --------------------------------------------------------------
        // Properties
        // --------------------------------------------------------------

        void validateProperties() {
            for (PropertyNode prop : contract.properties()) {
                validatePropertyType(prop.type(), prop.sourceLocation());

                // R3-GK010-GAPS + D9: no property may hold a SigHashPreimage. A
                // readonly one is a constant in the locking script, and a sighash
                // preimage commits to the outpoint of the transaction that carries
                // that script; a mutable one was written by an earlier spend and
                // describes that transaction. Either way it was fixed before the
                // spending transaction existed, so checkPreimage() on it can never
                // pass and every field an extractor reads from it is unverified.
                // Refused at the declaration (before FixedArray expansion, so the
                // name is the user's). The implicit txPreimage of
                // StatefulSmartContract is not a declared property and is unaffected.
                if (holdsSigHashPreimage(prop.type())) {
                    error(preimagePropertyMessage(prop.name()), prop.sourceLocation());
                }

                if (contract.parentClass() == ParentClass.STATEFUL_SMART_CONTRACT
                    && "txPreimage".equals(prop.name())) {
                    error(
                        "'txPreimage' is an implicit property of StatefulSmartContract "
                            + "and must not be declared",
                        prop.sourceLocation()
                    );
                }

                if (prop.initializer() != null) {
                    validatePropertyInitializer(prop);
                }
            }

            if (contract.parentClass() == ParentClass.SMART_CONTRACT
                || contract.parentClass() == ParentClass.UNSAFE_SMART_CONTRACT) {
                String label = contract.parentClass() == ParentClass.UNSAFE_SMART_CONTRACT
                    ? "UnsafeSmartContract" : "SmartContract";
                for (PropertyNode p : contract.properties()) {
                    if (!p.readonly()) {
                        error(
                            "Property '" + p.name() + "' in " + label + " must be readonly. "
                                + "Use StatefulSmartContract for mutable state.",
                            p.sourceLocation()
                        );
                    }
                }
            }

            if (contract.parentClass() == ParentClass.STATEFUL_SMART_CONTRACT) {
                boolean hasMutable = false;
                for (PropertyNode p : contract.properties()) {
                    if (!p.readonly()) {
                        hasMutable = true;
                        break;
                    }
                }
                if (!hasMutable) {
                    warn(
                        "StatefulSmartContract has no mutable properties; "
                            + "consider using SmartContract instead",
                        contract.constructor() == null ? null : contract.constructor().sourceLocation()
                    );
                }
            }
        }

        /** The diagnostic every tier shares (R3-GK010-GAPS, generalised by D9). */
        static String preimagePropertyMessage(String name) {
            return "property '" + name + "' cannot hold a SigHashPreimage: a preimage stored in a property was "
                + "fixed before the spending transaction existed, so it can never pass checkPreimage() and every "
                + "field an extractor reads from it is unverified";
        }

        /** {@code SigHashPreimage}, or a (nested) FixedArray of it. */
        private static boolean holdsSigHashPreimage(TypeNode t) {
            if (t instanceof FixedArrayType fa) {
                return holdsSigHashPreimage(fa.element());
            }
            return t instanceof PrimitiveType pt && pt.name() == PrimitiveTypeName.SIG_HASH_PREIMAGE;
        }

        private void validatePropertyType(TypeNode t, SourceLocation loc) {
            if (t == null) {
                return;
            }
            if (t instanceof PrimitiveType pt) {
                String name = pt.name().canonical();
                if (!VALID_PROP_TYPES.contains(name)) {
                    error("invalid property type '" + name + "'", loc);
                }
            } else if (t instanceof FixedArrayType fa) {
                if (fa.length() <= 0) {
                    error("FixedArray length must be a positive integer", loc);
                }
                validatePropertyType(fa.element(), loc);
            } else if (t instanceof CustomType ct) {
                error(
                    "Unsupported type '" + ct.name() + "' in property declaration",
                    loc
                );
            }
        }

        private void validatePropertyInitializer(PropertyNode prop) {
            Expression init = prop.initializer();
            if (prop.type() instanceof FixedArrayType) {
                if (!isArrayLiteralOfLiterals(init)) {
                    error(
                        "Property '" + prop.name()
                            + "' initializer must be an array literal of literal values",
                        prop.sourceLocation()
                    );
                }
            } else if (!isLiteralExpression(init)) {
                error(
                    "Property '" + prop.name()
                        + "' initializer must be a literal value "
                        + "(bigint, boolean, or hex byte string)",
                    prop.sourceLocation()
                );
            }
            // N-414 (peer of TS F-265): the shape checks above never validate a
            // ByteStringLiteral's HEX FORMAT; that lives in validateExpression,
            // which a property initializer never reached. An odd-length literal
            // used to surface two passes later as an opaque emit error.
            validateExpression(init);
        }

        // --------------------------------------------------------------
        // Constructor
        // --------------------------------------------------------------

        void validateConstructor() {
            MethodNode ctor = contract.constructor();
            if (ctor == null) {
                error("contract has no constructor", null);
                return;
            }

            for (ParamNode p : ctor.params()) {
                if (p.type() instanceof FixedArrayType) {
                    error(
                        "Constructor parameter '" + p.name() + "' cannot be a FixedArray. "
                            + "Use initialized properties or pass each element as a separate parameter.",
                        ctor.sourceLocation()
                    );
                }
                rejectUnknownParamType(p, "constructor", ctor.sourceLocation());
            }

            if (ctor.body().isEmpty()) {
                error("constructor must call super() as its first statement", ctor.sourceLocation());
                return;
            }

            if (!isSuperCall(ctor.body().get(0))) {
                error("constructor must call super() as its first statement", ctor.sourceLocation());
            }

            Set<String> assignedProps = new HashSet<>();
            for (Statement s : ctor.body()) {
                if (s instanceof AssignmentStatement a && a.target() instanceof PropertyAccessExpr pa) {
                    assignedProps.add(pa.property());
                }
            }
            Set<String> propsWithInit = new HashSet<>();
            for (PropertyNode p : contract.properties()) {
                if (p.initializer() != null) {
                    propsWithInit.add(p.name());
                }
            }

            for (PropertyNode p : contract.properties()) {
                if (!assignedProps.contains(p.name()) && !propsWithInit.contains(p.name())) {
                    error(
                        "property '" + p.name() + "' must be assigned in the constructor",
                        ctor.sourceLocation()
                    );
                }
            }

            for (Statement s : ctor.body()) {
                validateStatement(s);
            }

            validateConstructorSlotBijection(ctor);

            for (var w : runar.compiler.frontend.ConstructorWrites.find(contract)) {
                error(w.message(), w.loc());
            }
        }

        /**
         * Enforce the NEW-002 invariant: every constructor parameter
         * initialises exactly one property that needs a deploy-time value, and
         * the i-th parameter initialises the i-th such property.
         *
         * <p>A property's deploy-time value comes from a constructor ARGUMENT,
         * and the artifact addresses those arguments POSITIONALLY: the ABI
         * constructor params come from the constructor SIGNATURE while a
         * constructor slot's {@code paramIndex} is an index into the properties
         * with no {@code initialValue}, and the SDK splices
         * {@code constructorArgs[slot.paramIndex]} into the slot's bytes. Two
         * independently built lists, assumed to line up. Where they disagree a
         * deploy argument lands in ANOTHER property's slot, silently — a
         * deployed contract authorising a value the developer never passed for
         * that property.
         *
         * <p>"Needs a deploy-time value" mirrors
         * {@code constructorAssignedProperties} in {@code AnfLower} exactly: a
         * property carries a compile-time {@code initialValue} iff it has an
         * initializer the constructor does NOT override by assigning it a bare
         * parameter.
         */
        void validateConstructorSlotBijection(MethodNode ctor) {
            Map<String, Integer> paramIndex = new LinkedHashMap<>();
            for (int i = 0; i < ctor.params().size(); i++) {
                paramIndex.put(ctor.params().get(i).name(), i);
            }

            // property -> distinct bare parameters assigned to it; a property
            // with any non-parameter assignment is recorded with an EMPTY set.
            Map<String, Set<String>> propToParams = new LinkedHashMap<>();
            Map<String, Set<String>> paramToProps = new LinkedHashMap<>();
            for (Statement stmt : ctor.body()) {
                if (!(stmt instanceof AssignmentStatement assign)) continue;
                if (!(assign.target() instanceof PropertyAccessExpr target)) continue;
                String prop = target.property();
                if (!(assign.value() instanceof Identifier id) || !paramIndex.containsKey(id.name())) {
                    propToParams.put(prop, new TreeSet<>());
                    continue;
                }
                propToParams.computeIfAbsent(prop, k -> new TreeSet<>()).add(id.name());
                paramToProps.computeIfAbsent(id.name(), k -> new TreeSet<>()).add(prop);
            }

            int before = errors.size();

            // (a) One parameter feeding several properties: only one of them
            // could own the argument, so the rest keep a default or deploy
            // undefined.
            for (ParamNode param : ctor.params()) {
                Set<String> props = paramToProps.get(param.name());
                if (props != null && props.size() > 1) {
                    error(
                        "constructor parameter '" + param.name() + "' initialises more than one "
                            + "property (" + String.join(", ", props) + "). Each constructor "
                            + "parameter is spliced into exactly one property's deploy-time slot, "
                            + "so only the first would receive the argument. Declare one parameter "
                            + "per property.",
                        ctor.sourceLocation()
                    );
                }
            }

            // (b) One property fed by several parameters — no single argument owns it.
            for (PropertyNode p : contract.properties()) {
                Set<String> params = propToParams.get(p.name());
                if (params != null && params.size() > 1) {
                    error(
                        "property '" + p.name() + "' is assigned more than one constructor "
                            + "parameter (" + String.join(", ", params) + "). Each property that "
                            + "needs a deploy-time value corresponds to exactly one constructor "
                            + "parameter.",
                        ctor.sourceLocation()
                    );
                }
            }

            // (c) A property that needs a deploy-time value but whose
            // constructor assignment is not a parameter. A property assigned
            // NOTHING is already reported above, so it is skipped here rather
            // than double-reported.
            for (PropertyNode p : contract.properties()) {
                if (p.initializer() != null) continue;
                Set<String> params = propToParams.get(p.name());
                if (params == null || !params.isEmpty()) continue;
                error(
                    "property '" + p.name() + "' has no initializer and is not assigned a "
                        + "constructor parameter, so it has no deploy-time value. The constructor "
                        + "body is not compiled into the locking script — give the property a "
                        + "literal initializer or assign it a constructor parameter (this."
                        + p.name() + " = " + p.name() + ").",
                    ctor.sourceLocation()
                );
            }

            // (d) A parameter that initialises nothing: its argument is dropped
            // and, because slots are positional, every later argument lands in
            // the wrong slot.
            for (ParamNode param : ctor.params()) {
                if (paramToProps.containsKey(param.name())) continue;
                error(
                    "constructor parameter '" + param.name() + "' does not initialise any "
                        + "property. Constructor arguments are spliced into property slots "
                        + "positionally, so an unused parameter drops its own argument and shifts "
                        + "every later one into the wrong property's slot. Assign it (this."
                        + param.name() + " = " + param.name() + ") or remove the parameter.",
                    ctor.sourceLocation()
                );
            }

            // (e) Order. Only meaningful once (a)-(d) hold, otherwise the
            // positions being compared are themselves the thing that is broken.
            if (errors.size() != before) return;
            int slot = 0;
            for (PropertyNode p : contract.properties()) {
                Set<String> params = propToParams.get(p.name());
                String single = params != null && params.size() == 1 ? params.iterator().next() : null;
                if (p.initializer() != null && single == null) continue;
                if (single != null) {
                    int declared = paramIndex.get(single);
                    if (declared != slot) {
                        String abiName = slot < ctor.params().size()
                            ? ctor.params().get(slot).name()
                            : "?";
                        error(
                            "property '" + p.name() + "' occupies deploy-time slot " + slot
                                + ", but the constructor parameter that initialises it ('" + single
                                + "') is declared at position " + declared + ". Constructor "
                                + "arguments are spliced positionally, so the deployed script "
                                + "would carry argument " + slot + " — advertised by the ABI as "
                                + "parameter '" + abiName + "' — in this property's slot. Declare "
                                + "the parameters in the same order as the properties they "
                                + "initialise.",
                            ctor.sourceLocation()
                        );
                    }
                }
                slot++;
            }
        }

        // --------------------------------------------------------------
        // Methods
        // --------------------------------------------------------------

        void validateMethods() {
            // A contract with no public methods has no spending entry points
            // and compiles to an empty script — never what the author meant
            // (usually a missing `public` modifier; methods default to
            // private).
            boolean hasPublic = false;
            for (MethodNode m : contract.methods()) {
                if (m.visibility() == Visibility.PUBLIC) {
                    hasPublic = true;
                    break;
                }
            }
            if (!hasPublic) {
                error(
                    "Contract '" + contract.name() + "' has no public methods — no spending "
                        + "entry points; add 'public' to at least one method",
                    null
                );
            }

            for (MethodNode m : contract.methods()) {
                validateMethod(m);
            }
        }

        /**
         * N-325: a parameter whose type is a name that is not a Rúnar type.
         * "unknown" is the missing-annotation case, diagnosed by the parser;
         * StatefulContext is the explicit context parameter of the Zig/Go/Move
         * stateful surfaces, dropped by ANF lowering.
         */
        private void rejectUnknownParamType(ParamNode p, String where, SourceLocation loc) {
            if (p.type() instanceof CustomType ct
                && !ct.name().equals("unknown")
                && !ct.name().equals("StatefulContext")) {
                error(
                    "Type '" + ct.name() + "' of parameter '" + p.name() + "' in " + where
                        + " is not a Rúnar type",
                    loc
                );
            }
        }

        private void validateMethod(MethodNode m) {
            for (ParamNode p : m.params()) {
                if (p.type() instanceof FixedArrayType) {
                    error(
                        "Parameter '" + p.name() + "' in method '" + m.name()
                            + "' cannot be a FixedArray. "
                            + "Arrays are only allowed as contract properties.",
                        m.sourceLocation()
                    );
                }
                rejectUnknownParamType(p, "method '" + m.name() + "'", m.sourceLocation());
                // F-0036: a parameter with no type annotation. Only the Python
                // and Ruby surfaces can spell one (`def m(this)`, `def m(x)`
                // with no `runar_public x: T`); it used to reach the ABI as a
                // parameter of type "" that no SDK can encode.
                if (p.type() == null
                    || (p.type() instanceof CustomType ct && ct.name().equals("unknown"))) {
                    error(
                        "Parameter '" + p.name() + "' in method '" + m.name()
                            + "' must have a type annotation",
                        m.sourceLocation()
                    );
                }
            }

            // `return` is a PRIVATE-helper construct only (NEW-012).
            //
            // spec/grammar.md:161 ("Public methods MUST return `void`") is why
            // this tier already rejected `return expr;` — alone among the seven,
            // which is how the other six shipped a FAIL-OPEN miscompile: the
            // returned value became the enclosing branch's result and therefore
            // the script's final truthiness, so any truthy expr spent the
            // contract WITHOUT reaching the guarding assert.
            //
            // The bare `return;` was the hole THIS tier had. spec/grammar.md:162
            // requires a public method to end with the assert that encodes its
            // spending condition, and spec/semantics.md gives `return` no
            // early-exit meaning at all: §4.6 defines it ONLY as "the value of
            // this method is v" (the inlining semantics), while §4.7 sequences
            // statements UNCONDITIONALLY. Elsewhere a bare `return;` left the
            // enclosing branch with no result, its arm yielded OP_0, and the
            // whole script evaluated FALSE — an unspendable UTXO from source
            // that compiled clean.
            //
            // So: reject BOTH spellings, everywhere in a public body.
            if (m.visibility() == Visibility.PUBLIC) {
                walkReturnsInBody(m.body(), returnStmt ->
                    error(
                        "public method '" + m.name()
                            + "' must not use `return`: public methods are spending entry"
                            + " points, they return void (spec/grammar.md:161) and must end"
                            + " with an assert() that encodes the spending condition"
                            + " (spec/grammar.md:162). Rúnar has no early exit — restructure"
                            + " the guard as an if/else, or move the logic into a private"
                            + " helper, where `return` is allowed.",
                        returnStmt.sourceLocation()
                    )
                );
            }

            // Public methods must end with an assert() call (unless
            // stateful, where the compiler auto-injects the final assert;
            // or UnsafeSmartContract, where a terminal asm({..., out_arity:
            // 1}) provides the truthy stack value).
            if (m.visibility() == Visibility.PUBLIC
                && contract.parentClass() == ParentClass.SMART_CONTRACT) {
                if (!endsWithAssert(m.body())) {
                    error(
                        "public method '" + m.name() + "' must end with an assert() / assertThat() call",
                        m.sourceLocation()
                    );
                }
            }
            if (m.visibility() == Visibility.PUBLIC
                && contract.parentClass() == ParentClass.UNSAFE_SMART_CONTRACT) {
                if (!endsWithAssert(m.body()) && !endsWithTerminalAsm(m.body())) {
                    error(
                        "public method '" + m.name()
                            + "' must end with an assert() call or a terminal asm({...}) with out_arity 1",
                        m.sourceLocation()
                    );
                }
            }

            // #131: warn when a public method gates on extractLocktime but
            // never asserts the spending tx is non-final
            // (extractSequence !== 0xffffffff). Advisory only — no effect on the
            // emitted bytecode.
            if (m.visibility() == Visibility.PUBLIC) {
                warnLocktimeWithoutSequenceGuard(m, this);
            }

            // Gate asm({...}) calls on UnsafeSmartContract and check the
            // structural args.
            validateAsmUsage(m);

            // readonly properties may only be assigned in the constructor.
            checkReadonlyWrites(m);

            for (Statement s : m.body()) {
                validateStatement(s);
            }
        }

        // --------------------------------------------------------------
        // Readonly property writes
        // --------------------------------------------------------------

        /**
         * Report every write to a readonly contract property in a method body.
         *
         * <p>{@code spec/semantics.md}:
         * {@code <this.p = e, env, sigma> ==> ERROR: cannot assign to readonly property}
         *
         * <p>The constructor is exempt — that is where every contract
         * initialises its readonly properties — so this runs per METHOD only
         * ({@code validateConstructor} never calls in here, even though it
         * shares {@code validateStatement}).
         *
         * <p>Three AST shapes reach {@code update_prop} in ANF lowering and are
         * all covered: {@code this.p = e}, {@code this.p++} / {@code this.p--},
         * and {@code this.arr[i] = e}.
         */
        private void checkReadonlyWrites(MethodNode m) {
            Set<String> readonly = new HashSet<>();
            for (PropertyNode p : contract.properties()) {
                if (p.readonly()) {
                    readonly.add(p.name());
                }
            }
            if (readonly.isEmpty()) {
                return;
            }
            visitReadonlyWrites(m, m.body(), readonly);
        }

        private void visitReadonlyWrites(MethodNode m, List<Statement> stmts, Set<String> readonly) {
            for (Statement s : stmts) {
                if (s instanceof AssignmentStatement a) {
                    reportIfReadonly(m, writtenProperty(a.target()), readonly, a.sourceLocation());
                    visitReadonlyMutations(m, a.target(), readonly, a.sourceLocation());
                    visitReadonlyMutations(m, a.value(), readonly, a.sourceLocation());
                } else if (s instanceof VariableDeclStatement v) {
                    visitReadonlyMutations(m, v.init(), readonly, v.sourceLocation());
                } else if (s instanceof ExpressionStatement e) {
                    visitReadonlyMutations(m, e.expression(), readonly, e.sourceLocation());
                } else if (s instanceof ReturnStatement r) {
                    visitReadonlyMutations(m, r.value(), readonly, r.sourceLocation());
                } else if (s instanceof IfStatement i) {
                    visitReadonlyMutations(m, i.condition(), readonly, i.sourceLocation());
                    visitReadonlyWrites(m, i.thenBody(), readonly);
                    if (i.elseBody() != null) {
                        visitReadonlyWrites(m, i.elseBody(), readonly);
                    }
                } else if (s instanceof ForStatement f) {
                    List<Statement> head = new ArrayList<>();
                    if (f.init() != null) head.add(f.init());
                    if (f.update() != null) head.add(f.update());
                    visitReadonlyWrites(m, head, readonly);
                    visitReadonlyMutations(m, f.condition(), readonly, f.sourceLocation());
                    visitReadonlyWrites(m, f.body(), readonly);
                }
            }
        }

        /** Flag {@code this.p++} / {@code this.p--} anywhere inside an expression. */
        private void visitReadonlyMutations(
            MethodNode m, Expression expr, Set<String> readonly, SourceLocation loc
        ) {
            walkExpression(expr, e -> {
                Expression operand;
                if (e instanceof IncrementExpr ie) {
                    operand = ie.operand();
                } else if (e instanceof DecrementExpr de) {
                    operand = de.operand();
                } else {
                    return;
                }
                reportIfReadonly(m, writtenProperty(operand), readonly, loc);
            });
        }

        private void reportIfReadonly(
            MethodNode m, String name, Set<String> readonly, SourceLocation loc
        ) {
            if (name == null || !readonly.contains(name)) {
                return;
            }
            error(
                "cannot assign to readonly property '" + name + "' in method '"
                    + m.name() + "'. readonly properties may only be assigned "
                    + "in the constructor.",
                loc
            );
        }

        /**
         * Resolve the contract property an assignment target writes to, or
         * {@code null}. Unwraps {@code IndexAccessExpr} chains so
         * {@code this.grid[i][j] = v} resolves to {@code grid}.
         */
        private static String writtenProperty(Expression target) {
            Expression node = target;
            while (node instanceof IndexAccessExpr ia) {
                node = ia.object();
            }
            return node instanceof PropertyAccessExpr pa ? pa.property() : null;
        }

        // --------------------------------------------------------------
        // Writes to compiler-injected parameters
        // --------------------------------------------------------------

        /**
         * F-0171 (CL-BUG-059): refuse a write ({@code =}, {@code op=},
         * {@code ++}, {@code --}) to a parameter the compiler injects into a
         * method, in the constructor and in every method.
         *
         * <p>The readonly rule only knows DECLARED properties, and
         * {@code txPreimage} is not one, so {@code this.txPreimage = fake}
         * lowered to {@code update_prop txPreimage} and every later read of the
         * parameter saw {@code fake} -- including the auto-injected
         * state-continuation check, which then compared the outputs against a
         * preimage the spender chose rather than the one checkPreimage verified.
         *
         * <p>The target is resolved through any {@code IndexAccessExpr} chain
         * to an {@code Identifier} (a bare write) or a
         * {@code PropertyAccessExpr} ({@code this.<name>}). A name the contract
         * declares as a property is left to the rules that refuse declaring it.
         */
        void checkInjectedParamWrites() {
            boolean stateful = contract.parentClass() == ParentClass.STATEFUL_SMART_CONTRACT;
            Set<String> declared = new HashSet<>();
            for (PropertyNode p : contract.properties()) {
                declared.add(p.name());
            }
            if (contract.constructor() != null) {
                visitInjectedWrites(contract.constructor().body(), stateful, declared);
            }
            for (MethodNode m : contract.methods()) {
                visitInjectedWrites(m.body(), stateful, declared);
            }
        }

        private void visitInjectedWrites(List<Statement> stmts, boolean stateful, Set<String> declared) {
            for (Statement s : stmts) {
                if (s instanceof AssignmentStatement a) {
                    reportIfInjected(a.target(), stateful, declared, a.sourceLocation());
                    visitInjectedMutations(a.target(), stateful, declared, a.sourceLocation());
                    visitInjectedMutations(a.value(), stateful, declared, a.sourceLocation());
                } else if (s instanceof VariableDeclStatement v) {
                    visitInjectedMutations(v.init(), stateful, declared, v.sourceLocation());
                } else if (s instanceof ExpressionStatement e) {
                    visitInjectedMutations(e.expression(), stateful, declared, e.sourceLocation());
                } else if (s instanceof ReturnStatement r) {
                    visitInjectedMutations(r.value(), stateful, declared, r.sourceLocation());
                } else if (s instanceof IfStatement i) {
                    visitInjectedMutations(i.condition(), stateful, declared, i.sourceLocation());
                    visitInjectedWrites(i.thenBody(), stateful, declared);
                    if (i.elseBody() != null) {
                        visitInjectedWrites(i.elseBody(), stateful, declared);
                    }
                } else if (s instanceof ForStatement f) {
                    List<Statement> head = new ArrayList<>();
                    if (f.init() != null) head.add(f.init());
                    if (f.update() != null) head.add(f.update());
                    visitInjectedWrites(head, stateful, declared);
                    visitInjectedMutations(f.condition(), stateful, declared, f.sourceLocation());
                    visitInjectedWrites(f.body(), stateful, declared);
                }
            }
        }

        /** Flag {@code ++} / {@code --} of an injected parameter anywhere inside an expression. */
        private void visitInjectedMutations(
            Expression expr, boolean stateful, Set<String> declared, SourceLocation loc
        ) {
            walkExpression(expr, e -> {
                if (e instanceof IncrementExpr ie) {
                    reportIfInjected(ie.operand(), stateful, declared, loc);
                } else if (e instanceof DecrementExpr de) {
                    reportIfInjected(de.operand(), stateful, declared, loc);
                }
            });
        }

        private void reportIfInjected(
            Expression target, boolean stateful, Set<String> declared, SourceLocation loc
        ) {
            Expression node = target;
            while (node instanceof IndexAccessExpr ia) {
                node = ia.object();
            }
            String name;
            if (node instanceof Identifier id) {
                name = id.name();
            } else if (node instanceof PropertyAccessExpr pa) {
                name = pa.property();
            } else {
                return;
            }
            if (declared.contains(name) || !ReservedNames.isInjectedParamName(name, stateful)) {
                return;
            }
            // One sentence, shared verbatim by all seven tiers.
            error("cannot assign to compiler-injected parameter '" + name + "'; it is read-only", loc);
        }

        // --------------------------------------------------------------
        // asm() intrinsic validation
        // --------------------------------------------------------------

        /**
         * Walk a method body and validate every asm({...}) call. Gates the
         * intrinsic on UnsafeSmartContract, confirms the
         * parser-normalised arg shape, and enforces the
         * expression-form-out-arity-1 invariant.
         */
        private void validateAsmUsage(MethodNode m) {
            walkExpressionsInBody(m.body(), expr -> {
                if (!isAsmCall(expr)) return;
                CallExpr call = (CallExpr) expr;

                if (contract.parentClass() != ParentClass.UNSAFE_SMART_CONTRACT) {
                    error(
                        "'asm' is only available in contracts extending UnsafeSmartContract; "
                            + "got " + contract.parentClass().canonical()
                            + ". Move the call into a class that extends UnsafeSmartContract "
                            + "(and import { UnsafeSmartContract } from 'runar-lang').",
                        m.sourceLocation()
                    );
                    return;
                }

                if (call.args().size() != 3) {
                    error(
                        "asm() expects exactly one object-literal argument "
                            + "{ body, in_arity?, out_arity? }",
                        m.sourceLocation()
                    );
                    return;
                }

                Expression bodyArg = call.args().get(0);
                if (!(bodyArg instanceof ByteStringLiteral bsl)) {
                    error("asm() body must be a hex string literal", m.sourceLocation());
                } else {
                    String body = bsl.value();
                    if (body == null || body.isEmpty()) {
                        error("asm() body must be a non-empty hex string literal", m.sourceLocation());
                    } else if ((body.length() & 1) != 0) {
                        error(
                            "asm() body has odd hex length (" + body.length()
                                + "); each opcode byte requires two hex characters",
                            m.sourceLocation()
                        );
                    } else if (!isHexString(body)) {
                        error(
                            "asm() body contains non-hex characters; only 0-9, a-f, A-F are allowed",
                            m.sourceLocation()
                        );
                    }
                }

                Expression inArg = call.args().get(1);
                if (!(inArg instanceof BigIntLiteral inBi) || inBi.value().signum() < 0) {
                    error("asm() in_arity must be a non-negative integer literal", m.sourceLocation());
                }

                Expression outArg = call.args().get(2);
                BigIntLiteral outBi = outArg instanceof BigIntLiteral b ? b : null;
                if (outBi == null || outBi.value().signum() < 0) {
                    error("asm() out_arity must be a non-negative integer literal", m.sourceLocation());
                }

                // Expression-form asm<T>({...}) returns a value that flows
                // into a let-binding — exactly ONE stack value, so out_arity
                // must be 1.
                String returnType = call.asmReturnType();
                if (returnType != null && !returnType.isEmpty()
                    && outBi != null
                    && !outBi.value().equals(java.math.BigInteger.ONE)) {
                    error(
                        "Expression-form asm<" + returnType + ">() must have out_arity 1 "
                            + "(got " + outBi.value().toString()
                            + "); only a single stack value can be bound to the result variable.",
                        m.sourceLocation()
                    );
                }
            });
        }

        private static boolean isAsmCall(Expression expr) {
            if (!(expr instanceof CallExpr call)) return false;
            return call.callee() instanceof Identifier id && "asm".equals(id.name());
        }

        /**
         * Issue #109 (Option 4): warn when DCE will strip an un-annotated
         * readonly field. Such a field carries no compile-time value (no
         * initializer), is referenced by no method body, and is not marked
         * {@code /** @embedAlways *&#47;}, so it is eliminated from the locking
         * script entirely — silently dropping deploy-time metadata an author may
         * intend to recover from the on-chain script later. Rides the warning
         * channel; {@code @embedAlways} fields are forced back into the script
         * during ANF lowering and so are excluded here (never warn).
         */
        private void warnStrippedReadonlyFields() {
            java.util.Set<String> referenced = new java.util.HashSet<>();
            for (MethodNode m : contract.methods()) {
                walkExpressionsInBody(m.body(), expr -> {
                    if (expr instanceof PropertyAccessExpr pa) {
                        referenced.add(pa.property());
                    } else if (expr instanceof MemberExpr me
                            && me.object() instanceof Identifier id
                            && "this".equals(id.name())) {
                        referenced.add(me.property());
                    } else if (expr instanceof Identifier id) {
                        referenced.add(id.name());
                    }
                });
            }
            for (PropertyNode prop : contract.properties()) {
                if (prop.readonly()
                        && !prop.embedAlways()
                        && prop.initializer() == null
                        && !referenced.contains(prop.name())) {
                    warn(
                        "readonly field '" + prop.name() + "' is not referenced in any method body "
                            + "and may be eliminated by DCE; mark it with the embedAlways directive to preserve "
                            + "it in the on-chain script",
                        prop.sourceLocation());
                }
            }
        }

        @FunctionalInterface
        private interface ExprSink {
            void accept(Expression expr);
        }

        private static void walkExpressionsInBody(List<Statement> body, ExprSink sink) {
            for (Statement s : body) walkExpressionsInStmt(s, sink);
        }

        private static void walkExpressionsInStmt(Statement s, ExprSink sink) {
            if (s instanceof ExpressionStatement es) {
                walkExpression(es.expression(), sink);
            } else if (s instanceof VariableDeclStatement v) {
                walkExpression(v.init(), sink);
            } else if (s instanceof AssignmentStatement a) {
                walkExpression(a.target(), sink);
                walkExpression(a.value(), sink);
            } else if (s instanceof IfStatement i) {
                walkExpression(i.condition(), sink);
                walkExpressionsInBody(i.thenBody(), sink);
                if (i.elseBody() != null) walkExpressionsInBody(i.elseBody(), sink);
            } else if (s instanceof ForStatement f) {
                if (f.init() != null) walkExpressionsInStmt(f.init(), sink);
                walkExpression(f.condition(), sink);
                if (f.update() != null) walkExpressionsInStmt(f.update(), sink);
                walkExpressionsInBody(f.body(), sink);
            } else if (s instanceof ReturnStatement r) {
                if (r.value() != null) walkExpression(r.value(), sink);
            }
        }

        private static void walkExpression(Expression e, ExprSink sink) {
            if (e == null) return;
            sink.accept(e);
            if (e instanceof BinaryExpr be) {
                walkExpression(be.left(), sink);
                walkExpression(be.right(), sink);
            } else if (e instanceof UnaryExpr ue) {
                walkExpression(ue.operand(), sink);
            } else if (e instanceof CallExpr c) {
                walkExpression(c.callee(), sink);
                for (Expression a : c.args()) walkExpression(a, sink);
            } else if (e instanceof MemberExpr me) {
                walkExpression(me.object(), sink);
            } else if (e instanceof TernaryExpr te) {
                walkExpression(te.condition(), sink);
                walkExpression(te.consequent(), sink);
                walkExpression(te.alternate(), sink);
            } else if (e instanceof IndexAccessExpr ia) {
                walkExpression(ia.object(), sink);
                walkExpression(ia.index(), sink);
            } else if (e instanceof IncrementExpr ie) {
                walkExpression(ie.operand(), sink);
            } else if (e instanceof DecrementExpr de) {
                walkExpression(de.operand(), sink);
            } else if (e instanceof ArrayLiteralExpr al) {
                for (Expression el : al.elements()) walkExpression(el, sink);
            }
        }

        private static boolean isHexString(String s) {
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                boolean ok = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
                if (!ok) return false;
            }
            return true;
        }

        // --------------------------------------------------------------
        // Statements
        // --------------------------------------------------------------

        /** A comparison whose result is lost when {@code e} is a statement, also under {@code !},
         * in {@code &&} / {@code ||}, in a ternary arm or returned by a method that {@code e}
         * calls (F-0717). A call to a boolean built-in counts too. Calls are ignored when
         * {@code seen} is null. */
        private boolean dropsComparison(Expression e, Set<String> seen) {
            if (e instanceof UnaryExpr u) return u.op() == Expression.UnaryOp.NOT && dropsComparison(u.operand(), seen);
            if (e instanceof TernaryExpr t) return dropsComparison(t.consequent(), seen) || dropsComparison(t.alternate(), seen);
            if (e instanceof CallExpr) {
                if (seen == null) return false;
                if ("boolean".equals(builtinResult(e))) return true;
                String name = calledName(e);
                if (name == null || !seen.add(name)) return false;
                for (MethodNode m : contract.methods()) {
                    if (m.name().equals(name)) return returnsComparison(m.body(), seen);
                }
                return false;
            }
            return e instanceof BinaryExpr b && switch (b.op()) {
                case EQ, NEQ, LT, LE, GT, GE -> true;
                case AND, OR -> dropsComparison(b.left(), seen) || dropsComparison(b.right(), seen);
                default -> false;
            };
        }

        /** The name in {@code this.m(...)} or {@code m(...)}, else null. */
        private static String calledName(Expression e) {
            if (!(e instanceof CallExpr c)) return null;
            if (c.callee() instanceof PropertyAccessExpr pa) return pa.property();
            if (c.callee() instanceof MemberExpr me && me.object() instanceof Identifier o && "this".equals(o.name())) {
                return me.property();
            }
            return c.callee() instanceof Identifier id ? id.name() : null;
        }

        private boolean returnsComparison(List<Statement> body, Set<String> seen) {
            if (body == null) return false;
            for (Statement s : body) {
                if (s instanceof ReturnStatement r && r.value() != null && dropsComparison(r.value(), seen)) return true;
                if (s instanceof IfStatement i
                    && (returnsComparison(i.thenBody(), seen) || returnsComparison(i.elseBody(), seen))) return true;
                if (s instanceof ForStatement f && returnsComparison(f.body(), seen)) return true;
            }
            return false;
        }

        /** Built-ins that return a value but also fail the script for some arguments, so a
         * statement still checks something. So do the curve, field and Merkle ones. */
        private static final Set<String> ASSERTING_BUILTINS = Set.of(
            "safediv", "safemod", "pow", "sqrt", "gcd", "log2", "sha256Compress", "sha256Finalize",
            "blake3Compress", "reverseBytes", "extractPrevOutputScript", "currentBlockHeight");

        /** "boolean" or "value" for a built-in call whose result is all it is good for, else null (F-0717). */
        private static String builtinResult(Expression e) {
            if (!(e instanceof CallExpr c) || !(c.callee() instanceof Identifier id)) return null;
            String name = id.name();
            String type = BuiltinRegistry.lookup(name).map(BuiltinRegistry.Signature::returnType).orElse("void");
            // The rule for an unchecked preimage refuses a dropped checkPreimage(...).
            if (type.equals("void") || name.equals("checkPreimage")) return null;
            if (type.equals("boolean")) return "boolean";
            boolean asserts = ASSERTING_BUILTINS.contains(name)
                || name.matches("(ec|p256|p384|bb|kb|bn254|merkleRoot).*") && !name.equals("ecModReduce");
            return asserts ? null : "value";
        }

        /** Only a call, {@code ++} or {@code --} does something as a statement (F-0717). */
        private static boolean hasEffect(Expression e) {
            return e instanceof CallExpr || e instanceof IncrementExpr || e instanceof DecrementExpr;
        }

        /** {@code a && this.f()}, {@code c ? this.f() : 0n}: a call that does something behind a
         * condition (F-0717). */
        private boolean guardsCall(Expression e) {
            if (e instanceof TernaryExpr t) return actsBehindCondition(t.consequent()) || actsBehindCondition(t.alternate());
            return e instanceof BinaryExpr b && (b.op() == Expression.BinaryOp.AND || b.op() == Expression.BinaryOp.OR)
                && actsBehindCondition(b.right());
        }

        private boolean actsBehindCondition(Expression e) {
            return guardsCall(e)
                || hasEffect(e) && builtinResult(e) == null && !dropsComparison(e, new HashSet<>());
        }

        /** Refuses a result that nothing reads (F-0717): anything without an effect as a statement,
         * and a comparison or a boolean call in {@code _ = } / {@code let _ = }. */
        private void checkUnread(Expression e, SourceLocation loc, boolean isStatement) {
            String unusedValue = "expression value has no effect; assert it or remove it";
            String name = calledName(e);
            if (isStatement && guardsCall(e)) {
                error("a call guarded by '&&', '||' or '? :' is not a statement; use an if statement", loc);
            } else if (dropsComparison(e, new HashSet<>())) {
                if (name != null) {
                    error("result of '" + name + "' has no effect; did you mean assert(" + name + "(...))?", loc);
                } else if (dropsComparison(e, null)) {
                    error("comparison has no effect; did you mean assert(a == b)?", loc);
                } else {
                    error(unusedValue, loc);
                }
            } else if (isStatement && "value".equals(builtinResult(e))) {
                error("result of '" + name + "' has no effect; use it or remove it", loc);
            } else if (isStatement && !hasEffect(e)) {
                error(unusedValue, loc);
            }
        }

        /** {@code _ = e} on .go and {@code let _ = e} on .rs and .move; the .rs and .move parsers
         * turn {@code _} into "". */
        private static boolean isBlank(String name, SourceLocation loc) {
            if (loc == null || !(name.equals("_") || name.isEmpty())) return false;
            String file = loc.file().toLowerCase(java.util.Locale.ROOT);
            return file.endsWith(".runar.go") || file.endsWith(".runar.rs") || file.endsWith(".runar.move");
        }

        private void validateStatement(Statement s) {
            if (s instanceof VariableDeclStatement v) {
                if (v.type() instanceof FixedArrayType) {
                    error(
                        "Local variable '" + v.name() + "' cannot be a FixedArray. "
                            + "Arrays are only allowed as contract properties.",
                        v.sourceLocation()
                    );
                }
                if (isBlank(v.name(), v.sourceLocation())) checkUnread(v.init(), v.sourceLocation(), false);
                validateExpression(v.init());
            } else if (s instanceof AssignmentStatement a) {
                if (a.target() instanceof Identifier id && isBlank(id.name(), a.sourceLocation())) {
                    checkUnread(a.value(), a.sourceLocation(), false);
                }
                validateIndexAssignmentTarget(a);
                validateExpression(a.target());
                validateExpression(a.value());
            } else if (s instanceof IfStatement i) {
                validateExpression(i.condition());
                for (Statement st : i.thenBody()) {
                    validateStatement(st);
                }
                if (i.elseBody() != null) {
                    for (Statement st : i.elseBody()) {
                        validateStatement(st);
                    }
                }
            } else if (s instanceof ForStatement f) {
                validateForStatement(f);
            } else if (s instanceof ExpressionStatement e) {
                checkUnread(e.expression(), e.sourceLocation(), true);
                validateExpression(e.expression());
            } else if (s instanceof ReturnStatement r) {
                if (r.value() != null) {
                    validateExpression(r.value());
                }
            }
        }

        /**
         * N-002 (F-013's rule, shared verbatim by all seven tiers): only a
         * FixedArray property is index-writable. Any other index target (a
         * ByteString property, a local, a parameter, a member-chained root) is
         * left alone by ExpandFixedArrays and ANF lowering lowers it as a READ,
         * dropping the write. Reject it here with a location instead.
         */
        private void validateIndexAssignmentTarget(AssignmentStatement a) {
            if (!(a.target() instanceof IndexAccessExpr)) {
                return;
            }
            Expression root = a.target();
            while (root instanceof IndexAccessExpr ia) {
                root = ia.object();
            }
            if (root instanceof PropertyAccessExpr pa) {
                for (PropertyNode p : contract.properties()) {
                    if (p.name().equals(pa.property()) && p.type() instanceof FixedArrayType) {
                        return;
                    }
                }
            }
            error(
                "index assignment is only supported on FixedArray contract properties; "
                    + "the target here is not a FixedArray property",
                a.sourceLocation()
            );
        }

        private void validateForStatement(ForStatement f) {
            // Bounded, literal iteration count — check the right-hand side of
            // the comparison in the loop condition. Non-zero starts and
            // countdown loops (`i--` with `>`/`>=`) are supported: the ANF loop
            // node carries an explicit start value and step direction (issue
            // #121), so lowering binds `iterVar = start + i*step` on each
            // unrolled iteration.
            if (f.condition() instanceof BinaryExpr be) {
                if (!isCompileTimeConstant(be.right())) {
                    error(forLoopBoundDiagnostic(be.right()), f.sourceLocation());
                }
            } else {
                error("for-loop condition must be a comparison against a compile-time constant",
                    f.sourceLocation());
            }

            validateForConditionTestsIterator(f);

            validateExpression(f.condition());
            if (f.init() != null) {
                validateExpression(f.init().init());
            }
            validateForUpdate(f);
            validateNoOutputIntrinsicInLoop(f);
            // F-0028: the loop variable is read-only in the body (see
            // frontend/LoopVarWrite.java).
            if (f.init() != null) {
                for (SourceLocation loc
                        : runar.compiler.frontend.LoopVarWrite.find(f.body(), f.init().name())) {
                    error(runar.compiler.frontend.LoopVarWrite.message(f.init().name()), loc);
                }
            }
            for (Statement s : f.body()) {
                validateStatement(s);
            }
        }

        /**
         * Reject any for-loop whose condition does not test the iterator itself
         * (W4 / PhantomLap).
         *
         * <p>The bound check above reads only {@code condition.right}. Nothing required
         * {@code condition.left} to BE the iterator, and {@code extractLoopShape} ignores
         * left entirely: it computes {@code count = bound - start}. So
         *
         * <pre>{@code for (let i = 0n; i + 1n < 2n; i++) { ... }}</pre>
         *
         * runs ONCE in the source language and TWICE in the emitted script
         * (count = 2 - 0). The extra lap executes the {@code else} arm the source can
         * never reach. Measured on {@code @bsv/sdk} {@code Spend.validate()} with a vault
         * whose signature check sits in the first lap and whose second lap sets
         * {@code authorized = true}: the phantom-lap loop ACCEPTED an empty signature,
         * while the semantically identical {@code i < 1n} rejected it.
         *
         * <p>Refusal rather than lowering: evaluating a general condition per iteration
         * means unrolling against a real interpreter at ANF time, a language extension
         * with no golden behind it. The diagnostic text is shared verbatim with the other
         * six tiers.
         */
        private void validateForConditionTestsIterator(ForStatement f) {
            String iter = f.init() == null ? "" : f.init().name();
            if (f.condition() instanceof BinaryExpr be
                && be.left() instanceof Identifier id
                && id.name().equals(iter)) {
                return;
            }
            error("For loop condition must compare the loop variable '" + iter
                + "' to a compile-time constant (`" + iter + " < 10n`). The unrolled loop "
                + "binds the iterator as `start + k*step` and takes its trip count from the "
                + "bound alone, so a condition whose left-hand side is anything else -- a "
                + "computed expression, or a different variable -- is not the condition the "
                + "loop actually evaluates", f.sourceLocation());
        }

        /** The three intrinsics that register an output ref. */
        private static final Set<String> OUTPUT_INTRINSIC_NAMES =
            Set.of("addOutput", "addRawOutput", "addDataOutput");

        /**
         * Build the R-127 rejection. Shared verbatim with the other six tiers.
         */
        private static String loopOutputIntrinsicMsg(String intrinsic, String via) {
            return loopOutputIntrinsicMessage(intrinsic, via);
        }

        /** Where an output intrinsic was found, and how it was reached. */
        private record IntrinsicSite(String intrinsic, String via, SourceLocation location) {}

        /**
         * Reject an output intrinsic called inside a loop body (R-127).
         *
         * <p>{@code AnfLower} lowers a loop body into its own sub-context, which starts with a
         * fresh empty add-output ref list, and nothing propagates that list back to the method
         * context — unlike the if-statement lowering, which concatenates each arm's outputs into
         * one ref precisely so the parent sees them. The continuation hash is then built from
         * whatever {@code addOutput} calls sit at the method's TOP level while the loop's outputs
         * are still emitted into the transaction. Measured on a two-iteration loop before this
         * check existed:
         *
         * <ul>
         *   <li>loop only — ts/go/rust/python blew up inside stack lowering ("method parameter
         *       '_newAmount' is not on the stack at a post-consumption reference"), zig/ruby
         *       emitted a covenant over the WRONG output set, java emitted none.
         *   <li>loop + one top-level call — compiled clean in every tier, and the ANF continuation
         *       hashed exactly ONE leaf while three outputs were built.
         * </ul>
         *
         * <p>A continuation committing to fewer outputs than the transaction creates is spendable
         * only by a hand-crafted transaction, is rejected by every shipped SDK, and the successor
         * it produces is permanently unspendable (CL-BUG-164).
         *
         * <p>Refusal rather than lowering: propagating the refs cannot work by name, because the
         * loop is unrolled at stack-lowering time and one body binding name denotes N physical
         * slots. A correct lowering means unrolling at ANF time, a language feature with no golden
         * behind it; refusing removes nothing that works today.
         */
        private void validateNoOutputIntrinsicInLoop(ForStatement f) {
            IntrinsicSite site = findOutputIntrinsic(f.body(), new HashSet<>());
            if (site == null) {
                return;
            }
            SourceLocation loc = site.location() != null ? site.location() : f.sourceLocation();
            error(loopOutputIntrinsicMsg(site.intrinsic(), site.via()), loc);
        }

        /**
         * Reject an output intrinsic in either arm of a ternary (N-049).
         *
         * <p>{@code AnfLower.lowerTernaryExpr} lowers each arm into a sub-context whose output
         * refs are dropped — unlike the if-statement lowering, which merges each arm's refs into
         * the parent — so the continuation hash would omit the arm's output (EXT-2 TernaryToll: a
         * spend dropping the payout was accepted on every tier). Private helpers are followed
         * because they are inlined into the arm. A ternary that only selects values is untouched.
         */
        private void validateNoOutputIntrinsicInTernaryArm(TernaryExpr te) {
            for (Expression arm : new Expression[] {te.consequent(), te.alternate()}) {
                IntrinsicSite site = findOutputIntrinsicInExpr(arm, null, new HashSet<>());
                if (site != null) {
                    error(ternaryOutputIntrinsicMessage(site.intrinsic(), site.via()), null);
                    return;
                }
            }
        }

        /** The property/function name a call names, or null. */
        private static String calleeName(Expression expr) {
            if (!(expr instanceof CallExpr call)) {
                return null;
            }
            Expression callee = call.callee();
            if (callee instanceof PropertyAccessExpr pa) {
                return pa.property();
            }
            if (callee instanceof MemberExpr me) {
                return me.property();
            }
            if (callee instanceof Identifier id) {
                return id.name();
            }
            return null;
        }

        private MethodNode privateMethodNamed(String name) {
            for (MethodNode m : contract.methods()) {
                if (m.name().equals(name) && m.visibility() == Visibility.PRIVATE) {
                    return m;
                }
            }
            return null;
        }

        /**
         * First output intrinsic reachable from {@code stmts}, following calls to private methods:
         * a public method that delegates {@code addOutput} to a private helper has that helper
         * INLINED at ANF time, so a helper called in a loop lands its outputs in the loop's
         * sub-context exactly as a direct call would.
         */
        private IntrinsicSite findOutputIntrinsic(List<Statement> stmts, Set<String> seen) {
            for (Statement stmt : stmts) {
                IntrinsicSite found = findOutputIntrinsicInStatement(stmt, seen);
                if (found != null) {
                    return found;
                }
            }
            return null;
        }

        private IntrinsicSite findOutputIntrinsicInStatement(Statement stmt, Set<String> seen) {
            if (stmt instanceof ExpressionStatement es) {
                return findOutputIntrinsicInExpr(es.expression(), es.sourceLocation(), seen);
            }
            if (stmt instanceof VariableDeclStatement vd) {
                return findOutputIntrinsicInExpr(vd.init(), vd.sourceLocation(), seen);
            }
            if (stmt instanceof AssignmentStatement as) {
                return findOutputIntrinsicInExpr(as.value(), as.sourceLocation(), seen);
            }
            if (stmt instanceof ReturnStatement rs) {
                return findOutputIntrinsicInExpr(rs.value(), rs.sourceLocation(), seen);
            }
            if (stmt instanceof IfStatement is) {
                IntrinsicSite inCond =
                    findOutputIntrinsicInExpr(is.condition(), is.sourceLocation(), seen);
                if (inCond != null) {
                    return inCond;
                }
                List<Statement> both = new ArrayList<>(is.thenBody());
                if (is.elseBody() != null) {
                    both.addAll(is.elseBody());
                }
                return findOutputIntrinsic(both, seen);
            }
            if (stmt instanceof ForStatement fs) {
                if (fs.init() != null) {
                    IntrinsicSite inInit = findOutputIntrinsicInStatement(fs.init(), seen);
                    if (inInit != null) {
                        return inInit;
                    }
                }
                IntrinsicSite inCond =
                    findOutputIntrinsicInExpr(fs.condition(), fs.sourceLocation(), seen);
                if (inCond != null) {
                    return inCond;
                }
                if (fs.update() != null) {
                    IntrinsicSite inUpdate = findOutputIntrinsicInStatement(fs.update(), seen);
                    if (inUpdate != null) {
                        return inUpdate;
                    }
                }
                return findOutputIntrinsic(fs.body(), seen);
            }
            return null;
        }

        private IntrinsicSite findOutputIntrinsicInExpr(
            Expression expr, SourceLocation loc, Set<String> seen) {
            if (expr == null) {
                return null;
            }
            String name = calleeName(expr);
            if (name != null) {
                if (OUTPUT_INTRINSIC_NAMES.contains(name)) {
                    return new IntrinsicSite(name, null, loc);
                }
                MethodNode helper = privateMethodNamed(name);
                if (helper != null && seen.add(name)) {
                    IntrinsicSite nested = findOutputIntrinsic(helper.body(), seen);
                    if (nested != null) {
                        return new IntrinsicSite(nested.intrinsic(), name, loc);
                    }
                }
            }
            for (Expression child : subExpressions(expr)) {
                IntrinsicSite found = findOutputIntrinsicInExpr(child, loc, seen);
                if (found != null) {
                    return found;
                }
            }
            return null;
        }

        /**
         * Direct sub-expressions of {@code expr}, for the intrinsic search above. An intrinsic can
         * sit inside an argument list or an operand, not only as a bare expression statement.
         */
        private static List<Expression> subExpressions(Expression expr) {
            if (expr instanceof CallExpr c) {
                return c.args();
            }
            if (expr instanceof BinaryExpr b) {
                return List.of(b.left(), b.right());
            }
            if (expr instanceof UnaryExpr u) {
                return List.of(u.operand());
            }
            // F-0177: a `++`/`--` operand can hide a call (`this.arr[this.h()]++`).
            if (expr instanceof IncrementExpr ie) {
                return List.of(ie.operand());
            }
            if (expr instanceof DecrementExpr de) {
                return List.of(de.operand());
            }
            if (expr instanceof TernaryExpr t) {
                return List.of(t.condition(), t.consequent(), t.alternate());
            }
            if (expr instanceof IndexAccessExpr ia) {
                return List.of(ia.object(), ia.index());
            }
            if (expr instanceof ArrayLiteralExpr al) {
                return al.elements();
            }
            return List.of();
        }

        /**
         * Reject any for-loop update clause the loop model cannot represent (R-065).
         *
         * <p>The ANF {@code loop} node carries exactly {@code {count, iterVar, start, step, body}}
         * and synthesizes the iterator on unrolled iteration k as {@code start + k*step}. There is
         * no slot for an arbitrary update statement, and {@code AnfLower}'s
         * {@code extractLoopStep} only ever understood a unit step — everything else was silently
         * coerced to {@code +1} (or {@code -1} from the comparison direction) and the clause itself
         * was discarded. That made three distinct failures indistinguishable from a correct
         * compile:
         *
         * <ul>
         *   <li>{@code for (let i = 0n; i < 3n; undefinedFn())} produced byte-identical output. A
         *       nonexistent function name raised nothing.
         *   <li>{@code for (let i = 0n; i < 3n; this.count++)} dropped the state write.
         *   <li>{@code while (i < 5) : (i += 2)} unrolled 5 times over i = 0..4 instead of 3 times
         *       over i = 0,2,4.
         * </ul>
         *
         * <p>{@code spec/grammar.md}'s ForStatement production admits only
         * {@code Identifier ('++' | '--')}, and its Statement Restrictions say "The loop variable
         * MUST use simple increment ({@code ++}) or decrement ({@code --})". So rejecting is the
         * fix rather than lowering: appending the update's lowering to the loop body would re-emit
         * {@code i++} as a dead binding on every loop that already compiles correctly, moving bytes
         * across the whole corpus to express nothing.
         *
         * <p>The accepted set is every shape the nine frontends actually synthesize:
         * {@code i++}/{@code i--}/{@code ++i}/{@code --i}; the assignment spelling
         * {@code i = i + 1} / {@code i = i - 1} / {@code i = 1 + i} that {@code i += 1} becomes in
         * the Solidity, Zig and Java parsers; and the effect-free no-op sentinel (a literal or a
         * bare identifier) that the while-shaped parsers synthesize when the source has no continue
         * expression at all -- but only on a loop whose condition does not test its declared iterator
         * (already refused by the condition rule). On a real iterator a no-op update never advances
         * it: {@code var i = 3; while (i < 5) : (i)} compiled two laps over i = 3, 4 (N-116).
         *
         * <p>The advanced variable must be the declared iterator or the identifier the condition
         * tests. Both are needed: the Zig parser only folds
         * {@code var i = 0; while (i < N) : (i += 1)} into a single ForStatement when the
         * declaration is the immediately preceding statement, so an unfolded loop carries a
         * placeholder init while the update advances the real {@code i} named in the condition.
         */
        private void validateForUpdate(ForStatement f) {
            List<String> allowed = new ArrayList<>();
            if (f.init() != null) {
                allowed.add(f.init().name());
            }
            if (f.condition() instanceof BinaryExpr be && be.left() instanceof Identifier id) {
                allowed.add(id.name());
            }

            // N-116: the no-op sentinel is tolerated only on a loop the condition rule already
            // refuses (placeholder iterator). On a real iterator it never advances, yet the
            // unrolled loop would still step by one.
            boolean condTestsIter = f.init() != null
                && f.condition() instanceof BinaryExpr cbe
                && cbe.left() instanceof Identifier cid
                && cid.name().equals(f.init().name());

            if (isRepresentableForUpdate(allowed, f.update(), !condTestsIter)) {
                return;
            }

            error(LOOP_UPDATE_DIAGNOSTIC, f.sourceLocation());
        }

        // --------------------------------------------------------------
        // Expressions
        // --------------------------------------------------------------

        private void validateExpression(Expression e) {
            if (e == null) {
                return;
            }
            if (e instanceof BinaryExpr be) {
                validateExpression(be.left());
                if (be.op() == Expression.BinaryOp.AND || be.op() == Expression.BinaryOp.OR) {
                    // F-0172: the right operand is only evaluated conditionally;
                    // AnfLower lowers it as a ternary arm.
                    validateInConditionalArm(be.right());
                } else {
                    validateExpression(be.right());
                }
            } else if (e instanceof UnaryExpr ue) {
                validateExpression(ue.operand());
            } else if (e instanceof CallExpr c) {
                validateCall(c);
            } else if (e instanceof MemberExpr me) {
                validateExpression(me.object());
            } else if (e instanceof TernaryExpr te) {
                validateNoOutputIntrinsicInTernaryArm(te);
                validateExpression(te.condition());
                validateInConditionalArm(te.consequent());
                validateInConditionalArm(te.alternate());
            } else if (e instanceof IndexAccessExpr ia) {
                validateExpression(ia.object());
                validateExpression(ia.index());
            } else if (e instanceof IncrementExpr ie) {
                checkLocalWriteInConditionalArm(ie.operand());
                validateExpression(ie.operand());
            } else if (e instanceof DecrementExpr de) {
                checkLocalWriteInConditionalArm(de.operand());
                validateExpression(de.operand());
            } else if (e instanceof ByteStringLiteral bsl) {
                validateByteString(bsl);
            } else if (e instanceof ArrayLiteralExpr al) {
                for (Expression el : al.elements()) {
                    validateExpression(el);
                }
            }
        }

        /** Validates {@code e} as (part of) a conditional-expression arm (F-0172). */
        private void validateInConditionalArm(Expression e) {
            conditionalArmDepth++;
            try {
                validateExpression(e);
            } finally {
                conditionalArmDepth--;
            }
        }

        /**
         * F-0172: refuses a {@code ++} / {@code --} of a local (or parameter)
         * inside a conditional-expression arm. The operand's root through any
         * index chain must be a bare identifier; a property operand
         * ({@code this.x}, {@code this.arr[i]}) is not a local write.
         */
        private void checkLocalWriteInConditionalArm(Expression operand) {
            if (conditionalArmDepth == 0) {
                return;
            }
            Expression node = operand;
            while (node instanceof IndexAccessExpr ia) {
                node = ia.object();
            }
            if (node instanceof Identifier id) {
                error(localWriteInConditionalArmMessage(id.name()), Typecheck.exprLoc(id));
            }
        }

        private void validateCall(CallExpr call) {
            // Reject unknown free-function calls (not a builtin, not a
            // known method, not a known value-in-scope). The type-checker
            // re-does this with richer information; here we only care
            // about obviously-bogus callees so the validator surfaces the
            // issue as an error even if the typecheck pass is skipped.
            Expression callee = call.callee();
            if (callee instanceof Identifier id) {
                String name = id.name();
                if (!"super".equals(name)
                    && !"asm".equals(name)
                    && !BuiltinRegistry.isBuiltin(name)
                    && !isContractMethod(name)) {
                    error(
                        "unknown function '" + name + "' — only Rúnar built-in "
                            + "functions and contract methods are allowed",
                        null
                    );
                }
            }
            validateExpression(call.callee());
            boolean isAssert = callee instanceof Identifier idc
                && ("assert".equals(idc.name()) || "assertThat".equals(idc.name()));
            for (int i = 0; i < call.args().size(); i++) {
                // assert() allows a string message as the 2nd argument; skip
                // the hex-literal validator there (strings are rejected at
                // parse time anyway, but keep the structure consistent with
                // the Python/TS reference).
                if (isAssert && i >= 1) {
                    continue;
                }
                validateExpression(call.args().get(i));
            }
        }

        private boolean isContractMethod(String name) {
            for (MethodNode m : contract.methods()) {
                if (m.name().equals(name)) {
                    return true;
                }
            }
            return false;
        }

        private void validateByteString(ByteStringLiteral lit) {
            String v = lit.value();
            if (v == null) {
                error("ByteString literal has null value", null);
                return;
            }
            if (v.isEmpty()) {
                return;
            }
            if (v.length() % 2 != 0) {
                error(
                    "ByteString literal '" + v + "' has odd length (" + v.length()
                        + ") — hex strings must have an even number of characters",
                    lit.sourceLocation()
                );
                return;
            }
            for (int i = 0; i < v.length(); i++) {
                char c = v.charAt(i);
                boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!ok) {
                    error(
                        "ByteString literal '" + v + "' contains non-hex characters "
                            + "— only 0-9, a-f, A-F are allowed",
                        lit.sourceLocation()
                    );
                    return;
                }
            }
        }

        // --------------------------------------------------------------
        // Recursion detection
        // --------------------------------------------------------------

        /**
         * GK-BUG-015: a contract cannot declare two methods with the same
         * name. Every name-keyed later pass (side-effect summary, private
         * method lookup, the affine consumption fixpoint, stack lowering)
         * assumes one body per name; with two they disagree. Anchored on each
         * repeat.
         */
        void checkDuplicateMethods() {
            Set<String> seen = new HashSet<>();
            for (MethodNode m : contract.methods()) {
                if (!seen.add(m.name())) {
                    error("method '" + m.name() + "' is already declared in this contract and cannot be re-declared",
                        m.sourceLocation());
                }
            }
        }

        /**
         * F-0176: a contract cannot declare two properties with the same
         * name, and a method (constructor and private helpers included)
         * cannot declare two parameters with the same name. Both are resolved
         * by name after the parser, so the second declaration silently stood
         * in for the first. Anchored on each repeat (a parameter on its
         * method).
         */
        void checkDuplicatePropertiesAndParams() {
            Set<String> props = new HashSet<>();
            for (PropertyNode p : contract.properties()) {
                if (!props.add(p.name())) {
                    error("property '" + p.name() + "' is already declared in this contract and cannot be re-declared",
                        p.sourceLocation());
                }
            }
            List<MethodNode> methods = new ArrayList<>();
            if (contract.constructor() != null) methods.add(contract.constructor());
            methods.addAll(contract.methods());
            for (MethodNode m : methods) {
                Set<String> params = new HashSet<>();
                for (ParamNode p : m.params()) {
                    if (!params.add(p.name())) {
                        error("parameter '" + p.name() + "' is already declared in method '" + m.name()
                            + "' and cannot be re-declared", m.sourceLocation());
                    }
                }
            }
        }

        /**
         * F-0033: a private method cannot capture a call the source spells as
         * a built-in. The type checker resolves a bare call {@code f(...)} to
         * the builtin; ANF lowering resolves the same name to a private method
         * when one exists. Surface parsers make the two names collide where
         * the author wrote them differently ({@code def _check_sig} vs
         * {@code check_sig(...)}, a method {@code checkSig} vs
         * {@code runar.CheckSig(...)}), and the contract compiled to the
         * helper's body with no OP_CHECKSIG. Names are compared ignoring case
         * and underscores (see {@link BuiltinArity#isBuiltinLookalikeName}).
         * Two rules, keyed on the source format:
         * <ul>
         *   <li>{@code .runar.py} / {@code .runar.rs} / {@code .runar.go} /
         *       {@code .runar.move}: a method is called through its receiver
         *       there, so a bare callee is the built-in. Refuse the bare call
         *       when a private method is spelled the same way. The helper
         *       stays legal while it is only called through the receiver.</li>
         *   <li>{@code .runar.zig} / {@code .runar.rb} / {@code .runar.sol} /
         *       {@code .runar.java}: a bare name there can also call an own
         *       method, and several parsers rewrite it into a receiver call
         *       before this pass, so the call cannot be told apart here.
         *       Refuse the private method at its declaration.</li>
         * </ul>
         * F-0187: on the call-site formats a surface's builtin alias
         * spellings ({@code reverse_byte_string}, {@code bool_cast},
         * {@code int_to_str}, ...) are folded onto their built-in before
         * comparing (see {@link BuiltinArity#surfaceLookalikeKey}), so a
         * helper spelled like an alias is refused the same way in every tier.
         * {@code .runar.ts} is not covered here: names are exact there, and the
         * type checker refuses the bare call a private method would capture
         * (F-0029).
         */
        void checkBuiltinCapturedByPrivateMethod() {
            // The suffix selects the parser ignoring case (GK-GAP-005), so match it that way.
            String sourceFile = contract.sourceFile() == null ? "" : contract.sourceFile().toLowerCase(java.util.Locale.ROOT);
            int i = sourceFile.lastIndexOf(".runar.");
            String format = i >= 0 ? sourceFile.substring(i + ".runar.".length()) : "";
            boolean atCall = format.equals("py") || format.equals("rs") || format.equals("go") || format.equals("move");
            boolean atDeclaration = format.equals("zig") || format.equals("rb") || format.equals("sol") || format.equals("java");
            if (!atCall && !atDeclaration) return;

            Map<String, String> lookalikes = new HashMap<>();
            for (MethodNode m : contract.methods()) {
                if (m.visibility() != Visibility.PRIVATE || !BuiltinArity.isSurfaceBuiltinLookalikeName(m.name(), format)) continue;
                lookalikes.putIfAbsent(BuiltinArity.surfaceLookalikeKey(m.name(), format), m.name());
                if (atDeclaration) {
                    error("Private method '" + m.name() + "' is named like a built-in function "
                        + "(ignoring case and underscores), which a .runar." + format + " source cannot "
                        + "tell apart from the built-in; rename the method.",
                        m.sourceLocation());
                }
            }
            if (!atCall || lookalikes.isEmpty()) return;

            Set<String> reported = new HashSet<>();
            for (MethodNode m : contract.methods()) {
                walkExpressionsInBody(m.body(), expr -> {
                    if (!(expr instanceof CallExpr c) || !(c.callee() instanceof Identifier id)) return;
                    String key = BuiltinArity.surfaceLookalikeKey(id.name(), format);
                    String shadow = lookalikes.get(key);
                    if (shadow == null || !reported.add(key)) return;
                    error("Private method '" + shadow + "' is named like a built-in function "
                        + "(ignoring case and underscores), so the call to '" + id.name() + "' "
                        + "is ambiguous; rename the method.",
                        id.sourceLocation() != null ? id.sourceLocation() : m.sourceLocation());
                });
            }
        }

        /**
         * N-509: a local cannot be re-declared in the same scope
         * (spec/grammar.md, Statement Restrictions). A scope is one statement
         * list -- a method or constructor body, an if branch, an else branch,
         * a loop body -- and a method's parameters belong to its body's
         * top-level list. A declaration in a NESTED list that reuses an outer
         * name (shadowing) is not a re-declaration; the spec is silent on it
         * and every tier lowers it as the renamed program. The loop iterator
         * lives in the loop header, not in the body list.
         */
        void checkRedeclarations() {
            List<MethodNode> all = new ArrayList<>();
            if (contract.constructor() != null) all.add(contract.constructor());
            all.addAll(contract.methods());
            for (MethodNode m : all) {
                Set<String> declared = new HashSet<>();
                for (ParamNode p : m.params()) declared.add(p.name());
                checkRedeclarationsInBody(m.body(), declared);
            }
        }

        private void checkRedeclarationsInBody(List<Statement> body, Set<String> declared) {
            if (body == null) return;
            for (Statement s : body) {
                if (s instanceof VariableDeclStatement v) {
                    if (!declared.add(v.name())) {
                        error("'" + v.name() + "' is already declared in this scope and cannot be re-declared",
                            v.sourceLocation());
                    }
                } else if (s instanceof IfStatement i) {
                    checkRedeclarationsInBody(i.thenBody(), new HashSet<>());
                    checkRedeclarationsInBody(i.elseBody(), new HashSet<>());
                } else if (s instanceof ForStatement f) {
                    checkRedeclarationsInBody(f.body(), new HashSet<>());
                }
            }
        }

        /**
         * N-065 / N-060: refuse a declared identifier spelled like a name a
         * compiler pass mints (see {@link ReservedNames}). Checks properties,
         * method names, constructor and method parameters, locals and loop
         * variables. A stateful {@code txPreimage} PROPERTY keeps its older,
         * dedicated diagnostic.
         */
        void checkReservedNames() {
            boolean stateful = contract.parentClass() == ParentClass.STATEFUL_SMART_CONTRACT;
            for (PropertyNode prop : contract.properties()) {
                if (stateful && "txPreimage".equals(prop.name())) continue;
                checkReserved(prop.name(), stateful, prop.sourceLocation());
            }
            List<MethodNode> all = new ArrayList<>();
            if (contract.constructor() != null) all.add(contract.constructor());
            all.addAll(contract.methods());
            for (MethodNode m : all) {
                if (m != contract.constructor()) checkReserved(m.name(), stateful, m.sourceLocation());
                for (ParamNode p : m.params()) checkReserved(p.name(), stateful, m.sourceLocation());
                checkReservedInBody(m.body(), stateful);
            }
        }

        private void checkReservedInBody(List<Statement> body, boolean stateful) {
            if (body == null) return;
            for (Statement s : body) {
                if (s instanceof VariableDeclStatement v) {
                    checkReserved(v.name(), stateful, v.sourceLocation());
                } else if (s instanceof IfStatement i) {
                    checkReservedInBody(i.thenBody(), stateful);
                    checkReservedInBody(i.elseBody(), stateful);
                } else if (s instanceof ForStatement f) {
                    if (f.init() != null) checkReserved(f.init().name(), stateful, f.init().sourceLocation());
                    checkReservedInBody(f.body(), stateful);
                }
            }
        }

        private void checkReserved(String name, boolean stateful, SourceLocation loc) {
            if (name != null && ReservedNames.isReservedSourceName(name, stateful)) {
                error(ReservedNames.message(name), loc);
            }
        }

        /** Reports recursion and the N-180 call depth; true iff MAX_CALL_DEPTH was exceeded. */
        boolean checkNoRecursion() {
            Set<String> methodNames = new HashSet<>();
            for (MethodNode m : contract.methods()) {
                methodNames.add(m.name());
            }
            java.util.Map<String, Set<String>> callGraph = new java.util.HashMap<>();
            for (MethodNode m : contract.methods()) {
                Set<String> calls = new HashSet<>();
                collectMethodCalls(m.body(), calls, true);
                callGraph.put(m.name(), calls);
            }
            // N-180: one iterative pass answers, for every method, whether it
            // reaches a cycle and how deep its call chain is, in O(methods +
            // calls). The old per-method DFS restarted for each method
            // (quadratic on a chain) and recursed once per link.
            java.util.Map<String, Boolean> reachesCycle = new java.util.HashMap<>();
            java.util.Map<String, Integer> depth = new java.util.HashMap<>();
            analyzeCallGraph(callGraph, methodNames, reachesCycle, depth);
            for (MethodNode m : contract.methods()) {
                if (reachesCycle.getOrDefault(m.name(), false)) {
                    error(
                        "recursion detected: method '" + m.name()
                            + "' calls itself directly or indirectly",
                        m.sourceLocation()
                    );
                }
            }
            // N-180: private methods are inlined at every call site, so the call
            // depth is the inlining depth. Report the first method (declaration
            // order) past it.
            for (MethodNode m : contract.methods()) {
                if (!reachesCycle.getOrDefault(m.name(), false)
                    && depth.getOrDefault(m.name(), 0) > runar.compiler.frontend.InputLimits.MAX_CALL_DEPTH) {
                    error(runar.compiler.frontend.InputLimits.callDepthMessage(m.name()), m.sourceLocation());
                    return true;
                }
            }
            return false;
        }

        /**
         * N-180: for every method, whether it reaches a call cycle, and (when it
         * does not) its call depth: 0 if it calls no contract method, else 1 +
         * the largest call depth among the contract methods it calls. Iterative
         * three-colour DFS with memoisation: O(methods + calls), no recursion.
         * {@code reachesCycle} matches what a fresh DFS from each method reports.
         */
        private void analyzeCallGraph(
            java.util.Map<String, Set<String>> callGraph,
            Set<String> methodNames,
            java.util.Map<String, Boolean> reachesCycle,
            java.util.Map<String, Integer> depth
        ) {
            final class Frame {
                final String name;
                final java.util.Iterator<String> callees;
                boolean cyc;
                int depth;

                Frame(String name) {
                    this.name = name;
                    this.callees = callGraph.getOrDefault(name, Set.of()).iterator();
                }
            }
            Set<String> onStack = new HashSet<>();
            for (MethodNode root : contract.methods()) {
                if (reachesCycle.containsKey(root.name())) continue;
                java.util.ArrayDeque<Frame> stack = new java.util.ArrayDeque<>();
                onStack.add(root.name());
                stack.push(new Frame(root.name()));
                while (!stack.isEmpty()) {
                    Frame top = stack.peek();
                    if (top.callees.hasNext()) {
                        String callee = top.callees.next();
                        if (!methodNames.contains(callee)) continue;
                        if (onStack.contains(callee)) {
                            top.cyc = true;
                        } else if (reachesCycle.containsKey(callee)) {
                            if (reachesCycle.get(callee)) {
                                top.cyc = true;
                            } else {
                                top.depth = Math.max(top.depth, 1 + depth.get(callee));
                            }
                        } else {
                            onStack.add(callee);
                            stack.push(new Frame(callee));
                        }
                        continue;
                    }
                    stack.pop();
                    onStack.remove(top.name);
                    reachesCycle.put(top.name, top.cyc);
                    depth.put(top.name, top.depth);
                    Frame parent = stack.peek();
                    if (parent != null) {
                        if (top.cyc) {
                            parent.cyc = true;
                        } else {
                            parent.depth = Math.max(parent.depth, 1 + top.depth);
                        }
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Shared static helpers
    // ------------------------------------------------------------------

    private static boolean isLiteralExpression(Expression e) {
        if (e instanceof BigIntLiteral) return true;
        if (e instanceof BoolLiteral) return true;
        if (e instanceof ByteStringLiteral) return true;
        if (e instanceof UnaryExpr u
            && u.op() == Expression.UnaryOp.NEG
            && u.operand() instanceof BigIntLiteral) {
            return true;
        }
        // `toByteString('<hex>')` IS the ByteStringLiteral production — see
        // spec/grammar.md section 11:
        //
        //     ByteStringLiteral = 'toByteString' '(' StringLiteral ')' ;
        //
        // 0e192af6 folded it in ANF lowering, which covers every EXPRESSION
        // position. This check runs on the AST, BEFORE ANF lowering, so an
        // initializer still arrives here as a call node and was refused — in
        // the one position the `.runar.rs` surface needs it, since the Rust
        // DSL writes initializers as assignments inside `init()` that the
        // parser LIFTS into PropertyNode.initializer, and a bare "1976a914"
        // is a &str that cannot be assigned to a ByteString (Vec<u8>).
        //
        // Accepting it here is only half the job: extractLiteralValue in
        // AnfLower.java must UNWRAP the same shape, or the property validates
        // and then loses its default entirely.
        return isToByteStringLiteral(e);
    }

    /**
     * Whether the expression is the {@code toByteString(<literal>)}
     * ByteStringLiteral production.
     *
     * <p>Literal argument ONLY. {@code toByteString(x)} for a non-literal
     * {@code x} is not this production and stays a non-literal initializer.
     * Peer of the TS helper of the same name in {@code 02-validate.ts}.
     */
    public static boolean isToByteStringLiteral(Expression e) {
        return e instanceof CallExpr c
            && c.callee() instanceof Identifier id
            && "toByteString".equals(id.name())
            && c.args().size() == 1
            && c.args().get(0) instanceof ByteStringLiteral;
    }

    private static boolean isArrayLiteralOfLiterals(Expression e) {
        if (!(e instanceof ArrayLiteralExpr arr)) {
            return false;
        }
        for (Expression el : arr.elements()) {
            if (el instanceof ArrayLiteralExpr) {
                if (!isArrayLiteralOfLiterals(el)) {
                    return false;
                }
            } else if (!isLiteralExpression(el)) {
                return false;
            }
        }
        return true;
    }

    private static boolean isSuperCall(Statement s) {
        if (!(s instanceof ExpressionStatement es)) return false;
        if (!(es.expression() instanceof CallExpr c)) return false;
        Expression callee = c.callee();
        if (callee instanceof Identifier id) {
            return "super".equals(id.name());
        }
        if (callee instanceof MemberExpr me) {
            return me.object() instanceof Identifier id && "super".equals(id.name());
        }
        return false;
    }

    private static boolean endsWithAssert(List<Statement> body) {
        if (body.isEmpty()) return false;
        Statement last = body.get(body.size() - 1);
        if (last instanceof ExpressionStatement es) {
            return isAssertCall(es.expression());
        }
        if (last instanceof IfStatement it) {
            boolean thenEnds = endsWithAssert(it.thenBody());
            boolean elseEnds = it.elseBody() != null && endsWithAssert(it.elseBody());
            return thenEnds && elseEnds;
        }
        return false;
    }

    private static boolean isAssertCall(Expression e) {
        if (!(e instanceof CallExpr c)) return false;
        if (!(c.callee() instanceof Identifier id)) return false;
        return "assert".equals(id.name()) || "assertThat".equals(id.name());
    }

    /**
     * Reports whether the last statement of {@code body} is an
     * {@code asm({...})} call with the parser-normalised positional args
     * {@code (body, in_arity, out_arity)} and an {@code out_arity} literal
     * equal to 1. If/else branches that both terminate in a terminal asm
     * (or assert) also count, mirroring the asserts-on-both-branches rule.
     */
    private static boolean endsWithTerminalAsm(List<Statement> body) {
        if (body.isEmpty()) return false;
        Statement last = body.get(body.size() - 1);
        if (last instanceof ExpressionStatement es) {
            Expression expr = es.expression();
            if (!(expr instanceof CallExpr c)) return false;
            if (!(c.callee() instanceof Identifier id) || !"asm".equals(id.name())) return false;
            // The parser always rewrites asm({...}) into positional
            // (body, in_arity, out_arity).
            if (c.args().size() == 3
                && c.args().get(2) instanceof BigIntLiteral outArity
                && outArity.value().equals(java.math.BigInteger.ONE)) {
                return true;
            }
            return false;
        }
        if (last instanceof IfStatement it) {
            boolean thenEnds = endsWithTerminalAsm(it.thenBody()) || endsWithAssert(it.thenBody());
            boolean elseEnds = it.elseBody() != null
                && (endsWithTerminalAsm(it.elseBody()) || endsWithAssert(it.elseBody()));
            return thenEnds && elseEnds;
        }
        return false;
    }

    // Only integer literals (and their negation) can be unrolled into fixed
    // Bitcoin Script by anf-lower. A bare identifier bound (e.g. `final N`) or a
    // runtime member access (`this.x`) is NOT resolvable and must be rejected
    // here with a graceful diagnostic — anf-lower's extractLoopShape would
    // otherwise throw. Mirrors the reference TS compiler's observable behavior:
    // only literal loop bounds compile.
    /**
     * The reference (TypeScript) tier's sentence for a for-loop bound that is not an integer
     * literal. The reference's validator trusts a bare identifier (or boolean literal, or a
     * negation of one) as "could be a const" and lets ANF lowering refuse it with the "Cannot
     * determine" sentence; every other non-literal shape ({@code this.x}, an expression) is
     * refused by its validator with the "must be a compile-time constant" sentence. Both sentences
     * are shared verbatim by all seven tiers (N-026).
     */
    private static String forLoopBoundDiagnostic(Expression bound) {
        Expression e = bound;
        while (e instanceof UnaryExpr u && u.op() == Expression.UnaryOp.NEG) {
            e = u.operand();
        }
        if (e instanceof Identifier || e instanceof BoolLiteral) {
            return "Cannot determine loop bound at compile time. "
                + "For-loop bounds must be integer literals.";
        }
        return "For loop bound must be a compile-time constant (literal or const variable)";
    }

    private static boolean isCompileTimeConstant(Expression e) {
        if (e == null) return false;
        if (e instanceof BigIntLiteral) return true;
        if (e instanceof UnaryExpr u && u.op() == Expression.UnaryOp.NEG) {
            return isCompileTimeConstant(u.operand());
        }
        return false;
    }

    /**
     * Shared verbatim with the other six tiers. Per-tier diagnostic drift on the same rejection is
     * a recurring defect in this repo, so the string is mirrored, character for character, in
     * {@code packages/runar-compiler/src/passes/02-validate.ts},
     * {@code compilers/go/frontend/validator.go},
     * {@code compilers/rust/src/frontend/validator.rs},
     * {@code compilers/python/runar_compiler/frontend/validator.py},
     * {@code compilers/zig/src/frontend/validator.zig} and
     * {@code compilers/ruby/lib/runar_compiler/frontend/validator.rb}.
     */
    private static final String LOOP_UPDATE_DIAGNOSTIC =
        "For loop update must advance the loop variable by one (`i++`, `i--`, "
            + "`i = i + 1n`, `i = i - 1n`). The unrolled loop carries only a start value and a "
            + "unit step, so any other update clause -- a function call, a state mutation, or a "
            + "non-unit step such as `i += 2` -- cannot be represented and would be discarded";

    /**
     * True when {@code e} names one of the identifiers the update is allowed to advance. A property
     * access, an index access or anything else is never accepted: those are the side effects that
     * used to be dropped.
     */
    private static boolean isAllowedLoopVar(List<String> allowed, Expression e) {
        return e instanceof Identifier id && allowed.contains(id.name());
    }

    private static boolean isLiteralOne(Expression e) {
        return e instanceof BigIntLiteral b && b.value() != null
            && b.value().equals(java.math.BigInteger.ONE);
    }

    private static boolean isRepresentableForUpdate(
        List<String> allowed, Statement update, boolean acceptNoOpSentinel
    ) {
        if (update instanceof ExpressionStatement es) {
            Expression e = es.expression();
            if (e instanceof IncrementExpr inc) {
                return isAllowedLoopVar(allowed, inc.operand());
            }
            if (e instanceof DecrementExpr dec) {
                return isAllowedLoopVar(allowed, dec.operand());
            }
            // The no-op sentinel a while-shaped frontend synthesizes when the source carries no
            // continue expression: zig's `while (c) {}`, move's `while (c) {}`, go's `for c {}`.
            // Reading a literal or a bare identifier has no effect, so discarding it loses nothing
            // -- on a loop the condition rule already refuses (N-116).
            return acceptNoOpSentinel
                && (e instanceof BigIntLiteral || e instanceof BoolLiteral || e instanceof Identifier);
        }

        if (update instanceof AssignmentStatement as) {
            // `i += 1` / `i -= 1` arrive here as `i = i + 1` / `i = i - 1`.
            if (!isAllowedLoopVar(allowed, as.target())) {
                return false;
            }
            if (!(as.value() instanceof BinaryExpr be)) {
                return false;
            }
            if (be.op() == Expression.BinaryOp.ADD) {
                return (isAllowedLoopVar(allowed, be.left()) && isLiteralOne(be.right()))
                    || (isLiteralOne(be.left()) && isAllowedLoopVar(allowed, be.right()));
            }
            if (be.op() == Expression.BinaryOp.SUB) {
                return isAllowedLoopVar(allowed, be.left()) && isLiteralOne(be.right());
            }
            return false;
        }

        return false;
    }

    // ------------------------------------------------------------------
    // Return-walker: invokes the callback on every ReturnStatement.
    // ------------------------------------------------------------------

    @FunctionalInterface
    private interface ReturnSink {
        void accept(ReturnStatement r);
    }

    private static void walkReturnsInBody(List<Statement> body, ReturnSink sink) {
        for (Statement s : body) {
            walkReturnsInStmt(s, sink);
        }
    }

    private static void walkReturnsInStmt(Statement s, ReturnSink sink) {
        if (s instanceof ReturnStatement r) {
            sink.accept(r);
        } else if (s instanceof IfStatement i) {
            walkReturnsInBody(i.thenBody(), sink);
            if (i.elseBody() != null) {
                walkReturnsInBody(i.elseBody(), sink);
            }
        } else if (s instanceof ForStatement f) {
            walkReturnsInBody(f.body(), sink);
        }
    }

    // ------------------------------------------------------------------
    // Call-graph collection for recursion check
    // ------------------------------------------------------------------

    private static void collectMethodCalls(List<Statement> body, Set<String> out) {
        collectMethodCalls(body, out, false);
    }

    private static void collectMethodCalls(List<Statement> body, Set<String> out, boolean bare) {
        for (Statement s : body) {
            collectMethodCallsInStmt(s, out, bare);
        }
    }

    private static void collectMethodCallsInStmt(Statement s, Set<String> out, boolean bare) {
        if (s instanceof ExpressionStatement es) {
            collectMethodCallsInExpr(es.expression(), out, bare);
        } else if (s instanceof VariableDeclStatement v) {
            collectMethodCallsInExpr(v.init(), out, bare);
        } else if (s instanceof AssignmentStatement a) {
            collectMethodCallsInExpr(a.target(), out, bare);
            collectMethodCallsInExpr(a.value(), out, bare);
        } else if (s instanceof IfStatement i) {
            collectMethodCallsInExpr(i.condition(), out, bare);
            collectMethodCalls(i.thenBody(), out, bare);
            if (i.elseBody() != null) {
                collectMethodCalls(i.elseBody(), out, bare);
            }
        } else if (s instanceof ForStatement f) {
            if (f.init() != null) collectMethodCallsInStmt(f.init(), out, bare);
            collectMethodCallsInExpr(f.condition(), out, bare);
            if (f.update() != null) collectMethodCallsInStmt(f.update(), out, bare);
            collectMethodCalls(f.body(), out, bare);
        } else if (s instanceof ReturnStatement r) {
            if (r.value() != null) {
                collectMethodCallsInExpr(r.value(), out, bare);
            }
        }
    }

    private static void collectMethodCallsInExpr(Expression e, Set<String> out, boolean bare) {
        if (e == null) return;
        if (e instanceof CallExpr c) {
            if (c.callee() instanceof PropertyAccessExpr pa) {
                out.add(pa.property());
            }
            if (c.callee() instanceof MemberExpr me
                && me.object() instanceof Identifier id
                && "this".equals(id.name())) {
                out.add(me.property());
            }
            // N-180: the Solidity, Move and Java surfaces call a helper as a bare
            // m(...). Counted only for the recursion / call-depth graph (bare),
            // and only names of contract methods count there (analyzeCallGraph
            // filters by methodNames), so builtins are unaffected.
            if (bare && c.callee() instanceof Identifier bareId) {
                out.add(bareId.name());
            }
            collectMethodCallsInExpr(c.callee(), out, bare);
            for (Expression arg : c.args()) {
                collectMethodCallsInExpr(arg, out, bare);
            }
        } else if (e instanceof BinaryExpr be) {
            collectMethodCallsInExpr(be.left(), out, bare);
            collectMethodCallsInExpr(be.right(), out, bare);
        } else if (e instanceof UnaryExpr ue) {
            collectMethodCallsInExpr(ue.operand(), out, bare);
        } else if (e instanceof MemberExpr me) {
            collectMethodCallsInExpr(me.object(), out, bare);
        } else if (e instanceof TernaryExpr te) {
            collectMethodCallsInExpr(te.condition(), out, bare);
            collectMethodCallsInExpr(te.consequent(), out, bare);
            collectMethodCallsInExpr(te.alternate(), out, bare);
        } else if (e instanceof IndexAccessExpr ia) {
            collectMethodCallsInExpr(ia.object(), out, bare);
            collectMethodCallsInExpr(ia.index(), out, bare);
        } else if (e instanceof IncrementExpr ie) {
            collectMethodCallsInExpr(ie.operand(), out, bare);
        } else if (e instanceof DecrementExpr de) {
            collectMethodCallsInExpr(de.operand(), out, bare);
        } else if (e instanceof ArrayLiteralExpr al) {
            for (Expression el : al.elements()) {
                collectMethodCallsInExpr(el, out, bare);
            }
        }
    }

    // ------------------------------------------------------------------
    // #131: locktime soundness — extractLocktime needs an extractSequence guard
    // ------------------------------------------------------------------

    /** Sentinel maximum nSequence: a tx is FINAL (ignores locktime) at this value. */
    private static final java.math.BigInteger SEQUENCE_FINAL =
        java.math.BigInteger.valueOf(0xffffffffL);

    /** True when {@code expr} is a direct call to the named intrinsic, e.g. {@code f(...)}. */
    private static boolean isCallToNamed(Expression expr, String name) {
        return expr instanceof CallExpr c
            && c.callee() instanceof Identifier id
            && name.equals(id.name());
    }

    /**
     * True when {@code expr} reads the transaction locktime. Both the raw
     * intrinsic {@code extractLocktime(preimage)} and its ergonomic sugar
     * {@code currentBlockHeight()} (which the ANF pass desugars to
     * {@code extractLocktime(txPreimage)}) count — either read is unsound
     * without a sequence-finality guard.
     */
    private static boolean isLocktimeRead(Expression expr) {
        return isCallToNamed(expr, "extractLocktime")
            || isCallToNamed(expr, "currentBlockHeight");
    }

    /**
     * True when {@code expr} is a comparison on {@code extractSequence(...)}
     * that genuinely EXCLUDES the finality sentinel {@code 0xffffffff},
     * reading the field as the unsigned 32-bit wire value it is (see
     * {@code emitUnsignedBin2Num} in {@code StackLower}).
     *
     * <p>Accepted: {@code extractSequence(pre) !== 0xffffffff} (and reversed);
     * {@code < N} with 0 &lt; N &lt;= 0xffffffff (reversed {@code N > ...});
     * {@code <= N} with N &lt; 0xffffffff (reversed {@code N >= ...}).
     *
     * <p>Deliberately NOT accepted: {@code <= 0xffffffff} and
     * {@code >= 0xffffffff}. nSequence cannot exceed 0xffffffff, so those are
     * true for every transaction including the final one — a tautology that
     * used to silence this warning on a contract with no guard at all
     * (W1 / FinalCountdown).
     *
     * <p>Also NOT accepted: {@code extractSequence(pre) < 0}. Unsigned nSequence
     * is never negative, so that comparison is vacuous.
     */
    private static boolean isSequenceFinalityGuard(Expression expr) {
        if (!(expr instanceof BinaryExpr be)) return false;
        Expression.BinaryOp op = be.op();
        if (op == Expression.BinaryOp.NEQ) {
            return (isCallToNamed(be.left(), "extractSequence") && isFinalSentinel(be.right()))
                || (isCallToNamed(be.right(), "extractSequence") && isFinalSentinel(be.left()));
        }
        if (op == Expression.BinaryOp.LT) {
            return isCallToNamed(be.left(), "extractSequence") && isStrictSequenceBound(be.right());
        }
        if (op == Expression.BinaryOp.LE) {
            return isCallToNamed(be.left(), "extractSequence") && isNonStrictSequenceBound(be.right());
        }
        if (op == Expression.BinaryOp.GT) {
            return isCallToNamed(be.right(), "extractSequence") && isStrictSequenceBound(be.left());
        }
        if (op == Expression.BinaryOp.GE) {
            return isCallToNamed(be.right(), "extractSequence") && isNonStrictSequenceBound(be.left());
        }
        return false;
    }

    /**
     * True when asserting {@code expr} logically implies a sequence-finality
     * guard. A matching comparison nested under {@code !} (or {@code ||})
     * does not count. {@code &&} implies each conjunct.
     */
    private static boolean assertionImpliesSequenceGuard(Expression expr) {
        if (isSequenceFinalityGuard(expr)) return true;
        if (expr instanceof BinaryExpr be && be.op() == Expression.BinaryOp.AND) {
            return assertionImpliesSequenceGuard(be.left())
                || assertionImpliesSequenceGuard(be.right());
        }
        return false;
    }

    private static boolean isFinalSentinel(Expression e) {
        return e instanceof BigIntLiteral lit && lit.value().compareTo(SEQUENCE_FINAL) == 0;
    }

    private static boolean isStrictSequenceBound(Expression e) {
        return e instanceof BigIntLiteral lit
            && lit.value().signum() > 0
            && lit.value().compareTo(SEQUENCE_FINAL) <= 0;
    }

    private static boolean isNonStrictSequenceBound(Expression e) {
        return e instanceof BigIntLiteral lit && lit.value().compareTo(SEQUENCE_FINAL) < 0;
    }

    /**
     * #131: warn when {@code method} (transitively, through the private-helper
     * call graph) reads the tx locktime but never asserts the tx is non-final.
     * A locktime gate is not consensus-enforced unless
     * {@code extractSequence !== 0xffffffff} is also asserted — otherwise an
     * all-final-sequence spend bypasses it. Advisory (warning) only — no effect
     * on emitted bytecode.
     */
    private static void warnLocktimeWithoutSequenceGuard(MethodNode method, Ctx ctx) {
        java.util.Map<String, MethodNode> privateMethods = new java.util.HashMap<>();
        for (MethodNode m : ctx.contract.methods()) {
            if (m.visibility() == Visibility.PRIVATE) {
                privateMethods.put(m.name(), m);
            }
        }

        boolean[] readsLocktime = {false};
        boolean[] hasSequenceGuard = {false};
        Set<String> visited = new HashSet<>();
        visited.add(method.name());
        java.util.Deque<MethodNode> queue = new java.util.ArrayDeque<>();
        queue.add(method);

        while (!queue.isEmpty()) {
            MethodNode current = queue.poll();
            Ctx.walkExpressionsInBody(current.body(), expr -> {
                if (isLocktimeRead(expr)) readsLocktime[0] = true;
                if (isAssertCall(expr) && expr instanceof CallExpr call) {
                    for (Expression arg : call.args()) {
                        if (assertionImpliesSequenceGuard(arg)) hasSequenceGuard[0] = true;
                    }
                }
            });
            // Follow calls into private helpers so a guard (or locktime read)
            // supplied by an inlined helper is seen by the public entry point.
            // Bare h(...) calls too (F-0175); only private-method names are
            // followed below.
            Set<String> calls = new HashSet<>();
            collectMethodCalls(current.body(), calls, true);
            for (String callee : calls) {
                if (!visited.contains(callee) && privateMethods.containsKey(callee)) {
                    visited.add(callee);
                    queue.add(privateMethods.get(callee));
                }
            }
        }

        if (readsLocktime[0] && !hasSequenceGuard[0]) {
            ctx.warn(
                "method '" + method.name() + "' reads extractLocktime but does not assert "
                    + "extractSequence is not 0xffffffff; a locktime gate is not consensus-enforced "
                    + "unless the tx is non-final — add "
                    + "assert(extractSequence(this.txPreimage) !== 0xffffffffn)",
                method.sourceLocation());
        }
    }
}
