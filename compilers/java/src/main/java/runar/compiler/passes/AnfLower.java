package runar.compiler.passes;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import runar.compiler.ir.anf.AddDataOutput;
import runar.compiler.ir.anf.AddOutput;
import runar.compiler.ir.anf.AddRawOutput;
import runar.compiler.ir.anf.AnfBinding;
import runar.compiler.ir.anf.AnfMethod;
import runar.compiler.ir.anf.AnfParam;
import runar.compiler.ir.anf.AnfProgram;
import runar.compiler.ir.anf.AnfProperty;
import runar.compiler.ir.anf.AnfValue;
import runar.compiler.ir.anf.ArrayLiteral;
import runar.compiler.ir.anf.Assert;
import runar.compiler.ir.anf.BigIntConst;
import runar.compiler.ir.anf.BinOp;
import runar.compiler.ir.anf.BoolConst;
import runar.compiler.ir.anf.BytesConst;
import runar.compiler.ir.anf.Call;
import runar.compiler.ir.anf.CheckPreimage;
import runar.compiler.ir.anf.ConstValue;
import runar.compiler.ir.anf.DeserializeState;
import runar.compiler.ir.anf.GetStateScript;
import runar.compiler.ir.anf.If;
import runar.compiler.ir.anf.LoadConst;
import runar.compiler.ir.anf.LoadParam;
import runar.compiler.ir.anf.LoadProp;
import runar.compiler.ir.anf.Loop;
import runar.compiler.ir.anf.MethodCall;
import runar.compiler.ir.anf.RawScript;
import runar.compiler.ir.anf.UnaryOp;
import runar.compiler.ir.anf.UpdateProp;
import runar.compiler.ir.UnknownAnfKindError;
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
import runar.compiler.ir.ast.OperandTypeSlot;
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
 * AST &rarr; ANF lowering for the Rúnar Java compiler.
 *
 * <p>Direct port of {@code compilers/python/runar_compiler/frontend/anf_lower.py}
 * and {@code packages/runar-compiler/src/passes/04-anf-lower.ts}. Every
 * expression is flattened into a sequence of let-bindings with fresh temp
 * names ({@code t0}, {@code t1}, &hellip;) scoped per method.
 *
 * <p>Byte-identical canonical JSON parity with the other compilers is the
 * conformance boundary for this pass.
 */
public final class AnfLower {

    /** F-024 (R14): the one diagnostic every tier emits for a misplaced continuationAmount(). */
    public static final String CONTINUATION_AMOUNT_UNAVAILABLE =
        "continuationAmount() is only available in a public StatefulSmartContract method whose state "
            + "continues through the default single-output continuation (it mutates state or emits a data "
            + "output, and does not call addOutput/addRawOutput)";

    private AnfLower() {}

    // ------------------------------------------------------------------
    // Byte-typed expression detection (mirrors Python _BYTE_TYPES / TS
    // BYTE_TYPES). Used to decide whether === / !== / + / &amp; / | / ^
    // bindings carry the {@code result_type: "bytes"} annotation.
    // ------------------------------------------------------------------

    /**
     * D12 FE-F1: the operand family Typecheck recorded on an operator node.
     * There is deliberately no fallback. The previous heuristic
     * ({@code isByteTypedExpr}) defaulted to numeric whenever it could not see
     * a byte type -- a ternary, a helper result, {@code this.arr[i]}, a
     * bitwise result, or a local built from one -- and compiled byte-string
     * {@code +} to OP_ADD and {@code ===} to OP_NUMEQUAL. A node without the
     * annotation was never type-checked, so it is refused.
     */
    private static OperandTypeSlot.OperandType requireOperandType(String op, OperandTypeSlot slot) {
        OperandTypeSlot.OperandType t = slot.get();
        if (t == null) {
            throw new IllegalStateException(
                "ANF lowering: operator '" + op + "' carries no operand type from the type checker; "
                    + "run Typecheck on the contract before AnfLower.run() (refusing to guess byte string vs number)");
        }
        return t;
    }

    /** D12 FE-F1: does any operator whose lowering needs an operand type lack one? */
    static boolean hasUntypedOperator(Object node) {
        if (node == null) return false;
        if (node instanceof BinaryExpr be) {
            if (Typecheck.isTypedBinaryOp(be.op()) && be.operandType().get() == null) return true;
        } else if (node instanceof UnaryExpr ue) {
            if (ue.op() == Expression.UnaryOp.BIT_NOT && ue.operandType().get() == null) return true;
        }
        if (node instanceof List<?> l) {
            for (Object x : l) if (hasUntypedOperator(x)) return true;
            return false;
        }
        if (!node.getClass().isRecord()) return false;
        for (java.lang.reflect.RecordComponent rc : node.getClass().getRecordComponents()) {
            Class<?> t = rc.getType();
            if (t.isPrimitive() || t == String.class || t == runar.compiler.ir.ast.SourceLocation.class
                || t == OperandTypeSlot.class || t == BigInteger.class) {
                continue;
            }
            try {
                if (hasUntypedOperator(rc.getAccessor().invoke(node))) return true;
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException("cannot walk AST record " + node.getClass().getName(), e);
            }
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Public API
    // ------------------------------------------------------------------

    /** Lower a (validated, type-checked) contract AST to ANF IR. */
    public static AnfProgram run(ContractNode contract) {
        // D12 FE-F1: operator lowering reads the operand family Typecheck
        // records on the AST. The compile pipeline always type-checks first; a
        // caller handing this public entry point a contract that never went
        // through the type checker gets it run here (its diagnostics are the
        // caller's business), so the types still come from the checker and
        // never from a guess. A node the checker could not type keeps no
        // annotation and is refused below.
        if (hasUntypedOperator(contract)) Typecheck.collect(contract);
        // D25: lower the contract with its continuation binding resolved
        // (SINGLE sighash for a mutate-only contract) and, for a 'bind'
        // contract, the hidden spent-outpoint field. The pipeline applies it
        // before fixed-array expansion (as index.ts does); idempotent here so a
        // caller that lowers a validated contract directly gets the same IR.
        contract = ContinuationBinding.apply(contract);
        List<AnfProperty> properties = lowerProperties(contract);
        List<AnfMethod> methods = lowerMethods(contract);

        // Post-pass: lift update_prop from if-else branches into flat
        // conditional assignments. Mirrors the TS reference compiler's
        // liftBranchUpdateProps. Prevents phantom stack entries in stack
        // lowering for position-dispatch patterns.
        List<AnfMethod> lifted = new ArrayList<>(methods.size());
        for (AnfMethod m : methods) {
            List<AnfBinding> newBody = liftBranchUpdateProps(m.body(), liftMutableProps(contract), !m.isPublic());
            if (m.isPublic()) newBody = dropTerminalIfResults(newBody);
            lifted.add(m.withBody(newBody));
        }

        return new AnfProgram(contract.name(), properties, lifted,
            contract.parentClass() == null ? null : contract.parentClass().canonical());
    }

    // ------------------------------------------------------------------
    // Properties
    // ------------------------------------------------------------------

    /**
     * Properties the constructor assigns a constructor PARAMETER to.
     *
     * <p>These get their value from the deploy-time argument, so any
     * initializer on them is a default the argument overrides — carrying it
     * into {@code initialValue} would bake the default into the artifact and
     * silently discard the argument (NEW-001). The property must instead stay
     * in the constructor slot list ({@code initialValue == null}) so the SDK
     * writes the argument.
     *
     * <p>Deliberately narrow in three ways.
     *
     * <ol>
     *   <li>Only a BARE parameter reference counts. {@code this.a = 5n}
     *       assigns a literal, not an argument, and keeps its initializer.
     *   <li>The property&lt;-&gt;parameter mapping must be ONE-TO-ONE. The
     *       artifact model is positional, so a parameter feeding two properties
     *       has no representation — that shape is already undeployable today
     *       when written without initializers, and belongs to NEW-002.
     *   <li>A property assigned more than once in the constructor is skipped,
     *       for the same reason.
     * </ol>
     */
    private static Set<String> constructorAssignedProperties(ContractNode contract) {
        MethodNode ctor = contract.constructor();
        if (ctor == null) return Set.of();

        Set<String> params = new HashSet<>();
        for (ParamNode p : ctor.params()) params.add(p.name());

        Map<String, Set<String>> propToParams = new LinkedHashMap<>();
        Map<String, Set<String>> paramToProps = new HashMap<>();

        for (Statement stmt : ctor.body()) {
            if (!(stmt instanceof AssignmentStatement assign)) continue;
            if (!(assign.target() instanceof PropertyAccessExpr target)) continue;
            String prop = target.property();
            if (!(assign.value() instanceof Identifier id) || !params.contains(id.name())) {
                // Not a constructor argument: never strip this property.
                propToParams.computeIfAbsent(prop, k -> new HashSet<>());
                continue;
            }
            propToParams.computeIfAbsent(prop, k -> new HashSet<>()).add(id.name());
            paramToProps.computeIfAbsent(id.name(), k -> new HashSet<>()).add(prop);
        }

        Set<String> out = new HashSet<>();
        for (Map.Entry<String, Set<String>> e : propToParams.entrySet()) {
            if (e.getValue().size() != 1) continue;
            String param = e.getValue().iterator().next();
            if (paramToProps.get(param).size() != 1) continue;
            out.add(e.getKey());
        }
        return out;
    }

    private static List<AnfProperty> lowerProperties(ContractNode contract) {
        Set<String> ctorAssigned = constructorAssignedProperties(contract);
        List<AnfProperty> out = new ArrayList<>(contract.properties().size());
        for (PropertyNode p : contract.properties()) {
            ConstValue init = p.initializer() != null && !ctorAssigned.contains(p.name())
                ? extractLiteralValue(p.initializer())
                : null;
            AnfProperty prop = new AnfProperty(
                p.name(), typeToString(p.type()), p.readonly(), init, syntheticChain(p));
            // R-144: publish the property's own position, so a refusal below
            // names the declaration the author wrote rather than nothing.
            PassLocation.set(p.sourceLocation());
            if (init != null) checkStateBigintMagnitude(prop);
            out.add(prop);
        }
        return out;
    }

    /**
     * N-095: carry the expand-fixed-arrays chain from the AST onto the ANF
     * property, so {@code --emit-ir} publishes it and every other tier can
     * regroup the expanded leaves back into one {@code FixedArray} entry.
     * Null for a property the pass did not mint, which keeps the field off the
     * wire for every FixedArray-free contract.
     */
    private static List<AnfProperty.SyntheticArrayLevel> syntheticChain(PropertyNode p) {
        List<PropertyNode.SyntheticArrayChainEntry> chain = p.syntheticArrayChain();
        if (chain == null || chain.isEmpty()) return null;
        List<AnfProperty.SyntheticArrayLevel> out = new ArrayList<>(chain.size());
        for (PropertyNode.SyntheticArrayChainEntry e : chain) {
            out.add(new AnfProperty.SyntheticArrayLevel(e.base(), e.index(), e.length()));
        }
        return out;
    }

    /**
     * Magnitude a bigint state field gets: {@code num2bin-le8} is a fixed
     * 8-byte little-endian SIGN-MAGNITUDE word, so bytes 0..6 plus the low 7
     * bits of byte 7 carry the magnitude and 0x80 of byte 7 carries the sign.
     */
    private static final BigInteger STATE_BIGINT_MAGNITUDE_LIMIT = BigInteger.ONE.shiftLeft(63);

    /**
     * Reject a MUTABLE bigint property initialised beyond the 8-byte state word.
     *
     * <p>The state section writes every bigint field with OP_NUM2BIN 8, which
     * cannot represent a magnitude of 2^63 or more. Nothing used to check: the
     * compiler stamped {@code encoding: "num2bin-le8"} on the field and carried
     * the initializer verbatim, the SDK wrote the low 8 bytes of it into the
     * deployed state section, and the covenant then rebuilt the continuation
     * with its own OP_NUM2BIN 8 — which produces different bytes — so
     * hash256(outputs) never matched and the UTXO was permanently unspendable.
     * It deployed cleanly, with no diagnostic at compile time or deploy time.
     *
     * <p>This catches the statically-known half. Values that only exist at call
     * time are stopped by the SDK serializer
     * ({@code packages/runar-java/.../StateSerializer.java}).
     *
     * <p>READONLY properties are deliberately exempt: they are baked into the
     * locking script as script-number pushes, never into the state section, and
     * BSV script numbers are arbitrary-precision after Genesis.
     */
    private static void checkStateBigintMagnitude(AnfProperty prop) {
        if (prop.readonly()) return;
        if (!"bigint".equals(prop.type()) && !"int".equals(prop.type())) return;
        if (!(prop.initialValue() instanceof BigIntConst bc)) return;
        if (bc.value().abs().compareTo(STATE_BIGINT_MAGNITUDE_LIMIT) < 0) return;
        throw new IllegalStateException(
            "Cannot compile state property '" + prop.name() + "' initialised to "
                + bc.value() + ": it does not fit the fixed 8-byte sign-magnitude "
                + "state word (magnitude must be < 2^63). Reduce the value, or make "
                + "the property readonly if it is a constant rather than state.");
    }

    private static ConstValue extractLiteralValue(Expression e) {
        if (e instanceof BigIntLiteral bi) return new BigIntConst(bi.value());
        if (e instanceof BoolLiteral b) return new BoolConst(b.value());
        if (e instanceof ByteStringLiteral bs) return new BytesConst(bs.value());
        if (e instanceof UnaryExpr u
            && u.op() == Expression.UnaryOp.NEG
            && u.operand() instanceof BigIntLiteral bil) {
            return new BigIntConst(bil.value().negate());
        }
        // `toByteString('<hex>')` IS the ByteStringLiteral production (see
        // spec/grammar.md section 11 and the peer check in Validate.java).
        // UNWRAP it so initialValue holds the bare value, byte-identical to
        // what the bare `'<hex>'` spelling produces. Without this the
        // validator would accept the property and this method would return
        // null for it — silently DROPPING the default rather than storing a
        // call node. Literal argument only.
        if (Validate.isToByteStringLiteral(e)
            && ((CallExpr) e).args().get(0) instanceof ByteStringLiteral tbs) {
            return new BytesConst(tbs.value());
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Methods
    // ------------------------------------------------------------------

    private static List<AnfMethod> lowerMethods(ContractNode contract) {
        List<AnfMethod> out = new ArrayList<>();

        // Constructor
        if (contract.constructor() != null) {
            LowerCtx ctx = new LowerCtx(contract);
            ctx.liftUntrustedInputs = true;
            for (ParamNode p : contract.constructor().params()) {
                ctx.registerParamType(p.name(), typeToString(p.type()));
            }
            ctx.arrayPlan = arrayPlanOf(contract.constructor().body(), List.of());
            ctx.lowerStatements(contract.constructor().body());
            out.add(new AnfMethod(
                "constructor",
                lowerParams(contract.constructor().params()),
                ctx.bindings,
                false
            ));
        }

        // Issue #109: readonly fields carrying a `/** @embedAlways */` directive
        // must survive DCE into the locking script. A readonly field no method
        // references lowers to no `load_prop`, so no constructor slot is emitted
        // and the field's deploy-time bytes vanish. We inject a `load_prop` + a
        // `@ref:` alias (the exact shape `const _bind = this.field;` produces)
        // into the first public method's body — the alias keeps the `load_prop`
        // alive through dead-binding DCE, and stack lowering threads the pushed
        // value through and cleans it up (OP_NIP) at method end.
        List<PropertyNode> embedFields = new ArrayList<>();
        for (PropertyNode p : contract.properties()) {
            if (p.readonly() && p.embedAlways()) {
                embedFields.add(p);
            }
        }
        boolean embedInjected = false;

        // Methods
        for (MethodNode method : contract.methods()) {
            LowerCtx ctx = new LowerCtx(contract);
            ctx.liftUntrustedInputs = method.visibility() != Visibility.PUBLIC;
            for (ParamNode p : method.params()) {
                ctx.registerParamType(p.name(), typeToString(p.type()));
            }

            // Register the declared param NAMES so a bare identifier resolves
            // to `load_param` before falling through to `load_prop` (issue
            // #130). Without this, a param whose name collides with a mutable
            // state property lowered to the stale deserialized property value
            // instead of the witness param. Explicit `this.x` is unaffected: it
            // lowers via lowerMemberExpr (always load_prop) and the reordered
            // property_access branch (isProperty checked before isParam).
            for (ParamNode p : method.params()) {
                ctx.addParam(p.name());
                // N-016: a private helper's parameter is not part of any ABI, so
                // one that shadows a property is bound under the collision-proof
                // local name. (A PUBLIC parameter keeps its ABI name.) N-360: a
                // public one the body REASSIGNS is renamed too — its rebinding is
                // merged out of an if by name, where a property result of the
                // same name would capture it. The ABI keeps the source name.
                if (ctx.isProperty(p.name())
                    && (method.visibility() != Visibility.PUBLIC
                        || statementsReassign(method.body(), p.name()))) {
                    ctx.renamedPrivateParams.put(p.name(), ctx.localName(p.name()));
                }
            }

            // Issue #123: a non-default @sighash mode drives the OP_PUSH_TX
            // binding flag for any checkPreimage (auto-injected below, or a
            // manual call) in this method.
            int sighashMode = method.sighashType() != null
                ? method.sighashType() : SighashDirective.SIGHASH_DEFAULT;
            boolean isDefaultSighash = sighashMode == SighashDirective.SIGHASH_DEFAULT;
            if (!isDefaultSighash) {
                ctx.sighashFlag = sighashMode;
            }
            // Ports #170: `@bindingVariant all` selects the compact binding for
            // every checkPreimage in this method (auto-injected or manual).
            if ("all".equals(method.bindingVariant())) {
                ctx.bindingVariant = "all";
            }

            boolean isStatefulPublic = contract.parentClass() == ParentClass.STATEFUL_SMART_CONTRACT
                && method.visibility() == Visibility.PUBLIC;

            if (isStatefulPublic) {
                boolean hasDataOutput = methodHasAddDataOutput(method, contract);
                boolean hasAddOutput = methodHasAddOutput(method, contract);
                boolean mutates = methodMutatesState(method, contract);
                // N-038: under a SIGHASH_SINGLE base the change output is not
                // committed (hashOutputs = hash256(output[inputIndex])), so the
                // method takes no _changePKH / _changeAmount and the
                // continuation hash has no change segment.
                boolean needsChange = StatefulScaffold.includesChange(
                    mutates || hasAddOutput || hasDataOutput, method.sighashType());
                boolean needsNewAmount = (mutates || hasDataOutput) && !hasAddOutput;

                if (needsChange) {
                    ctx.addParam("_changePKH");
                    ctx.addParam("_changeAmount");
                    ctx.registerParamType("_changePKH", "Ripemd160");
                    ctx.registerParamType("_changeAmount", "bigint");
                }
                if (needsNewAmount) {
                    ctx.addParam("_newAmount");
                    ctx.registerParamType("_newAmount", "bigint");
                }
                ctx.addParam("txPreimage");
                ctx.registerParamType("txPreimage", "SigHashPreimage");

                // checkPreimage(txPreimage) at the start. Issue #123: a
                // non-default @sighash mode changes only the appended OP_PUSH_TX
                // binding flag byte (omit for the default so the ANF + pinned
                // binding blob stay byte-identical for every existing contract).
                String preimageRef = ctx.emit(new LoadParam("txPreimage"));
                String checkResult = ctx.emit(
                    new CheckPreimage(preimageRef, isDefaultSighash ? null : sighashMode, ctx.bindingVariant));
                ctx.emit(new Assert(checkResult));

                // GAP-302 / #123: pin the sighash type to the declared mode
                // (default SIGHASH_ALL|FORKID, 0x41). Without this the spend
                // could use a DIFFERENT sighash flag than declared that zeroes
                // out preimage fields the contract (or its continuation) relies
                // on (hashOutputs / hashPrevouts / hashSequence). The default
                // 0x41 keeps existing contracts byte-identical.
                String sigHashPreimageRef = ctx.emit(new LoadParam("txPreimage"));
                String sigHashTypeRef = ctx.emit(new Call("extractSigHashType", List.of(sigHashPreimageRef)));
                String expectedSigHashRef = ctx.emit(makeLoadConstInt(BigInteger.valueOf(sighashMode)));
                String sigHashOkRef = ctx.emit(new BinOp("===", sigHashTypeRef, expectedSigHashRef, null));
                ctx.emit(new Assert(sigHashOkRef));

                // Deserialize mutable state from the preimage's scriptCode
                boolean hasStateProp = false;
                for (PropertyNode p : contract.properties()) {
                    if (!p.readonly()) { hasStateProp = true; break; }
                }
                if (hasStateProp) {
                    String preimageRef3 = ctx.emit(new LoadParam("txPreimage"));
                    ctx.emit(new DeserializeState(preimageRef3));
                }

                // Issue #109: preserve @embedAlways fields at the first
                // user-statement position (after the checkPreimage/deserialize
                // preamble), mirroring where a `const _bind = this.field;` would sit.
                if (!embedInjected && !embedFields.isEmpty()) {
                    emitEmbedAlwaysPreservation(ctx, embedFields);
                    embedInjected = true;
                }

                // Developer's method body
                ctx.arrayPlan = arrayPlanOf(method.body(), List.of());
                ctx.lowerStatements(method.body());

                // Continuation-hash construction
                List<String> addOutputRefs = ctx.addOutputRefs;
                List<String> addDataOutputRefs = ctx.addDataOutputRefs;
                if (!addOutputRefs.isEmpty() || !addDataOutputRefs.isEmpty() || mutates) {
                    // F-024 (R14): the default single-output continuation
                    // carries the spender-chosen `_newAmount` into the new
                    // state UTXO. Without this check a spender sets
                    // `_newAmount = 1` and pays the rest of the input value to
                    // their own change output — the committed outputs then
                    // match the covenant's hash exactly. Value may grow (a
                    // deposit) but never shrink below the input amount.
                    // addOutput/addRawOutput methods size their outputs
                    // explicitly and terminal methods have no continuation.
                    // Mirrors 04-anf-lower.ts binding for binding.
                    if (addOutputRefs.isEmpty()) {
                        String amountPreimageRef = ctx.emit(new LoadParam("txPreimage"));
                        String inputAmountRef = ctx.emit(new Call("extractAmount", List.of(amountPreimageRef)));
                        String newAmountCheckRef = ctx.emit(new LoadParam("_newAmount"));
                        String amountOkRef = ctx.emit(new BinOp(">=", newAmountCheckRef, inputAmountRef, null));
                        ctx.emit(new Assert(amountOkRef));
                    }

                    // Build the P2PKH change output for hashOutputs verification.
                    //
                    // Issue #116: the SDK's buildCallTransaction OMITS the change
                    // output when `change <= 0` (an exact-cover call) and passes
                    // `_changeAmount = 0`. Gate the change segment on
                    // `_changeAmount != 0` at runtime so the hashed output set
                    // matches the SDK at the exact-zero boundary — the segment is
                    // the P2PKH change output when non-zero, and empty bytes (cat
                    // with empty is a no-op) when zero, reproducing the omission.
                    // For any change > 0 the hashed bytes are unchanged; only the
                    // emitted script gains the guard.
                    String changeOutputRef = null;
                    if (needsChange) {
                        String changePkhRef = ctx.emit(new LoadParam("_changePKH"));
                        String changeAmountRef = ctx.emit(new LoadParam("_changeAmount"));
                        String zeroRef = ctx.emit(makeLoadConstInt(BigInteger.ZERO));
                        String changeNonZeroRef = ctx.emit(new BinOp("!==", changeAmountRef, zeroRef, null));
                        LowerCtx changeThenCtx = ctx.subContext();
                        changeThenCtx.emit(new Call("buildChangeOutput", List.of(changePkhRef, changeAmountRef)));
                        ctx.syncCounter(changeThenCtx);
                        LowerCtx changeElseCtx = ctx.subContext();
                        changeElseCtx.emit(makeLoadConstString(""));
                        ctx.syncCounter(changeElseCtx);
                        changeOutputRef = ctx.emit(new If(
                            changeNonZeroRef, changeThenCtx.bindings, changeElseCtx.bindings));
                    }

                    if (!addOutputRefs.isEmpty()) {
                        String accumulated = addOutputRefs.get(0);
                        for (int i = 1; i < addOutputRefs.size(); i++) {
                            accumulated = ctx.emit(new Call("cat", List.of(accumulated, addOutputRefs.get(i))));
                        }
                        for (String dref : addDataOutputRefs) {
                            accumulated = ctx.emit(new Call("cat", List.of(accumulated, dref)));
                        }
                        if (changeOutputRef != null) {
                            accumulated = ctx.emit(new Call("cat", List.of(accumulated, changeOutputRef)));
                        }
                        String hashRef = ctx.emit(new Call("hash256", List.of(accumulated)));
                        String preimageRef2 = ctx.emit(new LoadParam("txPreimage"));
                        String outputHashRef = ctx.emit(new Call("extractOutputHash", List.of(preimageRef2)));
                        String eqRef = ctx.emit(new BinOp("===", hashRef, outputHashRef, "bytes"));
                        ctx.emit(new Assert(eqRef, true));
                    } else {
                        // D25: a bound contract first records the spent
                        // outpoint in its hidden last state field, so this
                        // continuation differs from every other input's and no
                        // two inputs can share one output list.
                        if (ContinuationBinding.bindsOutpoint(contract)) {
                            String bindingRef = emitOutpointBinding(ctx);
                            ctx.emit(new UpdateProp(ContinuationBinding.TWIN_BINDING_FIELD, bindingRef));
                        }
                        String stateScriptRef = ctx.emit(new GetStateScript());
                        String preimageRef2 = ctx.emit(new LoadParam("txPreimage"));
                        String newAmountRef = ctx.emit(new LoadParam("_newAmount"));
                        String contractOutputRef = ctx.emit(new Call("computeStateOutput", List.of(preimageRef2, stateScriptRef, newAmountRef)));
                        String accumulated = contractOutputRef;
                        for (String dref : addDataOutputRefs) {
                            accumulated = ctx.emit(new Call("cat", List.of(accumulated, dref)));
                        }
                        String allOutputs = changeOutputRef == null
                            ? accumulated
                            : ctx.emit(new Call("cat", List.of(accumulated, changeOutputRef)));
                        String hashRef = ctx.emit(new Call("hash256", List.of(allOutputs)));
                        String preimageRef4 = ctx.emit(new LoadParam("txPreimage"));
                        String outputHashRef = ctx.emit(new Call("extractOutputHash", List.of(preimageRef4)));
                        String eqRef = ctx.emit(new BinOp("===", hashRef, outputHashRef, "bytes"));
                        ctx.emit(new Assert(eqRef, true));
                    }
                }

                List<AnfParam> augmented = new ArrayList<>();
                for (AnfParam ap : lowerParams(method.params())) {
                    augmented.add(new AnfParam(ctx.paramSlot(ap.name()), ap.type()));
                }
                if (needsChange) {
                    augmented.add(new AnfParam("_changePKH", "Ripemd160"));
                    augmented.add(new AnfParam("_changeAmount", "bigint"));
                }
                if (needsNewAmount) {
                    augmented.add(new AnfParam("_newAmount", "bigint"));
                }
                augmented.add(new AnfParam("txPreimage", "SigHashPreimage"));

                // Intent-covenant intrinsic auto-injected witness params:
                // extractPrevOutputScript adds `_prevOutScript_<inputIndex>`
                // (one per distinct literal index referenced in the method);
                // requireOutputP2PKH adds a single `_serialisedOutputs`.
                // Appended AFTER txPreimage so unlocking scripts push them
                // adjacent to the preimage. Mirrors Go reference compiler.
                augmented.addAll(ctx.methodScope.autoInjectedParams);

                out.add(new AnfMethod(method.name(), augmented, ctx.bindings, true, method.sighashType()));
            } else {
                // Issue #109: stateless public methods (and non-stateful
                // spending entry points) are lowered here — inject @embedAlways
                // preservation into the first PUBLIC one before its body.
                if (!embedInjected && !embedFields.isEmpty()
                        && method.visibility() == Visibility.PUBLIC) {
                    emitEmbedAlwaysPreservation(ctx, embedFields);
                    embedInjected = true;
                }
                ctx.arrayPlan = arrayPlanOf(method.body(), List.of());
                ctx.lowerStatements(method.body());
                List<AnfParam> privAugmented = new ArrayList<>();
                for (AnfParam ap : lowerParams(method.params())) {
                    privAugmented.add(new AnfParam(ctx.paramSlot(ap.name()), ap.type()));
                }
                // Private methods can also call the intent intrinsics; capture
                // their auto-injected witness params on the private's own ABI.
                // (When the private is inlined into a public via
                // inlinePrivateMethodCall the public reuses the same
                // methodScope and the auto-injection is also visible there.)
                privAugmented.addAll(ctx.methodScope.autoInjectedParams);
                out.add(new AnfMethod(
                    method.name(),
                    privAugmented,
                    ctx.bindings,
                    method.visibility() == Visibility.PUBLIC,
                    method.sighashType()
                ));
            }
        }

        return out;
    }

    /**
     * D25: {@code sha256(extractOutpoint(txPreimage))}, the value a 'bind'
     * contract stores in its hidden last state field in every continuation it
     * makes (stateful-scaffold.ts {@code emitOutpointBinding}). Returns the
     * hash's binding name.
     */
    private static String emitOutpointBinding(LowerCtx ctx) {
        String preimageRef = ctx.emit(new LoadParam("txPreimage"));
        String outpointRef = ctx.emit(new Call("extractOutpoint", List.of(preimageRef)));
        return ctx.emit(new Call("sha256", List.of(outpointRef)));
    }

    /** N-016: suffix of the binding name of a local that shadows a property. */
    private static final String SHADOW_LOCAL_SUFFIX = "@local";

    /** The plan for one body's array locals. */
    private static ArrayLocals.Plan arrayPlanOf(List<Statement> body, List<String> boundParams) {
        return ArrayLocals.plan(body, boundParams, LowerCtx::collectExpressionReads, AnfLower::branchEndsWithReturn);
    }

    /** The binding of element {@code i} of a scalar array local. No identifier can spell it. */
    private static String arrayElementName(String array, int i) {
        return array + "@e" + i;
    }

    /**
     * N-016 / N-046: the source spelling of a local's binding name (undoes
     * localName and declareLocal: everything before the first {@code @}).
     */
    private static String sourceLocalName(String bindingName) {
        int at = bindingName.indexOf('@');
        return at < 0 ? bindingName : bindingName.substring(0, at);
    }

    /**
     * N-360: whether any statement writes the bare identifier {@code name} — an
     * assignment to it, or a {@code ++} / {@code --} of it — anywhere, nested
     * blocks included.
     */
    private static boolean statementsReassign(List<Statement> stmts, String name) {
        if (stmts == null) {
            return false;
        }
        for (Statement s : stmts) {
            if (statementReassigns(s, name)) {
                return true;
            }
        }
        return false;
    }

    private static boolean statementReassigns(Statement stmt, String name) {
        if (stmt instanceof VariableDeclStatement v) {
            return expressionReassigns(v.init(), name);
        } else if (stmt instanceof AssignmentStatement a) {
            return (a.target() instanceof Identifier id && id.name().equals(name))
                || expressionReassigns(a.target(), name)
                || expressionReassigns(a.value(), name);
        } else if (stmt instanceof IfStatement i) {
            return expressionReassigns(i.condition(), name)
                || statementsReassign(i.thenBody(), name)
                || statementsReassign(i.elseBody(), name);
        } else if (stmt instanceof ForStatement f) {
            return (f.init() != null && statementReassigns(f.init(), name))
                || expressionReassigns(f.condition(), name)
                || (f.update() != null && statementReassigns(f.update(), name))
                || statementsReassign(f.body(), name);
        } else if (stmt instanceof ReturnStatement r) {
            return expressionReassigns(r.value(), name);
        } else if (stmt instanceof ExpressionStatement e) {
            return expressionReassigns(e.expression(), name);
        }
        return false;
    }

    /** F-0170: the one diagnostic every tier emits for a local read before a later ++/-- of it. */
    static String readBeforeIncrementDiagnostic(String name) {
        return "Local variable '" + name + "' is read and then changed by ++/-- later in the same expression; "
            + "the read would see the changed value, which is not source order. "
            + "Copy it into a separate local in an earlier statement first";
    }

    private static boolean expressionReassigns(Expression expr, String name) {
        if (expr == null) {
            return false;
        }
        if (expr instanceof BinaryExpr b) {
            return expressionReassigns(b.left(), name) || expressionReassigns(b.right(), name);
        } else if (expr instanceof UnaryExpr u) {
            return expressionReassigns(u.operand(), name);
        } else if (expr instanceof CallExpr c) {
            if (expressionReassigns(c.callee(), name)) {
                return true;
            }
            for (Expression a : c.args()) {
                if (expressionReassigns(a, name)) {
                    return true;
                }
            }
            return false;
        } else if (expr instanceof MemberExpr m) {
            return expressionReassigns(m.object(), name);
        } else if (expr instanceof TernaryExpr t) {
            return expressionReassigns(t.condition(), name)
                || expressionReassigns(t.consequent(), name)
                || expressionReassigns(t.alternate(), name);
        } else if (expr instanceof IndexAccessExpr ia) {
            return expressionReassigns(ia.object(), name) || expressionReassigns(ia.index(), name);
        } else if (expr instanceof IncrementExpr inc) {
            return (inc.operand() instanceof Identifier id && id.name().equals(name))
                || expressionReassigns(inc.operand(), name);
        } else if (expr instanceof DecrementExpr dec) {
            return (dec.operand() instanceof Identifier id && id.name().equals(name))
                || expressionReassigns(dec.operand(), name);
        } else if (expr instanceof ArrayLiteralExpr al) {
            for (Expression e : al.elements()) {
                if (expressionReassigns(e, name)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static List<AnfParam> lowerParams(List<ParamNode> params) {
        List<AnfParam> out = new ArrayList<>(params.size());
        for (ParamNode p : params) {
            out.add(new AnfParam(p.name(), typeToString(p.type())));
        }
        return out;
    }

    // ------------------------------------------------------------------
    // Lowering context
    // ------------------------------------------------------------------

    /**
     * Per-method bookkeeping shared by a public method's top-level
     * lowering context and all of its sub-contexts (if/else branches,
     * ternaries, inlined privates). Tracks the auto-injected witness
     * parameters needed by the intent-covenant intrinsics
     * ({@code extractPrevOutputScript}, {@code requireOutputP2PKH})
     * regardless of whether the intrinsic appears in the method's
     * top-level body or in a nested block.
     *
     * <p>Mirrors {@code methodScopeT} in
     * {@code compilers/go/frontend/anf_lower.go}.
     */
    private static final class MethodScope {
        final List<AnfParam> autoInjectedParams = new ArrayList<>();
        final Set<String> autoInjectedSet = new HashSet<>();

        void recordAutoInjectedParam(String name, String type) {
            if (autoInjectedSet.add(name)) {
                autoInjectedParams.add(new AnfParam(name, type));
            }
        }

        /**
         * N-046 / N-047: the last {@code <name>@<n>} suffix handed out in this
         * method, shared by every sub-context and inlined helper body.
         */
        int shadowSeq = 0;

        /** N-046: a method-unique {@code <name>@<n>} binding name. */
        String nextShadowName(String name) {
            shadowSeq += 1;
            return name + "@" + shadowSeq;
        }

        /**
         * F-0167: the binding names declared by each inlined helper body being
         * lowered (innermost last), and every binding name an inlined body that
         * has already been left declared in this method. A helper that ends on a
         * named local hands the caller that local's NAME as the call's value, and
         * the helper's scope is gone by the time a second inline in the same
         * expression declares the same name, so {@code this.h(a) + this.h(b)} read the
         * second binding twice. A declaration in an inlined body is therefore
         * renamed when a FINISHED inlined body already bound its name. A body's
         * names join the set only when the body is left, so sibling scopes inside
         * one body keep their names, and a helper inlined once keeps its IR.
         */
        final ArrayDeque<Set<String>> inlinedBodies = new ArrayDeque<>();
        final Set<String> inlinedBindingNames = new HashSet<>();
    }

    private static final class LowerCtx {
        /**
         * F-0169: this context lowers a method that is not public (a private
         * helper that stays a {@code method_call}, or the constructor). Its
         * parameters and the properties it reads hold whatever its caller
         * passed or stored, so the lift trusts none of them (see
         * liftSeedWritten).
         */
        boolean liftUntrustedInputs = false;
        final List<AnfBinding> bindings = new ArrayList<>();
        int counter = 0;
        final ContractNode contract;
        final Set<String> localNames = new HashSet<>();
        final Set<String> paramNames = new HashSet<>();
        final List<String> addOutputRefs = new ArrayList<>();
        final List<String> addDataOutputRefs = new ArrayList<>();
        final Map<String, String> localAliases = new HashMap<>();
        // N-016: private-helper params renamed because they shadow a property,
        // and loop variables in scope whose name is a property's.
        final Map<String, String> renamedPrivateParams = new HashMap<>();
        final Set<String> shadowingLoopVars = new HashSet<>();
        // N-046 / N-047: source name -> binding name of a declaration that
        // reused a name already bound in an enclosing scope (an outer local, a
        // parameter, a loop variable, or, inside an inlined helper, a caller
        // local). Copied by value into sub-contexts, so the rename ends with
        // the declaring block.
        Map<String, String> scopeRenames = new HashMap<>();
        // N-046: source names of the loop variables in scope.
        final Set<String> loopVars = new HashSet<>();
        /** How the array locals of the body being lowered are bound. */
        ArrayLocals.Plan arrayPlan = ArrayLocals.Plan.EMPTY;
        /** Array locals bound element by element: binding name to element count. */
        Map<String, Integer> scalarArrays = new java.util.TreeMap<>();
        /** The other array locals in scope, by binding name. They have no stack slot. */
        Set<String> slotlessArrays = new HashSet<>();
        // GAP-002: source location of the AST statement currently being
        // lowered. Stamped onto every AnfBinding the helpers below emit so
        // the artifact's sourceMap survives all the way to Emit.
        runar.compiler.ir.ast.SourceLocation currentSourceLoc = null;
        // Param substitution stack used when inlining a private method's body
        // directly into this context. While the inlined body lowers, identifier
        // references to that param resolve to the caller's arg ref instead of
        // emitting load_param. Stacked so nested inlines compose correctly.
        // Mirrors the TS / Go reference compilers' paramAliasStack.
        final Map<String, List<String>> paramAliasStack = new HashMap<>();
        // Shared per-method bookkeeping for intent-covenant intrinsics; the
        // *same* instance is reused by every sub-context so a nested
        // {@code extractPrevOutputScript} / {@code requireOutputP2PKH} call
        // registers its auto-injected param on the public method's ABI.
        MethodScope methodScope = new MethodScope();
        // Issue #34: param-type lookup must be scoped to the CURRENT method's
        // parameters only. Searching every method's params makes a local named
        // `x` in one method falsely match a same-named `x: ByteString` param of
        // a *different* method, poisoning byte-type analysis (e.g. `1n + x`
        // wrongly emitted as OP_CAT instead of OP_ADD). This map is populated
        // once per method/constructor before its body lowers and shared into
        // every sub-context (if/else branches, ternaries). Mirrors the
        // method-scoped param-type tracking in the TS reference compiler.
        Map<String, String> methodParamTypes = new HashMap<>();
        // Issue #123: the declared non-default @sighash flag for the method
        // being lowered, so a MANUAL checkPreimage(pre) call binds under the
        // same mode as the method's declared sighash. null = default ALL|FORKID.
        Integer sighashFlag = null;
        // Ports #170: the method's non-default @bindingVariant ("all"), or
        // null for the default lowS. Inherited by sub-contexts.
        String bindingVariant = null;
        /**
         * True in every context produced by {@link #subContext()} — inside an
         * if arm, a loop body, or an inlined helper's block — and false only in
         * the context a method's own body is lowered into. {@code
         * liftBranchUpdateProps} walks {@code method.body()} and does NOT
         * recurse, so an {@code if} its recogniser accepts is only actually
         * REWRITTEN at method top level.
         */
        boolean nested = false;
        /**
         * R-072. {@code requireOutputP2PKH} emits its
         * {@code hash256(_serialisedOutputs) === extractOutputHash(txPreimage)}
         * commitment at most once per CONTROL-FLOW PATH, so this lives on the
         * context and deliberately NOT on {@link MethodScope} (which
         * sub-contexts share by reference).
         *
         * <p>{@link #subContext()} copies the parent's value in, because a
         * commitment on a dominating path really has been established by the
         * time the nested block runs; the copy means writes inside the block
         * stay there, so an {@code if}'s two arms cannot latch the flag for
         * each other. Exactly one arm executes on chain, and the arm-local
         * per-output assertion only compares a substring of the
         * spender-supplied {@code _serialisedOutputs} witness: an arm without
         * its own commitment constrains nothing about the transaction's real
         * outputs, and the bond it claims to enforce can be satisfied with
         * invented bytes.
         */
        boolean didEmitHashOutputsCheck = false;

        /**
         * N-202: the product of the counts of every for-loop enclosing the
         * block this context lowers (1 at method top level). Copied unchanged
         * into if / ternary arms; a loop body gets {@code enclosing * count}.
         * The per-loop {@code MAX_LOOP_COUNT} check bounds one loop; this
         * bounds the unrolled work along a nesting path, the rule the
         * {@code --ir} loader applies (F-283).
         */
        long enclosingLoopCount = 1;

        LowerCtx(ContractNode contract) {
            this.contract = contract;
        }

        /** Register a parameter's type in the current method's scope. */
        void registerParamType(String name, String type) {
            methodParamTypes.put(name, type);
        }

        void pushParamAlias(String name, String aliasRef) {
            paramAliasStack.computeIfAbsent(name, k -> new ArrayList<>()).add(aliasRef);
        }

        void popParamAlias(String name) {
            List<String> stack = paramAliasStack.get(name);
            if (stack == null || stack.isEmpty()) return;
            stack.remove(stack.size() - 1);
            if (stack.isEmpty()) paramAliasStack.remove(name);
        }

        String getParamAlias(String name) {
            List<String> stack = paramAliasStack.get(name);
            if (stack == null || stack.isEmpty()) return null;
            return stack.get(stack.size() - 1);
        }

        MethodNode getPrivateMethod(String name) {
            for (MethodNode m : contract.methods()) {
                if (m.name().equals(name) && !m.name().equals("constructor")
                    && m.visibility() != Visibility.PUBLIC) {
                    return m;
                }
            }
            return null;
        }

        /**
         * Refuse a call to a private method whose argument count does not
         * match that method's parameter count.
         *
         * <p>R-189: typecheck resolves a BARE-IDENTIFIER call against the
         * builtin table first, while ANF lowering resolves it against the
         * contract's private methods first. A private method that shadows a
         * builtin name with a different arity — {@code private min(a, b, c)}
         * called as {@code min(x, y)} — therefore passes the arity check for
         * {@code min} the BUILTIN and then lowers as {@code min} the METHOD.
         * Nothing forbids the shadowing.
         *
         * <p>Downstream, params and args were zipped up to the shorter of the
         * two, so the surplus was dropped on the floor: the extra argument was
         * evaluated and discarded, or the unbound parameter compiled to a
         * dangling reference. When the unbound parameter happened to be UNUSED
         * the contract compiled clean — an arity mismatch silently accepted.
         * When it was used, it surfaced two passes later as "method parameter
         * 'c' is not on the stack", naming a pass the author never wrote in.
         *
         * <p>Refused here, where both counts are known, on every call form
         * and for both the inlined and the method_call lowering path.
         */
        void checkPrivateCallArity(String name, List<String> argRefs) {
            MethodNode method = getPrivateMethod(name);
            if (method == null) return;
            if (method.params().size() == argRefs.size()) return;
            throw new IllegalStateException(
                "private method '" + name + "' expects " + method.params().size()
                    + " argument(s), got " + argRefs.size() + ".");
        }

        // Return true iff `name` is a private method that (transitively)
        // emits state outputs (addOutput / addRawOutput) or data outputs
        // (addDataOutput). Those refs MUST appear in the caller's binding
        // stream so they participate in the continuation hash; without
        // ANF-level inlining they would live in a sibling ANF method and
        // the public method's continuation hash would miss them.
        //
        // Mutation-only private helpers (no output intrinsics) are
        // intentionally NOT inlined — state mutation flows through state
        // continuity, not through output refs. Mirrors TS/Go/Rust/Python
        // reference compilers' shouldInlinePrivate.
        boolean shouldInlinePrivate(String name) {
            MethodNode m = getPrivateMethod(name);
            if (m == null) return false;
            // N-070: a helper that calls requireOutputP2PKH is inlined too, so
            // the _serialisedOutputs witness lands on the public method.
            // N-315: the same for extractPrevOutputScript and _prevOutScript_<i>.
            return methodHasAddOutput(m, contract) || methodHasAddDataOutput(m, contract)
                || methodCallsRequireOutputP2PKH(m, contract, false)
                || methodCallsExtractPrevOutputScript(m, contract);
        }

        // Inline a private method's body directly into this context. Used
        // when the callee has continuation-relevant side effects (addOutput
        // / addRawOutput / addDataOutput) so that its emitted ANF nodes
        // register their output refs on the caller's continuation hash.
        //
        // The caller's arg refs are mapped onto the private's parameter
        // names via pushParamAlias. While the body lowers, identifier
        // references to those param names resolve to the caller's ref via
        // lowerIdentifier's alias check.
        //
        // Recursion across private helpers is forbidden by validation, so
        // this always terminates. Nested inlining (private A calls private
        // B with side effects) is handled naturally — the same dispatch
        // path triggers inlining for B.
        String inlinePrivateMethodCall(String methodName, List<String> argRefs) {
            MethodNode method = getPrivateMethod(methodName);
            if (method == null) {
                // Defensive: caller already checked shouldInlinePrivate.
                String thisRef = emit(makeLoadConstString("@this"));
                return emit(new MethodCall(thisRef, methodName, argRefs));
            }

            // N-362: a parameter the body reassigns is not aliased -- a write
            // cannot rebind an alias, so the helper read the caller's argument
            // after it and the write landed on the caller's same-named variable.
            // It is bound as a local of the helper below.
            List<String> aliasedParams = new ArrayList<>();
            List<Integer> reassigned = new ArrayList<>();
            int n = Math.min(method.params().size(), argRefs.size());
            for (int i = 0; i < n; i++) {
                String paramName = method.params().get(i).name();
                if (statementsReassign(method.body(), paramName)) {
                    reassigned.add(i);
                    continue;
                }
                pushParamAlias(paramName, argRefs.get(i));
                aliasedParams.add(paramName);
            }

            // N-047: the helper body is its own lexical scope. Its locals are
            // declared against the caller's (a collision is alpha-renamed by
            // declareLocal) and go out of scope when it returns.
            InlinedScopeState callerScope = enterInlinedScope();
            // N-362: `let <param> = <arg>` for each reassigned parameter (spec 6.3).
            for (int i : reassigned) {
                var param = method.params().get(i);
                String bindingName = declareLocal(param.name());
                addLocal(bindingName);
                emitNamed(bindingName, makeLoadConstString("@ref:" + argRefs.get(i)));
            }
            int startIndex = bindings.size();
            arrayPlan = arrayPlanOf(method.body(),
                reassigned.stream().map(i -> method.params().get(i).name()).toList());
            lowerStatements(method.body());
            leaveInlinedScope(callerScope);
            int endIndex = bindings.size();

            for (int i = aliasedParams.size() - 1; i >= 0; i--) {
                popParamAlias(aliasedParams.get(i));
            }

            if (endIndex > startIndex) {
                return bindings.get(endIndex - 1).name();
            }
            // R-290: the body emitted nothing, so there is no value for the
            // caller to reference.
            //
            // Refuse it. The alternative is what was here before: a `load_const "@void"`
            // sentinel that no tier's stack lowering recognises (unlike `@this`, which IS
            // special-cased). It survived pass 4 and died in pass 6's hex decoder —
            // "invalid byte: U+0040 '@'" in Go, "invalid hex string length: 5" in Rust —
            // messages that name neither the method nor the problem, and that only fire
            // because the string happens to be odd-length and non-hex. An even-length
            // sentinel would decode to zeros in the Rust decoder's
            // `from_str_radix(..).unwrap_or(0)` and reach the script.
            //
            // Reachable from source that parses, validates and type-checks: declare a public
            // method BEFORE two same-named privates. The side-effect summary resolves the
            // name through a last-wins map and caches the OUTPUT-EMITTING one, so
            // `shouldInlinePrivate` says yes; `getPrivateMethod` returns the FIRST match,
            // whose body is empty. Measured pre-fix: `--emit-ir` exit 0 with `@void` in the
            // IR, `--hex` exit 1 with the hex-decoder message.
            throw new IllegalStateException(
                "private method '" + methodName + "' was inlined but produced no "
                    + "bindings, so the call site has no value to reference.");
        }

        String freshTemp() {
            String name = "t" + counter++;
            return name;
        }

        String emit(AnfValue value) {
            String name = freshTemp();
            bindings.add(new AnfBinding(name, value, currentSourceLoc));
            return name;
        }

        void emitNamed(String name, AnfValue value) {
            bindings.add(new AnfBinding(name, value, currentSourceLoc));
        }

        void addLocal(String name) { localNames.add(name); }
        boolean isLocal(String name) { return localNames.contains(name); }
        void addParam(String name) { paramNames.add(name); }
        boolean isParam(String name) { return paramNames.contains(name); }

        void setLocalAlias(String local, String ref) {
            localAliases.put(local, ref);
        }

        String getLocalAlias(String local) {
            return localAliases.get(local);
        }

        boolean isProperty(String name) {
            for (PropertyNode p : contract.properties()) {
                if (p.name().equals(name)) return true;
            }
            return false;
        }

        /**
         * N-016: the ANF binding name for a source-level local (or loop
         * variable, or private-helper parameter) called {@code name}. Binding
         * names and property names share one namespace downstream — stack
         * lowering resolves load_prop / update_prop / the state continuation /
         * an if's results by name — so a local bound as {@code x} next to a
         * property {@code x} made {@code this.x} read the local. A
         * property-named local is bound under {@code <name>@local} ({@code @} is
         * in no surface's identifiers, so it cannot collide with a property,
         * another local or a temp); every other name is unchanged, keeping
         * non-shadowing ANF byte-identical.
         */
        String localName(String name) {
            String renamed = scopeRenames.get(name);
            if (renamed != null) return renamed;
            return isProperty(name) ? name + SHADOW_LOCAL_SUFFIX : name;
        }

        /**
         * N-046 / N-047: the binding name of a block-scoped declaration of
         * {@code name}. A declaration that reuses a name already bound in an
         * enclosing scope (an outer local, a parameter, a loop variable, an
         * inlined helper's parameter) is bound under the fresh
         * {@code <name>@<n>} and recorded in this scope, so it can never be
         * mistaken for a reassignment of the outer binding (if-arm
         * reconciliation matches arm bindings to outer locals BY NAME). A
         * declaration that collides with nothing keeps {@code localName(name)},
         * which keeps non-shadowing ANF byte-identical.
         */
        String declareLocal(String name) {
            boolean inScope = scopeRenames.containsKey(name)
                || isLocal(localName(name))
                || isParam(name)
                || getParamAlias(name) != null
                || loopVars.contains(name)
                // F-0167: taken by an earlier inlined helper body in this method.
                || (!methodScope.inlinedBodies.isEmpty()
                    && methodScope.inlinedBindingNames.contains(localName(name)));
            String binding;
            if (!inScope) {
                binding = localName(name);
            } else {
                binding = methodScope.nextShadowName(name);
                scopeRenames.put(name, binding);
            }
            if (!methodScope.inlinedBodies.isEmpty()) methodScope.inlinedBodies.peek().add(binding);
            return binding;
        }

        /** N-047: the caller scope saved around an inlined helper body. */
        private record InlinedScopeState(
            Map<String, String> scopeRenames,
            Set<String> localNames,
            Map<String, String> localAliases,
            Set<String> loopVars,
            ArrayLocals.Plan arrayPlan,
            Map<String, Integer> scalarArrays,
            Set<String> slotlessArrays,
            // F-0622: the caller's statement goes on after the helper returns.
            runar.compiler.ir.ast.SourceLocation currentSourceLoc
        ) {}

        /**
         * N-047: an inlined private helper's body is its own lexical scope:
         * none of the caller's renames apply inside it, and none of its locals
         * outlive it. Returns the state {@link #leaveInlinedScope} restores.
         */
        InlinedScopeState enterInlinedScope() {
            InlinedScopeState saved = new InlinedScopeState(
                scopeRenames,
                new HashSet<>(localNames),
                new HashMap<>(localAliases),
                new HashSet<>(loopVars),
                arrayPlan,
                scalarArrays,
                slotlessArrays,
                currentSourceLoc);
            scopeRenames = new HashMap<>();
            scalarArrays = new java.util.TreeMap<>();
            slotlessArrays = new HashSet<>();
            methodScope.inlinedBodies.push(new HashSet<>());
            return saved;
        }

        void leaveInlinedScope(InlinedScopeState saved) {
            methodScope.inlinedBindingNames.addAll(methodScope.inlinedBodies.pop());
            scopeRenames = saved.scopeRenames();
            localNames.clear();
            localNames.addAll(saved.localNames());
            localAliases.clear();
            localAliases.putAll(saved.localAliases());
            loopVars.clear();
            loopVars.addAll(saved.loopVars());
            arrayPlan = saved.arrayPlan();
            scalarArrays = saved.scalarArrays();
            slotlessArrays = saved.slotlessArrays();
            currentSourceLoc = saved.currentSourceLoc();
        }

        /**
         * N-016: the binding a write to the bare identifier {@code name}
         * rebinds — the local's (possibly renamed) binding when a local of that
         * name is in scope, otherwise the name itself, exactly as before.
         */
        String localTarget(String name) {
            String local = localName(name);
            if (isLocal(local)) {
                return local;
            }
            // N-360: a renamed parameter is read from its slot, so it is rebound there.
            return isParam(name) ? paramSlot(name) : name;
        }

        /** F-0170: whether reading {@code name} lowers to the bare binding name a ++/-- of it rebinds. */
        boolean isBareLocalRead(String name) {
            String local;
            String renamed = scopeRenames.get(name);
            if (renamed != null) {
                local = renamed;
            } else if (getParamAlias(name) != null || isParam(name)) {
                return false;
            } else {
                local = localName(name);
            }
            return isLocal(local) && getLocalAlias(local) == null && local.equals(localTarget(name));
        }

        /**
         * F-0170: a bare read of a local is the local's own binding NAME, and it
         * is consumed only when its parent operation is emitted, after every later
         * sibling has been lowered. A later sibling that ++/--es the same local
         * rebinds that name first, so the earlier read would see the new value
         * ({@code x + x++}, {@code x += x++}, {@code x === x++}, {@code max(x, x++)},
         * {@code x + ++x}). Such an expression is refused, the same in every tier.
         * A read AFTER the update in evaluation order ({@code x++ + x}) is correct
         * and is not affected; neither is a read through a fresh temp (a
         * parameter, a property, an if-merged alias).
         */
        void refuseReadBeforeIncrement(List<Expression> operands) {
            for (int i = 0; i + 1 < operands.size(); i++) {
                if (!(operands.get(i) instanceof Identifier id) || !isBareLocalRead(id.name())) {
                    continue;
                }
                for (int j = i + 1; j < operands.size(); j++) {
                    if (expressionReassigns(operands.get(j), id.name())) {
                        throw new IllegalStateException(readBeforeIncrementDiagnostic(id.name()));
                    }
                }
            }
        }

        /** N-360: whether {@code name} is the load_param slot of one of this method's parameters. */
        boolean isParamSlot(String name) {
            for (String p : paramNames) {
                if (paramSlot(p).equals(name)) {
                    return true;
                }
            }
            return false;
        }

        /** N-016: the load_param name a source parameter resolves to. */
        String paramSlot(String name) {
            return renamedPrivateParams.getOrDefault(name, name);
        }

        boolean isPrivateMethod(String name) {
            for (MethodNode m : contract.methods()) {
                if (m.name().equals(name) && !m.name().equals("constructor")
                    && m.visibility() != Visibility.PUBLIC) {
                    return true;
                }
            }
            return false;
        }

        String getParamType(String name) {
            // Issue #34: scoped to the CURRENT method's params only. See
            // methodParamTypes field comment.
            return methodParamTypes.get(name);
        }

        String getPropertyType(String name) {
            for (PropertyNode p : contract.properties()) {
                if (p.name().equals(name)) return typeToString(p.type());
            }
            return null;
        }

        LowerCtx subContext() {
            LowerCtx sub = new LowerCtx(contract);
            sub.counter = this.counter;
            sub.localNames.addAll(this.localNames);
            sub.paramNames.addAll(this.paramNames);
            sub.localAliases.putAll(this.localAliases);
            sub.renamedPrivateParams.putAll(this.renamedPrivateParams);
            sub.shadowingLoopVars.addAll(this.shadowingLoopVars);
            // N-046: the block inherits the enclosing renames and loop
            // variables by value, so a rename made inside it ends with it.
            sub.scopeRenames = new HashMap<>(this.scopeRenames);
            sub.loopVars.addAll(this.loopVars);
            sub.arrayPlan = this.arrayPlan;
            sub.scalarArrays.putAll(this.scalarArrays);
            sub.slotlessArrays.addAll(this.slotlessArrays);
            // Deep-copy the inlined-param alias stack. inlinePrivateMethodCall
            // pushes the caller's argument refs onto the CURRENT context before
            // lowering the private body; without this, an if arm / loop body /
            // ternary arm inside that body lowers with no aliases and falls
            // through to load_param naming the PRIVATE's own parameter — which
            // resolves to the CALLER's same-named parameter instead of the
            // argument that was passed in. spec/semantics.md §6.3 makes inlining
            // substitution, so the helper form and the hand-inlined form must
            // compile to the same script. Copied (not shared) because push/pop
            // inside the nested block are balanced there and must not disturb
            // the parent's frames.
            for (Map.Entry<String, List<String>> e : this.paramAliasStack.entrySet()) {
                sub.paramAliasStack.put(e.getKey(), new ArrayList<>(e.getValue()));
            }
            // Share the methodScope so intent-covenant intrinsics emitted
            // inside if/else branches or ternaries register their
            // auto-injected witness params on the parent method's ABI.
            sub.methodScope = this.methodScope;
            // Issue #34: share the current method's param-type map so byte-type
            // analysis inside if/else / ternary sub-contexts resolves params
            // against THIS method's ABI, not every method's.
            sub.methodParamTypes = this.methodParamTypes;
            // Issue #123: propagate the method's declared @sighash flag so a
            // manual checkPreimage() inside an if/else / ternary / inlined
            // branch binds under the same mode instead of the default.
            sub.sighashFlag = this.sighashFlag;
            sub.bindingVariant = this.bindingVariant;
            // R-072: inherited by VALUE — a parent commitment dominates this
            // block, but one emitted inside it must not flow back out to a
            // sibling arm.
            sub.didEmitHashOutputsCheck = this.didEmitHashOutputsCheck;
            // N-202: if / ternary arms inherit the enclosing loop product.
            sub.enclosingLoopCount = this.enclosingLoopCount;
            // N-468: a sub-context starts with NO source location, as TS
            // subContext() does. Statements inside the block stamp their own;
            // bindings no statement owns (short-circuit / ternary arms,
            // FixedArray index dispatch) stay unmapped.
            sub.currentSourceLoc = null;
            sub.nested = true;
            return sub;
        }

        void syncCounter(LowerCtx sub) {
            if (sub.counter > this.counter) {
                this.counter = sub.counter;
            }
        }

        // -----------------------------------------------------------
        // Statement lowering
        // -----------------------------------------------------------

        void lowerStatements(List<Statement> stmts) {
            lowerStatements(stmts, Set.of());
        }

        /**
         * Lower a statement block, threading down the set of identifiers the
         * enclosing blocks still read after this block ends. Only the
         * block-forming statements (if / for) consume it; see
         * {@link #readsAfterStatement}.
         */
        void lowerStatements(List<Statement> stmts, Set<String> readsAfterBlock) {
            for (int i = 0; i < stmts.size(); i++) {
                Statement stmt = stmts.get(i);
                // Early-return nesting: if an if-statement's then-block ends
                // with return and no else-branch, the remaining statements
                // logically belong in the else-branch.
                // R-298: an EMPTY else-list means the same thing as no else,
                // and at least one frontend emits it that way. Keying on null
                // alone silently suppressed this rewrite for that whole
                // surface, leaving the trailing statements AFTER the if — where
                // the last one becomes the method's result. Ruby's lowerer
                // already accepts both spellings (anf_lower.rb:884).
                if (stmt instanceof IfStatement is
                    && (is.elseBody() == null || is.elseBody().isEmpty())
                    && i + 1 < stmts.size()
                    && branchEndsWithReturn(is.thenBody())) {
                    List<Statement> remaining = stmts.subList(i + 1, stmts.size());
                    IfStatement modified = new IfStatement(
                        is.condition(), is.thenBody(), new ArrayList<>(remaining), is.sourceLocation()
                    );
                    lowerStatement(modified, readsAfterBlock);
                    return;
                }
                // Only the block-forming statements need to know what the code
                // after them still reads; computing it for every statement
                // would be quadratic for no benefit.
                Set<String> readsAfter =
                    (stmt instanceof IfStatement || stmt instanceof ForStatement)
                        ? readsAfterStatement(stmts, i, readsAfterBlock)
                        : Set.of();
                lowerStatement(stmt, readsAfter);
            }
        }

        /**
         * The identifiers still readable once statement {@code index} of this
         * block has run: everything the following statements in this block
         * read, plus whatever the enclosing blocks read after this block.
         *
         * <p>Used by {@link #lowerIfStatement} to tell a branch-merged local
         * that is dead after the {@code if} (safe) from one that is still live
         * (not representable alongside a branch output — see
         * {@link #branchOutputRejectionReason}).
         */
        private Set<String> readsAfterStatement(
            List<Statement> stmts, int index, Set<String> readsAfterBlock) {
            Set<String> reads = new HashSet<>(readsAfterBlock);
            for (int j = index + 1; j < stmts.size(); j++) {
                collectStatementReads(stmts.get(j), reads);
            }
            return reads;
        }

        /**
         * Collect every identifier a statement READS. The {@code x} in
         * {@code x = expr} is a write, not a read, so a plain identifier
         * assignment target is skipped; every other target form can still read
         * locals.
         */
        private void collectStatementReads(Statement stmt, Set<String> out) {
            if (stmt instanceof VariableDeclStatement v) {
                collectExpressionReads(v.init(), out);
            } else if (stmt instanceof AssignmentStatement a) {
                if (!(a.target() instanceof Identifier)) {
                    collectExpressionReads(a.target(), out);
                }
                collectExpressionReads(a.value(), out);
            } else if (stmt instanceof IfStatement i) {
                collectExpressionReads(i.condition(), out);
                for (Statement inner : i.thenBody()) {
                    collectStatementReads(inner, out);
                }
                if (i.elseBody() != null) {
                    for (Statement inner : i.elseBody()) {
                        collectStatementReads(inner, out);
                    }
                }
            } else if (stmt instanceof ForStatement f) {
                if (f.init() != null) {
                    collectStatementReads(f.init(), out);
                }
                collectExpressionReads(f.condition(), out);
                if (f.update() != null) {
                    collectStatementReads(f.update(), out);
                }
                for (Statement inner : f.body()) {
                    collectStatementReads(inner, out);
                }
            } else if (stmt instanceof ReturnStatement r) {
                collectExpressionReads(r.value(), out);
            } else if (stmt instanceof ExpressionStatement e) {
                collectExpressionReads(e.expression(), out);
            }
        }

        /** Collect every identifier an expression reads. */
        private static void collectExpressionReads(Expression expr, Set<String> out) {
            if (expr == null) {
                return;
            }
            if (expr instanceof Identifier id) {
                out.add(id.name());
            } else if (expr instanceof BinaryExpr b) {
                collectExpressionReads(b.left(), out);
                collectExpressionReads(b.right(), out);
            } else if (expr instanceof UnaryExpr u) {
                collectExpressionReads(u.operand(), out);
            } else if (expr instanceof CallExpr c) {
                collectExpressionReads(c.callee(), out);
                for (Expression a : c.args()) {
                    collectExpressionReads(a, out);
                }
            } else if (expr instanceof MemberExpr m) {
                collectExpressionReads(m.object(), out);
            } else if (expr instanceof TernaryExpr t) {
                collectExpressionReads(t.condition(), out);
                collectExpressionReads(t.consequent(), out);
                collectExpressionReads(t.alternate(), out);
            } else if (expr instanceof IndexAccessExpr ia) {
                collectExpressionReads(ia.object(), out);
                collectExpressionReads(ia.index(), out);
            } else if (expr instanceof IncrementExpr inc) {
                collectExpressionReads(inc.operand(), out);
            } else if (expr instanceof DecrementExpr dec) {
                collectExpressionReads(dec.operand(), out);
            } else if (expr instanceof ArrayLiteralExpr al) {
                for (Expression e : al.elements()) {
                    collectExpressionReads(e, out);
                }
            }
            // Literals and `this.x` property access read no locals.
        }

        void lowerStatement(Statement stmt) {
            lowerStatement(stmt, Set.of());
        }

        void lowerStatement(Statement stmt, Set<String> readsAfter) {
            // GAP-002: pick up the statement's source location so every
            // AnfBinding emitted during the lowering of this statement
            // carries it forward.
            // N-471: as 04-anf-lower.ts lowerStatement, the location is set
            // unconditionally (a statement with none clears the inherited
            // one) and cleared, not restored, once the statement is done.
            try {
                currentSourceLoc = stmt.sourceLocation();
                // R-144: the same position, published for the error path. The
                // field above only reaches bindings that are successfully
                // emitted; a refusal emits none.
                PassLocation.set(currentSourceLoc);
                if (stmt instanceof VariableDeclStatement v) {
                    lowerVariableDecl(v);
                } else if (stmt instanceof AssignmentStatement a) {
                    lowerAssignment(a);
                } else if (stmt instanceof IfStatement i) {
                    lowerIfStatement(i, readsAfter);
                } else if (stmt instanceof ForStatement f) {
                    lowerForStatement(f, readsAfter);
                } else if (stmt instanceof ExpressionStatement e) {
                    // F-0170: a statement `x++;` has no value, so it never needs
                    // the old-value copy a postfix expression makes.
                    if (e.expression() instanceof IncrementExpr inc) {
                        lowerIncrementExpr(inc, true);
                    } else if (e.expression() instanceof DecrementExpr dec) {
                        lowerDecrementExpr(dec, true);
                    } else {
                        lowerExprToRef(e.expression());
                    }
                } else if (stmt instanceof ReturnStatement r) {
                    if (r.value() != null) {
                        String ref = lowerExprToRef(r.value());
                        // If the returned ref is not the name of the last emitted
                        // binding, emit an explicit load so the return value is
                        // the last (top-of-stack) binding.
                        // F-0131: an empty context (an arm whose only statement is `return r`, r an outer local) needs the load too, or the arm carries no value.
                        if (bindings.isEmpty() || !bindings.get(bindings.size() - 1).name().equals(ref)) {
                            emit(makeLoadConstString("@ref:" + ref));
                        }
                    }
                }
            } finally {
                currentSourceLoc = null;
            }
        }

        /** The current refs of a scalar array local's elements. */
        private List<String> arrayElementRefs(String array) {
            List<String> refs = new ArrayList<>();
            for (int i = 0; i < scalarArrays.get(array); i++) {
                String name = arrayElementName(array, i);
                String alias = getLocalAlias(name);
                refs.add(alias != null ? alias : name);
            }
            return refs;
        }

        /**
         * The binding a bare identifier names, or {@code null} if it names a
         * parameter (or {@code expr} is no identifier).
         */
        private String localBinding(Expression expr) {
            if (!(expr instanceof Identifier id)) return null;
            String renamed = scopeRenames.get(id.name());
            if (renamed != null) return renamed;
            if (getParamAlias(id.name()) != null || isParam(id.name())) return null;
            return localName(id.name());
        }

        /** The binding of {@code expr} if it names a scalar array local, else {@code null}. */
        private String scalarArrayOf(Expression expr) {
            String binding = localBinding(expr);
            return binding != null && scalarArrays.containsKey(binding) ? binding : null;
        }

        /** Whether {@code expr} is an array value that gets no stack slot. */
        private boolean isSlotlessArray(Expression expr) {
            if (expr instanceof ArrayLiteralExpr) return true;
            String binding = localBinding(expr);
            return binding != null && (scalarArrays.containsKey(binding) || slotlessArrays.contains(binding));
        }

        /** The element refs of an array value, or {@code null} if they are not known here. */
        private List<String> lowerArrayElements(Expression expr) {
            if (expr instanceof ArrayLiteralExpr literal) {
                refuseReadBeforeIncrement(literal.elements());
                List<String> refs = new ArrayList<>();
                for (Expression e : literal.elements()) refs.add(lowerExprToRef(e));
                return refs;
            }
            String array = scalarArrayOf(expr);
            return array == null ? null : arrayElementRefs(array);
        }

        /** Bind each element of a scalar array local. */
        private void bindArrayElements(String array, List<String> refs) {
            for (int i = 0; i < refs.size(); i++) {
                String name = arrayElementName(array, i);
                addLocal(name);
                emitNamed(name, makeLoadConstString("@ref:" + refs.get(i)));
            }
            scalarArrays.put(array, refs.size());
        }

        /**
         * Lower the value bound to the local {@code name}. An array that holds
         * locals reassigned before it is read gets copies of them.
         */
        private String lowerArrayValue(String name, Expression value) {
            Set<String> copied = arrayPlan.snapshots().get(name);
            List<String> refs = copied == null ? null : lowerArrayElements(value);
            if (refs == null) return lowerExprToRef(value);
            for (int i = 0; i < refs.size(); i++) {
                Expression source = value instanceof ArrayLiteralExpr literal ? literal.elements().get(i) : value;
                if (source instanceof Identifier id && copied.contains(id.name())) {
                    refs.set(i, emit(makeLoadConstString("@ref:" + refs.get(i))));
                }
            }
            return emit(new ArrayLiteral(refs));
        }

        /** Lower {@code target = value} for the scalar array local bound as {@code array}. */
        private void assignScalarArray(String array, AssignmentStatement stmt) {
            if (stmt.value() instanceof TernaryExpr t) {
                // `k = c ? a : b` is `if (c) { k = a; } else { k = b; }`.
                lowerIfStatement(new IfStatement(
                    t.condition(),
                    List.of(new AssignmentStatement(stmt.target(), t.consequent(), stmt.sourceLocation())),
                    List.of(new AssignmentStatement(stmt.target(), t.alternate(), stmt.sourceLocation())),
                    stmt.sourceLocation()));
                return;
            }
            List<String> refs = lowerArrayElements(stmt.value());
            if (refs == null) {
                throw new IllegalStateException("Array local '" + sourceLocalName(array)
                    + "' is assigned a value whose elements are not known at compile time: "
                    + "assign an array literal or another array local");
            }
            bindArrayElements(array, refs);
        }

        /**
         * The element count of an array local is fixed at compile time, so a
         * nested block may not change it for the code after the block.
         */
        private void requireSameArrayLengths(LowerCtx block) {
            for (Map.Entry<String, Integer> e : scalarArrays.entrySet()) {
                Integer inner = block.scalarArrays.get(e.getKey());
                if (inner != null && !inner.equals(e.getValue())) {
                    throw new IllegalStateException("Array local '" + sourceLocalName(e.getKey()) + "' has "
                        + e.getValue() + " element(s) before a conditional or loop that assigns it " + inner
                        + ": the number of elements must be the same on every path");
                }
            }
        }

        void lowerVariableDecl(VariableDeclStatement stmt) {
            if (arrayPlan.scalar().contains(stmt.name())) {
                List<String> refs = lowerArrayElements(stmt.init());
                if (refs != null) {
                    String array = declareLocal(stmt.name());
                    addLocal(array);
                    bindArrayElements(array, refs);
                    return;
                }
            }
            String valueRef = lowerArrayValue(stmt.name(), stmt.init());
            boolean slotless = isSlotlessArray(stmt.init());
            // N-046 / N-047: a declaration reusing an enclosing binding's name
            // is alpha-renamed (see declareLocal).
            String bindingName = declareLocal(stmt.name());
            addLocal(bindingName);
            if (slotless) slotlessArrays.add(bindingName);
            emitNamed(bindingName, makeLoadConstString("@ref:" + valueRef));
        }

        void lowerAssignment(AssignmentStatement stmt) {
            String valueRef;
            if (stmt.target() instanceof Identifier id) {
                String target = localTarget(id.name());
                if (scalarArrays.containsKey(target)) {
                    assignScalarArray(target, stmt);
                    return;
                }
                valueRef = lowerArrayValue(id.name(), stmt.value());
            } else {
                valueRef = lowerExprToRef(stmt.value());
            }
            if (stmt.target() instanceof PropertyAccessExpr pa) {
                emit(new UpdateProp(pa.property(), valueRef));
                return;
            }
            if (stmt.target() instanceof Identifier id) {
                emitNamed(localTarget(id.name()), makeLoadConstString("@ref:" + valueRef));
                return;
            }
            // F-0529: any other target used to be lowered as a read, dropping the
            // write. The type checker refuses one from source (F-0034).
            throw new IllegalStateException("ANF lowering: cannot assign to a target of type " + typeName(stmt.target()));
        }

        private static String typeName(Object node) {
            return node == null ? "null" : node.getClass().getSimpleName();
        }

        void lowerIfStatement(IfStatement stmt) {
            lowerIfStatement(stmt, Set.of());
        }

        void lowerIfStatement(IfStatement stmt, Set<String> readsAfter) {
            String condRef = lowerExprToRef(stmt.condition());

            LowerCtx thenCtx = subContext();
            thenCtx.lowerStatements(stmt.thenBody(), readsAfter);
            syncCounter(thenCtx);

            LowerCtx elseCtx = subContext();
            if (stmt.elseBody() != null) {
                elseCtx.lowerStatements(stmt.elseBody(), readsAfter);
            }
            syncCounter(elseCtx);
            requireSameArrayLengths(thenCtx);
            requireSameArrayLengths(elseCtx);

            // 2026-04-30 audit finding F2: when a branch contains
            // output intrinsics, append a cat-chain inside each
            // branch so the branch's terminal value is the concat of
            // its output bytes (state then data, in declaration
            // order). Balances runtime stack effects across branches
            // and lets the parent's continuation hash see one ref
            // per if representing the chosen branch's full output
            // set.
            boolean branchHasStateOutput = !thenCtx.addOutputRefs.isEmpty()
                || !elseCtx.addOutputRefs.isEmpty();
            boolean branchHasOutputs = branchHasStateOutput
                || !thenCtx.addDataOutputRefs.isEmpty()
                || !elseCtx.addDataOutputRefs.isEmpty();

            String thenOutputBytes = "";
            String elseOutputBytes = "";
            if (branchHasOutputs) {
                thenOutputBytes = appendBranchOutputConcat(thenCtx);
                elseOutputBytes = appendBranchOutputConcat(elseCtx);
            }

            // Branch-merged locals (2 or more). An `if` expression carries
            // exactly ONE value, so the alias below can only rewire
            // post-branch references for a SINGLE merged local. With two or
            // more — or with the arms reassigning DIFFERENT locals — every
            // later reference kept naming the pre-branch binding, i.e. the dead
            // initial value, and stack lowering then registered one stack-map
            // slot for N physical results and resolved every later operand one
            // slot off. Reported privately 2026-08-03; see
            // packages/runar-testing/src/__tests__/branch-merged-locals-vm.test.ts.
            //
            // Fix: give both arms the SAME result set in the SAME order by
            // appending an explicit rebind of every merged local to each arm.
            //
            // A local an arm reassigns only inside a NESTED `if` changes on that arm
            // just the same (X-0032), so it is appended when something reads it after this
            // `if`. An arm that emits outputs has no second result to give, so there the
            // nested names stay out and stack lowering refuses what it cannot represent.
            List<String> mergedLocals = collectBranchMergedLocals(thenCtx, elseCtx);
            if (!branchHasOutputs) {
                mergedLocals.addAll(
                    collectNestedMergedLocals(thenCtx, elseCtx, readsAfter, mergedLocals));
            }

            if (branchHasOutputs) {
                String reason = branchOutputRejectionReason(
                    thenCtx, elseCtx, thenOutputBytes, elseOutputBytes, mergedLocals, readsAfter);
                if (reason != null) {
                    throw new IllegalStateException(
                        "Cannot compile conditional that both declares outputs and "
                        + reason + ". Move the addOutput/addRawOutput/addDataOutput "
                        + "call after the if-statement.");
                }
            }

            // The `if`'s multi-result contract. Locals first, in the canonical
            // merge order both arms agree on, then the properties either arm
            // writes, in contract declaration order — so all seven tiers derive
            // the same list from the same source. results[0] is the deepest
            // slot of the block.
            List<String> armProps = new ArrayList<>();
            collectUpdatedProps(thenCtx.bindings, armProps);
            collectUpdatedProps(elseCtx.bindings, armProps);
            List<String> resultNames = new ArrayList<>(mergedLocals);
            for (PropertyNode p : contract.properties()) {
                if (armProps.contains(p.name())) {
                    resultNames.add(p.name());
                }
            }

            // The result list is keyed by NAME everywhere downstream:
            // appendBranchResults picks the local path or the property path per
            // entry with armProps.contains(name), and stack lowering's layout
            // assertion compares the arm's top-N slot names against this list.
            // A local sharing a contract property's name therefore appears
            // TWICE and both entries take the PROPERTY path, so the local's
            // value is silently replaced by the property's — and the layout
            // assertion cannot see it, because both slots are legitimately
            // named the same. Refuse the exact collision only.
            for (String local : mergedLocals) {
                if (armProps.contains(local)) {
                    throw new IllegalStateException(
                        "Local variable '" + local + "' shadows contract property 'this."
                        + local + "', and the conditional assigns both. The branch's "
                        + "result slots are identified by name, so the two cannot be "
                        + "told apart and the local's value would be silently replaced "
                        + "by the property's. Rename the local.");
                }
            }

            // When to materialise the contract instead of leaving the arms to
            // the stack-lowerer's inference:
            //
            //   - two or more merged locals — the pre-existing normalisation.
            //     Kept on exactly its old trigger so the four `__merge$`
            //     goldens do not move.
            //   - any result at all when the ELSE arm carries code. This is the
            //     new case, and it is where every measured miscompile lives:
            //     one arm rebinds its local IN PLACE (net depth 0) while the
            //     other pushes a fresh slot (net +1), or an arm writes a
            //     property beside a rebound local, or the two arms write the
            //     same properties in a different order. The arms then leave
            //     different LAYOUTS, which no depth or liveness predicate can
            //     see.
            //
            // An `if` WITHOUT an else keeps the preserve-the-old-value path in
            // `lowerIf` (phase 3 copies each missing slot's same-named parent
            // value), which already produces exactly these results by
            // construction — deliberately left intact. An arm that emits
            // outputs is excluded: its single value is the serialised output
            // bytes, and `branchOutputRejectionReason` above already refuses
            // every combination that would need a second result.
            //
            // EXCLUDED: an `if` that liftBranchUpdateProps will rewrite. That
            // pass (deep-review finding C20) turns a
            // conditional-property-assignment chain into one flat
            // single-valued `if` per property plus a top-level update_prop, so
            // the surviving `if`s carry no property result and need no
            // declaration. Appending the normalisation block first would ALSO
            // silently disable that pass: its recogniser requires the arm's
            // last binding to be the update_prop with everything before it
            // side-effect free, and the block adds a second update_prop behind
            // it. TicTacToe's position dispatch is exactly that shape, and
            // losing the lift there produced an unspendable `move` script.
            //
            // The exclusion must be exactly "the lift WILL rewrite this `if`",
            // which is narrower than "the lift's recogniser accepts it" in TWO
            // ways — both were live defects producing an unspendable UTXO: the
            // lift only rewrites chains of TWO OR MORE branches
            // (collectUpdateBranches returns a ONE-element list for the
            // assert-false-else guard), and it only walks method.body(),
            // passing loop bodies and surviving arms through untouched, while
            // declaresResults is evaluated at EVERY nesting depth.
            //
            // A chain's DEEPEST `if` is never at top level, so it now declares
            // results and carries a normalisation block — which is why
            // collectUpdateBranches strips a declared block before matching
            // (stripDeclaredResults).
            List<UpdateBranch> lifted =
                collectUpdateBranches(condRef, thenCtx.bindings, elseCtx.bindings,
                    liftWrittenNames(bindings, liftMutableProps(contract),
                        liftSeedWritten(liftUntrustedInputs, liftMutableProps(contract))));
            boolean willBeLifted = !nested && lifted != null && lifted.size() >= 2;
            boolean declaresResults = !branchHasOutputs
                && !willBeLifted
                && (mergedLocals.size() >= 2
                    || (!resultNames.isEmpty() && !elseCtx.bindings.isEmpty()));

            if (declaresResults) {
                appendBranchResults(thenCtx, resultNames, armProps);
                syncCounter(thenCtx);
                appendBranchResults(elseCtx, resultNames, armProps);
                syncCounter(elseCtx);
            }

            String ifName = emit(new If(condRef, thenCtx.bindings, elseCtx.bindings,
                declaresResults ? List.copyOf(resultNames) : null));

            if (branchHasOutputs) {
                // F-0251: the concats above were minted after the arms' counters were
                // synced. Sync again so no later temporary reuses one of their names.
                syncCounter(thenCtx);
                syncCounter(elseCtx);
                // Register the if's value once with the parent's
                // continuation tracker. CRITICAL: pick the right
                // tracker. If either branch produces a STATE output,
                // the parent must take the multi-output continuation
                // path, so we register as a state output ref. If
                // neither branch produces a state output and at least
                // one branch produces a data output, we register as a
                // DATA output ref so the parent keeps its
                // single-output `computeStateOutput` continuation and
                // the data-output bytes splice in BETWEEN the state
                // output and the change output. Without this, a
                // branch with only `addDataOutput` was incorrectly
                // forced onto the multi-output path, dropping the
                // canonical state continuation.
                if (branchHasStateOutput) {
                    addOutputRefs.add(ifName);
                } else {
                    addDataOutputRefs.add(ifName);
                }
            }

            // If both branches end by reassigning the same SINGLE local
            // variable, alias that variable to the if-expression result.
            //
            // Skipped when the arms were normalised above: there the `if`
            // DECLARES its results, and each one keeps its OWN name through the
            // reconcile in the stack lowerer.
            if (!declaresResults
                && !thenCtx.bindings.isEmpty() && !elseCtx.bindings.isEmpty()) {
                AnfBinding thenLast = thenCtx.bindings.get(thenCtx.bindings.size() - 1);
                AnfBinding elseLast = elseCtx.bindings.get(elseCtx.bindings.size() - 1);
                if (thenLast.name().equals(elseLast.name()) && isLocal(thenLast.name())
                    && !slotlessArrays.contains(thenLast.name())) {
                    setLocalAlias(thenLast.name(), ifName);
                }
            }
        }

        /**
         * The locals from the enclosing scope that either arm of an
         * if-statement reassigns, in a canonical order both arms can agree on:
         * the then-arm's reassignments in order of last rebind, then the
         * else-only ones in the same order.
         *
         * <p>Only names the PARENT already knows as locals count —
         * {@code subContext} copies the local-name set by value, so a local
         * declared inside a branch never reaches the parent's set and is
         * correctly excluded (it is not live after the if).
         */
        private List<String> collectBranchMergedLocals(LowerCtx thenCtx, LowerCtx elseCtx) {
            List<String> merged = new ArrayList<>(lastRebindOrder(thenCtx));
            for (String name : lastRebindOrder(elseCtx)) {
                if (!merged.contains(name)) {
                    merged.add(name);
                }
            }
            return merged;
        }

        /**
         * X-0032: the locals an arm reassigns only inside an {@code if} nested in it, at any
         * depth, and that are read after this {@code if}. In the order their first nested
         * reassignment appears, then-arm first.
         *
         * <p>Left out of the results, such a local's new value was one of the slots the
         * stack lowerer trims as dead, and later reads took an earlier copy.
         *
         * <p>Only live names are listed: one nothing reads again needs no result, and
         * listing it would grow the script for nothing.
         *
         * What a loop body assigns directly is not listed, also in a nested arm: stack
         * lowering updates that slot in place (F-0130).
         */
        private List<String> collectNestedMergedLocals(
            LowerCtx thenCtx, LowerCtx elseCtx, Set<String> readsAfter, List<String> directLocals
        ) {
            List<String> nested = new ArrayList<>();
            collectNestedMergedLocals(thenCtx.bindings, false, readsAfter, directLocals, nested);
            collectNestedMergedLocals(elseCtx.bindings, false, readsAfter, directLocals, nested);
            return nested;
        }

        private void collectNestedMergedLocals(
            List<AnfBinding> bindings, boolean inNestedArm, Set<String> readsAfter,
            List<String> directLocals, List<String> nested
        ) {
            for (AnfBinding b : bindings) {
                String name = b.name();
                if (b.value() instanceof If ifv) {
                    collectNestedMergedLocals(ifv.thenBranch(), true, readsAfter, directLocals, nested);
                    collectNestedMergedLocals(ifv.elseBranch(), true, readsAfter, directLocals, nested);
                } else if (b.value() instanceof Loop loop) {
                    collectNestedMergedLocals(loop.body(), false, readsAfter, directLocals, nested);
                } else if (inNestedArm
                    && (isLocal(name) || isParamSlot(name))
                    && !slotlessArrays.contains(name)
                    && readsAfter.contains(sourceLocalName(name))
                    && !directLocals.contains(name)
                    && !nested.contains(name)) {
                    nested.add(name);
                }
            }
        }

        private List<String> lastRebindOrder(LowerCtx branch) {
            LinkedHashMap<String, Integer> lastIndex = new LinkedHashMap<>();
            for (int i = 0; i < branch.bindings.size(); i++) {
                String name = branch.bindings.get(i).name();
                // An array without a slot has nothing to merge, and nothing
                // reads it after the `if` (ArrayLocals would have made it scalar).
                if (slotlessArrays.contains(name)) continue;
                // N-360: a reassigned parameter merges like a local (by its slot name).
                if (isLocal(name) || isParamSlot(name)) {
                    lastIndex.put(name, i);
                }
            }
            return lastIndex.entrySet().stream()
                .sorted(java.util.Map.Entry.comparingByValue())
                .map(java.util.Map.Entry::getKey)
                .collect(java.util.stream.Collectors.toList());
        }

        /**
         * Append the canonical result block to one arm of an if-statement: a
         * copy of every declared result, in the declared order, rebound under
         * its own name. This is what makes the {@code if} node's
         * {@code results} contract true rather than hoped-for.
         *
         * <p>Two passes on purpose. Pass 1 always COPIES: {@code @ref:<local>}
         * resolves to the arm's own new value if it rebound one, else to the
         * enclosing scope's value; for a PROPERTY, {@code load_prop} picks the
         * arm's updated slot when the arm wrote it and otherwise the enclosing
         * value. Either way stack lowering picks (never rolls) it, because a
         * declared result is outer-protected. Pass 2 always CONSUMES, because
         * the temps are bound in this arm and this is their last use. The arm's
         * stack effect is therefore exactly +N regardless of which of the N
         * results it assigned.
         *
         * <p>Semantically a no-op for the off-chain ANF interpreters: every
         * binding is an ordinary read-then-write of a value the arm already
         * holds.
         */
        private void appendBranchResults(LowerCtx branchCtx, List<String> resultNames,
                                         List<String> props) {
            // N-158: the result-materialisation bindings are not program
            // logic and get no location, as in TS (whose arm context has none
            // once its last statement is lowered).
            branchCtx.currentSourceLoc = null;
            for (int i = 0; i < resultNames.size(); i++) {
                String name = resultNames.get(i);
                String temp = AnfValue.MERGED_LOCAL_TEMP_PREFIX + i;
                if (props.contains(name)) {
                    branchCtx.emitNamed(temp, new LoadProp(name));
                } else {
                    branchCtx.emitNamed(temp, makeLoadConstString("@ref:" + name));
                }
            }
            for (int i = 0; i < resultNames.size(); i++) {
                String name = resultNames.get(i);
                String temp = AnfValue.MERGED_LOCAL_TEMP_PREFIX + i;
                if (props.contains(name)) {
                    branchCtx.emit(new UpdateProp(name, temp));
                } else {
                    branchCtx.emitNamed(name, makeLoadConstString("@ref:" + temp));
                }
            }
        }

        /**
         * Concatenate a branch's output refs (state then data, in
         * declaration order) into a single bytes-ref appended to the
         * branch's bindings. If the branch has no outputs, emits an
         * empty {@code load_const} so the branch still leaves one
         * item on the stack — required to balance the if's branch
         * shapes when the OTHER branch has outputs. 2026-04-30 audit
         * finding F2 fix.
         */
        String appendBranchOutputConcat(LowerCtx branchCtx) {
            List<String> allRefs = new ArrayList<>(branchCtx.addOutputRefs);
            allRefs.addAll(branchCtx.addDataOutputRefs);
            if (allRefs.isEmpty()) {
                return branchCtx.emit(makeLoadConstString(""));
            }
            if (allRefs.size() == 1) return allRefs.get(0);
            String accumulated = allRefs.get(0);
            for (int i = 1; i < allRefs.size(); i++) {
                accumulated = branchCtx.emit(new Call("cat", List.of(accumulated, allRefs.get(i))));
            }
            return accumulated;
        }

        /**
         * Why an {@code if} whose arms declare outputs cannot be represented —
         * or {@code null} when it can. The result is the reason clause the
         * diagnostic embeds.
         *
         * <p>An {@code if} expression carries exactly ONE value, and when an arm
         * emits an output that value is already spoken for: it is the output
         * bytes the continuation hash consumes
         * ({@link #appendBranchOutputConcat}). Anything ELSE the arm leaves
         * behind breaks one of two invariants nothing downstream enforces:
         *
         * <ul>
         *   <li>INV-A: the parent registers the if-expression's value as the
         *       branch's contribution to the continuation hash, so "the
         *       branch's output bytes" really means "whatever the arm's LAST
         *       binding is". A binding that lands after the output — a rebound
         *       local, a property write — silently replaces the serialized
         *       output with an unrelated value, and the residue drain then
         *       physically drops the real output.</li>
         *   <li>INV-B: an arm that emits an output AND leaves any other slot
         *       the parent can still name — a property write anywhere in the
         *       arm, or a rebound local that is still read after the {@code if}
         *       — leaves 2+ results against the ONE stack-map name the stack
         *       lowerer registers, desyncing the parent stack by a slot from
         *       there on.</li>
         * </ul>
         *
         * <p>Neither is visible off-chain, so both shipped as permanently
         * unspendable locking scripts. Refuse at compile time rather than emit
         * one. See
         * packages/runar-testing/src/__tests__/branch-output-terminal-value-vm.test.ts
         * for the real-Script-VM proof of each shape.
         *
         * <p>The clauses are checked in a fixed order so all seven tiers report
         * the same reason for a source that trips more than one.
         */
        private String branchOutputRejectionReason(
            LowerCtx thenCtx,
            LowerCtx elseCtx,
            String thenOutputBytes,
            String elseOutputBytes,
            List<String> mergedLocals,
            Set<String> readsAfter) {
            // 1. Two or more merged locals: normalising them would need a
            //    multi-result `if` node, and the arms' single value is already
            //    the output concat.
            if (mergedLocals.size() >= 2) {
                return "merges " + mergedLocals.size() + " local variables ("
                    + String.join(", ", mergedLocals) + ")";
            }

            String[] labels = {"then", "else"};
            LowerCtx[] branches = {thenCtx, elseCtx};
            String[] outputBytes = {thenOutputBytes, elseOutputBytes};

            // 2. INV-A: the arm's terminal binding must BE its output bytes.
            for (int i = 0; i < branches.length; i++) {
                List<AnfBinding> items = branches[i].bindings;
                if (items.isEmpty()
                    || !items.get(items.size() - 1).name().equals(outputBytes[i])) {
                    return "continues past its output in the " + labels[i] + "-branch";
                }
            }

            // 3. INV-B: a property write leaves a slot the parent can still
            //    name, wherever in the arm it sits.
            List<String> writtenProps = new ArrayList<>();
            for (LowerCtx branchCtx : branches) {
                collectUpdatedProps(branchCtx.bindings, writtenProps);
            }
            if (!writtenProps.isEmpty()) {
                return "assigns contract properties (" + String.join(", ", writtenProps)
                    + ") inside the branch";
            }

            // 4. INV-B: a rebound local that survives the `if` is protected from
            //    being rolled away, so the arm ends one slot deeper than
            //    lowerIf accounts for.
            List<String> liveMerged = new ArrayList<>();
            for (String name : mergedLocals) {
                if (readsAfter.contains(sourceLocalName(name))) {
                    liveMerged.add(name);
                }
            }
            if (!liveMerged.isEmpty()) {
                return "reassigns local variables read after it ("
                    + String.join(", ", liveMerged) + ")";
            }

            return null;
        }

        /**
         * Append every property name an ANF binding list assigns, including the
         * ones nested inside an {@code if} arm or a {@code loop} body — a nested
         * write is just as much a named slot the enclosing arm leaves behind —
         * and the ones a private method called from it makes, itself or through
         * the methods it calls. Stack lowering inlines that method into the arm,
         * so its writes are slots of the arm too: left out of the declared
         * results, the trim to them dropped the new value and the continuation
         * committed to the old one.
         */
        private void collectUpdatedProps(List<AnfBinding> bindings, List<String> out) {
            for (AnfBinding binding : bindings) {
                AnfValue value = binding.value();
                if (value instanceof UpdateProp up) {
                    if (!out.contains(up.name())) {
                        out.add(up.name());
                    }
                } else if (value instanceof If ifValue) {
                    collectUpdatedProps(ifValue.thenBranch(), out);
                    collectUpdatedProps(ifValue.elseBranch(), out);
                } else if (value instanceof Loop loopValue) {
                    collectUpdatedProps(loopValue.body(), out);
                } else if (value instanceof MethodCall call) {
                    for (String name : propsWrittenBy(call.method(), contract)) {
                        if (!out.contains(name)) out.add(name);
                    }
                }
            }
        }

        void lowerForStatement(ForStatement stmt) {
            lowerForStatement(stmt, Set.of());
        }

        void lowerForStatement(ForStatement stmt, Set<String> readsAfter) {
            // Resolve the loop's compile-time shape: start value, step
            // direction, and iteration count. Rúnar requires bounded loops, so
            // all three must be statically determinable (issue #121).
            LoopShape shape = extractLoopShape(stmt);

            // N-202: bound the PRODUCT along the nesting path, not just this
            // loop. Both operands are already <= MAX_LOOP_COUNT, so the long
            // product cannot overflow.
            long totalLoopCount = enclosingLoopCount * shape.count();
            if (totalLoopCount > Loop.MAX_LOOP_COUNT) {
                throw new IllegalStateException(
                    "For loop unrolls to " + shape.count() + " iterations nested inside an "
                        + "enclosing loop of total count " + enclosingLoopCount + ", producing "
                        + totalLoopCount + " total iterations, exceeding the maximum loop count of "
                        + Loop.MAX_LOOP_COUNT + ".");
            }

            // F-0028 backstop. The trip count above comes from the header
            // alone and the iterator is rebound on every lap, so a body write
            // to it would be ignored and the source's skipped lap would still
            // run. The validator refuses this with a location; lowering is
            // callable without it, so refuse here too.
            if (stmt.init() != null
                && !runar.compiler.frontend.LoopVarWrite.find(stmt.body(), stmt.init().name()).isEmpty()) {
                throw new IllegalStateException(
                    runar.compiler.frontend.LoopVarWrite.message(stmt.init().name()));
            }

            // The body repeats, so every read anywhere in it is a read that
            // happens after any given statement inside it.
            Set<String> bodyReads = new HashSet<>(readsAfter);
            for (Statement s : stmt.body()) {
                collectStatementReads(s, bodyReads);
            }

            LowerCtx bodyCtx = subContext();
            bodyCtx.enclosingLoopCount = totalLoopCount;
            if (stmt.init() != null && isProperty(stmt.init().name())) {
                bodyCtx.shadowingLoopVars.add(stmt.init().name());
            }
            // N-046: a loop variable reusing an enclosing binding's name is
            // alpha-renamed in the body's scope (see declareLocal).
            String iterVar = "";
            if (stmt.init() != null) {
                iterVar = bodyCtx.declareLocal(stmt.init().name());
                bodyCtx.loopVars.add(stmt.init().name());
            }
            bodyCtx.lowerStatements(stmt.body(), bodyReads);
            syncCounter(bodyCtx);
            requireSameArrayLengths(bodyCtx);

            // N-006 backstop for R-127 (mirrors Go's F-005 fix). An output
            // intrinsic in the body registered its ref on bodyCtx, which is
            // dropped here, so the continuation hash would not commit to that
            // output. Merging the refs cannot work (one body name denotes N
            // unrolled slots), so refuse. AnfLower.run is public, so this
            // cannot rely on the validator having run.
            if (!bodyCtx.addOutputRefs.isEmpty() || !bodyCtx.addDataOutputRefs.isEmpty()) {
                String intrinsic = firstOutputIntrinsic(bodyCtx.bindings);
                throw new IllegalStateException(Validate.loopOutputIntrinsicMessage(
                    intrinsic != null ? intrinsic : "addOutput", null));
            }

            emit(new Loop(shape.count, bodyCtx.bindings, iterVar, shape.start, shape.step));
        }

        /**
         * Name the source intrinsic of the first output node in {@code bindings},
         * searching nested if/loop bodies, for the N-006 refusal.
         */
        private static String firstOutputIntrinsic(List<AnfBinding> bindings) {
            for (AnfBinding b : bindings) {
                AnfValue v = b.value();
                String name = null;
                if (v instanceof AddOutput) {
                    name = "addOutput";
                } else if (v instanceof AddRawOutput) {
                    name = "addRawOutput";
                } else if (v instanceof AddDataOutput) {
                    name = "addDataOutput";
                } else if (v instanceof If i) {
                    name = firstOutputIntrinsic(i.thenBranch());
                    if (name == null) name = firstOutputIntrinsic(i.elseBranch());
                } else if (v instanceof Loop l) {
                    name = firstOutputIntrinsic(l.body());
                }
                if (name != null) return name;
            }
            return null;
        }

        // -----------------------------------------------------------
        // Expression lowering
        // -----------------------------------------------------------

        String lowerExprToRef(Expression expr) {
            if (expr instanceof BigIntLiteral bi) {
                return emit(makeLoadConstInt(bi.value()));
            }
            if (expr instanceof BoolLiteral b) {
                return emit(makeLoadConstBool(b.value()));
            }
            if (expr instanceof ByteStringLiteral bs) {
                return emit(makeLoadConstString(bs.value()));
            }
            if (expr instanceof Identifier id) {
                return lowerIdentifier(id);
            }
            if (expr instanceof PropertyAccessExpr pa) {
                // Explicit `this.x`: a real contract property always wins, even
                // when a method param shares the name (issue #130). Now that
                // declared params are registered, the isParam branch below must
                // not shadow a stored property. The isParam branch is only for
                // the implicit injected `this.txPreimage` member.
                if (isProperty(pa.property())) {
                    return emit(new LoadProp(pa.property()));
                }
                if (isParam(pa.property())) {
                    return emit(new LoadParam(pa.property()));
                }
                return emit(new LoadProp(pa.property()));
            }
            if (expr instanceof MemberExpr me) {
                return lowerMemberExpr(me);
            }
            if (expr instanceof BinaryExpr be) {
                // NEW-014: && and || SHORT-CIRCUIT. They desugar to the
                // ternary, which stack lowering already emits as real OP_IF /
                // OP_ELSE control flow:
                //
                //     a && b   ==>   a ? b : false
                //     a || b   ==>   a ? true : b
                //
                // They used to lower to bin_op, i.e. OP_BOOLAND / OP_BOOLOR —
                // binary stack ops, so BOTH operands were pushed and therefore
                // both evaluated. spec/semantics.md §3.7 licensed that with
                // "This is safe in Rúnar because all expressions are pure (no
                // side effects beyond assert)". Purity is not TOTALITY: the
                // same document's §10 and §11.3 list division by zero as a
                // runtime failure, and OP_SPLIT / OP_NUM2BIN abort out of
                // range. Evaluating the operand the source skipped therefore
                // aborted the script, and the ordinary defensive guard —
                //
                //     assert(d === 0n || (100n / d) > 1n);
                //
                // — compiled to a locking script the chain rejects for exactly
                // the input the guard exists to protect, while the AST
                // interpreter (which short-circuits, like every surface syntax
                // the frontends accept) reported success. §3.9 already
                // specifies the ternary's untaken arm as unevaluated, so
                // laziness was already in the language; && / || were the sole
                // eager outlier.
                //
                // Only SOURCE-level && / || desugar here. The compiler still
                // synthesises bin_op && / || internally to fold if/else-chain
                // guard conditions; those operands are already-bound refs to
                // plain comparison results, so they cannot abort and stay on
                // the cheap opcodes.
                String shortCircuitOp = be.op().canonical();
                if (shortCircuitOp.equals("&&") || shortCircuitOp.equals("||")) {
                    boolean isOr = shortCircuitOp.equals("||");
                    Expression constant = new BoolLiteral(isOr);
                    return lowerTernaryExpr(new TernaryExpr(
                        be.left(),
                        isOr ? constant : be.right(),
                        isOr ? be.right() : constant));
                }

                refuseReadBeforeIncrement(List.of(be.left(), be.right()));
                String leftRef = lowerExprToRef(be.left());
                String rightRef = lowerExprToRef(be.right());
                String resultType = null;
                String opCanonical = be.op().canonical();
                // D12 FE-F1: `+` (OP_CAT / OP_ADD), `===` / `!==` (OP_EQUAL /
                // OP_NUMEQUAL) and `& | ^` (byte string vs number) are lowered
                // from the operand family the TYPE CHECKER resolved and
                // recorded on the node -- never from a guess.
                if (Typecheck.isTypedBinaryOp(be.op())
                    && requireOperandType(opCanonical, be.operandType()) == OperandTypeSlot.OperandType.BYTES) {
                    resultType = "bytes";
                }
                return emit(new BinOp(opCanonical, leftRef, rightRef, resultType));
            }
            if (expr instanceof UnaryExpr ue) {
                String operandRef = lowerExprToRef(ue.operand());
                String opCanonical = ue.op().canonical();
                String resultType = null;
                // D12 FE-F1: see the BinaryExpr arm.
                if (ue.op() == Expression.UnaryOp.BIT_NOT
                    && requireOperandType("~", ue.operandType()) == OperandTypeSlot.OperandType.BYTES) {
                    resultType = "bytes";
                }
                return emit(new UnaryOp(opCanonical, operandRef, resultType));
            }
            if (expr instanceof CallExpr ce) {
                return lowerCallExpr(ce);
            }
            if (expr instanceof TernaryExpr te) {
                return lowerTernaryExpr(te);
            }
            if (expr instanceof IndexAccessExpr ia) {
                refuseReadBeforeIncrement(List.of(ia.object(), ia.index()));
                String objRef = lowerExprToRef(ia.object());
                String indexRef = lowerExprToRef(ia.index());
                return emit(new Call("__array_access", List.of(objRef, indexRef)));
            }
            if (expr instanceof IncrementExpr ie) {
                return lowerIncrementExpr(ie, false);
            }
            if (expr instanceof DecrementExpr de) {
                return lowerDecrementExpr(de, false);
            }
            if (expr instanceof ArrayLiteralExpr al) {
                refuseReadBeforeIncrement(al.elements());
                List<String> elementRefs = new ArrayList<>(al.elements().size());
                for (Expression el : al.elements()) {
                    elementRefs.add(lowerExprToRef(el));
                }
                return emit(new ArrayLiteral(elementRefs));
            }
            // F-0529: a missing expression used to become the number 0.
            throw new IllegalStateException("ANF lowering: cannot lower an expression of type " + typeName(expr));
        }

        private String lowerIdentifier(Identifier id) {
            String name = id.name();

            if ("this".equals(name)) {
                return emit(makeLoadConstString("@this"));
            }

            // An array local bound element by element is rebuilt where it is read.
            String array = scalarArrayOf(id);
            if (array != null) {
                return emit(new ArrayLiteral(arrayElementRefs(array)));
            }

            // N-046 / N-047: a declaration that shadowed an enclosing binding is
            // the innermost binding of its name, ahead of params and param
            // aliases. A renamed loop variable is not a local; it is read with
            // load_param like every loop variable.
            String renamed = scopeRenames.get(name);
            if (renamed != null) {
                if (isLocal(renamed)) {
                    String alias = getLocalAlias(renamed);
                    return alias != null ? alias : renamed;
                }
                return emit(new LoadParam(renamed));
            }

            // Param alias takes precedence over normal param lookup. Set when a
            // private method's body is being inlined into this context — the
            // private's param names map to the caller's arg refs.
            String paramAlias = getParamAlias(name);
            if (paramAlias != null) {
                return paramAlias;
            }

            if (isParam(name)) {
                return emit(new LoadParam(paramSlot(name)));
            }

            String local = localName(name);
            if (isLocal(local)) {
                String alias = getLocalAlias(local);
                if (alias != null) return alias;
                return local;
            }

            // N-016: a loop variable named like a property is the loop
            // variable, not the property (it used to fall through to load_prop).
            if (shadowingLoopVars.contains(name)) {
                return emit(new LoadParam(local));
            }

            if (isProperty(name)) {
                return emit(new LoadProp(name));
            }

            return emit(new LoadParam(name));
        }

        private String lowerMemberExpr(MemberExpr e) {
            if (e.object() instanceof Identifier id && "this".equals(id.name())) {
                return emit(new LoadProp(e.property()));
            }
            if (e.object() instanceof Identifier id2 && "SigHash".equals(id2.name())) {
                BigInteger val = switch (e.property()) {
                    case "ALL" -> BigInteger.valueOf(0x01);
                    case "NONE" -> BigInteger.valueOf(0x02);
                    case "SINGLE" -> BigInteger.valueOf(0x03);
                    case "FORKID" -> BigInteger.valueOf(0x40);
                    case "ANYONECANPAY" -> BigInteger.valueOf(0x80);
                    default -> null;
                };
                if (val != null) {
                    return emit(makeLoadConstInt(val));
                }
            }
            String objRef = lowerExprToRef(e.object());
            return emit(new MethodCall(objRef, e.property(), List.of()));
        }

        private String lowerCallExpr(CallExpr e) {
            Expression callee = e.callee();
            refuseReadBeforeIncrement(e.args());
            refuseReadBeforeIncrement(flattenAddOutputArgs(e.args()));

            // `toByteString('<hex>')` IS the ByteStringLiteral production — see
            // spec/grammar.md section 11:
            //
            //     ByteStringLiteral = 'toByteString' '(' StringLiteral ')' ;
            //
            // so it must reach the IR as a literal, indistinguishable from the
            // bare `'<hex>'` spelling the other surfaces use. Lowering it to a
            // `toByteString` call node instead made the `.runar.rs` surface —
            // where a bare literal is not valid Rust and this wrapper is the
            // ONLY spelling that is both valid Rust and valid Rúnar — unable to
            // match the one `expected-ir.json` every format is compared against.
            //
            // Literal argument only. `toByteString(x)` for a non-literal `x` is
            // not this production; it stays an identity-cast call node (the
            // typechecker types it ByteString -> ByteString and stack lowering
            // already treats it as a no-op), so its behaviour is unchanged.
            if (callee instanceof Identifier tbsId
                && "toByteString".equals(tbsId.name())
                && e.args().size() == 1
                && e.args().get(0) instanceof ByteStringLiteral) {
                return lowerExprToRef(e.args().get(0));
            }

            // asm({...}) compiler intrinsic — the parser has already
            // normalised the object-literal argument into three positional
            // args (body, in_arity, out_arity). Lower to a single opaque
            // raw_script ANF binding. Diagnostics for malformed args were
            // already pushed by the validator; we defensively coerce
            // missing values to safe defaults here.
            if (callee instanceof Identifier asmId && "asm".equals(asmId.name())) {
                return lowerAsmCall(e);
            }

            // super(...) call
            boolean isSuper = (callee instanceof Identifier sid && "super".equals(sid.name()))
                || (callee instanceof MemberExpr msm
                    && msm.object() instanceof Identifier sid2
                    && "super".equals(sid2.name()));
            if (isSuper) {
                List<String> argRefs = lowerArgs(e.args());
                return emit(new Call("super", argRefs));
            }

            // assert / assertThat
            if (callee instanceof Identifier id
                && ("assert".equals(id.name()) || "assertThat".equals(id.name()))) {
                if (!e.args().isEmpty()) {
                    String valueRef = lowerExprToRef(e.args().get(0));
                    return emit(new Assert(valueRef));
                }
                String falseRef = emit(makeLoadConstBool(false));
                return emit(new Assert(falseRef));
            }

            // checkPreimage(preimage)
            if (callee instanceof Identifier id2 && "checkPreimage".equals(id2.name())) {
                if (!e.args().isEmpty()) {
                    String preimageRef = lowerExprToRef(e.args().get(0));
                    // Issue #123: honour the method's declared @sighash on manual calls.
                    return emit(new CheckPreimage(preimageRef, sighashFlag, bindingVariant));
                }
            }

            // extractPrevOutputScript(inputIndex_literal, expectedScriptHash)
            // -> ByteString. Witness-bridge sugar (BSVM Phase 13). Auto-injects
            // a hidden method parameter `_prevOutScript_<inputIndex>` (one per
            // distinct index in the method body), emits
            // hash256(witness) === expectedScriptHash, and returns the witness
            // ref for caller substring extraction.
            //
            // 2-arg form: hash256(witness) === expectedScriptHash. Pins the
            //   full prev-output script byte-for-byte.
            // 3-arg form (Crit-2): hash256(substr(witness, 0, prefixLen)) ===
            //   expectedScriptPrefixHash. Pins the policy prefix only,
            //   leaving the pushdata tail free to vary. Required for the
            //   intent-template matching use case where each successor
            //   intent UTXO has a unique tail (BSVM Mode 3 permissionless
            //   step-in).
            if (callee instanceof Identifier epoId
                && "extractPrevOutputScript".equals(epoId.name())) {
                // GK-GAP-013: typecheck refuses these shapes first; lowering is a
                // public entry point (R-012), so refuse here too rather than emit
                // an empty constant in place of the hash assertion.
                if (e.args().size() != 2 && e.args().size() != 3) {
                    throw new IllegalStateException(
                        "extractPrevOutputScript: expected 2 or 3 arguments, got " + e.args().size());
                }
                if (!(e.args().get(0) instanceof BigIntLiteral idxLit)) {
                    throw new IllegalStateException("extractPrevOutputScript: inputIndex must be a bigint literal");
                }
                long idx = idxLit.value().longValueExact();
                String paramName = "_prevOutScript_" + idx;
                methodScope.recordAutoInjectedParam(paramName, "ByteString");
                addParam(paramName);
                String witnessRef = emit(new LoadParam(paramName));
                String expectedHashRef = lowerExprToRef(e.args().get(1));

                // Determine which bytes to hash: full witness (2-arg) or
                // prefix (3-arg). The substr happens at script-execution
                // time; the literal prefixLen is baked into the emitted
                // Stack-IR.
                String bytesToHashRef;
                if (e.args().size() == 3) {
                    if (!(e.args().get(2) instanceof BigIntLiteral prefixLenLit)) {
                        throw new IllegalStateException("extractPrevOutputScript: prefixLen must be a bigint literal");
                    }
                    String zeroRef = emit(makeLoadConstInt(BigInteger.ZERO));
                    String prefixLenRef = emit(makeLoadConstInt(prefixLenLit.value()));
                    bytesToHashRef = emit(new Call(
                        "substr", List.of(witnessRef, zeroRef, prefixLenRef)));
                } else {
                    bytesToHashRef = witnessRef;
                }

                String actualHashRef = emit(new Call("hash256", List.of(bytesToHashRef)));
                String eqRef = emit(new BinOp("===", actualHashRef, expectedHashRef, "bytes"));
                emit(new Assert(eqRef));
                return witnessRef;
            }

            // requireOutputP2PKH(outputIndex_literal, pubkeyHash, amount)
            // -> void. Asserts that the tx's output at outputIndex is a
            // standard P2PKH paying `amount` satoshis to `pubkeyHash`.
            // Auto-injects `_serialisedOutputs` (once per method) and emits
            // hash256(serialisedOutputs) == extractOutputHash(txPreimage) the
            // first time the intrinsic is called on a given CONTROL-FLOW PATH;
            // a later call on the same path emits only the per-output substring
            // assertion, while a call on a path the commitment does not
            // dominate emits its own (R-072 — the substring assertion alone
            // only constrains the spender-supplied witness, not the tx).
            //
            // v1 assumes all outputs in the serialised set are exactly 34
            // bytes (8-byte LE amount ‖ 0x19 length ‖ 25-byte P2PKH script).
            if (callee instanceof Identifier ropId
                && "requireOutputP2PKH".equals(ropId.name())) {
                // GK-GAP-013: refuse, never emit an empty constant in place of the pin.
                if (e.args().size() != 3) {
                    throw new IllegalStateException(
                        "requireOutputP2PKH: expected 3 arguments, got " + e.args().size());
                }
                if (!(e.args().get(0) instanceof BigIntLiteral idxLit)) {
                    throw new IllegalStateException("requireOutputP2PKH: outputIndex must be a bigint literal");
                }
                long idx = idxLit.value().longValueExact();
                // W2 backstop. The user-facing refusal lives in the typechecker, where a
                // diagnostic carries a source location -- but ANF lowering is reachable from
                // callers that run no typechecker, and R-012 is this repo's standing lesson about
                // a security check that lives in exactly one pass. Unreachable in the normal
                // pipeline: typecheck answers first.
                if (idx != 0) {
                    throw new IllegalStateException(
                        "requireOutputP2PKH: outputIndex must be 0; got " + idx + ". The emitted assertion reads output i at byte offset i*34, which is an output boundary only if every earlier output is exactly 34 bytes -- an attacker sizes output 0 freely and can put the expected P2PKH bytes inside its OP_RETURN payload at that offset.");
                }

                methodScope.recordAutoInjectedParam("_serialisedOutputs", "ByteString");
                addParam("_serialisedOutputs");

                // Emit the hashOutputs(preimage) commitment once per
                // control-flow path (R-072 — see LowerCtx.didEmitHashOutputsCheck).
                if (!didEmitHashOutputsCheck) {
                    didEmitHashOutputsCheck = true;
                    String serialisedRef = emit(new LoadParam("_serialisedOutputs"));
                    String actualOutHashRef = emit(new Call("hash256", List.of(serialisedRef)));
                    String preimageRef = emit(new LoadParam("txPreimage"));
                    String expectedOutHashRef = emit(new Call("extractOutputHash", List.of(preimageRef)));
                    String hashEqRef = emit(new BinOp("===", actualOutHashRef, expectedOutHashRef, "bytes"));
                    emit(new Assert(hashEqRef));
                }

                // Lower the user-supplied args (pubkeyHash, amount).
                String pubkeyHashRef = lowerExprToRef(e.args().get(1));
                String amountRef = lowerExprToRef(e.args().get(2));

                // Construct expected P2PKH output bytes:
                //   <amount: 8-byte LE> ‖ 0x19 0x76 0xa9 0x14 ‖
                //   <pubkeyHash: 20 bytes> ‖ 0x88 0xac
                String eightRef = emit(makeLoadConstInt(BigInteger.valueOf(8)));
                String amountBytesRef = emit(new Call("num2bin", List.of(amountRef, eightRef)));
                // 0x19 0x76 0xa9 0x14 — script length byte + OP_DUP OP_HASH160 OP_PUSH20
                String prefixRef = emit(makeLoadConstString("1976a914"));
                // 0x88 0xac — OP_EQUALVERIFY OP_CHECKSIG
                String suffixRef = emit(makeLoadConstString("88ac"));
                String cat1Ref = emit(new Call("cat", List.of(amountBytesRef, prefixRef)));
                String cat2Ref = emit(new Call("cat", List.of(cat1Ref, pubkeyHashRef)));
                String expectedOutputRef = emit(new Call("cat", List.of(cat2Ref, suffixRef)));

                // Substring extract at idx*34 length 34, assert equal.
                String serialisedRef2 = emit(new LoadParam("_serialisedOutputs"));
                String offsetRef = emit(makeLoadConstInt(BigInteger.valueOf(idx * 34L)));
                String lengthRef = emit(makeLoadConstInt(BigInteger.valueOf(34)));
                String extractedRef = emit(new Call("substr", List.of(serialisedRef2, offsetRef, lengthRef)));
                String outEqRef = emit(new BinOp("===", extractedRef, expectedOutputRef, "bytes"));
                return emit(new Assert(outEqRef));
            }

            // continuationAmount() -> bigint. F-024 (R14): a read-only view of
            // the auto-injected `_newAmount` witness. It exists only in a
            // public StatefulSmartContract method that continues through the
            // default single-output continuation; anywhere else (private
            // helpers, terminal methods, addOutput methods) it is refused.
            // Mirrors 04-anf-lower.ts.
            if (callee instanceof Identifier caId
                && "continuationAmount".equals(caId.name())) {
                if (!isParam("_newAmount")) {
                    throw new IllegalStateException(CONTINUATION_AMOUNT_UNAVAILABLE);
                }
                return emit(new LoadParam("_newAmount"));
            }

            // currentBlockHeight() -> bigint. Desugars to extractLocktime(txPreimage)
            // AND pins the locktime domain at the use site (an nLockTime >=
            // 500000000 is a Unix timestamp). One pin per call; emission order
            // matches 04-anf-lower.ts byte for byte. The value is the
            // extractLocktime binding. Only valid in StatefulSmartContract
            // methods (typecheck enforces).
            if (callee instanceof Identifier cbhId
                && "currentBlockHeight".equals(cbhId.name())) {
                // The preimage resolves as this.txPreimage does here:
                // load_param in a public method, load_prop in a private helper
                // (an inlined helper's load_param is its own last use of the
                // caller's preimage and consumed it).
                String preimageRef = isParam("txPreimage")
                    ? emit(new LoadParam("txPreimage"))
                    : emit(new LoadProp("txPreimage"));
                String heightRef = emit(new Call("extractLocktime", List.of(preimageRef)));
                String thresholdRef = emit(makeLoadConstInt(BigInteger.valueOf(500_000_000L)));
                String inDomainRef = emit(new BinOp("<", heightRef, thresholdRef, null));
                emit(new Assert(inDomainRef));
                return heightRef;
            }

            // this.addOutput(satoshis, val1, val2, ...)
            if (isThisPropCall(callee, "addOutput")) {
                List<Expression> flatArgs = flattenAddOutputArgs(e.args());
                List<String> argRefs = lowerArgs(flatArgs);
                String satoshis = argRefs.get(0);
                List<String> stateValues = new ArrayList<>(argRefs.subList(1, argRefs.size()));
                // D25: a bound contract's hidden last state field is the spent outpoint.
                if (ContinuationBinding.bindsOutpoint(contract)) stateValues.add(emitOutpointBinding(this));
                String ref = emit(new AddOutput(satoshis, stateValues, ""));
                addOutputRefs.add(ref);
                return ref;
            }

            // this.addRawOutput(satoshis, scriptBytes)
            if (isThisPropCall(callee, "addRawOutput")) {
                List<String> argRefs = lowerArgs(e.args());
                String satoshis = argRefs.get(0);
                String scriptBytesRef = argRefs.get(1);
                String ref = emit(new AddRawOutput(satoshis, scriptBytesRef));
                addOutputRefs.add(ref);
                return ref;
            }

            // this.addDataOutput(satoshis, scriptBytes)
            if (isThisPropCall(callee, "addDataOutput")) {
                List<String> argRefs = lowerArgs(e.args());
                String satoshis = argRefs.get(0);
                String scriptBytesRef = argRefs.get(1);
                String ref = emit(new AddDataOutput(satoshis, scriptBytesRef));
                addDataOutputRefs.add(ref);
                return ref;
            }

            // this.getStateScript()
            if (isThisPropCall(callee, "getStateScript")) {
                return emit(new GetStateScript());
            }

            // this.method(...) via PropertyAccessExpr
            if (callee instanceof PropertyAccessExpr pa) {
                List<String> argRefs = lowerArgs(e.args());
                checkPrivateCallArity(pa.property(), argRefs);
                if (shouldInlinePrivate(pa.property())) {
                    return inlinePrivateMethodCall(pa.property(), argRefs);
                }
                String thisRef = emit(makeLoadConstString("@this"));
                return emit(new MethodCall(thisRef, pa.property(), argRefs));
            }

            // this.method(...) via MemberExpr
            if (callee instanceof MemberExpr me
                && me.object() instanceof Identifier oid
                && "this".equals(oid.name())) {
                List<String> argRefs = lowerArgs(e.args());
                checkPrivateCallArity(me.property(), argRefs);
                if (shouldInlinePrivate(me.property())) {
                    return inlinePrivateMethodCall(me.property(), argRefs);
                }
                String thisRef = emit(makeLoadConstString("@this"));
                return emit(new MethodCall(thisRef, me.property(), argRefs));
            }

            // D12 FE-F1: `a.equals(b)` is rewritten to `a === b` by the Java
            // surface parser (as in the TS reference), so the type checker
            // records its operand family like any other `===`. The lowering
            // that used to sit here re-derived it from a heuristic.

            // Bare identifier calls
            if (callee instanceof Identifier id3) {
                List<String> argRefs = lowerArgs(e.args());
                if (isPrivateMethod(id3.name())) {
                    checkPrivateCallArity(id3.name(), argRefs);
                    if (shouldInlinePrivate(id3.name())) {
                        return inlinePrivateMethodCall(id3.name(), argRefs);
                    }
                    String thisRef = emit(makeLoadConstString("@this"));
                    return emit(new MethodCall(thisRef, id3.name(), argRefs));
                }
                return emit(new Call(id3.name(), argRefs));
            }

            // General call: foo.bar(args) where foo is not `this`
            String calleeRef = lowerExprToRef(callee);
            List<String> argRefs = lowerArgs(e.args());
            return emit(new MethodCall(calleeRef, "call", argRefs));
        }

        /**
         * Lower an asm({...}) call to a single opaque raw_script ANF
         * binding. The parser has already normalised the object-literal
         * argument into three positional args
         * {@code (body, in_arity, out_arity)} where body is a
         * ByteStringLiteral hex and the arities are BigIntLiterals;
         * malformed shapes are tolerated here so the validator's
         * diagnostics are the ones surfaced.
         */
        private String lowerAsmCall(CallExpr e) {
            String bytes = "";
            int inArity = 0;
            int outArity = 1;
            List<Expression> args = e.args();
            if (args.size() >= 1 && args.get(0) instanceof ByteStringLiteral bs) {
                bytes = bs.value();
            }
            if (args.size() >= 2 && args.get(1) instanceof BigIntLiteral bi) {
                inArity = bi.value().intValueExact();
            }
            if (args.size() >= 3 && args.get(2) instanceof BigIntLiteral bi2) {
                outArity = bi2.value().intValueExact();
            }
            return emit(new RawScript(bytes, inArity, outArity));
        }

        private static boolean isThisPropCall(Expression callee, String name) {
            if (callee instanceof PropertyAccessExpr pa && pa.property().equals(name)) {
                return true;
            }
            if (callee instanceof MemberExpr me
                && me.object() instanceof Identifier id
                && "this".equals(id.name())
                && me.property().equals(name)) {
                return true;
            }
            return false;
        }

        private List<String> lowerArgs(List<Expression> args) {
            List<String> out = new ArrayList<>(args.size());
            for (Expression arg : args) {
                out.add(lowerExprToRef(arg));
            }
            return out;
        }

        /**
         * Lower one arm of a ternary, guaranteeing the arm ENDS with the
         * binding that holds its result.
         *
         * <p>NEW-016: {@code lowerExprToRef} returns an existing ref without
         * emitting anything when the arm is a bare identifier —
         * {@code g ? f : c === 0n} produced {@code then: []}, an {@code if} arm
         * with no bindings at all. Stack lowering reads an arm's result off its
         * stack effect, so a +0 arm has no result to adopt and the depth
         * reconcile padded the shortfall with an EMPTY push. The contract
         * compiled clean, the AST interpreter accepted it, and the real engine
         * rejected the spend with "OP_VERIFY requires the top stack value to be
         * truthy" over a stack of {@code [01, ]} — the arm's {@code true}
         * replaced by an empty (false) value. An ordinary contract deployed to
         * a permanently unspendable UTXO.
         *
         * <p>Aliasing through {@code load_const "@ref:"} — the same idiom
         * {@code let x = y} and the increment/decrement lowerings already use —
         * makes the arm's stack effect +1 and copies the parent slot instead of
         * trying to move it. The alias is only emitted when the result was NOT
         * produced inside the arm, so every arm that already ended on its own
         * result keeps its exact bytes.
         */
        private void lowerTernaryArm(Expression e) {
            String ref = lowerExprToRef(e);
            if (bindings.isEmpty() || !bindings.get(bindings.size() - 1).name().equals(ref)) {
                emit(makeLoadConstString("@ref:" + ref));
            }
        }

        private String lowerTernaryExpr(TernaryExpr e) {
            String condRef = lowerExprToRef(e.condition());

            LowerCtx thenCtx = subContext();
            thenCtx.lowerTernaryArm(e.consequent());
            syncCounter(thenCtx);

            LowerCtx elseCtx = subContext();
            elseCtx.lowerTernaryArm(e.alternate());
            syncCounter(elseCtx);

            // N-049 backstop: an output intrinsic in an arm registered its ref
            // on the arm's sub-context, which is dropped here, so the
            // continuation hash would not commit to that output. AnfLower.run
            // is public, so this cannot rely on the validator having run.
            for (LowerCtx armCtx : new LowerCtx[] {thenCtx, elseCtx}) {
                if (!armCtx.addOutputRefs.isEmpty() || !armCtx.addDataOutputRefs.isEmpty()) {
                    String intrinsic = firstOutputIntrinsic(armCtx.bindings);
                    throw new IllegalStateException(Validate.ternaryOutputIntrinsicMessage(
                        intrinsic != null ? intrinsic : "addOutput", null));
                }
            }

            return emit(new If(condRef, thenCtx.bindings, elseCtx.bindings));
        }

        private String lowerIncrementExpr(IncrementExpr e, boolean valueDiscarded) {
            String operandRef = lowerExprToRef(e.operand());
            // F-0170: for a local, the operand's ref is the local's own name, which
            // the rebind below makes mean the NEW value. A postfix whose value is
            // used copies the old value to a fresh temp first and yields that temp.
            String oldRef = operandRef;
            if (!e.prefix() && !valueDiscarded && e.operand() instanceof Identifier oid
                && operandRef.equals(localTarget(oid.name()))) {
                oldRef = emit(makeLoadConstString("@ref:" + operandRef));
            }
            String oneRef = emit(makeLoadConstInt(BigInteger.ONE));
            String result = emit(new BinOp("+", operandRef, oneRef, null));

            if (e.operand() instanceof Identifier id) {
                emitNamed(localTarget(id.name()), makeLoadConstString("@ref:" + result));
            }
            if (e.operand() instanceof PropertyAccessExpr pa) {
                emit(new UpdateProp(pa.property(), result));
            }
            return e.prefix() ? result : oldRef;
        }

        private String lowerDecrementExpr(DecrementExpr e, boolean valueDiscarded) {
            String operandRef = lowerExprToRef(e.operand());
            // F-0170: for a local, the operand's ref is the local's own name, which
            // the rebind below makes mean the NEW value. A postfix whose value is
            // used copies the old value to a fresh temp first and yields that temp.
            String oldRef = operandRef;
            if (!e.prefix() && !valueDiscarded && e.operand() instanceof Identifier oid
                && operandRef.equals(localTarget(oid.name()))) {
                oldRef = emit(makeLoadConstString("@ref:" + operandRef));
            }
            String oneRef = emit(makeLoadConstInt(BigInteger.ONE));
            String result = emit(new BinOp("-", operandRef, oneRef, null));

            if (e.operand() instanceof Identifier id) {
                emitNamed(localTarget(id.name()), makeLoadConstString("@ref:" + result));
            }
            if (e.operand() instanceof PropertyAccessExpr pa) {
                emit(new UpdateProp(pa.property(), result));
            }
            return e.prefix() ? result : oldRef;
        }

    }

    // ------------------------------------------------------------------
    // AnfValue constructors
    // ------------------------------------------------------------------

    private static AnfValue makeLoadConstInt(BigInteger v) {
        return new LoadConst(new BigIntConst(v));
    }

    private static AnfValue makeLoadConstBool(boolean v) {
        return new LoadConst(new BoolConst(v));
    }

    private static AnfValue makeLoadConstString(String v) {
        // BytesConst serialises as a bare string via ConstValue.raw(); we
        // piggy-back on that mechanism for sentinel strings like
        // "@ref:t5" / "@this".
        return new LoadConst(new BytesConst(v));
    }

    /**
     * Issue #109: emit the DCE-surviving preservation {@code load_prop} for each
     * {@code @embedAlways} readonly field, into the given (public) method
     * context. The injected node carries {@code preserve = true}, so
     * {@code Dce.hasSideEffect} keeps it even though nothing references it;
     * stack lowering then emits the field's constructor-slot placeholder and
     * NIPs the unused value off the stack at method end. The field's bytes
     * therefore remain in the deployed locking script for downstream recovery.
     *
     * <p>This used to emit an alias pair instead — the {@code load_prop} plus a
     * {@code load_const("@ref:<t>")} whose only job was to make the
     * {@code load_prop} look referenced. That survives ONE DCE sweep but not the
     * fixed-point loop in {@link Dce}: sweep 1 drops the now-unreferenced alias,
     * sweep 2 then drops the {@code load_prop} it was protecting, and both
     * halves vanish. Marking the node itself does not depend on a referencing
     * binding surviving. Mirrors the Zig reference
     * ({@code compilers/zig/src/passes/anf_lower.zig}).
     */
    private static void emitEmbedAlwaysPreservation(LowerCtx ctx, List<PropertyNode> fields) {
        for (PropertyNode field : fields) {
            ctx.emit(new LoadProp(field.name(), /* preserve */ true));
        }
    }

    private static List<Expression> flattenAddOutputArgs(List<Expression> args) {
        if (args.size() == 2 && args.get(1) instanceof ArrayLiteralExpr al) {
            List<Expression> out = new ArrayList<>(1 + al.elements().size());
            out.add(args.get(0));
            out.addAll(al.elements());
            return out;
        }
        return args;
    }

    // ------------------------------------------------------------------
    // State mutation analysis
    // ------------------------------------------------------------------

    // Walks the private-method call graph so a public method that
    // delegates state mutation, addOutput / addRawOutput, or
    // addDataOutput to a private helper is correctly classified.
    // 2026-04-30 audit fix for findings F1 (Critical) and F3 (High).

    // Package-visible so SighashValidate (issue #123) can reuse the same
    // transitive continuation-shape predicates the ANF lowering uses.
    static MethodNode lookupPrivateMethod(ContractNode contract, String name) {
        if (name == null) return null;
        for (MethodNode m : contract.methods()) {
            if (name.equals(m.name()) && m.visibility() != Visibility.PUBLIC) return m;
        }
        return null;
    }

    private static String calleeName(Expression callee) {
        if (callee instanceof PropertyAccessExpr pa) return pa.property();
        if (callee instanceof MemberExpr me) return me.property();
        if (callee instanceof Identifier id) return id.name();
        return null;
    }

    // ------------------------------------------------------------------
    // Continuation-shape AST descent (shared by all three effect walkers)
    // ------------------------------------------------------------------
    //
    // Ports the descent of the reference side_effect_summary module
    // (packages/runar-compiler/src/passes/side-effect-summary.ts and the Go /
    // Rust / Python peers). CL-BUG-155: the walkers below used to visit only
    // ExpressionStatement / IfStatement bodies / ForStatement body /
    // ReturnStatement, so a side effect reachable through a
    // variable-declaration initialiser, an if-condition, a loop header, an
    // assignment's value or a call argument never reached the
    // continuation-shape decision. Both failure modes are unsafe: an output
    // intrinsic behind an initialiser makes the body load _changePKH that the
    // header never declared (stack lowering refuses), and a state mutation
    // behind one silently marks the method TERMINAL, so the deployed script
    // carries no continuation covenant at all.

    /** Child STATEMENTS of a statement, in reference-walk order. */
    private static List<Statement> childStatements(Statement stmt) {
        if (stmt instanceof IfStatement i) {
            List<Statement> out = new ArrayList<>(i.thenBody());
            if (i.elseBody() != null) out.addAll(i.elseBody());
            return out;
        }
        if (stmt instanceof ForStatement f) {
            List<Statement> out = new ArrayList<>();
            // The loop header is walked too: an effect can hide in init or update.
            if (f.init() != null) out.add(f.init());
            if (f.update() != null) out.add(f.update());
            out.addAll(f.body());
            return out;
        }
        return List.of();
    }

    /** Child EXPRESSIONS carried directly by a statement. */
    private static List<Expression> statementExpressions(Statement stmt) {
        List<Expression> out = new ArrayList<>();
        if (stmt instanceof AssignmentStatement a) {
            if (a.target() != null) out.add(a.target());
            if (a.value() != null) out.add(a.value());
        } else if (stmt instanceof ExpressionStatement es) {
            if (es.expression() != null) out.add(es.expression());
        } else if (stmt instanceof IfStatement i) {
            if (i.condition() != null) out.add(i.condition());
        } else if (stmt instanceof ForStatement f) {
            if (f.condition() != null) out.add(f.condition());
        } else if (stmt instanceof ReturnStatement r) {
            // RbParser promotes a private method's trailing ExpressionStatement
            // to a ReturnStatement for implicit-return semantics.
            if (r.value() != null) out.add(r.value());
        } else if (stmt instanceof VariableDeclStatement v) {
            if (v.init() != null) out.add(v.init());
        }
        return out;
    }

    /**
     * Child EXPRESSIONS of an expression. Mirrors the reference
     * {@code collectExpr} descent exactly, including an increment/decrement
     * operand (F-0177: a call can hide in it, as in
     * {@code this.arr[this.h()]++}).
     */
    private static List<Expression> childExpressions(Expression expr) {
        List<Expression> out = new ArrayList<>();
        if (expr instanceof CallExpr c) {
            out.addAll(c.args());
            // The callee subexpression can hold nested calls / member chains.
            // An Identifier callee has no children, so skip it.
            if (c.callee() != null && !(c.callee() instanceof Identifier)) out.add(c.callee());
        } else if (expr instanceof BinaryExpr b) {
            out.add(b.left());
            out.add(b.right());
        } else if (expr instanceof UnaryExpr u) {
            out.add(u.operand());
        } else if (expr instanceof IncrementExpr ie) {
            out.add(ie.operand());
        } else if (expr instanceof DecrementExpr de) {
            out.add(de.operand());
        } else if (expr instanceof TernaryExpr t) {
            out.add(t.condition());
            out.add(t.consequent());
            out.add(t.alternate());
        } else if (expr instanceof IndexAccessExpr ia) {
            out.add(ia.object());
            out.add(ia.index());
        } else if (expr instanceof MemberExpr me) {
            out.add(me.object());
        } else if (expr instanceof ArrayLiteralExpr al) {
            out.addAll(al.elements());
        }
        out.removeIf(java.util.Objects::isNull);
        return out;
    }

    /**
     * N-264: the private-method bodies a cross-call predicate below still has
     * to scan, each at most once.
     */
    private static final class CalleeQueue {
        final Set<String> visited;
        final java.util.ArrayDeque<List<Statement>> pending = new java.util.ArrayDeque<>();

        CalleeQueue(Set<String> seen) {
            this.visited = new HashSet<>(seen);
        }

        void enqueue(MethodNode target) {
            if (target != null && visited.add(target.name())) pending.add(target.body());
        }
    }

    static boolean methodMutatesState(MethodNode method, ContractNode contract) {
        Set<String> mutable = new HashSet<>();
        for (PropertyNode p : contract.properties()) {
            if (!p.readonly()) mutable.add(p.name());
        }
        if (mutable.isEmpty()) return false;
        return bodyMutatesState(method.body(), mutable, contract, new HashSet<>());
    }

    /**
     * The properties a call to {@code name} writes, itself or through the
     * private methods it calls, in contract declaration order.
     */
    private static List<String> propsWrittenBy(String name, ContractNode contract) {
        List<String> written = new ArrayList<>();
        MethodNode target = lookupPrivateMethod(contract, name);
        if (target == null) return written;
        for (PropertyNode p : contract.properties()) {
            if (!p.readonly() && bodyMutatesState(target.body(), Set.of(p.name()), contract, new HashSet<>())) {
                written.add(p.name());
            }
        }
        return written;
    }

    private static boolean bodyMutatesState(
            List<Statement> stmts, Set<String> mutable, ContractNode contract, Set<String> seen) {
        // N-264: a called private method's body is QUEUED, not recursed into
        // from the middle of the caller's statement walk. A chain of D helpers
        // that each call the next under K nested ifs held D*K frames at once
        // and overflowed. Plain reachability, exactly what the recursive walk
        // (which pruned a method only when already on the current call path)
        // answered.
        CalleeQueue q = new CalleeQueue(seen);
        for (List<Statement> next = stmts; next != null; next = q.pending.poll()) {
            for (Statement s : next) if (stmtMutatesState(s, mutable, contract, q)) return true;
        }
        return false;
    }

    private static boolean stmtMutatesState(
            Statement stmt, Set<String> mutable, ContractNode contract, CalleeQueue q) {
        if (stmt instanceof AssignmentStatement a
            && a.target() instanceof PropertyAccessExpr pa
            && mutable.contains(pa.property())) {
            return true;
        }
        for (Expression e : statementExpressions(stmt)) {
            if (exprMutatesState(e, mutable, contract, q)) return true;
        }
        for (Statement s : childStatements(stmt)) {
            if (stmtMutatesState(s, mutable, contract, q)) return true;
        }
        return false;
    }

    private static boolean exprMutatesState(
            Expression expr, Set<String> mutable, ContractNode contract, CalleeQueue q) {
        if (expr == null) return false;
        // F-0177: a `++`/`--` of a mutable property is a write; otherwise fall
        // through and descend into the operand, which can hold a call.
        if (expr instanceof IncrementExpr ie
            && ie.operand() instanceof PropertyAccessExpr pa && mutable.contains(pa.property())) {
            return true;
        }
        if (expr instanceof DecrementExpr de
            && de.operand() instanceof PropertyAccessExpr pa && mutable.contains(pa.property())) {
            return true;
        }
        if (expr instanceof CallExpr c) {
            String name = calleeName(c.callee());
            MethodNode target = lookupPrivateMethod(contract, name);
            q.enqueue(target);
        }
        for (Expression child : childExpressions(expr)) {
            if (exprMutatesState(child, mutable, contract, q)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // addOutput / addDataOutput detection (recursive across private calls)
    // ------------------------------------------------------------------

    static boolean methodHasAddOutput(MethodNode m, ContractNode contract) {
        return bodyHasAddOutput(m.body(), contract, new HashSet<>());
    }

    private static boolean bodyHasAddOutput(
            List<Statement> stmts, ContractNode contract, Set<String> seen) {
        // N-264: a called private method's body is QUEUED, not recursed into
        // from the middle of the caller's statement walk. A chain of D helpers
        // that each call the next under K nested ifs held D*K frames at once
        // and overflowed. Plain reachability, exactly what the recursive walk
        // (which pruned a method only when already on the current call path)
        // answered.
        CalleeQueue q = new CalleeQueue(seen);
        for (List<Statement> next = stmts; next != null; next = q.pending.poll()) {
            for (Statement s : next) if (stmtHasAddOutput(s, contract, q)) return true;
        }
        return false;
    }

    private static boolean stmtHasAddOutput(Statement s, ContractNode contract, CalleeQueue q) {
        for (Expression e : statementExpressions(s)) {
            if (exprHasAddOutput(e, contract, q)) return true;
        }
        for (Statement inner : childStatements(s)) {
            if (stmtHasAddOutput(inner, contract, q)) return true;
        }
        return false;
    }

    private static boolean exprHasAddOutput(Expression e, ContractNode contract, CalleeQueue q) {
        if (e == null) return false;
        if (e instanceof CallExpr c) {
            if (c.callee() instanceof PropertyAccessExpr pa
                && (pa.property().equals("addOutput") || pa.property().equals("addRawOutput"))) {
                return true;
            }
            if (c.callee() instanceof MemberExpr me
                && me.object() instanceof Identifier id
                && "this".equals(id.name())
                && (me.property().equals("addOutput") || me.property().equals("addRawOutput"))) {
                return true;
            }
            String name = calleeName(c.callee());
            MethodNode target = lookupPrivateMethod(contract, name);
            q.enqueue(target);
        }
        for (Expression child : childExpressions(e)) {
            if (exprHasAddOutput(child, contract, q)) return true;
        }
        return false;
    }

    static boolean methodHasAddDataOutput(MethodNode m, ContractNode contract) {
        return bodyHasAddDataOutput(m.body(), contract, new HashSet<>());
    }

    private static boolean bodyHasAddDataOutput(
            List<Statement> stmts, ContractNode contract, Set<String> seen) {
        // N-264: a called private method's body is QUEUED, not recursed into
        // from the middle of the caller's statement walk. A chain of D helpers
        // that each call the next under K nested ifs held D*K frames at once
        // and overflowed. Plain reachability, exactly what the recursive walk
        // (which pruned a method only when already on the current call path)
        // answered.
        CalleeQueue q = new CalleeQueue(seen);
        for (List<Statement> next = stmts; next != null; next = q.pending.poll()) {
            for (Statement s : next) if (stmtHasAddDataOutput(s, contract, q)) return true;
        }
        return false;
    }

    private static boolean stmtHasAddDataOutput(Statement s, ContractNode contract, CalleeQueue q) {
        for (Expression e : statementExpressions(s)) {
            if (exprHasAddDataOutput(e, contract, q)) return true;
        }
        for (Statement inner : childStatements(s)) {
            if (stmtHasAddDataOutput(inner, contract, q)) return true;
        }
        return false;
    }

    private static boolean exprHasAddDataOutput(Expression e, ContractNode contract, CalleeQueue q) {
        if (e == null) return false;
        if (e instanceof CallExpr c) {
            if (c.callee() instanceof PropertyAccessExpr pa
                && pa.property().equals("addDataOutput")) {
                return true;
            }
            if (c.callee() instanceof MemberExpr me
                && me.object() instanceof Identifier id
                && "this".equals(id.name())
                && me.property().equals("addDataOutput")) {
                return true;
            }
            String name = calleeName(c.callee());
            MethodNode target = lookupPrivateMethod(contract, name);
            q.enqueue(target);
        }
        for (Expression child : childExpressions(e)) {
            if (exprHasAddDataOutput(child, contract, q)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // requireOutputP2PKH detection (recursive across private calls)
    // ------------------------------------------------------------------
    // F-075: consumed by Typecheck's requireOutputP2PKH output-layout guards so
    // they see the same transitive effects as the continuation predicates above.

    /**
     * True if {@code m} (or a private helper it reaches) calls
     * {@code requireOutputP2PKH(...)}; with {@code zeroOnly}, only a call whose
     * output index is the literal {@code 0} counts.
     */
    static boolean methodCallsRequireOutputP2PKH(MethodNode m, ContractNode contract, boolean zeroOnly) {
        return bodyCallsRequireOutputP2PKH(m.body(), contract, zeroOnly, new HashSet<>());
    }

    private static boolean bodyCallsRequireOutputP2PKH(
            List<Statement> stmts, ContractNode contract, boolean zeroOnly, Set<String> seen) {
        // N-264: a called private method's body is QUEUED, not recursed into
        // from the middle of the caller's statement walk. A chain of D helpers
        // that each call the next under K nested ifs held D*K frames at once
        // and overflowed. Plain reachability, exactly what the recursive walk
        // (which pruned a method only when already on the current call path)
        // answered.
        CalleeQueue q = new CalleeQueue(seen);
        for (List<Statement> next = stmts; next != null; next = q.pending.poll()) {
            for (Statement s : next) if (stmtCallsRequireOutputP2PKH(s, contract, zeroOnly, q)) return true;
        }
        return false;
    }

    private static boolean stmtCallsRequireOutputP2PKH(
            Statement s, ContractNode contract, boolean zeroOnly, CalleeQueue q) {
        for (Expression e : statementExpressions(s)) {
            if (exprCallsRequireOutputP2PKH(e, contract, zeroOnly, q)) return true;
        }
        for (Statement inner : childStatements(s)) {
            if (stmtCallsRequireOutputP2PKH(inner, contract, zeroOnly, q)) return true;
        }
        return false;
    }

    private static boolean exprCallsRequireOutputP2PKH(
            Expression e, ContractNode contract, boolean zeroOnly, CalleeQueue q) {
        if (e == null) return false;
        if (e instanceof CallExpr c) {
            if (c.callee() instanceof Identifier id && "requireOutputP2PKH".equals(id.name())) {
                if (!zeroOnly) return true;
                if (!c.args().isEmpty() && c.args().get(0) instanceof BigIntLiteral idx
                        && idx.value().signum() == 0) {
                    return true;
                }
            }
            String name = calleeName(c.callee());
            MethodNode target = lookupPrivateMethod(contract, name);
            q.enqueue(target);
        }
        for (Expression child : childExpressions(e)) {
            if (exprCallsRequireOutputP2PKH(child, contract, zeroOnly, q)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // extractPrevOutputScript detection (recursive across private calls)
    // ------------------------------------------------------------------
    // N-315: consumed by shouldInlinePrivate so the auto-injected
    // _prevOutScript_<i> witness lands on the public method.

    /** True if {@code m} (or a private helper it reaches) calls {@code extractPrevOutputScript(...)}. */
    static boolean methodCallsExtractPrevOutputScript(MethodNode m, ContractNode contract) {
        CalleeQueue q = new CalleeQueue(new HashSet<>());
        for (List<Statement> next = m.body(); next != null; next = q.pending.poll()) {
            for (Statement s : next) if (stmtCallsExtractPrevOutputScript(s, contract, q)) return true;
        }
        return false;
    }

    private static boolean stmtCallsExtractPrevOutputScript(
            Statement s, ContractNode contract, CalleeQueue q) {
        for (Expression e : statementExpressions(s)) {
            if (exprCallsExtractPrevOutputScript(e, contract, q)) return true;
        }
        for (Statement inner : childStatements(s)) {
            if (stmtCallsExtractPrevOutputScript(inner, contract, q)) return true;
        }
        return false;
    }

    private static boolean exprCallsExtractPrevOutputScript(
            Expression e, ContractNode contract, CalleeQueue q) {
        if (e == null) return false;
        if (e instanceof CallExpr c) {
            if (c.callee() instanceof Identifier id && "extractPrevOutputScript".equals(id.name())) {
                return true;
            }
            String name = calleeName(c.callee());
            MethodNode target = lookupPrivateMethod(contract, name);
            q.enqueue(target);
        }
        for (Expression child : childExpressions(e)) {
            if (exprCallsExtractPrevOutputScript(child, contract, q)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Loop count extraction
    // ------------------------------------------------------------------

    /** Compile-time loop shape resolved from a for-statement (issue #121). */
    private record LoopShape(BigInteger start, int step, int count) {}

    /**
     * Resolve a for-statement's compile-time loop shape (issue #121).
     *
     * <p>Supports counting-up and counting-down loops:
     * <pre>
     *   for (i = 0; i &lt; 10; i++)   -&gt; start 0, step +1, count 10
     *   for (i = 1; i &lt;= 3; i++)   -&gt; start 1, step +1, count 3
     *   for (i = 3; i &gt; 0; i--)    -&gt; start 3, step -1, count 3
     *   for (i = 3; i &gt;= 1; i--)   -&gt; start 3, step -1, count 3
     * </pre>
     *
     * <p>The loop is unrolled {@code count} times; on iteration {@code i} the
     * iterator holds {@code start + i * step}. Start and bound must be
     * compile-time integer literals.
     */
    private static LoopShape extractLoopShape(ForStatement stmt) {
        BigInteger start = stmt.init() != null ? extractBigintValue(stmt.init().init()) : null;
        if (start == null) {
            throw new IllegalStateException(
                "Cannot determine loop start at compile time. For-loop iterators must start at "
                    + "an integer literal.");
        }

        if (!(stmt.condition() instanceof BinaryExpr be)) {
            throw new IllegalStateException(
                "Cannot determine loop bound at compile time. For-loop bounds must be integer "
                    + "literals.");
        }
        // W4 backstop. The user-facing refusal lives in the validator, which is
        // where a located diagnostic belongs -- but ANF lowering is reachable
        // without it, and then the count comes from `bound - start` while the
        // condition tests something else entirely: `i + 1n < 2n` runs once in
        // the source language and twice here.
        String iterName = stmt.init() == null ? "" : stmt.init().name();
        if (!(be.left() instanceof Identifier id) || !id.name().equals(iterName)) {
            throw new IllegalStateException(
                "For loop condition must compare the loop variable '" + iterName + "' to a "
                    + "compile-time constant; the left-hand side is not the iterator, so the "
                    + "unrolled trip count would not be the one the source asks for.");
        }
        String op = be.op().canonical();
        BigInteger bound = extractBigintValue(be.right());
        if (bound == null) {
            throw new IllegalStateException(
                "Cannot determine loop bound at compile time. For-loop bounds must be integer "
                    + "literals.");
        }

        int step = extractLoopStep(stmt);

        // Count = number of iterations before the condition first turns false.
        BigInteger count;
        if (step == 1) {
            if (op.equals("<")) {
                count = bound.subtract(start);
            } else if (op.equals("<=")) {
                count = bound.subtract(start).add(BigInteger.ONE);
            } else {
                throw new IllegalStateException(
                    "For loop counting up (i++) must use '<' or '<=' (got '" + op + "').");
            }
        } else {
            if (op.equals(">")) {
                count = start.subtract(bound);
            } else if (op.equals(">=")) {
                count = start.subtract(bound).add(BigInteger.ONE);
            } else {
                throw new IllegalStateException(
                    "For loop counting down (i--) must use '>' or '>=' (got '" + op + "').");
            }
        }

        // Range-check the arbitrary-precision count BEFORE narrowing it.
        // intValueExact() refuses rather than truncating, so this tier never
        // emitted a loop of the wrong length — but its message names neither
        // the loop nor a limit, and it says nothing at all about a count like
        // 10001 that fits an int perfectly well and still unrolls further than
        // any script can. CL-BUG-088.
        if (count.compareTo(BigInteger.valueOf(Loop.MAX_LOOP_COUNT)) > 0) {
            throw new IllegalStateException(
                "For loop unrolls to " + count + " iterations, exceeding the maximum loop count of "
                    + Loop.MAX_LOOP_COUNT + ".");
        }
        int c = count.signum() <= 0 ? 0 : count.intValueExact();
        return new LoopShape(start, step, c);
    }

    /**
     * Determine the iterator step direction (+1 / -1) from the for-statement's
     * update clause, falling back to the condition direction (issue #121). Only
     * unit steps are supported; a non-unit update (e.g. {@code i += 2}) is out
     * of the loop model.
     */
    private static int extractLoopStep(ForStatement stmt) {
        Statement update = stmt.update();
        if (update instanceof ExpressionStatement es) {
            Expression e = es.expression();
            if (e instanceof IncrementExpr) return 1;
            if (e instanceof DecrementExpr) return -1;
        }
        // `i = i.plus(ONE)` / `i = i.minus(ONE)` (and zig's `i += 1` / `i -= 1`)
        // reach the AST as `i = i + 1` / `i = i - 1`. Read the direction off the
        // operator rather than guessing it from the comparison: a source loop
        // `i.lt(3); i = i.minus(ONE)` never terminates, and taking the sign from
        // `<` compiled it as an upward three-lap loop. With the operator's sign
        // the count computation refuses the mismatch, as it does for `i--` under
        // `<` and as the Rust (R-029) and Zig tiers already did (F-0053).
        if (update instanceof AssignmentStatement asg
                && asg.value() instanceof BinaryExpr bv) {
            String vop = bv.op().canonical();
            if (vop.equals("+")) return 1;
            if (vop.equals("-")) return -1;
        }
        // Fall back to the comparison direction for the effect-free no-op
        // sentinel a while-shaped frontend synthesizes when the source carries
        // no continue expression: `<`/`<=` counts up, `>`/`>=` counts down.
        if (stmt.condition() instanceof BinaryExpr be) {
            String op = be.op().canonical();
            if (op.equals(">") || op.equals(">=")) return -1;
        }
        return 1;
    }

    private static BigInteger extractBigintValue(Expression expr) {
        if (expr == null) return null;
        if (expr instanceof BigIntLiteral bi) return bi.value();
        if (expr instanceof UnaryExpr u && u.op() == Expression.UnaryOp.NEG) {
            BigInteger inner = extractBigintValue(u.operand());
            if (inner != null) return inner.negate();
        }
        return null;
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static boolean branchEndsWithReturn(List<Statement> stmts) {
        if (stmts.isEmpty()) return false;
        Statement last = stmts.get(stmts.size() - 1);
        if (last instanceof ReturnStatement) return true;
        if (last instanceof IfStatement i && i.elseBody() != null) {
            return branchEndsWithReturn(i.thenBody()) && branchEndsWithReturn(i.elseBody());
        }
        return false;
    }

    private static String typeToString(TypeNode t) {
        if (t == null) return "<unknown>";
        if (t instanceof PrimitiveType p) return p.name().canonical();
        if (t instanceof FixedArrayType fa) return typeToString(fa.element()) + "[]";
        if (t instanceof CustomType c) return c.name();
        return "<unknown>";
    }

    // ==================================================================
    // Post-ANF pass: lift update_prop from if-else branches
    // ==================================================================
    //
    // Transforms if-else chains where each branch ends with ``update_prop``
    // into flat conditional assignments. Mirrors the TS and Python
    // references.
    // ==================================================================

    private static final class UpdateBranch {
        final List<AnfBinding> condSetupBindings;
        final String condRef; // null for final else
        final String propName;
        final List<AnfBinding> valueBindings;
        final String valueRef;
        /** F-188: location of the branch's original update_prop statement (may be null). */
        final SourceLocation updateLoc;

        UpdateBranch(List<AnfBinding> csb, String cr, String pn, List<AnfBinding> vb, String vr,
                     SourceLocation updateLoc) {
            this.condSetupBindings = csb;
            this.condRef = cr;
            this.propName = pn;
            this.valueBindings = vb;
            this.valueRef = vr;
            this.updateLoc = updateLoc;
        }
    }

    private static int maxTempIndex(List<AnfBinding> bindings) {
        int max = -1;
        for (AnfBinding b : bindings) {
            String n = b.name();
            if (n.startsWith("t") && n.length() > 1) {
                try {
                    int v = Integer.parseInt(n.substring(1));
                    if (v > max) max = v;
                } catch (NumberFormatException ignored) {
                    // not a t<N> temp name
                }
            }
            if (b.value() instanceof If ifv) {
                int t = maxTempIndex(ifv.thenBranch());
                if (t > max) max = t;
                int e = maxTempIndex(ifv.elseBranch());
                if (e > max) max = e;
            } else if (b.value() instanceof Loop lp) {
                int l = maxTempIndex(lp.body());
                if (l > max) max = l;
            }
        }
        return max;
    }

    private static boolean isSideEffectFree(AnfValue v) {
        return v instanceof LoadProp
            || v instanceof LoadParam
            || v instanceof LoadConst
            || v instanceof BinOp
            || v instanceof UnaryOp;
    }

    /**
     * Whether {@code name} is a compiler temp, {@code t<digits>} — the family
     * reserved-names refuses as a source identifier.
     */
    private static boolean isTempName(String name) {
        if (name.length() < 2 || name.charAt(0) != 't') return false;
        for (int i = 1; i < name.length(); i++) {
            char ch = name.charAt(i);
            if (ch < '0' || ch > '9') return false;
        }
        return true;
    }

    /**
     * Whether an arm prefix (or an else-if's condition setup) can be hoisted out
     * of its arm by {@code liftBranchUpdateProps}: every binding is a pure
     * computation AND is bound to a compiler temp.
     *
     * <p>The temp-name half is F-0027. The lift copies these bindings under
     * FRESH temp names, so a binding named after a local or a parameter slot —
     * a reassignment such as {@code k = p + 5n} inside the arm — stopped
     * rebinding that name, and the excluded {@code if} declared no results
     * either: code after the chain read the pre-branch value on every path (a
     * guard bypass, or an unspendable method). Such a chain is not lifted; its
     * {@code if} declares results like any other.
     */
    private static boolean allBindingsSideEffectFree(List<AnfBinding> bindings) {
        for (AnfBinding b : bindings) {
            if (!isTempName(b.name())) return false;
            if (!isSideEffectFree(b.value())) return false;
        }
        return true;
    }

    /**
     * Binary operators that cannot fail when both operands are minimally
     * encoded numbers (or, for {@code ===} / {@code !==} with result_type
     * "bytes", any byte strings: OP_EQUAL never fails), and whose result is
     * again minimal: OP_ADD / OP_SUB / OP_MUL (the number size limit is out of
     * reach of any practical spend), the comparisons, OP_BOOLAND / OP_BOOLOR.
     * {@code +} on bytes is OP_CAT and is not admitted.
     */
    private static final Set<String> LIFT_SAFE_BIN_OPS =
        Set.of("+", "-", "*", "===", "!==", "<", ">", "<=", ">=", "&&", "||");

    /** OP_NOT and OP_NEGATE: cannot fail on a minimal number, and return one. */
    private static final Set<String> LIFT_SAFE_UNARY_OPS = Set.of("!", "-");

    /**
     * A name no identifier can take: in {@code written}, it marks EVERY
     * parameter as rebound, so condSetupCannotAbort trusts no load_param.
     */
    private static final String LIFT_ALL_PARAMS = "*params";

    /**
     * The {@code written} set a method's prefix starts from. A public method's
     * parameters are the spender's own pushes and its properties come from the
     * deserialized state, so nothing is seeded. A method that is not public (a
     * private helper that stays a {@code method_call}, or the constructor)
     * receives its parameters and the mutable property values from its
     * caller, which may pass a non-minimal number
     * ({@code this.pick(sel, ~d)}, or {@code this.b = ~d} before the call):
     * every parameter and every mutable property counts as rebound. Readonly
     * properties and literals stay trusted.
     */
    private static Set<String> liftSeedWritten(boolean untrusted, List<String> mutable) {
        Set<String> out = new HashSet<>();
        if (untrusted) {
            out.add(LIFT_ALL_PARAMS);
            out.addAll(mutable);
        }
        return out;
    }

    /** The contract's mutable (non-readonly) property names, for liftWrittenNames. */
    private static List<String> liftMutableProps(ContractNode contract) {
        List<String> out = new ArrayList<>();
        for (PropertyNode p : contract.properties()) {
            if (!p.readonly()) out.add(p.name());
        }
        return out;
    }

    /**
     * Adds to {@code into} the names a method prefix may have rebound: every
     * binding that is not a compiler temp (locals, reassigned parameters,
     * merge temps) and every property an {@code update_prop} writes, at any
     * depth. A {@code load_param} or {@code load_prop} of such a name reads
     * whatever was stored there, which need not be a minimal number
     * ({@code d = ~d}, {@code this.b = ~d}). A {@code method_call} (a private
     * helper that stays a call) can write any mutable property, so it counts
     * as writing all of {@code mutable}.
     */
    private static Set<String> liftWrittenNames(List<AnfBinding> bindings, List<String> mutable, Set<String> into) {
        for (AnfBinding b : bindings) {
            if (!isTempName(b.name())) into.add(b.name());
            AnfValue v = b.value();
            if (v instanceof UpdateProp up) {
                into.add(up.name());
            } else if (v instanceof MethodCall) {
                into.addAll(mutable);
            } else if (v instanceof If iv) {
                liftWrittenNames(iv.thenBranch(), mutable, into);
                liftWrittenNames(iv.elseBranch(), mutable, into);
            } else if (v instanceof Loop lv) {
                liftWrittenNames(lv.body(), mutable, into);
            }
        }
        return into;
    }

    /**
     * Whether an else-if's condition setup provably cannot abort the script
     * (F-0169). The lift hoists that setup in front of the whole chain, so it
     * runs on paths where an earlier condition held and the source never
     * evaluates it: {@code if (d == 0) {...} else if (100 / d > 5) {...}}
     * divided by zero for d = 0, and {@code const x = ~d; ... else if (x > 5)}
     * fed a non-minimal number to OP_GREATERTHAN. Fail-closed: every binding
     * must be a literal, a read of a parameter or property that
     * {@code written} shows was not rebound before the chain, or a LIFT_SAFE
     * operator over operands bound earlier in this same setup. Anything else
     * ({@code /}, {@code %}, shifts, bitwise ops, {@code ~}, a {@code @ref}
     * alias, a local, an outer temp, a call) keeps the chain un-lifted: it
     * lowers as a nested {@code if} with declared results, which keeps the
     * condition inside its arm.
     */
    private static boolean condSetupCannotAbort(List<AnfBinding> bindings, Set<String> written) {
        Set<String> own = new HashSet<>();
        for (AnfBinding b : bindings) {
            AnfValue v = b.value();
            boolean ok;
            if (v instanceof LoadConst lc) {
                ok = !(lc.value() instanceof BytesConst bc && bc.hex().startsWith("@ref:"));
            } else if (v instanceof LoadParam lp) {
                ok = !written.contains(lp.name()) && !written.contains(LIFT_ALL_PARAMS);
            } else if (v instanceof LoadProp lp) {
                ok = !written.contains(lp.name());
            } else if (v instanceof BinOp bop) {
                ok = LIFT_SAFE_BIN_OPS.contains(bop.op())
                    && !(bop.op().equals("+") && "bytes".equals(bop.resultType()))
                    && own.contains(bop.left()) && own.contains(bop.right());
            } else if (v instanceof UnaryOp uop) {
                ok = LIFT_SAFE_UNARY_OPS.contains(uop.op()) && own.contains(uop.operand());
            } else {
                ok = false;
            }
            if (!ok) return false;
            own.add(b.name());
        }
        return true;
    }

    private record BranchUpdate(String propName, List<AnfBinding> valueBindings, String valueRef,
                                SourceLocation updateLoc) {}

    private static BranchUpdate extractBranchUpdate(List<AnfBinding> bindings) {
        if (bindings.isEmpty()) return null;
        AnfBinding last = bindings.get(bindings.size() - 1);
        if (!(last.value() instanceof UpdateProp up)) return null;
        List<AnfBinding> valueBindings = new ArrayList<>(bindings.subList(0, bindings.size() - 1));
        if (!allBindingsSideEffectFree(valueBindings)) return null;
        return new BranchUpdate(up.name(), valueBindings, up.value(), last.sourceLoc());
    }

    private static boolean isAssertFalseElse(List<AnfBinding> bindings) {
        if (bindings.isEmpty()) return false;
        AnfBinding last = bindings.get(bindings.size() - 1);
        if (!(last.value() instanceof Assert a)) return false;
        String assertRef = a.value();
        for (AnfBinding b : bindings) {
            if (b.name().equals(assertRef)
                && b.value() instanceof LoadConst lc
                && lc.value() instanceof BoolConst bc
                && !bc.value()) {
                return true;
            }
        }
        return false;
    }

    /**
     * An arm with its declared-results block removed.
     *
     * <p>{@code appendBranchResults} adds exactly {@code 2 * results.size()}
     * trailing bindings to each arm of an {@code if} that declares results.
     * They are a materialisation mechanism, not program logic, and they hide
     * the arm's real shape from this pass. A dispatch chain's deepest {@code
     * if} is nested by definition, so it declares results; without this the
     * enclosing chain stops being recognised and TicTacToe's position dispatch
     * loses the C20 lift (an unspendable {@code move} script).
     */
    private static List<AnfBinding> stripDeclaredResults(
        List<AnfBinding> bindings, List<String> results) {
        int n = results == null ? 0 : results.size();
        if (n == 0) return bindings;
        int cut = Math.max(0, bindings.size() - 2 * n);
        return bindings.subList(0, cut);
    }

    private static List<UpdateBranch> collectUpdateBranches(
        String ifCond, List<AnfBinding> thenBindings, List<AnfBinding> elseBindings, Set<String> written) {
        BranchUpdate thenUpdate = extractBranchUpdate(thenBindings);
        if (thenUpdate == null) return null;

        List<UpdateBranch> branches = new ArrayList<>();
        branches.add(new UpdateBranch(
            new ArrayList<>(), ifCond, thenUpdate.propName(),
            thenUpdate.valueBindings(), thenUpdate.valueRef(), thenUpdate.updateLoc()
        ));

        if (elseBindings.isEmpty()) return null;

        AnfBinding lastElse = elseBindings.get(elseBindings.size() - 1);
        if (lastElse.value() instanceof If innerIf) {
            List<AnfBinding> condSetup = new ArrayList<>(elseBindings.subList(0, elseBindings.size() - 1));
            if (!allBindingsSideEffectFree(condSetup) || !condSetupCannotAbort(condSetup, written)) return null;

            List<UpdateBranch> inner = collectUpdateBranches(
                innerIf.cond(),
                stripDeclaredResults(innerIf.thenBranch(), innerIf.results()),
                stripDeclaredResults(innerIf.elseBranch(), innerIf.results()),
                written
            );
            if (inner == null) return null;

            // Prepend condition setup to first inner branch
            List<AnfBinding> newSetup = new ArrayList<>(condSetup);
            newSetup.addAll(inner.get(0).condSetupBindings);
            UpdateBranch first = inner.get(0);
            inner.set(0, new UpdateBranch(newSetup, first.condRef, first.propName,
                first.valueBindings, first.valueRef, first.updateLoc));
            branches.addAll(inner);
            return branches;
        }

        BranchUpdate elseUpdate = extractBranchUpdate(elseBindings);
        if (elseUpdate != null) {
            branches.add(new UpdateBranch(
                new ArrayList<>(), null, elseUpdate.propName(),
                elseUpdate.valueBindings(), elseUpdate.valueRef(), elseUpdate.updateLoc()
            ));
            return branches;
        }

        if (isAssertFalseElse(elseBindings)) {
            return branches;
        }

        return null;
    }

    // Map temp refs inside an AnfValue.
    // Package-private so the F-003 regression test
    // (UnknownAnfKindTest) can drive this dispatcher directly.
    static AnfValue remapValueRefs(AnfValue value, Map<String, String> nameMap) {
        if (value instanceof LoadProp) return value;
        if (value instanceof LoadParam) return value;
        if (value instanceof GetStateScript) return value;
        if (value instanceof LoadConst lc) {
            if (lc.value() instanceof BytesConst bc && bc.hex().startsWith("@ref:")) {
                String target = bc.hex().substring(5);
                String mapped = nameMap.get(target);
                if (mapped != null) {
                    return new LoadConst(new BytesConst("@ref:" + mapped));
                }
            }
            return value;
        }
        if (value instanceof BinOp bo) {
            return new BinOp(bo.op(),
                mapOr(bo.left(), nameMap), mapOr(bo.right(), nameMap), bo.resultType());
        }
        if (value instanceof UnaryOp uo) {
            return new UnaryOp(uo.op(), mapOr(uo.operand(), nameMap), uo.resultType());
        }
        if (value instanceof Call c) {
            List<String> args = new ArrayList<>(c.args().size());
            for (String a : c.args()) args.add(mapOr(a, nameMap));
            return new Call(c.func(), args);
        }
        if (value instanceof MethodCall mc) {
            List<String> args = new ArrayList<>(mc.args().size());
            for (String a : mc.args()) args.add(mapOr(a, nameMap));
            return new MethodCall(mapOr(mc.object(), nameMap), mc.method(), args);
        }
        if (value instanceof If ifv) {
            return new If(mapOr(ifv.cond(), nameMap), ifv.thenBranch(), ifv.elseBranch(), ifv.results());
        }
        if (value instanceof Loop lp) {
            return new Loop(lp.count(), lp.body(), lp.iterVar(), lp.start(), lp.step());
        }
        if (value instanceof Assert asv) {
            return new Assert(mapOr(asv.value(), nameMap));
        }
        if (value instanceof UpdateProp up) {
            return new UpdateProp(up.name(), mapOr(up.value(), nameMap));
        }
        if (value instanceof CheckPreimage cp) {
            return new CheckPreimage(mapOr(cp.preimage(), nameMap), cp.sighashFlag(), cp.bindingVariant());
        }
        if (value instanceof DeserializeState ds) {
            return new DeserializeState(mapOr(ds.preimage(), nameMap));
        }
        if (value instanceof AddOutput ao) {
            List<String> sv = new ArrayList<>(ao.stateValues().size());
            for (String s : ao.stateValues()) sv.add(mapOr(s, nameMap));
            return new AddOutput(mapOr(ao.satoshis(), nameMap), sv, mapOr(ao.preimage(), nameMap));
        }
        if (value instanceof AddRawOutput ar) {
            return new AddRawOutput(mapOr(ar.satoshis(), nameMap), mapOr(ar.scriptBytes(), nameMap));
        }
        if (value instanceof AddDataOutput ad) {
            return new AddDataOutput(mapOr(ad.satoshis(), nameMap), mapOr(ad.scriptBytes(), nameMap));
        }
        if (value instanceof ArrayLiteral al) {
            List<String> els = new ArrayList<>(al.elements().size());
            for (String e : al.elements()) els.add(mapOr(e, nameMap));
            return new ArrayLiteral(els);
        }
        if (value instanceof RawScript) {
            // Opaque byte span — no SSA operand refs to remap.
            return value;
        }
        // Exhaustiveness guard. If a new ANFValue variant is added without
        // wiring it through this dispatch, fail loudly so the regression is
        // caught at the first call site instead of corrupting downstream IR.
        throw new UnknownAnfKindError(value.kind(), "anf-lower.remapValueRefs");
    }

    private static String mapOr(String s, Map<String, String> nameMap) {
        if (s == null) return null;
        return nameMap.getOrDefault(s, s);
    }

    /**
     * N-261: mirrors the TS reference's {@code dropTerminalIfResults}. A
     * TERMINAL {@code if} (the last binding of a public method body, or
     * recursively of an arm of a terminal {@code if} -- the rule stack lowering
     * uses for terminalAssert) carries no results. Its arms' final asserts are
     * the script's verdict, so nothing reads a merged local afterwards, but the
     * {@code appendBranchResults} block sat AFTER the assert and every tier
     * refused the legal
     * {@code let k = 0n; if (c) { k = 1n; assert(a); } else { k = 2n; assert(b); }}.
     * Strips exactly that block (N {@code __merge$i} copies then N rebinds of
     * LOCAL results) and the results list; any other shape is left alone.
     * Returns the rewritten list (records are immutable).
     */
    static List<AnfBinding> dropTerminalIfResults(List<AnfBinding> bindings) {
        if (bindings == null || bindings.isEmpty()) return bindings;
        AnfBinding last = bindings.get(bindings.size() - 1);
        if (!(last.value() instanceof If node)) return bindings;
        List<AnfBinding> thenArm = node.thenBranch();
        List<AnfBinding> elseArm = node.elseBranch();
        List<String> results = node.results();
        if (results != null && !results.isEmpty()
                && isTerminalResultBlock(thenArm, results) && isTerminalResultBlock(elseArm, results)) {
            int n = results.size();
            thenArm = new ArrayList<>(thenArm.subList(0, thenArm.size() - 2 * n));
            elseArm = new ArrayList<>(elseArm.subList(0, elseArm.size() - 2 * n));
            results = null;
        }
        If rewritten = new If(node.cond(), dropTerminalIfResults(thenArm), dropTerminalIfResults(elseArm), results);
        List<AnfBinding> out = new ArrayList<>(bindings.subList(0, bindings.size() - 1));
        out.add(new AnfBinding(last.name(), rewritten, last.sourceLoc()));
        return out;
    }

    /** True iff {@code arm} ends with exactly the block {@code appendBranchResults} emits for LOCAL results. */
    private static boolean isTerminalResultBlock(List<AnfBinding> arm, List<String> results) {
        int n = results.size();
        if (arm == null || arm.size() < 2 * n) return false;
        List<AnfBinding> block = arm.subList(arm.size() - 2 * n, arm.size());
        for (int i = 0; i < n; i++) {
            String name = results.get(i);
            String temp = AnfValue.MERGED_LOCAL_TEMP_PREFIX + i;
            if (!block.get(i).name().equals(temp) || !isConstStringRef(block.get(i).value(), "@ref:" + name)) return false;
            if (!block.get(n + i).name().equals(name) || !isConstStringRef(block.get(n + i).value(), "@ref:" + temp)) return false;
        }
        return true;
    }

    private static boolean isConstStringRef(AnfValue value, String want) {
        return value instanceof LoadConst lc && lc.value() instanceof BytesConst bc && want.equals(bc.hex());
    }

    static List<AnfBinding> liftBranchUpdateProps(List<AnfBinding> bindings, List<String> mutable, boolean untrusted) {
        final int[] nextIdx = { maxTempIndex(bindings) + 1 };
        List<AnfBinding> result = new ArrayList<>();
        // F-0169: names rebound by the bindings before the current one.
        Set<String> written = liftSeedWritten(untrusted, mutable);

        for (AnfBinding binding : bindings) {
            if (!(binding.value() instanceof If ifv)) {
                liftWrittenNames(List.of(binding), mutable, written);
                result.add(binding);
                continue;
            }

            List<UpdateBranch> branches = collectUpdateBranches(
                ifv.cond(),
                stripDeclaredResults(ifv.thenBranch(), ifv.results()),
                stripDeclaredResults(ifv.elseBranch(), ifv.results()),
                written
            );
            // Only now: the chain's own names are not part of its prefix.
            liftWrittenNames(List.of(binding), mutable, written);

            if (branches == null || branches.size() < 2) {
                result.add(binding);
                continue;
            }

            // F-188: the rewrite replaces this located `if`; keep its location
            // on the shared condition temporaries, and each branch's own update
            // statement location on that branch's synthesized bindings.
            final SourceLocation ifLoc = binding.sourceLoc();

            // Transform: flatten into conditional assignments.
            Map<String, String> nameMap = new LinkedHashMap<>();
            List<String> condRefs = new ArrayList<>();

            for (UpdateBranch branch : branches) {
                for (AnfBinding csb : branch.condSetupBindings) {
                    String newName = "t" + (nextIdx[0]++);
                    nameMap.put(csb.name(), newName);
                    result.add(new AnfBinding(newName, remapValueRefs(csb.value(), nameMap),
                        csb.sourceLoc() != null ? csb.sourceLoc() : ifLoc));
                }
                if (branch.condRef != null) {
                    condRefs.add(nameMap.getOrDefault(branch.condRef, branch.condRef));
                } else {
                    condRefs.add(null);
                }
            }

            // Compute effective condition for each branch.
            List<String> effectiveConds = new ArrayList<>();
            List<String> negatedConds = new ArrayList<>();
            for (int i = 0; i < branches.size(); i++) {
                if (i == 0) {
                    effectiveConds.add(condRefs.get(0));
                    continue;
                }
                for (int j = negatedConds.size(); j < i; j++) {
                    if (condRefs.get(j) == null) continue;
                    String negName = "t" + (nextIdx[0]++);
                    result.add(new AnfBinding(negName,
                        new UnaryOp("!", condRefs.get(j), null), ifLoc));
                    negatedConds.add(negName);
                }
                String andRef = negatedConds.get(0);
                int limit = Math.min(i, negatedConds.size());
                for (int j = 1; j < limit; j++) {
                    String andName = "t" + (nextIdx[0]++);
                    result.add(new AnfBinding(andName,
                        new BinOp("&&", andRef, negatedConds.get(j), null), ifLoc));
                    andRef = andName;
                }
                if (condRefs.get(i) != null) {
                    String finalName = "t" + (nextIdx[0]++);
                    result.add(new AnfBinding(finalName,
                        new BinOp("&&", andRef, condRefs.get(i), null), ifLoc));
                    effectiveConds.add(finalName);
                } else {
                    effectiveConds.add(andRef);
                }
            }

            // 2b. C20 — preserve a dropped terminal `assert(false)` else.
            //
            // collectUpdateBranches transforms a dispatch chain whose branches
            // each end in a single update_prop into this flat conditional-
            // assignment form. When the chain's terminal else is assert(false)
            // it returns the branches WITHOUT a catch-all final branch (every
            // branch keeps a non-null condRef), dropping the abort. But that
            // assert(false) is the ONLY thing rejecting a selector value that
            // matches no branch: without it, an unmatched selector leaves every
            // property at its old value — a spendable NO-OP state continuation
            // instead of a failed script (a funds-safety bug). A real final else
            // (`else { prop = ... }`) instead yields a catch-all branch with
            // condRef == null. So the presence of a null-condRef terminal branch
            // exactly distinguishes the two cases. Re-introduce the abort as
            // assert(cond0 || cond1 || ... || cond_{N-1}) iff the last branch
            // has a non-null condRef (no catch-all).
            boolean hasCatchAllElse = branches.get(branches.size() - 1).condRef == null;
            if (!hasCatchAllElse) {
                String orRef = condRefs.get(0);
                for (int i = 1; i < condRefs.size(); i++) {
                    String orName = "t" + (nextIdx[0]++);
                    result.add(new AnfBinding(orName,
                        new BinOp("||", orRef, condRefs.get(i), null), ifLoc));
                    orRef = orName;
                }
                result.add(new AnfBinding("t" + (nextIdx[0]++),
                    new Assert(orRef), ifLoc));
            }

            // Emit load_old, conditional if-expression, update_prop per branch.
            for (int i = 0; i < branches.size(); i++) {
                UpdateBranch branch = branches.get(i);
                final SourceLocation branchLoc = branch.updateLoc != null ? branch.updateLoc : ifLoc;

                String oldPropRef = "t" + (nextIdx[0]++);
                result.add(new AnfBinding(oldPropRef, new LoadProp(branch.propName), branchLoc));

                Map<String, String> branchMap = new LinkedHashMap<>(nameMap);
                List<AnfBinding> thenBindings = new ArrayList<>();
                for (AnfBinding vb : branch.valueBindings) {
                    String newName = "t" + (nextIdx[0]++);
                    branchMap.put(vb.name(), newName);
                    thenBindings.add(new AnfBinding(newName, remapValueRefs(vb.value(), branchMap),
                        vb.sourceLoc() != null ? vb.sourceLoc() : branchLoc));
                }

                // An arm's VALUE is its LAST binding. valueBindings is
                // everything before the original update_prop, which ends on the
                // assigned value only when that value was computed INSIDE the
                // arm. When the arm assigns something bound outside it — a
                // local, or anything hoisted before the chain — valueBindings
                // does not contain it and is usually empty, so the arm was
                // emitted EMPTY and stack lowering padded it with a zero push:
                // `if (p == 0n) { this.c0 = someLocal; }` compiled to
                // `this.c0 = 0`, silently corrupting state on the MATCHED
                // branch. (TicTacToe's `this.cN = this.turn` escapes only
                // because its load_prop lands inside the arm.)
                //
                // Materialise the value explicitly whenever the arm does not
                // already end on it. When it does — every shape that compiled
                // correctly before — this is a no-op and no bytes move.
                String mappedValueRef = branchMap.getOrDefault(branch.valueRef, branch.valueRef);
                if (thenBindings.isEmpty()
                    || !thenBindings.get(thenBindings.size() - 1).name().equals(mappedValueRef)) {
                    String valueName = "t" + (nextIdx[0]++);
                    thenBindings.add(new AnfBinding(valueName,
                        makeLoadConstString("@ref:" + mappedValueRef), branchLoc));
                }

                String keepName = "t" + (nextIdx[0]++);
                List<AnfBinding> elseBindings = new ArrayList<>();
                elseBindings.add(new AnfBinding(keepName,
                    new LoadConst(new BytesConst("@ref:" + oldPropRef)), branchLoc));

                String condIfRef = "t" + (nextIdx[0]++);
                result.add(new AnfBinding(condIfRef,
                    new If(effectiveConds.get(i), thenBindings, elseBindings), branchLoc));

                String updateName = "t" + (nextIdx[0]++);
                result.add(new AnfBinding(updateName,
                    new UpdateProp(branch.propName, condIfRef), branchLoc));
            }
        }

        return result;
    }
}
