package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.ContractNode;
import runar.compiler.ir.ast.MethodNode;
import runar.compiler.ir.ast.PropertyNode;

/**
 * F-0193 / F-0255: on .runar.ts, a class member the parser does not use
 * (get/set accessor, {@code async} / {@code override} / generator {@code *}
 * marker, {@code x?:} / {@code x!:} property, untyped property, {@code static}
 * property) never takes the members after it with it, and an accessor is
 * never a contract method.
 *
 * <p>Before the fix this tier's member skipper ran from an unrecognised member
 * to the next {@code ;} outside braces. A getter's {@code ;} is inside its
 * braces, so it ran through every later member: {@code get k() { ... }}
 * between {@code release} and {@code refund} dropped {@code refund} from the
 * script (CL-BUG-181).
 *
 * <p>What this proves: the Java frontend keeps both public methods around each
 * shape, ignores accessors, and refuses a {@code public} accessor, an untyped
 * property and an unknown member shape. What it does NOT prove: the other
 * tiers (their own suites and
 * conformance/negatives/f0193-ts-class-member-skip-parity.test.ts, which also
 * compares the scripts), or anything on chain.
 */
class F0193TsMemberSkipTest {

    private static final String HEAD =
        "import { SmartContract, assert, checkSig } from 'runar-lang';\n"
        + "import type { PubKey, Sig } from 'runar-lang';\n"
        + "export class Escrow extends SmartContract {\n"
        + "  readonly a: PubKey;\n"
        + "  readonly b: PubKey;\n"
        + "  constructor(a: PubKey, b: PubKey) { super(a, b); this.a = a; this.b = b; }\n"
        + "  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n";
    private static final String REFUND = "  public refund(sig: Sig) { assert(checkSig(sig, this.b)); }\n";

    private static String src(String extra, String refund) {
        return HEAD + extra + refund + "}\n";
    }

    private static String src(String extra) {
        return src(extra, REFUND);
    }

    private static ContractNode accepted(String label, String source) {
        try {
            return ParserDispatch.parse(source, "Escrow.runar.ts");
        } catch (ParserDispatch.ParseException e) {
            fail(label + ": unexpected refusal: " + e.getMessage());
            return null;
        }
    }

    private static void refused(String label, String source, String expected) {
        try {
            ParserDispatch.parse(source, "Escrow.runar.ts");
        } catch (ParserDispatch.ParseException e) {
            assertTrue(e.getMessage().contains(expected), label + ": expected '" + expected + "', got: " + e.getMessage());
            return;
        }
        fail(label + ": accepted; it must be refused");
    }

    private static List<String> methods(ContractNode c) {
        List<String> got = new ArrayList<>();
        for (MethodNode m : c.methods()) got.add(m.name() + ":" + m.visibility().canonical());
        return got;
    }

    @Test
    void laterMembersSurviveEveryIgnoredShape() {
        String[][] cases = {
            {"getter", src("  get parties(): PubKey { return this.a; }\n")},
            {"setter", src("  set parties(v: PubKey) { }\n")},
            {"getter body with ; and braces", src("  get k(): bigint { const x = 1n; if (x > 0n) { return x; } return 2n; }\n")},
            {"getter object-type return", src("  get k(): { x: bigint; y: bigint } { return { x: 1n, y: 2n }; }\n")},
            {"getter without body", src("  get k(): bigint;\n")},
            {"static getter", src("  static get k(): bigint { return 1n; }\n")},
            {"static property, no ;", src("  static readonly k: bigint = 1n\n")},
            {"async", src("", REFUND.replace("public ", "public async "))},
            {"override", src("", REFUND.replace("public ", "public override "))},
            {"generator", src("", REFUND.replace("public ", "public *"))},
            {"async generator", src("", REFUND.replace("public ", "public async *"))},
        };
        for (String[] c : cases) {
            assertEquals(List.of("release:public", "refund:public"), methods(accepted(c[0], c[1])), c[0]);
        }
    }

    @Test
    void optionalAndDefinitePropertiesAreProperties() {
        for (String marker : new String[] {"?", "!"}) {
            ContractNode c = accepted(marker, src("").replace("readonly b: PubKey;", "readonly b" + marker + ": PubKey;"));
            List<String> names = new ArrayList<>();
            for (PropertyNode p : c.properties()) names.add(p.name());
            assertEquals(List.of("a", "b"), names, marker);
        }
    }

    @Test
    void publicAccessorIsRefused() {
        String msg = "accessor 'open' is declared public: a get/set accessor is not a contract method "
            + "and never a spending entry point; declare a public method instead";
        refused("public get", src("  public get open() { assert(true); }\n"), msg);
        refused("public set", src("  public set open(v: bigint) { assert(v > 0n); }\n"), msg);
    }

    @Test
    void untypedPropertyIsRefused() {
        for (String decl : new String[] {"  c = 5n;\n", "  c = 5n\n", "  static k = 7n\n"}) {
            refused(decl, src(decl), "must have an explicit type annotation");
        }
    }

    // Review round 2 (findings A, B, C): a body-less accessor without `;`, an
    // object type after `keyof` / `is` / `readonly` in an accessor's return
    // type, and an empty-bodied member with a non-identifier name. Each used
    // to end member parsing silently.
    private static final String RELEASE = "  public release(sig: Sig) { assert(checkSig(sig, this.a)); }\n";

    @Test
    void accessorNeverTakesANeighbour() {
        String[] members = {
            "  get k(): bigint\n", "  set k(v: bigint): void\n", "  get k()\n",
            "  get k(): bigint\n    | ByteString\n", "  get k(): keyof { a: bigint } { }\n",
            "  get k(): this is { a: PubKey } { }\n", "  get k(): readonly { a: bigint }[] { }\n",
        };
        for (String m : members) {
            assertEquals(List.of("release:public", "refund:public"), methods(accepted(m, src(m))), m);
            String before = HEAD.replace(RELEASE, m + RELEASE) + REFUND + "}\n";
            assertEquals(List.of("release:public", "refund:public"), methods(accepted(m, before)), "before: " + m);
        }
    }

    @Test
    void unnamedMemberIsRefused() {
        String[] members = {
            "  'x'() { }\n", "  ['x']() { }\n", "  0() { }\n", "  1n() { }\n", "  *'x'() { }\n",
            "  private 'x'() { }\n", "  'constructor'() { }\n", "  get k(): bigint { return 1n; } { }\n",
            "  get k(): bigint public\n",
        };
        for (String m : members) {
            refused(m, src(m), "");
        }
    }

    // Review round 3 (finding X1): a `public` member typed inside an
    // accessor's brackets was skipped with them, silently losing `refund`.
    @Test
    void memberInsideAccessorBracketsIsRefused() {
        String[][] cases = {
            {"  get k(): bigint { return 1n;\n", "  }\n"}, {"  set k(v: bigint) {\n", "  }\n"},
            {"  private get k(): bigint {\n", "  }\n"}, {"  get k(\n", "  ) { }\n"},
            {"  get k(): {\n", "  } { }\n"}, {"  get k(): [\n", "  ] { }\n"},
        };
        for (String[] c : cases) {
            refused(c[0], HEAD + c[0] + REFUND + c[1] + "}\n",
                "'public' inside a get/set accessor starts a class member; close the accessor's brackets before it");
        }
        String ok = src("  get k(): bigint { const o = { public: 1n }; return o.public; }\n");
        assertEquals(List.of("release:public", "refund:public"), methods(accepted("public as a key", ok)));
    }

    @Test
    void unknownMemberIsRefused() {
        refused("generic method", src("  foo<T>(x: T) { assert(true); }\n"),
            "unsupported class member 'foo': expected a property, a method or the constructor");
    }
}
