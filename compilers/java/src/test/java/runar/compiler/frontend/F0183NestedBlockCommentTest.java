package runar.compiler.frontend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import runar.compiler.ir.ast.MethodNode;

// F-0183 (CL-BUG-142): .runar.rs and .runar.move block comments nest, as in
// rustc and the Move compiler.
//
// Pre-fix, both lexers ended a block comment at the first `*/`. A method
// commented out around an inner comment (`/* x /* y */ <method> */`) was
// lexed as live code and became a public spending entry point; with an
// `assert!(true)` body it compiled to an always-true dispatch arm in every
// tier. An unclosed `/*` was accepted silently.
//
// What this proves: the commented-out `debug` method is not in the parsed
// method list on either surface (only `unlock` is); boundary shapes (`/*/`,
// `/**/`, a `/*` inside a line comment) lex as rustc does; an unclosed
// comment is refused with "unterminated block comment" at the line and
// 0-based column of the outermost `/*`.
// What it does not prove: the emitted bytes and the other six tiers
// (conformance/negatives/f0183-nested-block-comment-parity.test.ts pins those
// against the control contract, fold ON and OFF).
class F0183NestedBlockCommentTest {

    private static final String MSG = "unterminated block comment";
    private static final String RS = "RsNest2.runar.rs";
    private static final String MV = "MvNest.runar.move";

    private static final String RS_HEAD = String.join("\n", List.of(
        "use runar::prelude::*;",
        "#[runar::contract]",
        "pub struct RsNest2 {",
        "    #[readonly]",
        "    pub pk: PubKey,",
        "}",
        "impl RsNest2 {",
        "    pub fn unlock(&self, sig: &Sig) {",
        "        assert!(check_sig(sig, self.pk));",
        "    }",
        "}",
        ""));

    private static final String RS_DEBUG = String.join("\n", List.of(
        "impl RsNest2 {",
        "    pub fn debug(&self) {",
        "        assert!(true);",
        "    }",
        "}",
        ""));

    private static String mv(String inner) {
        return String.join("\n", List.of(
            "module MvNest {",
            "    use runar::types::{PubKey, Sig};",
            "    use runar::crypto::{check_sig};",
            "",
            "    struct MvNest {",
            "        pk: PubKey,",
            "    }",
            "",
            "    public fun unlock(contract: &MvNest, sig: Sig) {",
            "        assert!(check_sig(sig, contract.pk), 0);",
            "    }",
            "")) + inner + "}\n";
    }

    private static final String MV_DEBUG = String.join("\n", List.of(
        "    public fun debug(contract: &MvNest) {",
        "        assert!(true, 0);",
        "    }",
        ""));

    private static List<String> methods(String source, String file) throws Exception {
        return ParserDispatch.parse(source, file).methods().stream().map(MethodNode::name).toList();
    }

    private static String refusal(String source, String file) {
        try {
            ParserDispatch.parse(source, file);
            return null;
        } catch (ParserDispatch.ParseException e) {
            return e.getMessage();
        }
    }

    @Test
    void nestedCommentHidesMethod() throws Exception {
        Map<String, String[]> cases = new LinkedHashMap<>();
        cases.put("rs probe", new String[] {RS_HEAD + "/* disabled /* nested */\n" + RS_DEBUG + "// */\n", RS});
        cases.put("rs three deep", new String[] {RS_HEAD + "/* a /* b /* c */ d */\n" + RS_DEBUG + "*/\n", RS});
        cases.put("rs doc comment", new String[] {RS_HEAD + "/** doc /* inner */\n" + RS_DEBUG + "*/\n", RS});
        cases.put("rs /*/ opens", new String[] {RS_HEAD + "/* /*/ */\n" + RS_DEBUG + "*/\n", RS});
        cases.put("rs /**/ closed", new String[] {"/**/" + RS_HEAD + "/***/\n", RS});
        cases.put("rs // in block", new String[] {RS_HEAD + "/* // */\n", RS});
        cases.put("move probe", new String[] {mv("    /* disabled /* nested */\n" + MV_DEBUG + "    // */\n"), MV});
        cases.put("move /*/ opens", new String[] {mv("    /* /*/ */\n" + MV_DEBUG + "    */\n"), MV});
        for (Map.Entry<String, String[]> e : cases.entrySet()) {
            assertEquals(List.of("unlock"), methods(e.getValue()[0], e.getValue()[1]), e.getKey());
        }
    }

    @Test
    void lineCommentOpenerIsNotAComment() throws Exception {
        assertEquals(List.of("unlock", "debug"), methods(RS_HEAD + "// /* not an opener\n" + RS_DEBUG, RS));
    }

    @Test
    void unterminatedBlockCommentIsRefused() {
        Map<String, String[]> cases = new LinkedHashMap<>();
        cases.put("rs plain", new String[] {RS_HEAD + "/* tail", RS, "12:0"});
        cases.put("rs one level open", new String[] {RS_HEAD + "/* a /* b */\n", RS, "12:0"});
        cases.put("rs lone opener", new String[] {RS_HEAD + "/*", RS, "12:0"});
        cases.put("rs in a body", new String[] {RS_HEAD.replaceFirst("assert!\\(check_sig", "/* assert!(check_sig"), RS, "9:8"});
        cases.put("move plain", new String[] {mv("") + "/* tail", MV, "13:0"});
        cases.put("move one level open", new String[] {mv("") + "/* a /* b */\n", MV, "13:0"});
        cases.put("move in a body", new String[] {mv("").replaceFirst("assert!\\(check_sig", "/* assert!(check_sig"), MV, "10:8"});
        for (Map.Entry<String, String[]> e : cases.entrySet()) {
            String[] c = e.getValue();
            String msg = refusal(c[0], c[1]);
            assertNotNull(msg, e.getKey() + ": accepted");
            String want = c[1] + ":" + c[2] + ": " + MSG;
            assertTrue(msg.contains(want), e.getKey() + ": want " + want + ", got " + msg);
        }
    }
}
