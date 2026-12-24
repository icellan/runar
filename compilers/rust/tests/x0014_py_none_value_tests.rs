// X-0014: `None` used as a VALUE in a .runar.py contract is refused with the
// shared text. This tier (like the other six) lexed `None` as `NoneLit` and
// lowered it to the bigint literal 0, so `fee = None; assert_(paid >= fee)`
// compiled as `paid >= 0` (hex 00a2, identical to `fee = 0`) and
// `paid == None` as `paid == 0`.
//
// What this proves: the Rust Python-format parser refuses each value-position
// shape (assignment, typed local, argument, return, comparison, class-level
// property initializer) with the shared text at the line of the `None`, and
// still parses the `-> None` return annotation (the one exemption), True and
// False, and `None` inside comments, a docstring, a bytes literal and an
// identifier. What it does NOT prove: the other tiers or the emitted bytes
// (conformance/negatives/x0014-py-none-value-parity.test.ts).

use runar_compiler_rust::frontend::parser::parse_source;

const WANT: &str = "None is not supported: Rúnar has no null value; initialise with an explicit value";

fn py(body: &str, helper: &str, props: &str, annot: &str) -> String {
    format!(
        "from runar import SmartContract, Bigint, ByteString, public, assert_\n\n\
class U(SmartContract):\n    t: Bigint\n{props}\n    def __init__(self, t: Bigint):\n        super().__init__(t)\n        self.t = t\n{helper}\n    @public\n    def verify(self, paid: Bigint, b: ByteString){annot}:\n{body}\n"
    )
}

fn none_line(src: &str) -> usize {
    src.lines().position(|l| l.contains("None")).map(|i| i + 1).unwrap_or(0)
}

#[test]
fn x0014_py_none_value_refused() {
    let cases = [
        ("fee = None", py("        fee = None\n        assert_(paid >= fee)", "", "", "")),
        ("fee: Bigint = None", py("        fee: Bigint = None\n        assert_(paid >= fee)", "", "", "")),
        ("argument", py("        assert_(paid >= self.f(None))", "\n    def f(self, x: Bigint) -> Bigint:\n        return x\n", "", "")),
        ("return None", py("        assert_(paid >= self.f())", "\n    def f(self) -> Bigint:\n        return None\n", "", "")),
        ("paid == None", py("        assert_(paid == None)", "", "", "")),
        ("class-level", py("        assert_(paid >= self.fee)", "", "    fee: Bigint = None\n", "")),
    ];
    for (label, src) in cases.iter() {
        let r = parse_source(src, Some("U.runar.py"));
        let msgs: Vec<String> = r.errors.iter().map(|d| d.message.clone()).collect();
        let d = r
            .errors
            .iter()
            .find(|d| d.message == WANT)
            .unwrap_or_else(|| panic!("{}: want {:?}, got {:?}", label, WANT, msgs));
        let line = d.loc.as_ref().map(|l| l.line).unwrap_or(0);
        assert_eq!(line, none_line(src), "{}: diagnostic line", label);
    }
}

#[test]
fn x0014_py_none_controls_accepted() {
    let cases = [
        ("public -> None", py("        assert_(paid >= 0)", "", "", " -> None")),
        ("private -> None", py("        self.g(paid)\n        assert_(paid >= 0)", "\n    def g(self, a: Bigint) -> None:\n        assert_(a >= 0)\n", "", "")),
        ("True/False", py("        assert_(True)\n        assert_(not False)\n        fee = 0\n        assert_(paid >= fee)", "", "", "")),
        ("comments etc", py("        \"\"\"None again\"\"\"\n        none_fee = 0  # None\n        assert_(b != b\"None\")\n        assert_(paid >= none_fee)", "", "", "")),
    ];
    for (label, src) in cases.iter() {
        let r = parse_source(src, Some("U.runar.py"));
        let msgs: Vec<String> = r.errors.iter().map(|d| d.message.clone()).collect();
        assert!(msgs.is_empty(), "{}: unexpected errors {:?}", label, msgs);
        assert!(r.contract.is_some(), "{}: no contract", label);
    }
}
