//! F-0254: on `.runar.py` and `.runar.rb` a source-level `this` is an ordinary
//! name. This tier folded `this.x` into the contract property there, so it
//! compiled `this.count = v` and `this.arr[1]` while other tiers refused them.
//!
//! Proves: each such write and element use is refused in this tier, and a
//! scalar read keeps the control's script. Does not prove: the other tiers
//! (see conformance/negatives/f0254-bare-this-target-parity.test.ts).

use runar_compiler_rust::compile_from_source_str;

const RB: &str = r#"require 'runar'

class P < Runar::StatefulSmartContract
  prop :count, Bigint
  prop :arr, FixedArray[Bigint, 3], default: [0, 0, 0]

  def initialize(count)
    super(count)
    @count = count
  end

  runar_public
  def go
    STMT
  end
end
"#;

const PY: &str = r#"from runar import StatefulSmartContract, Bigint, FixedArray, public


class P(StatefulSmartContract):
    count: Bigint
    arr: FixedArray[Bigint, 3] = [0, 0, 0]

    def __init__(self, count: Bigint):
        super().__init__(count)
        self.count = count

    @public
    def go(self):
        STMT
"#;

const SURFACES: [(&str, &str, &str); 2] = [("P.runar.rb", RB, "@"), ("P.runar.py", PY, "self.")];
const SENTENCE: &str = "Invalid assignment target: only a local variable";

fn script(file: &str, wrap: &str, stmt: &str) -> Result<String, String> {
    compile_from_source_str(&wrap.replace("STMT", stmt), Some(file)).map(|a| a.script)
}

#[test]
fn f0254_writes_are_refused() {
    for (file, wrap, recv) in SURFACES {
        for stmt in [format!("this.count = {recv}count + 1"), "this.count += 1".to_string()] {
            let err = script(file, wrap, &stmt).expect_err(&format!("{file}: `{stmt}` compiled"));
            assert!(err.contains(SENTENCE), "{file}: `{stmt}`: {err}");
        }
    }
}

#[test]
fn f0254_element_uses_are_refused() {
    for (file, wrap, recv) in SURFACES {
        for stmt in ["this.arr[1] = 5".to_string(), format!("{recv}count = this.arr[1]")] {
            script(file, wrap, &stmt.replace("this.", recv)).expect("the control compiles");
            script(file, wrap, &stmt).expect_err(&format!("{file}: `{stmt}` compiled"));
        }
    }
}

#[test]
fn f0254_scalar_read_keeps_the_control_script() {
    for (file, wrap, recv) in SURFACES {
        let control = script(file, wrap, &format!("{recv}count = {recv}count + 1")).unwrap();
        assert_eq!(script(file, wrap, &format!("{recv}count = this.count + 1")).unwrap(), control);
    }
}

const AFFINE_RB: &str = r#"require 'runar'

class A < Runar::SmartContract
  prop :sig, Sig, readonly: true
  prop :pk, PubKey, readonly: true

  def initialize(sig, pk)
    super(sig, pk)
    @sig = sig
    @pk = pk
  end

  runar_public a: PubKey
  def unlock(a)
    assert check_sig(FIRST, @pk)
    assert check_sig(SECOND, a)
  end
end
"#;

const AFFINE_PY: &str = r#"from runar import SmartContract, Sig, PubKey, public, assert_, check_sig


class A(SmartContract):
    sig: Sig
    pk: PubKey

    def __init__(self, sig: Sig, pk: PubKey):
        super().__init__(sig, pk)
        self.sig = sig
        self.pk = pk

    @public
    def unlock(self, a: PubKey):
        assert_(check_sig(FIRST, self.pk))
        assert_(check_sig(SECOND, a))
"#;

/// A Sig property may be consumed once, however each use is spelled.
#[test]
fn f0254_a_sig_property_is_consumed_once() {
    for (file, src, own) in [("A.runar.rb", AFFINE_RB, "@sig"), ("A.runar.py", AFFINE_PY, "self.sig")] {
        for (first, second) in [("this.sig", "this.sig"), (own, "this.sig"), ("this.sig", own)] {
            let err = script(file, &src.replace("FIRST", first).replace("SECOND", second), "")
                .expect_err(&format!("{file}: {first} then {second} compiled"));
            assert!(err.contains("affine value 'this.sig' has already been consumed"), "{file}: {err}");
        }
    }
}
