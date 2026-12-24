package frontend

import (
	"testing"

	"github.com/icellan/runar/compilers/go/ir"
)

// F-0027 — `liftBranchUpdateProps` flattens an if/else chain whose arms each
// end in a property write, copying every arm's prefix bindings under FRESH temp
// names. A local reassigned inside an arm (`k = p + 5n`) is a prefix binding
// named `k`; once renamed it no longer rebinds `k`, and the `if` the lift
// replaces declared no results, so code after the chain read the pre-branch
// value on every path (a guard bypass in `step`, an unspendable `step2`).
//
// The fix refuses to lift an arm whose prefix binds anything but a compiler
// temp, so the `if` survives and merges the local like any other.
//
// What this proves: in this tier's ANF, each method below still carries a
// binding NAMED after its reassigned local inside an arm of a surviving `if`
// (before the fix there was none: the rebind had become an anonymous temp),
// and a chain with no such rebind is still lifted.
// What it does NOT prove: that the script executes correctly. That is
// packages/runar-testing/src/__tests__/f0027-lift-drops-local-rebind-vm.test.ts
// for the TS tier, with cross-tier byte identity carrying it here.
const f0027Lift3 = `
class Lift3 extends StatefulSmartContract {
  a: bigint;
  constructor(a: bigint) { super(a); this.a = a; }

  public step(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      k = p + 5n;
      this.a = 1n;
    } else {
      this.a = 2n;
    }
    assert(k === want);
  }

  public step2(c: bigint) {
    let ok = false;
    if (c === 0n) {
      ok = true;
      this.a = 1n;
    } else {
      ok = true;
      this.a = 2n;
    }
    assert(ok);
  }

  public step3(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      this.a = 1n;
    } else {
      k = p + 7n;
      if (c === 1n) {
        this.a = 2n;
      } else {
        this.a = 3n;
      }
    }
    assert(k === want);
  }

  public step4(c: bigint, p: bigint, want: bigint) {
    let k = p;
    if (c === 0n) {
      this.a = 1n;
    } else if (c === 1n) {
      k = p + 7n;
      this.a = 2n;
    } else {
      this.a = 3n;
    }
    assert(k === want);
  }

  public pure(c: bigint) {
    if (c === 0n) {
      this.a = 1n;
    } else {
      this.a = 2n;
    }
  }
}
`

// f0027ArmBinds reports whether any `if` arm in bindings (at any depth) holds a
// binding called name.
func f0027ArmBinds(bindings []ir.ANFBinding, name string, inArm bool) bool {
	for _, b := range bindings {
		if inArm && b.Name == name {
			return true
		}
		if b.Value.Kind == "if" {
			if f0027ArmBinds(b.Value.Then, name, true) || f0027ArmBinds(b.Value.Else, name, true) {
				return true
			}
		}
	}
	return false
}

func f0027Method(t *testing.T, program *ir.ANFProgram, name string) *ir.ANFMethod {
	t.Helper()
	for i := range program.Methods {
		if program.Methods[i].Name == name {
			return &program.Methods[i]
		}
	}
	t.Fatalf("method %s not found", name)
	return nil
}

func TestF0027LiftKeepsLocalReassignedInArm(t *testing.T) {
	contract, _ := mustLowerToANF(t, f0027Lift3)
	program := LowerToANF(contract)

	for _, tc := range []struct{ method, local string }{
		{"step", "k"},
		{"step2", "ok"},
		{"step3", "k"},
		{"step4", "k"},
	} {
		m := f0027Method(t, program, tc.method)
		if !f0027ArmBinds(m.Body, tc.local, false) {
			t.Errorf("%s: no `if` arm rebinds local %q — the branch lift renamed the "+
				"reassignment to a temp, so code after the chain reads the stale value",
				tc.method, tc.local)
		}
	}
}

// Control: a chain whose arms bind only temps is still flattened into a
// top-level update_prop fed by an `if`.
func TestF0027LiftStillFiresWithoutALocalRebind(t *testing.T) {
	contract, _ := mustLowerToANF(t, f0027Lift3)
	program := LowerToANF(contract)
	m := f0027Method(t, program, "pure")

	byName := map[string]ir.ANFValue{}
	for _, b := range m.Body {
		byName[b.Name] = b.Value
	}
	for _, b := range m.Body {
		if b.Value.Kind == "update_prop" {
			if producer, ok := byName[b.Value.ValueRef]; ok && producer.Kind == "if" {
				return
			}
		}
	}
	t.Fatal("pure: the chain was not lifted (no top-level update_prop fed by an `if`)")
}
