package bn254witness

// F-0104 (CL-DOC-059, GK-BUG-002): the raw witness-assisted Groth16
// verifier, codegen.EmitGroth16VerifierWitnessAssisted, does NOT bind public
// inputs. The prover supplies the prepared-inputs accumulator and the script
// only on-curve checks it, so a UTXO locked with that script is spendable by
// anyone holding an honest proof of ANY statement under the same verifying
// key, and has no owner signature, so a broadcast witness can be re-attached
// to a transaction paying the observer.
//
// Before F-0104, integration/go/helpers exported BuildGroth16WALockingScript,
// which emitted exactly that script and described it as UTXO protection, and
// this package's README quick start and package doc pointed users at it "for
// deploying and spending".
//
// These tests pin the documentation and the importable helper surface:
//
//   - no non-test file in integration/go/helpers calls the raw emitter or
//     defines BuildGroth16WALockingScript (the helper package is importable;
//     a raw-verifier builder may only live in build-tagged _test.go code);
//   - every README mention of the raw emitter or the removed helper sits in a
//     section whose heading carries the unbound-statement warning;
//   - the README quick start teaches the bound path (CompileGroth16WA /
//     `runarc groth16-wa`, BuildFromProofWithInputs, the owner-bound
//     Groth16WAContract) and not the raw one;
//   - the package doc no longer points at the raw helper for deploy/spend
//     and states that the raw variant does not bind public inputs.
//
// What this does NOT prove: that the bound path rejects a proof of another
// statement. That is covered on the script itself by
// compilers/go/compiler/groth16_wa_binding_test.go
// (TestCompileGroth16WA_RejectsProofOfAnUnpinnedStatement). It also does not
// stop a caller from invoking codegen.EmitGroth16VerifierWitnessAssisted
// directly; the emitter's own doc comment carries the SOUNDNESS WARNING, and
// the DSL / --ir paths refuse it (GK-BUG-006).

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const rawEmitterName = "EmitGroth16VerifierWitnessAssisted"
const removedHelperName = "BuildGroth16WALockingScript"

// mentionsRawEmitter reports whether s names the raw emitter, ignoring the
// ...WithMSM variant whose name it prefixes.
func mentionsRawEmitter(s string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], rawEmitterName)
		if j < 0 {
			return false
		}
		end := i + j + len(rawEmitterName)
		if !strings.HasPrefix(s[end:], "WithMSM") {
			return true
		}
		i = end
	}
}

func mentionsRawPath(s string) bool {
	return mentionsRawEmitter(s) || strings.Contains(s, removedHelperName)
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func TestF0104_IntegrationHelpersShipNoRawUnboundLock(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "integration", "go", "helpers")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	scanned := 0
	sawGroth16 := false
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		scanned++
		if name == "groth16.go" {
			sawGroth16 = true
		}
		for i, line := range strings.Split(readFile(t, filepath.Join(dir, name)), "\n") {
			if mentionsRawEmitter(line) && strings.Contains(line, rawEmitterName+"(") {
				t.Errorf("%s:%d calls the raw, statement-unbound %s from importable helper code: %s",
					name, i+1, rawEmitterName, strings.TrimSpace(line))
			}
			if strings.Contains(line, "func "+removedHelperName) {
				t.Errorf("%s:%d defines %s, which deploys the raw, statement-unbound verifier as a UTXO lock",
					name, i+1, removedHelperName)
			}
		}
	}
	if scanned == 0 || !sawGroth16 {
		t.Fatalf("scanned %d non-test files in %s (groth16.go seen: %v): the guard would pass vacuously", scanned, dir, sawGroth16)
	}
}

type mdSection struct {
	heading string
	line    int
	body    []string
}

func splitMarkdownSections(src string) []mdSection {
	secs := []mdSection{{heading: "(preamble)", line: 1}}
	inFence := false
	for i, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(line, "```") {
			inFence = !inFence
		}
		if !inFence && strings.HasPrefix(line, "## ") {
			secs = append(secs, mdSection{heading: line, line: i + 1})
			continue
		}
		secs[len(secs)-1].body = append(secs[len(secs)-1].body, line)
	}
	return secs
}

var unboundHeading = regexp.MustCompile(`(?i)unbound`)

func TestF0104_READMEConfinesRawVerifierToWarnedSection(t *testing.T) {
	src := readFile(t, "README.md")
	secs := splitMarkdownSections(src)
	if len(secs) < 3 {
		t.Fatalf("README.md parsed into %d sections; the guard would pass vacuously", len(secs))
	}

	warned := 0
	for _, s := range secs {
		if unboundHeading.MatchString(s.heading) {
			warned++
			body := strings.Join(s.body, "\n")
			if !strings.Contains(body, "does NOT bind public inputs") {
				t.Errorf("README.md:%d %q is the raw-verifier section but does not say it \"does NOT bind public inputs\"", s.line, s.heading)
			}
			continue
		}
		for k, line := range s.body {
			if mentionsRawPath(line) {
				t.Errorf("README.md section %q (heading at line %d, offset %d) mentions the raw statement-unbound verifier outside a section headed with the unbound warning: %s",
					s.heading, s.line, k+1, strings.TrimSpace(line))
			}
		}
	}
	if warned == 0 && mentionsRawPath(src) {
		t.Errorf("README.md mentions the raw verifier but has no section whose heading carries the unbound-statement warning")
	}

	var quick *mdSection
	for i := range secs {
		if strings.HasPrefix(secs[i].heading, "## Quick start") {
			quick = &secs[i]
			break
		}
	}
	if quick == nil {
		t.Fatalf("README.md has no \"## Quick start\" section")
	}
	qs := strings.Join(quick.body, "\n")
	for _, want := range []string{"CompileGroth16WA", "groth16-wa", "BuildFromProofWithInputs", "NewGroth16WAContract", "CallWithWitness"} {
		if !strings.Contains(qs, want) {
			t.Errorf("README.md quick start does not use the bound path: missing %q", want)
		}
	}
	if strings.Contains(qs, "GenerateWitness(") {
		t.Errorf("README.md quick start builds a raw-layout witness with GenerateWitness; the bound verifier needs BuildFromProofWithInputs")
	}
	if strings.Contains(src, "For deploying and spending, use `integration/go/helpers`") {
		t.Errorf("README.md still directs users to integration/go/helpers for deploying and spending")
	}
}

func TestF0104_PackageDocWarnsRawVariantUnbound(t *testing.T) {
	src := readFile(t, "witness.go")
	idx := strings.Index(src, "\npackage bn254witness")
	if idx < 0 {
		t.Fatalf("witness.go: package clause not found")
	}
	doc := src[:idx]
	if strings.Contains(doc, "helpers/groth16.go for the full deploy/spend flow") || strings.Contains(doc, removedHelperName) {
		t.Errorf("witness.go package doc still points at the raw integration helper for deploy/spend")
	}
	if !strings.Contains(doc, "BuildFromProofWithInputs") {
		t.Errorf("witness.go package doc does not name BuildFromProofWithInputs, the witness layout the deployable verifier uses")
	}
	if mentionsRawEmitter(doc) && !strings.Contains(doc, "does NOT bind public inputs") {
		t.Errorf("witness.go package doc names %s without saying it does NOT bind public inputs", rawEmitterName)
	}
}
