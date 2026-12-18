package main

import (
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
)

// captureMain runs main() from the example's root directory (it reads
// PriceBet.runar.go relative to the cwd) and returns what it printed.
func captureMain(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir("../.."); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	main()
	w.Close()
	os.Stdout = old
	return <-done
}

// F-0692: section 6 is advertised as "Artifact JSON (deployment bundle)" but
// printed a human summary. The section must decode as the artifact, and its
// script must equal the hex printed in section 5.
//
// Proves: the text between the section 6 header and the section 7 header is
// one JSON document that decodes into the artifact, whose script equals the
// hex of section 5 and whose ABI lists the contract's public methods.
// Does not prove: that this hand-built artifact matches the SDK's full
// artifact schema (it carries only version, compiler, contract, abi, script,
// asm), or anything about sections 7-10.
func TestDumpCompiledSection6IsArtifactJSON(t *testing.T) {
	out := captureMain(t)

	sec := func(n string) string {
		re := regexp.MustCompile(`(?m)^  ` + n + `\. .*$`)
		loc := re.FindStringIndex(out)
		if loc == nil {
			t.Fatalf("section %s header not found", n)
		}
		return out[loc[1]:]
	}
	// Section 5: reassemble the hex from the "  0000: <chunk>" lines.
	s5 := sec("5")
	s5 = s5[:strings.Index(s5, "  6. ")]
	lineRe := regexp.MustCompile(`(?m)^  [0-9a-f]{4}: ([0-9a-f]+)$`)
	var hexParts []string
	for _, m := range lineRe.FindAllStringSubmatch(s5, -1) {
		hexParts = append(hexParts, m[1])
	}
	wantHex := strings.Join(hexParts, "")
	if wantHex == "" {
		t.Fatal("no script hex found in section 5")
	}

	// Section 6: everything up to the next separator line + section 7 header.
	s6 := sec("6")
	end := strings.Index(s6, "  7. ")
	if end < 0 {
		t.Fatal("section 7 header not found")
	}
	body := s6[:end]
	// Drop the trailing separator line that precedes the section 7 header.
	if i := strings.LastIndex(body, sep); i >= 0 {
		body = body[:i]
	}
	body = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), sep))

	var a artifact
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		t.Fatalf("section 6 is not artifact JSON: %v\n---\n%s", err, body)
	}
	if rest, _ := io.ReadAll(dec.Buffered()); strings.TrimSpace(string(rest)) != "" {
		t.Fatalf("trailing non-JSON text in section 6: %q", rest)
	}
	if a.Script != wantHex {
		t.Fatalf("artifact script != section 5 hex\n got %s\nwant %s", a.Script, wantHex)
	}
	if a.ContractName != "PriceBet" {
		t.Fatalf("contract name = %q", a.ContractName)
	}
	public := map[string]bool{}
	for _, m := range a.ABI.Methods {
		if m.IsPublic {
			public[m.Name] = true
		}
	}
	if !public["settle"] || !public["cancel"] {
		t.Fatalf("ABI public methods = %v, want settle and cancel", public)
	}
}
