package runar

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// F-0447: the shared sdk-output fixture carries bigint initialValues above 2^53
// as "...n" strings, as the TS compiler writes them. The Go compiler writes the
// same values as bare JSON numbers, which Go read as float64: it deployed the
// rounded neighbours. Both spellings must give the shared locking script, whose
// expected bytes all SDKs have to match.
//
// Does not prove: calls, or bare numbers in the other SDKs (TS refuses them).
func TestF0447_BareNumbersMatchSharedLockingScript(t *testing.T) {
	const dir = "../../conformance/sdk-output/tests/state-initializer-above-2p53/"
	raw, err := os.ReadFile(dir + "input.json")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile(dir + "expected-locking.hex")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(string(expected))
	tail := "6a" + "0100000000000010" + "0100000000002080" + "0100000000002000" + "ffffffffffffffff" + zeroOutpointHash
	if !strings.HasSuffix(want, tail) {
		t.Fatalf("the shared script does not end with the declared state %s", tail)
	}

	var input struct {
		Artifact map[string]json.RawMessage `json:"artifact"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	strs := string(input.Artifact["stateFields"])
	// Rewritten as text: decoding the numbers here would round them.
	quoted := regexp.MustCompile(`"(-?\d+)n"`)
	if n := len(quoted.FindAllString(strs, -1)); n != 4 {
		t.Fatalf("want 4 string initial values, got %d", n)
	}
	for name, fields := range map[string]string{
		"strings":      strs,
		"bare numbers": quoted.ReplaceAllString(strs, "$1"),
	} {
		t.Run(name, func(t *testing.T) {
			input.Artifact["stateFields"] = json.RawMessage(fields)
			data, err := json.Marshal(input.Artifact)
			if err != nil {
				t.Fatal(err)
			}
			var art RunarArtifact
			if err := json.Unmarshal(data, &art); err != nil {
				t.Fatal(err)
			}
			if got := NewRunarContract(&art, nil).GetLockingScript(); got != want {
				t.Errorf("locking script differs from the shared vector:\n got ...%s\nwant ...%s", got[len(got)-80:], tail)
			}
		})
	}
}
