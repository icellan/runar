package helpers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A fake docker on PATH stands in for the container, so this proves what is
// asked and printed, not what a real dead node logs.
func TestReportDeadNode(t *testing.T) {
	bin := t.TempDir()
	fake := "#!/bin/sh\necho \"docker $*\"\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("REGTEST_CONTAINER", "")

	stubNode(t, map[string]string{"getblockchaininfo": okBody(`{"chain":"regtest"}`)})
	var out strings.Builder
	ReportDeadNode(&out)
	if out.Len() != 0 {
		t.Fatalf("a live node must print nothing, got:\n%s", out.String())
	}

	t.Setenv("RPC_URL", "http://127.0.0.1:1") // nothing listens there
	ReportDeadNode(&out)
	for _, want := range []string{"docker inspect", "exit={{.State.ExitCode}}", "docker logs --tail 200 " + regtestContainer} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("report lacks %q:\n%s", want, out.String())
		}
	}
}
