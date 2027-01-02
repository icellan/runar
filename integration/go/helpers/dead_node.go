package helpers

import (
	"fmt"
	"io"
	"os"
	"os/exec"
)

// regtestContainer is the container ./regtest.sh starts when it is given no
// instance name. REGTEST_CONTAINER names another one.
const regtestContainer = "runar-integration-regtest"

// ReportDeadNode writes the node container's exit state and the end of its log
// to w when the SV Node no longer answers. Once the node is gone every later
// test fails with "connection refused", which says nothing about why. Exit 137
// or oom=true is a kill, 139 a segfault, 134 an abort, 0 a shutdown.
// Best effort: a docker error is printed, never returned.
func ReportDeadNode(w io.Writer) {
	if IsTeranode() || IsNodeAvailable() {
		return
	}
	name := os.Getenv("REGTEST_CONTAINER")
	if name == "" {
		name = regtestContainer
	}
	fmt.Fprintf(w, "\n=== the regtest node stopped answering; container %s ===\n", name)
	for _, args := range [][]string{
		{"inspect", "-f", "status={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} finished={{.State.FinishedAt}}", name},
		{"logs", "--tail", "200", name},
	} {
		out, err := exec.Command("docker", args...).CombinedOutput()
		_, _ = w.Write(out)
		if err != nil {
			fmt.Fprintf(w, "docker %s: %v\n", args[0], err)
		}
	}
}
