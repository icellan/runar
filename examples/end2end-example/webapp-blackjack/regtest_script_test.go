package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// regtest.sh drives a Docker container, so these tests put a fake `docker` on
// PATH that records its arguments (NUL separated, so an argument containing a
// space or a newline stays one record) and exits with FAKE_DOCKER_EXIT.
//
// What they prove: see each test. What they do not prove: anything about a
// real Docker daemon or bitcoind; the script itself is run with the system
// bash, as users run it.

type fakeDocker struct {
	bin  string // directory to put on PATH
	args string // file the fake docker appends its arguments to
}

func newFakeDocker(t *testing.T) *fakeDocker {
	t.Helper()
	dir := t.TempDir()
	args := filepath.Join(dir, "docker.args")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\0' \"$a\" >> \"" + args + "\"; done\nprintf '\\n' >> \"" + args + "\"\nexit \"${FAKE_DOCKER_EXIT:-0}\"\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return &fakeDocker{bin: dir, args: args}
}

// calls returns each docker invocation as its argument list.
func (f *fakeDocker) calls(t *testing.T) [][]string {
	t.Helper()
	raw, err := os.ReadFile(f.args)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatal(err)
	}
	var out [][]string
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var call []string
		for _, a := range bytes.Split(bytes.TrimSuffix(line, []byte{0}), []byte{0}) {
			call = append(call, string(a))
		}
		out = append(out, call)
	}
	return out
}

// runScript runs script with args under the fake docker and returns the exit
// status.
func (f *fakeDocker) runScript(t *testing.T, script string, dockerExit string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+f.bin+string(os.PathListSeparator)+os.Getenv("PATH"), "FAKE_DOCKER_EXIT="+dockerExit)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err == nil {
		return 0, out.String()
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), out.String()
	}
	t.Fatalf("run %s: %v", script, err)
	return -1, ""
}

// F-0700 (CX-BUG-133): the `stop` branch ran `docker exec ... stop` and then
// `exit 0` whatever the result, so the wrapper reported success when the node
// had not stopped (container missing, daemon down).
//
// This test proves: the exit status of the docker command reaches the
// wrapper's own exit status, for a failing command and a succeeding one, and
// that the container's bitcoin-cli stop is what was invoked.
func TestF0700_StopPropagatesDockerExitStatus(t *testing.T) {
	for _, tc := range []struct {
		dockerExit string
		want       int
	}{{"0", 0}, {"1", 1}, {"3", 3}} {
		t.Run("docker exit "+tc.dockerExit, func(t *testing.T) {
			fd := newFakeDocker(t)
			got, out := fd.runScript(t, "regtest.sh", tc.dockerExit, "stop")
			if got != tc.want {
				t.Fatalf("regtest.sh stop exited %d with docker exiting %s, want %d (output %q)", got, tc.dockerExit, tc.want, out)
			}
			calls := fd.calls(t)
			if len(calls) != 1 || !strings.Contains(strings.Join(calls[0], " "), "exec bitcoin-sv-regtest bitcoin-cli") ||
				calls[0][len(calls[0])-1] != "stop" {
				t.Fatalf("unexpected docker invocation: %q", calls)
			}
		})
	}
}
