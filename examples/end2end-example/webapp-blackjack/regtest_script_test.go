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

// F-0701 (CX-BUG-134): when regtest.sh was reached through a symlink, the
// script directory was computed as `cd "$($(pwd)/$(readlink "$0"))"`, which
// EXECUTES the link target as a command inside the command substitution
// instead of using it as a path. The data directory ($DIR/regtest/n1) and the
// forwarded bitcoin-cli arguments ($@) were also unquoted, so paths and
// arguments containing spaces were split.
//
// These tests prove, with a copy of the script in a directory whose name
// contains a space and symlinks to it (absolute and relative targets) from
// another such directory: `start` through the link creates regtest/n1 next to
// the REAL script, passes the data volume to docker as ONE argument, and
// exits 0; and arguments forwarded to bitcoin-cli reach docker unchanged, a
// space inside an argument included. They do not prove the container starts.

func linkedScript(t *testing.T, relative bool) (link, realDir string) {
	t.Helper()
	root := t.TempDir()
	realDir = filepath.Join(root, "real dir")
	linkDir := filepath.Join(root, "link dir")
	for _, d := range []string{realDir, linkDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	src, err := os.ReadFile("regtest.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "regtest.sh"), src, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(realDir, "regtest.sh")
	if relative {
		target = filepath.Join("..", "real dir", "regtest.sh")
	}
	link = filepath.Join(linkDir, "regtest.sh")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	return link, realDir
}

func TestF0701_StartThroughSymlinkInDirectoryWithSpaces(t *testing.T) {
	for name, relative := range map[string]bool{"absolute link target": false, "relative link target": true} {
		t.Run(name, func(t *testing.T) {
			link, realDir := linkedScript(t, relative)
			fd := newFakeDocker(t)
			got, out := fd.runScript(t, link, "0", "start")
			if got != 0 {
				t.Fatalf("regtest.sh start through a symlink exited %d: %s", got, out)
			}
			if _, err := os.Stat(filepath.Join(realDir, "regtest", "n1", "bitcoin.conf")); err != nil {
				t.Fatalf("bitcoin.conf not created next to the real script: %v (output %q)", err, out)
			}
			calls := fd.calls(t)
			if len(calls) != 1 || calls[0][0] != "run" {
				t.Fatalf("want exactly one docker run, got %q", calls)
			}
			var volume string
			for i, a := range calls[0] {
				if a == "--volume" && i+1 < len(calls[0]) {
					volume = calls[0][i+1]
				}
			}
			if !strings.HasSuffix(volume, "real dir/regtest/n1:/data") {
				t.Fatalf("data volume argument = %q, want one argument ending in \"real dir/regtest/n1:/data\" (docker args %q)", volume, calls[0])
			}
		})
	}
}

func TestF0701_ForwardedArgumentsKeepTheirBoundaries(t *testing.T) {
	link, _ := linkedScript(t, false)
	fd := newFakeDocker(t)
	got, out := fd.runScript(t, link, "0", "sendtoaddress", "an address with spaces", "1.5")
	if got != 0 {
		t.Fatalf("exited %d: %s", got, out)
	}
	calls := fd.calls(t)
	want := []string{"exec", "bitcoin-sv-regtest", "bitcoin-cli", "-conf=/data/bitcoin.conf", "sendtoaddress", "an address with spaces", "1.5"}
	if len(calls) != 1 || strings.Join(calls[0], "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("docker args = %q, want %q", calls, want)
	}
}

// F-0211 (review): the settle scripts use opcodes that Chronicle re-enabled
// (OP_2MUL). Without `chronicleactivationheight=1` the demo node may reject
// every settle spend with a disabled opcode.
//
// These tests prove that `start` writes the setting into a new bitcoin.conf,
// and that with an existing conf without it, `start` warns, leaves the file
// alone and still runs the node. They do not prove what a real node does with
// the setting.
func TestF0211_StartActivatesChronicleInNewConf(t *testing.T) {
	link, realDir := linkedScript(t, false)
	fd := newFakeDocker(t)
	got, out := fd.runScript(t, link, "0", "start")
	if got != 0 {
		t.Fatalf("exited %d: %s", got, out)
	}
	conf, err := os.ReadFile(filepath.Join(realDir, "regtest", "n1", "bitcoin.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "\nchronicleactivationheight=1\n") {
		t.Fatalf("new bitcoin.conf does not activate Chronicle at height 1:\n%s", conf)
	}
	if strings.Contains(out, "WARNING") {
		t.Fatalf("start warns about the conf it has just written: %s", out)
	}
}

func TestF0211_StartWarnsAboutConfWithoutChronicle(t *testing.T) {
	for name, tc := range map[string]struct {
		conf string
		warn bool
	}{
		"setting missing":     {"regtest=1\ngenesisactivationheight=1\n", true},
		"setting commented":   {"regtest=1\n#chronicleactivationheight=1\n", true},
		"other height":        {"regtest=1\nchronicleactivationheight=15000\n", true},
		"setting present":     {"regtest=1\nchronicleactivationheight=1\n", false},
		"present, no newline": {"regtest=1\nchronicleactivationheight=1", false},
	} {
		t.Run(name, func(t *testing.T) {
			link, realDir := linkedScript(t, false)
			path := filepath.Join(realDir, "regtest", "n1", "bitcoin.conf")
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(tc.conf), 0o644); err != nil {
				t.Fatal(err)
			}
			fd := newFakeDocker(t)
			got, out := fd.runScript(t, link, "0", "start")
			if got != 0 {
				t.Fatalf("exited %d: %s", got, out)
			}
			if warned := strings.Contains(out, "WARNING") && strings.Contains(out, "chronicleactivationheight=1"); warned != tc.warn {
				t.Fatalf("warned = %v, want %v (output %q)", warned, tc.warn, out)
			}
			if after, err := os.ReadFile(path); err != nil || string(after) != tc.conf {
				t.Fatalf("existing bitcoin.conf was changed: %q, %v", after, err)
			}
			if calls := fd.calls(t); len(calls) != 1 || calls[0][0] != "run" {
				t.Fatalf("want exactly one docker run, got %q", calls)
			}
		})
	}
}
