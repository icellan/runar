package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/icellan/runar/compilers/go/frontend"
)

func postCompileFrom(client, source string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"lang": "ts", "source": source})
	req := httptest.NewRequest(http.MethodPost, "/api/compile", bytes.NewReader(body))
	req.RemoteAddr = client + ":4000"
	rec := httptest.NewRecorder()
	handleCompile(rec, req)
	return rec
}

// blockCompiles replaces the compiler with one that does not return until the
// test ends, and reports how many were started.
func blockCompiles(t *testing.T) *atomic.Int32 {
	t.Helper()
	origTimeout, origFn := compileTimeout, compileSourceFn
	release := make(chan struct{})
	started, finished := new(atomic.Int32), new(atomic.Int32)
	t.Cleanup(func() {
		close(release)
		for finished.Load() != started.Load() {
			time.Sleep(time.Millisecond)
		}
		compileTimeout, compileSourceFn = origTimeout, origFn
		waitForFreeSlots(t)
	})
	compileTimeout = 10 * time.Millisecond
	compileSourceFn = func([]byte, string) (string, string, json.RawMessage, []frontend.Diagnostic, error) {
		started.Add(1)
		defer finished.Add(1)
		<-release
		return "", "", nil, nil, nil
	}
	return started
}

// waitForFreeSlots takes every slot and gives them back: that proves they are
// free, and orders the finished compiles before the caller restores the hooks.
func waitForFreeSlots(t *testing.T) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for i := 0; i < maxConcurrentCompiles; i++ {
		select {
		case compileSlots <- struct{}{}:
		case <-deadline:
			t.Fatalf("%d compile slots still held", len(compileSlots)-i)
		}
	}
	for i := 0; i < maxConcurrentCompiles; i++ {
		<-compileSlots
	}
}

// F-0865: every request started its own compiler goroutine and the deadline
// only stopped the handler waiting, so abandoned compiles piled up without
// bound.
func TestCompile_ActiveCompilesStayWithinTheLimit(t *testing.T) {
	started := blockCompiles(t)
	for i := 0; i < maxConcurrentCompiles+3; i++ {
		if rec := postCompileFrom(fmt.Sprintf("10.0.0.%d", i), "class C {}"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("request %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if got := int(started.Load()); got > maxConcurrentCompiles {
		t.Fatalf("%d compiles running, limit %d", got, maxConcurrentCompiles)
	}
}

// One client cannot hold every slot.
func TestCompile_OneCompileInFlightPerClient(t *testing.T) {
	blockCompiles(t)
	postCompileFrom("10.0.0.1", "class C {}")
	if rec := postCompileFrom("10.0.0.1", "class C {}"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second compile of one client: %d %s", rec.Code, rec.Body.String())
	}
	if rec := postCompileFrom("10.0.0.2", "class C {}"); rec.Code == http.StatusTooManyRequests {
		t.Fatalf("another client was refused: %s", rec.Body.String())
	}
}

// A compile that never finishes is killed at the deadline, so its slot comes
// back. Holding it until the compile returned let two pathological sources
// disable the playground for good.
func TestCompile_AHungCompileIsKilledAndItsSlotReclaimed(t *testing.T) {
	origTimeout, origCmd := compileTimeout, compileChildCommand
	t.Cleanup(func() { compileTimeout, compileChildCommand = origTimeout, origCmd })
	compileTimeout = 200 * time.Millisecond
	compileChildCommand = func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "sleep", "600")
	}

	for i := 0; i < maxConcurrentCompiles+3; i++ {
		rec := postCompileFrom(fmt.Sprintf("10.0.1.%d", i), "class C {}")
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "compile exceeded") {
			t.Fatalf("request %d: %d %s", i, rec.Code, rec.Body.String())
		}
		waitForFreeSlots(t)
	}

	compileTimeout, compileChildCommand = origTimeout, origCmd
	if rec := postCompileFrom("10.0.1.9", p2pkhSource); rec.Code != http.StatusOK {
		t.Fatalf("a normal compile afterwards: %d %s", rec.Code, rec.Body.String())
	}
}

// The compile process gives up its memory budget instead of taking the host's.
func TestCompile_AProcessOverItsMemoryBudgetIsStopped(t *testing.T) {
	orig := compileMemoryLimit
	t.Cleanup(func() { compileMemoryLimit = orig })
	compileMemoryLimit = 1

	rec := postCompileFrom("10.0.2.1", p2pkhSource)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "memory") {
		t.Fatalf("want a 400 naming the memory limit, got %d %s", rec.Code, rec.Body.String())
	}
}

// A client that has its answer can compile again at once: the slot is released
// before the result is sent, not after.
func TestCompile_SlotIsFreeWhenTheResponseArrives(t *testing.T) {
	origFn := compileSourceFn
	t.Cleanup(func() { waitForFreeSlots(t); compileSourceFn = origFn })
	compileSourceFn = func([]byte, string) (string, string, json.RawMessage, []frontend.Diagnostic, error) {
		return "00", "", nil, nil, nil
	}
	for i := 0; i < 2000; i++ {
		if rec := postCompileFrom("10.0.3.1", "class C {}"); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
}

// The child ends itself at its deadline, so a server that dies does not leave a
// runaway compile behind. Its stdin stays open and nobody kills it here.
func TestCompile_TheChildEndsItselfWithoutItsParent(t *testing.T) {
	origTimeout := compileTimeout
	t.Cleanup(func() { compileTimeout = origTimeout })
	compileTimeout = 200 * time.Millisecond

	cmd := compileChildCommand(context.Background())
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
		if code := cmd.ProcessState.ExitCode(); code != deadlineExitCode {
			t.Fatalf("exit code %d, want %d", code, deadlineExitCode)
		}
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		t.Fatal("the child outlived its deadline")
	}
}

// stalledWriter is a client that does not read its response.
type stalledWriter struct {
	*httptest.ResponseRecorder
	writing, read chan struct{}
}

func (w stalledWriter) Write(p []byte) (int, error) {
	w.writing <- struct{}{}
	<-w.read
	return w.ResponseRecorder.Write(p)
}

// An unsent result stays in the server's memory, so it keeps its slot.
func TestCompile_SlotIsHeldUntilTheResponseIsWritten(t *testing.T) {
	origFn := compileSourceFn
	read := make(chan struct{})
	var handlers sync.WaitGroup
	t.Cleanup(func() {
		close(read)
		handlers.Wait()
		waitForFreeSlots(t)
		compileSourceFn = origFn
	})
	compileSourceFn = func([]byte, string) (string, string, json.RawMessage, []frontend.Diagnostic, error) {
		return "00", "", nil, nil, nil
	}

	for i := 0; i < maxConcurrentCompiles; i++ {
		w := stalledWriter{httptest.NewRecorder(), make(chan struct{}, 8), read}
		req := httptest.NewRequest(http.MethodPost, "/api/compile",
			strings.NewReader(`{"lang":"ts","source":"class C {}"}`))
		req.RemoteAddr = fmt.Sprintf("10.0.4.%d:4000", i)
		handlers.Add(1)
		go func() {
			defer handlers.Done()
			handleCompile(w, req)
		}()
		select {
		case <-w.writing:
		case <-time.After(5 * time.Second):
			t.Fatalf("request %d never wrote its response", i)
		}
	}
	if rec := postCompileFrom("10.0.4.0", "class C {}"); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("same client with an unread response: %d %s", rec.Code, rec.Body.String())
	}
	if rec := postCompileFrom("10.0.4.9", "class C {}"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("every slot holds an unread response: %d %s", rec.Code, rec.Body.String())
	}
}
