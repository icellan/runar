package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"time"

	"github.com/icellan/runar/compilers/go/frontend"
)

// The playground compiles each request in a child process of this binary. The
// compiler has no cancellation hook, so a process is the only thing that can be
// stopped at the deadline, with its memory (F-0865).

// compileChildEnv marks the child; its value is the child's memory budget.
// compileDeadlineEnv is how long the child may live, in case no parent is left
// to kill it.
const (
	compileChildEnv    = "PRICEBET_COMPILE_CHILD"
	compileDeadlineEnv = "PRICEBET_COMPILE_DEADLINE"
)

const (
	memoryExitCode   = 3
	deadlineExitCode = 4
)

// compileMemoryLimit is the memory one compile may take from the OS.
var compileMemoryLimit uint64 = 1 << 30

var errCompileTimeout = errors.New("compile exceeded its time limit")

// compileChildCommand starts the child. A variable so tests can substitute a
// process that never finishes.
var compileChildCommand = func(ctx context.Context) *exec.Cmd {
	self, err := os.Executable()
	if err != nil {
		self = os.Args[0]
	}
	cmd := exec.CommandContext(ctx, self)
	// The second longer lets a living parent kill first and report the timeout.
	cmd.Env = append(os.Environ(),
		compileChildEnv+"="+strconv.FormatUint(compileMemoryLimit, 10),
		compileDeadlineEnv+"="+(compileTimeout+time.Second).String())
	return cmd
}

type compileJob struct {
	Source   []byte
	Filename string
}

type compileOutput struct {
	ScriptHex string
	ScriptAsm string
	ANF       json.RawMessage
	Diags     []frontend.Diagnostic
	Error     string
	Panic     bool
}

// init rather than main, so the test binary can serve as the child too.
func init() {
	if limit, err := strconv.ParseUint(os.Getenv(compileChildEnv), 10, 64); err == nil {
		if life, err := time.ParseDuration(os.Getenv(compileDeadlineEnv)); err == nil {
			time.AfterFunc(life, func() { os.Exit(deadlineExitCode) })
		}
		runCompileChild(limit, os.Stdin, os.Stdout)
		os.Exit(0)
	}
}

func runCompileChild(memoryLimit uint64, in io.Reader, out io.Writer) {
	exceeded := func() bool {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.Sys > memoryLimit
	}
	if exceeded() {
		os.Exit(memoryExitCode)
	}
	go func() {
		for range time.Tick(100 * time.Millisecond) {
			if exceeded() {
				os.Exit(memoryExitCode)
			}
		}
	}()

	var job compileJob
	var res compileOutput
	if err := json.NewDecoder(in).Decode(&job); err != nil {
		res.Error = "read job: " + err.Error()
	} else {
		func() {
			defer func() {
				if r := recover(); r != nil {
					res.Error, res.Panic = fmt.Sprint(r), true
				}
			}()
			var err error
			res.ScriptHex, res.ScriptAsm, res.ANF, res.Diags, err = compileSource(job.Source, job.Filename)
			if err != nil {
				res.Error = err.Error()
			}
		}()
	}
	_ = json.NewEncoder(out).Encode(res)
}

// compileInChild runs compileSource in a child and kills it at compileTimeout.
func compileInChild(source []byte, filename string) (string, string, json.RawMessage, []frontend.Diagnostic, error) {
	ctx, cancel := context.WithTimeout(context.Background(), compileTimeout)
	defer cancel()

	job, err := json.Marshal(compileJob{source, filename})
	if err != nil {
		return "", "", nil, nil, err
	}
	var stdout bytes.Buffer
	cmd := compileChildCommand(ctx)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(job), &stdout, io.Discard
	cmd.WaitDelay = time.Second
	err = cmd.Run()

	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil, errors.As(err, &exit) && exit.ExitCode() == deadlineExitCode:
		return "", "", nil, nil, errCompileTimeout
	case errors.As(err, &exit) && exit.ExitCode() == memoryExitCode:
		return "", "", nil, nil, errors.New("compile exceeded its memory limit")
	case err != nil:
		return "", "", nil, nil, &compilerPanic{err}
	}
	var res compileOutput
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		return "", "", nil, nil, &compilerPanic{err}
	}
	if res.Panic {
		return "", "", nil, res.Diags, &compilerPanic{res.Error}
	}
	if res.Error != "" {
		return "", "", nil, res.Diags, errors.New(res.Error)
	}
	return res.ScriptHex, res.ScriptAsm, res.ANF, res.Diags, nil
}
