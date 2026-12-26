package compiler

import (
	"encoding/json"
	"strings"

	"github.com/icellan/runar/compilers/go/ir"
)

// ScriptCodeParam is one entry of the artifact's `scriptCodeParams` (F-0204 /
// F-0250): which part of the locking script the Sig or SigHashPreimage param
// Param of public method Method is checked against. Separator is the position
// in codeSeparatorIndices of the last OP_CODESEPARATOR executed before the
// check, or scriptCodeWhole / scriptCodeUndecided. Field order is part of the
// cross-tier wire format.
type ScriptCodeParam struct {
	Method    string `json:"method"`
	Param     string `json:"param"`
	Separator int    `json:"separator"`
}

const (
	// scriptCodeWhole: no OP_CODESEPARATOR ran before the check.
	scriptCodeWhole = -1
	// scriptCodeUndecided: checked against more than one part of the script.
	scriptCodeUndecided = -2
)

type nameSet map[string]bool

func (s nameSet) union(o nameSet) nameSet {
	if len(o) == 0 {
		return s
	}
	out := nameSet{}
	for k := range s {
		out[k] = true
	}
	for k := range o {
		out[k] = true
	}
	return out
}

type scriptCodeWalk struct {
	helpers      map[string]*ir.ANFMethod
	scanMemo     map[string]bool
	rawSeparator bool
	emitted      int  // separators written so far, in script order
	prologue     bool // one separator at the start of the script serves every method
	sites        map[string]map[int]bool
	preimages    []nameSet
}

// hasCheck reports whether a body (helpers included) contains a
// check_preimage, and notes a raw_script that holds the byte 0xab.
func (w *scriptCodeWalk) hasCheck(body []ir.ANFBinding) bool {
	found := false
	for _, b := range body {
		v := b.Value
		switch v.Kind {
		case "check_preimage":
			found = true
		case "raw_script":
			for i := 0; i+2 <= len(v.Bytes); i += 2 {
				if strings.EqualFold(v.Bytes[i:i+2], "ab") {
					w.rawSeparator = true
				}
			}
		case "if":
			then, els := w.hasCheck(v.Then), w.hasCheck(v.Else)
			found = found || then || els
		case "loop":
			inner := w.hasCheck(v.Body)
			found = found || inner
		case "method_call":
			if h := w.helpers[v.Method]; h != nil {
				if _, done := w.scanMemo[v.Method]; !done {
					w.scanMemo[v.Method] = false // recursion is rejected by the validator
					w.scanMemo[v.Method] = w.hasCheck(h.Body)
				}
				found = found || w.scanMemo[v.Method]
			}
		}
	}
	return found
}

func (w *scriptCodeWalk) check(params nameSet, state int) {
	for p := range params {
		if w.sites[p] == nil {
			w.sites[p] = map[int]bool{}
		}
		w.sites[p][state] = true
	}
}

func copyEnv(env map[string]nameSet) map[string]nameSet {
	out := make(map[string]nameSet, len(env))
	for k, v := range env {
		out[k] = v
	}
	return out
}

// walk follows one body and returns the separator in force after it.
func (w *scriptCodeWalk) walk(body []ir.ANFBinding, env map[string]nameSet, state int) int {
	for _, b := range body {
		v := b.Value
		var out nameSet
		switch v.Kind {
		case "load_const":
			var s string
			if json.Unmarshal(v.RawValue, &s) == nil && strings.HasPrefix(s, "@ref:") {
				out = env[s[len("@ref:"):]]
			}
		case "load_param":
			out = env["param "+v.Name]
		case "array_literal":
			for _, e := range v.Elements {
				out = out.union(env[e])
			}
		case "bin_op":
			out = env[v.Left].union(env[v.Right])
		case "unary_op":
			out = env[v.Operand]
		case "call":
			if v.Func == "checkSig" || v.Func == "checkMultiSig" {
				if len(v.Args) > 0 {
					w.check(env[v.Args[0]], state)
				}
			} else {
				for _, a := range v.Args {
					out = out.union(env[a])
				}
			}
		case "check_preimage":
			if !w.prologue {
				state = w.emitted
				w.emitted++
			}
			w.preimages = append(w.preimages, env[v.Preimage])
			w.check(env[v.Preimage], state)
		case "method_call":
			h := w.helpers[v.Method]
			if h == nil {
				break
			}
			inner := map[string]nameSet{}
			for i, p := range h.Params {
				if i < len(v.Args) {
					inner["param "+p.Name] = env[v.Args[i]]
				}
			}
			state = w.walk(h.Body, inner, state)
			if n := len(h.Body); n > 0 {
				out = inner[h.Body[n-1].Name]
			}
		case "if":
			thenEnv, elseEnv := copyEnv(env), copyEnv(env)
			thenState := w.walk(v.Then, thenEnv, state)
			elseState := w.walk(v.Else, elseEnv, state)
			for k, t := range thenEnv {
				env[k] = t.union(elseEnv[k])
			}
			for k, t := range elseEnv {
				env[k] = env[k].union(t)
			}
			for _, arm := range [][]ir.ANFBinding{v.Then, v.Else} {
				if n := len(arm); n > 0 {
					out = out.union(env[arm[n-1].Name])
				}
			}
			state = thenState
			if thenState != elseState {
				state = scriptCodeUndecided
			}
		case "loop":
			if w.hasCheck(v.Body) {
				for i := 0; i < v.Count; i++ {
					state = w.walk(v.Body, env, state)
				}
			} else if v.Count > 0 {
				// No separator inside: repeat only until the aliases settle.
				for size := -1; ; {
					before := copyEnv(env)
					w.walk(v.Body, env, state)
					for k, t := range before {
						env[k] = env[k].union(t)
					}
					total := 0
					for _, t := range env {
						total += len(t)
					}
					if total == size {
						break
					}
					size = total
				}
			}
		}
		env[b.Name] = out
	}
	return state
}

func (w *scriptCodeWalk) run(program *ir.ANFProgram) []ScriptCodeParam {
	w.emitted = 0
	var entries []ScriptCodeParam
	for i := range program.Methods {
		m := &program.Methods[i]
		if !m.IsPublic || m.Name == "constructor" {
			continue
		}
		w.sites, w.preimages = map[string]map[int]bool{}, nil
		env := map[string]nameSet{}
		typeOf := map[string]string{}
		for _, p := range m.Params {
			env["param "+p.Name] = nameSet{p.Name: true}
			typeOf[p.Name] = p.Type
		}
		start := scriptCodeWhole
		if w.prologue {
			start = 0
		}
		w.walk(m.Body, env, start)
		supplied := true
		for _, t := range w.preimages {
			ok := len(t) == 1
			for p := range t {
				ok = ok && typeOf[p] == "SigHashPreimage"
			}
			supplied = supplied && ok
		}
		if !supplied {
			continue
		}
		for _, p := range m.Params {
			seen := w.sites[p.Name]
			if len(seen) == 0 || (p.Type != "Sig" && p.Type != "SigHashPreimage") {
				continue
			}
			sep := scriptCodeUndecided
			if len(seen) == 1 {
				for s := range seen {
					sep = s
				}
			}
			entries = append(entries, ScriptCodeParam{Method: m.Name, Param: p.Name, Separator: sep})
		}
	}
	return entries
}

// scriptCodeParams computes `scriptCodeParams` from the final ANF, exactly as
// the TS reference (packages/runar-ir-schema/src/script-code-params.ts, which
// documents the rules) does.
func scriptCodeParams(program *ir.ANFProgram, codeSeparatorCount int) []ScriptCodeParam {
	if codeSeparatorCount == 0 {
		return nil
	}
	w := &scriptCodeWalk{helpers: map[string]*ir.ANFMethod{}, scanMemo: map[string]bool{}}
	var public []string
	for i := range program.Methods {
		m := &program.Methods[i]
		if m.Name == "constructor" {
			continue
		}
		if m.IsPublic {
			public = append(public, m.Name)
		} else {
			w.helpers[m.Name] = m
		}
	}
	for i := range program.Methods {
		w.hasCheck(program.Methods[i].Body)
	}
	if w.rawSeparator {
		return nil
	}
	stateful := program.ParentClass == "StatefulSmartContract"
	entries := w.run(program)
	if w.emitted != codeSeparatorCount {
		if !stateful || codeSeparatorCount != 1 {
			return nil
		}
		w.prologue = true
		entries = w.run(program)
	}
	if stateful {
		legacy := map[string]int{}
		for i, name := range public {
			if _, dup := legacy[name]; !dup {
				legacy[name] = 0
				if i < codeSeparatorCount {
					legacy[name] = i
				}
			}
		}
		same := true
		for _, e := range entries {
			same = same && e.Separator == legacy[e.Method]
		}
		if same {
			return nil
		}
	}
	return entries
}
