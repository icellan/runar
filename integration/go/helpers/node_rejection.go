package helpers

import (
	"fmt"
	"strings"
	"testing"
)

// ScriptVerifyFailed is the reason SV Node gives for a spend whose unlocking
// script fails (a false assert, a failed checkSig, a script error such as
// OP_SPLIT out of range). The Rust, Java and Zig suites pin the same text.
const ScriptVerifyFailed = "mandatory-script-verify-flag-failed"

// teranodeScriptFailed is how Teranode words the same refusal: its
// validator reports "error validating transaction scripts -> TX_INVALID (31):
// ScriptVerifierGoBDK fail to VerifyScript -> <interpreter error>". Both
// parts are required, so a TX_INVALID for any other cause does not match.
var teranodeScriptFailed = []string{"error validating transaction scripts", "fail to VerifyScript"}

// refusalMatches reports whether a node's refusal text is the refusal
// `reason` names. ScriptVerifyFailed also matches Teranode's wording.
func refusalMatches(msg, reason string) bool {
	if strings.Contains(msg, reason) {
		return true
	}
	if reason != ScriptVerifyFailed {
		return false
	}
	for _, part := range teranodeScriptFailed {
		if !strings.Contains(msg, part) {
			return false
		}
	}
	return true
}

// broadcastStateSource is satisfied by *RPCProvider and, through embedding,
// by *BatchRPCProvider, so a negative passes whichever provider it used.
type broadcastStateSource interface {
	broadcastState() *RPCProvider
}

func (p *RPCProvider) broadcastState() *RPCProvider { return p }

// CheckNodeRejected reports whether `err`, returned by an SDK call made against
// `p`, is evidence that the NODE rejected the spend for `reason` — as opposed
// to the SDK failing to assemble it, the node never answering, or the node
// ACCEPTING it and the confirming mine failing afterwards.
//
// `before` is p.BroadcastAttempts sampled immediately before the call.
//
// It reads what each broadcast of the call came to (p.BroadcastLog), not the
// error's text: since a failed confirming mine is an error (GK-BUG-004 /
// R3-GO-BROADCAST-MINE), an accepted spend also errors after an attempt, and
// its error carries the node's own "RPC error ..." reply from the mine RPC.
// Returns nil when, and only when:
//
//  1. there is an error (a spend that was ACCEPTED is not a rejection);
//  2. the call broadcast at least once (an error with no broadcast is an
//     SDK-side refusal, e.g. FinalizeCall's "parsing tx: ...", not consensus);
//  3. the node accepted NONE of the call's broadcasts — including an accepted
//     tx whose confirming mine then failed;
//  4. the last one was refused by the node at sendrawtransaction with a message
//     containing `reason`.
//
// The reason is pinned because a refusal for a different reason (a
// double-spend, a missing input) never ran the script the test is about.
func CheckNodeRejected(src broadcastStateSource, before int, err error, reason string) error {
	p := src.broadcastState()
	if reason == "" {
		return fmt.Errorf("CheckNodeRejected needs the rejection reason the test is about")
	}
	if err == nil {
		return fmt.Errorf(
			"the spend was ACCEPTED (no error), so nothing was rejected; broadcasts %d -> %d",
			before, p.BroadcastAttempts)
	}
	if p.BroadcastAttempts <= before {
		return fmt.Errorf(
			"the SDK never handed a transaction to the node (broadcasts %d -> %d), "+
				"so this error is an assembly/build failure and NOT a consensus rejection: %w",
			before, p.BroadcastAttempts, err)
	}
	if len(p.BroadcastLog) != p.BroadcastAttempts || before < 0 {
		return fmt.Errorf("broadcast log out of sync: %d entries for %d attempts (before=%d)",
			len(p.BroadcastLog), p.BroadcastAttempts, before)
	}
	added := p.BroadcastLog[before:]
	for _, o := range added {
		if o.Kind == BroadcastAccepted || o.Kind == BroadcastAcceptedMineFailed {
			return fmt.Errorf("the node ACCEPTED a transaction from this call (%s: %s): %w", o.Kind, o.Detail, err)
		}
	}
	last := added[len(added)-1]
	if last.Kind != BroadcastNodeRejected {
		return fmt.Errorf("the node never ruled on the spend (%s: %s): %w", last.Kind, last.Detail, err)
	}
	if !refusalMatches(last.Detail, reason) {
		return fmt.Errorf("the node rejected the spend for the wrong reason: expected %q, got %q",
			reason, last.Detail)
	}
	return nil
}

// AssertOnlyChangeRejected pairs a negative with an accepted control that
// differs in ONE input (F-0259). spend builds and broadcasts the spend from
// the one input under test: the node must refuse bad and must then accept good.
//
// The node reports every failing guard with the same text, so CheckNodeRejected
// alone passes when the spend is refused for a reason the test never meant (a
// malformed unlock, a second guard). The accepted control rules out everything
// the two spends share. It cannot rule out two guards that read the SAME input,
// so choose a bad value that violates only the guard named by the test.
func AssertOnlyChangeRejected[V any](t *testing.T, p broadcastStateSource, bad, good V, spend func(V) error) {
	t.Helper()
	AssertOnlyChangeRejectedDeployed(t, p, bad, good, func(v V) V { return v }, spend)
}

// AssertOnlyChangeRejectedDeployed is AssertOnlyChangeRejected for an input
// fixed at deploy time: deploy runs before the node is asked to refuse
// anything, and spend receives its result.
func AssertOnlyChangeRejectedDeployed[V, D any](t *testing.T, p broadcastStateSource, bad, good V, deploy func(V) D, spend func(D) error) {
	t.Helper()
	if why := checkOnlyChangeRejected(p, bad, good, deploy, spend); why != nil {
		t.Fatal(why)
	}
}

// checkOnlyChangeRejected is the pure check behind AssertOnlyChangeRejected.
func checkOnlyChangeRejected[V, D any](p broadcastStateSource, bad, good V, deploy func(V) D, spend func(D) error) error {
	deployed := deploy(bad)
	before := p.broadcastState().BroadcastAttempts
	if why := CheckNodeRejected(p, before, spend(deployed), ScriptVerifyFailed); why != nil {
		return fmt.Errorf("not a node rejection: %w", why)
	}

	deployed = deploy(good)
	before = p.broadcastState().BroadcastAttempts
	if err := spend(deployed); err != nil {
		return fmt.Errorf("the control must be accepted, or the rejection proves nothing: %w", err)
	}
	log := p.broadcastState().BroadcastLog
	if len(log) <= before || log[len(log)-1].Kind != BroadcastAccepted {
		return fmt.Errorf("the control never had a spend accepted by the node")
	}
	return nil
}

// AssertOnlyChangeTxRejected is AssertOnlyChangeRejected for a spend built as a
// raw transaction: build returns the hex for the one input under test.
func AssertOnlyChangeTxRejected[V any](t *testing.T, bad, good V, build func(V) string) {
	t.Helper()
	AssertTxRejected(t, build(bad))
	AssertTxAccepted(t, build(good))
}
