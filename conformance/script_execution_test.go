package conformance

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	crypto "github.com/bsv-blockchain/go-sdk/primitives/hash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/errs"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	runar "github.com/icellan/runar/packages/runar-go"
)

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// resolveTSSource reads the conformance test's source.json and returns the
// repo-root-relative path to the .runar.ts source. Conformance no longer
// hosts contract sources directly — they live under examples/ and are
// referenced via source.json.
func resolveTSSource(contractName string) (string, error) {
	caseDir := filepath.Join("tests", contractName)
	configPath := filepath.Join(caseDir, "source.json")
	configBytes, err := os.ReadFile(configPath)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", configPath, err)
	}
	var cfg struct {
		Path    string            `json:"path"`
		Sources map[string]string `json:"sources"`
	}
	if err := json.Unmarshal(configBytes, &cfg); err != nil {
		return "", fmt.Errorf("parse %s: %w", configPath, err)
	}
	rel, ok := cfg.Sources[".runar.ts"]
	if !ok || rel == "" {
		if cfg.Path != "" && strings.HasSuffix(cfg.Path, ".runar.ts") {
			rel = cfg.Path
		} else {
			return "", fmt.Errorf("no .runar.ts source for %s", contractName)
		}
	}
	// rel is relative to the source.json's directory (caseDir, which is
	// "tests/<name>" relative to conformance/). Combine and normalize to a
	// repo-root-relative path. The Node command runs with cwd = repo root.
	combined := filepath.Clean(filepath.Join("conformance", caseDir, rel))
	return combined, nil
}

// compileRúnar invokes the TypeScript compiler to produce hex for a conformance
// contract with baked constructor args.  The args are passed as JSON.
// compileCache memoizes compileRúnar results across tests in this package.
// Compilation is a pure function of (contract source, constructor args), and
// the source is read from the repo working tree which does not change during a
// test run, so caching on (contractName, argsJSON) is safe.
var (
	compileCacheMu sync.Mutex
	compileCache   = map[string]string{}
)

func compileRúnar(contractName string, argsJSON string) (string, error) {
	srcRelPath, err := resolveTSSource(contractName)
	if err != nil {
		return "", err
	}
	fileName := filepath.Base(srcRelPath)

	// Memoize: many tests compile the same (contract, args) pair — each miss
	// costs a full `node -e` spawn plus a compile (seconds for the PQ
	// fixtures). Keyed on the exact inputs, so a hit is byte-identical.
	cacheKey := contractName + "\x00" + argsJSON
	compileCacheMu.Lock()
	if hex, ok := compileCache[cacheKey]; ok {
		compileCacheMu.Unlock()
		return hex, nil
	}
	compileCacheMu.Unlock()

	// Use node to invoke the compiler from the runar-testing package
	// (where runar-compiler is a resolved dependency).
	code := fmt.Sprintf(`
(async () => {
const { compile, parse } = await import('./packages/runar-compiler/dist/index.js');
const fs = require('fs');
const src = fs.readFileSync('%s', 'utf-8');
// Coerce constructor args by DECLARED property type, never by shape. A hex
// ByteString whose characters happen to all be decimal digits (e.g. a
// pubKeyHash) must stay a string; the previous /^-?\d+$/ reviver silently
// turned such an arg into a BigInt and baked the wrong bytes.
const declared = new Map();
for (const p of (parse(src, '%s').contract?.properties ?? [])) {
  declared.set(p.name, typeof p.type === 'string' ? p.type : p.type?.name);
}
const args = {};
for (const [k, v] of Object.entries(JSON.parse('%s'))) {
  args[k] = (declared.get(k) === 'bigint' && typeof v === 'string') ? BigInt(v) : v;
}
const r = compile(src, { fileName: '%s', constructorArgs: args });
if (!r.success || !r.scriptHex) { process.exit(1); }
process.stdout.write(r.scriptHex);
})();
`, srcRelPath, fileName, argsJSON, fileName)

	cmd := exec.Command("node", "-e", code)
	cmd.Dir = ".." // project root
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("compilation failed: %w", err)
	}
	hexOut := strings.TrimSpace(string(out))
	compileCacheMu.Lock()
	compileCache[cacheKey] = hexOut
	compileCacheMu.Unlock()
	return hexOut, nil
}

// tsMethodABI is what a stateful spend harness needs from a method's ABI
// entry: the BIP-143 sighash type its covenant preimage is built under, and
// whether it takes the change params. D25 made both a property of the
// CONTRACT (a mutate-only contract commits under SIGHASH_SINGLE|FORKID and
// takes no _changePKH / _changeAmount), so the harnesses read them from the
// artifact instead of assuming the pre-D25 ALL|FORKID layout.
type tsMethodABI struct {
	SigHashType int
	HasChange   bool
}

var (
	abiCacheMu sync.Mutex
	abiCache   = map[string]tsMethodABI{}
)

// compileRúnarMethodABI reads one public method's sighash type and change
// params from the TS compiler's artifact for a conformance contract.
func compileRúnarMethodABI(t *testing.T, contractName, method string) tsMethodABI {
	t.Helper()
	key := contractName + "\x00" + method
	abiCacheMu.Lock()
	if a, ok := abiCache[key]; ok {
		abiCacheMu.Unlock()
		return a
	}
	abiCacheMu.Unlock()
	srcRelPath, err := resolveTSSource(contractName)
	if err != nil {
		t.Fatalf("resolve %s: %v", contractName, err)
	}
	fileName := filepath.Base(srcRelPath)
	code := fmt.Sprintf(`
(async () => {
const { compile } = await import('./packages/runar-compiler/dist/index.js');
const fs = require('fs');
const r = compile(fs.readFileSync('%s', 'utf-8'), { fileName: '%s' });
if (!r.success || !r.artifact) { process.exit(1); }
const m = r.artifact.abi.methods.find((x) => x.name === '%s');
if (!m) { process.exit(2); }
process.stdout.write(JSON.stringify({ sigHashType: m.sigHashType ?? 0x41, params: m.params.map((p) => p.name) }));
})();
`, srcRelPath, fileName, method)
	cmd := exec.Command("node", "-e", code)
	cmd.Dir = ".."
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("read ABI of %s.%s: %v", contractName, method, err)
	}
	var raw struct {
		SigHashType int      `json:"sigHashType"`
		Params      []string `json:"params"`
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		t.Fatalf("parse ABI of %s.%s: %v", contractName, method, err)
	}
	a := tsMethodABI{SigHashType: raw.SigHashType}
	for _, p := range raw.Params {
		if p == "_changePKH" {
			a.HasChange = true
		}
	}
	abiCacheMu.Lock()
	abiCache[key] = a
	abiCacheMu.Unlock()
	return a
}

// changePushes is the `_changePKH, _changeAmount` unlock segment when the
// method takes it, else nothing.
func (a tsMethodABI) changePushes(changePKH []byte, changeAmount int64) string {
	if !a.HasChange {
		return ""
	}
	return encodePushBytes(changePKH) + encodePushInt(changeAmount)
}

// flag is the sighash flag the covenant preimage must be built under.
func (a tsMethodABI) flag() sighash.Flag { return sighash.Flag(a.SigHashType) }

// buildUnlockingScript builds a simple unlocking script that pushes each
// bigint arg onto the stack.
func buildUnlockingScript(args ...int64) string {
	var sb strings.Builder
	for _, arg := range args {
		sb.WriteString(encodePushInt(arg))
	}
	return sb.String()
}

// encodePushInt encodes a script number push as hex.
func encodePushInt(n int64) string {
	if n == 0 {
		return "00" // OP_0
	}
	if n >= 1 && n <= 16 {
		return fmt.Sprintf("%02x", 0x50+n)
	}
	if n == -1 {
		return "4f" // OP_1NEGATE
	}

	negative := n < 0
	abs := n
	if negative {
		abs = -abs
	}

	var bytes []byte
	for abs > 0 {
		bytes = append(bytes, byte(abs&0xff))
		abs >>= 8
	}

	last := bytes[len(bytes)-1]
	if last&0x80 != 0 {
		if negative {
			bytes = append(bytes, 0x80)
		} else {
			bytes = append(bytes, 0x00)
		}
	} else if negative {
		bytes[len(bytes)-1] = last | 0x80
	}

	// Push data encoding
	if len(bytes) <= 75 {
		return fmt.Sprintf("%02x", len(bytes)) + hex.EncodeToString(bytes)
	}
	return fmt.Sprintf("4c%02x", len(bytes)) + hex.EncodeToString(bytes)
}

// encodePushBool encodes a boolean push as hex.
func encodePushBool(b bool) string {
	if b {
		return "51" // OP_1
	}
	return "00" // OP_0
}

// encodePushBytes encodes variable-length byte data as a push-data hex string.
func encodePushBytes(data []byte) string {
	n := len(data)
	if n == 0 {
		return "00" // OP_0
	}
	if n <= 75 {
		return fmt.Sprintf("%02x", n) + hex.EncodeToString(data)
	}
	if n <= 255 {
		return fmt.Sprintf("4c%02x", n) + hex.EncodeToString(data)
	}
	if n <= 65535 {
		return fmt.Sprintf("4d%02x%02x", n&0xff, (n>>8)&0xff) + hex.EncodeToString(data)
	}
	// OP_PUSHDATA4
	return fmt.Sprintf("4e%02x%02x%02x%02x", n&0xff, (n>>8)&0xff, (n>>16)&0xff, (n>>24)&0xff) + hex.EncodeToString(data)
}

// TestCompileArgs_AllDigitByteStringStaysBytes pins the constructor-arg typing
// rule: compileRúnar coerces args by the DECLARED property type, never by the
// value's shape. A hex ByteString whose characters happen to all be decimal
// digits (~1-in-10^8 for a 20-byte pubKeyHash) was previously matched by a
// `/^-?\d+$/` JSON reviver and silently baked as a BigInt, producing a
// completely different locking script than the caller asked for.
func TestCompileArgs_AllDigitByteStringStaysBytes(t *testing.T) {
	// 20 bytes of hex whose characters are all decimal digits.
	pkhHex := "1234567890123456789012345678901234567890"
	lockingHex, err := compileRúnar("basic-p2pkh", fmt.Sprintf(`{"pubKeyHash":"%s"}`, pkhHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	// pubKeyHash is declared `Addr` (a ByteString), so it must be baked as a
	// 20-byte push (0x14 = push 20 bytes), not as a script number.
	want := "14" + pkhHex
	if !strings.Contains(lockingHex, want) {
		t.Fatalf("all-decimal-digit ByteString arg was not baked as bytes: script does not contain %q "+
			"(the arg was coerced to a BigInt instead of staying a ByteString)", want)
	}
}

// errHarnessSetup marks an error from test-harness setup (e.g. malformed
// script hex) rather than a genuine script-verify rejection by the engine.
var errHarnessSetup = errors.New("harness setup error")

// scriptRejected reports whether err is a real rejection BY THE SCRIPT ENGINE
// (not a harness setup error before the engine ran). A must-fail test must use
// this instead of a bare `err != nil` so a reject that fails at the harness
// silently stops exercising the script guard (audit #12).
func scriptRejected(err error) bool {
	return err != nil && !errors.Is(err, errHarnessSetup)
}

// executeScript runs unlocking+locking scripts through the Go BSV SDK interpreter.
func executeScript(lockingHex, unlockingHex string) error {
	locking, err := script.NewFromHex(lockingHex)
	if err != nil {
		return fmt.Errorf("%w: invalid locking script hex: %v", errHarnessSetup, err)
	}
	unlocking, err := script.NewFromHex(unlockingHex)
	if err != nil {
		return fmt.Errorf("%w: invalid unlocking script hex: %v", errHarnessSetup, err)
	}

	eng := interpreter.NewEngine()
	return eng.Execute(
		interpreter.WithScripts(locking, unlocking),
		interpreter.WithAfterChronicle(),
		interpreter.WithForkID(),
	)
}

// executeScriptWithTx runs unlocking+locking scripts with a transaction context.
func executeScriptWithTx(lockingHex, unlockingHex string, tx *transaction.Transaction, inputIdx int, prevOutput *transaction.TransactionOutput) error {
	locking, err := script.NewFromHex(lockingHex)
	if err != nil {
		return fmt.Errorf("%w: invalid locking script hex: %v", errHarnessSetup, err)
	}
	unlocking, err := script.NewFromHex(unlockingHex)
	if err != nil {
		return fmt.Errorf("%w: invalid unlocking script hex: %v", errHarnessSetup, err)
	}

	eng := interpreter.NewEngine()
	return eng.Execute(
		interpreter.WithScripts(locking, unlocking),
		interpreter.WithAfterChronicle(),
		interpreter.WithForkID(),
		interpreter.WithTx(tx, inputIdx, prevOutput),
	)
}

// ---------------------------------------------------------------------------
// N-074 — locating WHERE a spend was rejected.
//
// A must-fail spend test that only checks `err != nil` passes for ANY
// rejection, including one that has nothing to do with the attack it claims
// to exercise. That is not hypothetical: when F-024 added the value-
// conservation assert (`_newAmount >= extractAmount(txPreimage)`) every
// stateful spend here that moved 9,000 of a 10,000-sat input died at that
// assert, so the honest controls went red and each negative built on the same
// amounts stayed green no matter which guard it was meant to prove.
//
// executeScriptWithTxLocated runs the same engine as executeScriptWithTx and
// additionally reports the byte offset, in the LOCKING script, of the opcode
// that raised the error. A negative then asserts that offset is the guard it
// targets (found by its emitted byte signature via lockingGuardOffsets), so a
// rejection by any other guard — or the guard being deleted — turns it red.
// ---------------------------------------------------------------------------

// spendRejection is the outcome of a located execution.
type spendRejection struct {
	err error
	// finalStackFalse: the scripts ran to the end and left a false value —
	// the contract's LAST expression evaluated false, no opcode aborted.
	finalStackFalse bool
	// lockingOffset is the byte offset in the locking script of the opcode
	// that aborted execution, or -1 (no error, a final-stack failure, or a
	// failure in the unlocking script).
	lockingOffset int
	opcode        string
}

func (r spendRejection) String() string {
	switch {
	case r.err == nil:
		return "accepted"
	case r.finalStackFalse:
		return fmt.Sprintf("final stack value false (%v)", r.err)
	case r.lockingOffset >= 0:
		return fmt.Sprintf("%s at locking-script byte %d (%v)", r.opcode, r.lockingOffset, r.err)
	default:
		return fmt.Sprintf("outside the locking script (%v)", r.err)
	}
}

// lastOpcodeTracker remembers the opcode about to execute. The engine calls
// BeforeExecuteOpcode and then returns straight out of Step on error, so after
// a failed Execute the last recorded opcode is the one that raised it.
type lastOpcodeTracker struct {
	scriptIdx int
	opcodeIdx int
	scripts   []interpreter.ParsedScript
}

func (d *lastOpcodeTracker) BeforeExecuteOpcode(s *interpreter.State) {
	d.scriptIdx, d.opcodeIdx, d.scripts = s.ScriptIdx, s.OpcodeIdx, s.Scripts
}
func (d *lastOpcodeTracker) BeforeExecute(*interpreter.State)           {}
func (d *lastOpcodeTracker) AfterExecute(*interpreter.State)            {}
func (d *lastOpcodeTracker) BeforeStep(*interpreter.State)              {}
func (d *lastOpcodeTracker) AfterStep(*interpreter.State)               {}
func (d *lastOpcodeTracker) AfterExecuteOpcode(*interpreter.State)      {}
func (d *lastOpcodeTracker) BeforeScriptChange(*interpreter.State)      {}
func (d *lastOpcodeTracker) AfterScriptChange(*interpreter.State)       {}
func (d *lastOpcodeTracker) AfterSuccess(*interpreter.State)            {}
func (d *lastOpcodeTracker) AfterError(*interpreter.State, error)       {}
func (d *lastOpcodeTracker) BeforeStackPush(*interpreter.State, []byte) {}
func (d *lastOpcodeTracker) AfterStackPush(*interpreter.State, []byte)  {}
func (d *lastOpcodeTracker) BeforeStackPop(*interpreter.State)          {}
func (d *lastOpcodeTracker) AfterStackPop(*interpreter.State, []byte)   {}

// parsedOpcodeByteLen is the serialized size of one parsed opcode.
func parsedOpcodeByteLen(op interpreter.ParsedOpcode) int {
	switch l := op.Length(); {
	case l > 0:
		return l
	case l == -1:
		return 2 + len(op.Data)
	case l == -2:
		return 3 + len(op.Data)
	default: // -4
		return 5 + len(op.Data)
	}
}

// executeScriptWithTxLocated is executeScriptWithTx plus the location of the
// rejection. Slower (the engine clones its state at every debug hook), so use
// it only where a negative must name the guard that rejected it.
func executeScriptWithTxLocated(lockingHex, unlockingHex string, tx *transaction.Transaction, inputIdx int, prevOutput *transaction.TransactionOutput) spendRejection {
	locking, err := script.NewFromHex(lockingHex)
	if err != nil {
		return spendRejection{err: fmt.Errorf("%w: invalid locking script hex: %v", errHarnessSetup, err), lockingOffset: -1}
	}
	unlocking, err := script.NewFromHex(unlockingHex)
	if err != nil {
		return spendRejection{err: fmt.Errorf("%w: invalid unlocking script hex: %v", errHarnessSetup, err), lockingOffset: -1}
	}

	tracker := &lastOpcodeTracker{scriptIdx: -1}
	err = interpreter.NewEngine().Execute(
		interpreter.WithScripts(locking, unlocking),
		interpreter.WithAfterChronicle(),
		interpreter.WithForkID(),
		interpreter.WithTx(tx, inputIdx, prevOutput),
		interpreter.WithDebugger(tracker),
	)
	res := spendRejection{err: err, lockingOffset: -1}
	if err == nil {
		return res
	}
	if errs.IsErrorCode(err, errs.ErrEvalFalse) {
		res.finalStackFalse = true
		return res
	}
	// Script 0 is the unlocking script, script 1 the locking script.
	if tracker.scriptIdx == 1 && tracker.opcodeIdx < len(tracker.scripts[1]) {
		off := 0
		for _, op := range tracker.scripts[1][:tracker.opcodeIdx] {
			off += parsedOpcodeByteLen(op)
		}
		res.lockingOffset = off
		res.opcode = tracker.scripts[1][tracker.opcodeIdx].Name()
	}
	return res
}

// lockingGuardOffsets returns the byte offset of the guard opcode in every
// opcode-aligned occurrence of signatureHex in the locking script. The guard
// opcode sits guardByte bytes into the signature. An occurrence that starts
// inside push data is not code and is skipped.
func lockingGuardOffsets(lockingHex, signatureHex string, guardByte int) []int {
	b, err := hex.DecodeString(lockingHex)
	if err != nil {
		return nil
	}
	sig, err := hex.DecodeString(signatureHex)
	if err != nil || guardByte < 0 || guardByte >= len(sig) {
		return nil
	}
	var offs []int
	for i := 0; i < len(b); {
		if strings.HasPrefix(string(b[i:]), string(sig)) {
			offs = append(offs, i+guardByte)
		}
		op := b[i]
		switch {
		case op >= 0x01 && op <= 0x4b:
			i += 1 + int(op)
		case op == 0x4c && i+1 < len(b):
			i += 2 + int(b[i+1])
		case op == 0x4d && i+2 < len(b):
			i += 3 + (int(b[i+1]) | int(b[i+2])<<8)
		case op == 0x4e && i+4 < len(b):
			i += 5 + int(binary.LittleEndian.Uint32(b[i+1:i+5]))
		case op == 0x6a:
			// Post-Genesis OP_RETURN at top level ends the code; what follows
			// is the state section, not opcodes.
			return offs
		default:
			i++
		}
	}
	return offs
}

// requireRejectedAt fails the test unless the spend was rejected by the
// opcode at one of the guard offsets.
func requireRejectedAt(t *testing.T, res spendRejection, guard string, guardOffsets []int) {
	t.Helper()
	if len(guardOffsets) == 0 {
		t.Fatalf("guard %q is not present in the compiled locking script — the spend (%s) cannot be "+
			"attributed to it", guard, res)
	}
	if res.err == nil {
		t.Fatalf("expected rejection by %s, but the spend was ACCEPTED", guard)
	}
	if errors.Is(res.err, errHarnessSetup) {
		t.Fatalf("expected rejection by %s, got a harness setup error: %v", guard, res.err)
	}
	for _, off := range guardOffsets {
		if res.lockingOffset == off {
			return
		}
	}
	t.Fatalf("rejected for the WRONG reason: want %s (locking-script byte %v), got %s",
		guard, guardOffsets, res)
}

// valueConservationGuard locates F-024's injected
// `assert(_newAmount >= extractAmount(txPreimage))` — the tail of the
// extractAmount read, the pick of _newAmount, OP_GREATERTHANOREQUAL OP_VERIFY —
// returning the offsets of its OP_VERIFY.
func valueConservationGuard(lockingHex string) []int {
	// OP_8 OP_SPLIT OP_DROP OP_BIN2NUM OP_4 OP_PICK OP_SWAP OP_GREATERTHANOREQUAL OP_VERIFY
	return lockingGuardOffsets(lockingHex, "587f758154797ca269", 8)
}

// addFeeFundingInput appends a P2PKH funding input that pays the fee and the
// change, the way an SDK call funds a stateful spend: the contract UTXO's full
// value goes into the continuation (F-024) and the rest of the transaction is
// paid for by the caller. Only the contract input is executed by these tests;
// this input matters only through hashPrevouts / hashSequence in the preimage,
// which the engine recomputes from the same transaction.
func addFeeFundingInput(tx *transaction.Transaction, satoshis uint64) {
	txid, _ := chainhash.NewHashFromHex("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	tx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       txid,
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, &transaction.TransactionOutput{
		Satoshis:      satoshis,
		LockingScript: buildP2PKHLockingScript(make([]byte, 20)),
	})
}

// makeFundingTxID returns a deterministic 32-byte txid for testing.
func makeFundingTxID() *chainhash.Hash {
	h, _ := chainhash.NewHashFromHex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	return h
}

// buildSpendingTx creates a spending transaction that references a previous
// output with the given locking script and satoshis.
func buildSpendingTx(lockingHex string, satoshis uint64) (*transaction.Transaction, *transaction.TransactionOutput, error) {
	lockScript, err := script.NewFromHex(lockingHex)
	if err != nil {
		return nil, nil, err
	}

	prevOutput := &transaction.TransactionOutput{
		Satoshis:      satoshis,
		LockingScript: lockScript,
	}

	tx := transaction.NewTransaction()
	tx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, prevOutput)

	// Add a dummy output
	dummyScript := script.NewFromBytes([]byte{script.OpRETURN})
	tx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      satoshis - 1000,
		LockingScript: dummyScript,
	})

	return tx, prevOutput, nil
}

// isChronicleOpcode reports whether an opcode byte is a Chronicle-re-enabled op.
// Chronicle (the BSV node variant this repo targets) re-enables OP_2MUL (0x8d) and
// OP_2DIV (0x8e) which upstream go-sdk's interpreter still flags as disabled.
// These ops are legitimately emitted by the Rúnar EC codegen.
func isChronicleOpcode(op byte) bool {
	return op == script.Op2MUL || op == script.Op2DIV
}

// ---------------------------------------------------------------------------
// Part 1: Opcode Validation — verify ALL 9 golden scripts use only valid BSV opcodes
// ---------------------------------------------------------------------------

func TestAllConformanceScripts_ValidOpcodes(t *testing.T) {
	tests := []string{
		"arithmetic",
		"basic-p2pkh",
		"boolean-logic",
		"bounded-loop",
		"ec-primitives",
		"if-else",
		"multi-method",
		"post-quantum-slhdsa",
		"post-quantum-wots",
		"stateful",
	}

	parser := &interpreter.DefaultOpcodeParser{}

	for _, name := range tests {
		t.Run(name, func(t *testing.T) {
			hexFile := filepath.Join("tests", name, "expected-script.hex")
			hexBytes, err := os.ReadFile(hexFile)
			if err != nil {
				t.Fatalf("read golden hex: %v", err)
			}
			hexStr := strings.TrimSpace(string(hexBytes))

			s, err := script.NewFromHex(hexStr)
			if err != nil {
				t.Fatalf("parse script hex: %v", err)
			}

			parsed, err := parser.Parse(s)
			if err != nil {
				t.Fatalf("parse opcodes: %v", err)
			}

			for i, op := range parsed {
				if op.AlwaysIllegal() {
					t.Errorf("opcode %d (%s, 0x%02x) is always illegal", i, op.Name(), op.Value())
				}
				if op.IsDisabled() && !isChronicleOpcode(op.Value()) {
					t.Errorf("opcode %d (%s, 0x%02x) is disabled", i, op.Name(), op.Value())
				}
			}

			t.Logf("%s: %d opcodes, %d bytes — all valid", name, len(parsed), len(hexStr)/2)
		})
	}
}

// ---------------------------------------------------------------------------
// Part 2: Pure computation tests (no tx context needed)
// ---------------------------------------------------------------------------

func TestArithmetic_ScriptExecution(t *testing.T) {
	// 3+7=10, 3-7=-4, 3*7=21, 3/7=0 → result = 10+(-4)+21+0 = 27
	lockingHex, err := compileRúnar("arithmetic", `{"target":"27"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	unlockingHex := buildUnlockingScript(3, 7)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestArithmetic_ScriptExecution_Fail(t *testing.T) {
	lockingHex, err := compileRúnar("arithmetic", `{"target":"0"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	unlockingHex := buildUnlockingScript(3, 7)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure but execution succeeded")
	}
}

// TestAsmRawScript_ScriptExecution executes the `asm-raw-script` fixture
// (Anyone — an UnsafeSmartContract whose unlock() is asm({body:'51'}),
// compiling to a single OP_1). It is intentionally anyone-can-spend: an empty
// unlocking script leaves OP_1's TRUE on a clean stack. There is deliberately
// no near-miss reject case — universal acceptance IS this contract's semantics.
// This is the ONLY engine that executes the fixture: the ANF interpreter
// rejects the `asm` intrinsic outright, so the differential / real-crypto
// oracles cannot cover it. Its witnesses ledger entry therefore points here
// (coveredBy: go-script-exec) instead of being marked UNCOVERED.
func TestAsmRawScript_ScriptExecution(t *testing.T) {
	lockingHex, err := compileRúnar("asm-raw-script", `{}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if lockingHex != "51" {
		t.Fatalf("expected OP_1 (51) locking script, got %q", lockingHex)
	}

	// Anyone-can-spend: empty unlocking script; OP_1 alone leaves TRUE.
	if err := executeScript(lockingHex, ""); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestBooleanLogic_ScriptExecution(t *testing.T) {
	lockingHex, err := compileRúnar("boolean-logic", `{"threshold":"2"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// verify(5, 3, false)
	unlockingHex := buildUnlockingScript(5, 3) + encodePushBool(false)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestIfElse_ScriptExecution(t *testing.T) {
	lockingHex, err := compileRúnar("if-else", `{"limit":"10"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// check(15, true) → 15+10=25 > 0
	unlockingHex := buildUnlockingScript(15) + encodePushBool(true)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestIfWithoutElse_ScriptExecution(t *testing.T) {
	lockingHex, err := compileRúnar("if-without-else", `{"threshold":"5"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// check(10, 8) → both > 5, count=2 > 0
	unlockingHex := buildUnlockingScript(10, 8)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed (both above threshold): %v", err)
	}

	// check(10, 3) → only a>5, count=1 > 0
	unlockingHex = buildUnlockingScript(10, 3)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed (one above threshold): %v", err)
	}

	// check(3, 2) → neither > 5, count=0, assert fails
	unlockingHex = buildUnlockingScript(3, 2)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure (neither above threshold) but execution succeeded")
	}
}

func TestBoundedLoop_ScriptExecution(t *testing.T) {
	// sum = (3+0)+(3+1)+(3+2)+(3+3)+(3+4) = 25
	lockingHex, err := compileRúnar("bounded-loop", `{"expectedSum":"25"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	unlockingHex := buildUnlockingScript(3)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Part 3: P2PKH Full Execution (real ECDSA with tx context)
// ---------------------------------------------------------------------------

func TestP2PKH_ScriptExecution(t *testing.T) {
	// Generate a real EC keypair
	privKey, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	pubKey := privKey.PubKey()
	pubKeyBytes := pubKey.Compressed()
	pubKeyHash := crypto.Hash160(pubKeyBytes)

	// Compile the P2PKH contract with the real pubkey hash
	lockingHex, err := compileRúnar("basic-p2pkh", fmt.Sprintf(`{"pubKeyHash":"%s"}`, hex.EncodeToString(pubKeyHash)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	const satoshis = uint64(10000)

	// Build spending transaction
	spendTx, prevOutput, err := buildSpendingTx(lockingHex, satoshis)
	if err != nil {
		t.Fatalf("build tx: %v", err)
	}

	// Compute sighash
	sigHash, err := spendTx.CalcInputSignatureHash(0, sighash.AllForkID)
	if err != nil {
		t.Fatalf("sighash: %v", err)
	}

	// Sign
	sig, err := privKey.Sign(sigHash)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sigDER := sig.Serialize()
	sigWithFlag := append(sigDER, byte(sighash.AllForkID))

	// Build unlocking script: <sig> <pubKey>
	unlockingHex := encodePushBytes(sigWithFlag) + encodePushBytes(pubKeyBytes)

	// Set the unlocking script on the input
	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	// Execute with tx context
	if err := executeScriptWithTx(lockingHex, unlockingHex, spendTx, 0, prevOutput); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestP2PKH_ScriptExecution_WrongKey(t *testing.T) {
	// Generate two keypairs
	privKey1, _ := ec.NewPrivateKey()
	privKey2, _ := ec.NewPrivateKey()
	pubKey1 := privKey1.PubKey()
	pubKey1Hash := crypto.Hash160(pubKey1.Compressed())

	// Compile with key1's hash
	lockingHex, err := compileRúnar("basic-p2pkh", fmt.Sprintf(`{"pubKeyHash":"%s"}`, hex.EncodeToString(pubKey1Hash)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	const satoshis = uint64(10000)
	spendTx, prevOutput, err := buildSpendingTx(lockingHex, satoshis)
	if err != nil {
		t.Fatalf("build tx: %v", err)
	}

	// Sign with key2 (wrong key)
	sigHash, _ := spendTx.CalcInputSignatureHash(0, sighash.AllForkID)
	sig, _ := privKey2.Sign(sigHash)
	sigDER := sig.Serialize()
	sigWithFlag := append(sigDER, byte(sighash.AllForkID))

	// Use key2's pubkey (hash won't match)
	pubKey2Bytes := privKey2.PubKey().Compressed()
	unlockingHex := encodePushBytes(sigWithFlag) + encodePushBytes(pubKey2Bytes)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	if !scriptRejected(executeScriptWithTx(lockingHex, unlockingHex, spendTx, 0, prevOutput)) {
		t.Fatal("expected script failure with wrong key but execution succeeded")
	}
}

// ---------------------------------------------------------------------------
// Part 4: Multi-Method Full Execution (method dispatch + ECDSA)
// ---------------------------------------------------------------------------

func TestMultiMethod_SpendWithOwner(t *testing.T) {
	// Generate keypairs for owner and backup
	ownerPriv, _ := ec.NewPrivateKey()
	backupPriv, _ := ec.NewPrivateKey()
	ownerPub := hex.EncodeToString(ownerPriv.PubKey().Compressed())
	backupPub := hex.EncodeToString(backupPriv.PubKey().Compressed())

	// Compile with both public keys
	lockingHex, err := compileRúnar("multi-method", fmt.Sprintf(`{"owner":"%s","backup":"%s"}`, ownerPub, backupPub))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	const satoshis = uint64(10000)
	spendTx, prevOutput, err := buildSpendingTx(lockingHex, satoshis)
	if err != nil {
		t.Fatalf("build tx: %v", err)
	}

	// Sign with owner key
	sigHash, _ := spendTx.CalcInputSignatureHash(0, sighash.AllForkID)
	sig, _ := ownerPriv.Sign(sigHash)
	sigDER := sig.Serialize()
	sigWithFlag := append(sigDER, byte(sighash.AllForkID))

	// Unlocking: <sig> <amount=6> <methodIdx=0>
	// spendWithOwner: threshold = 6*2+1 = 13 > 10 ✓
	unlockingHex := encodePushBytes(sigWithFlag) + encodePushInt(6) + encodePushInt(0)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	if err := executeScriptWithTx(lockingHex, unlockingHex, spendTx, 0, prevOutput); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestMultiMethod_SpendWithBackup(t *testing.T) {
	ownerPriv, _ := ec.NewPrivateKey()
	backupPriv, _ := ec.NewPrivateKey()
	ownerPub := hex.EncodeToString(ownerPriv.PubKey().Compressed())
	backupPub := hex.EncodeToString(backupPriv.PubKey().Compressed())

	lockingHex, err := compileRúnar("multi-method", fmt.Sprintf(`{"owner":"%s","backup":"%s"}`, ownerPub, backupPub))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	const satoshis = uint64(10000)
	spendTx, prevOutput, err := buildSpendingTx(lockingHex, satoshis)
	if err != nil {
		t.Fatalf("build tx: %v", err)
	}

	// Sign with backup key
	sigHash, _ := spendTx.CalcInputSignatureHash(0, sighash.AllForkID)
	sig, _ := backupPriv.Sign(sigHash)
	sigDER := sig.Serialize()
	sigWithFlag := append(sigDER, byte(sighash.AllForkID))

	// Unlocking: <sig> <methodIdx=1>
	unlockingHex := encodePushBytes(sigWithFlag) + encodePushInt(1)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	if err := executeScriptWithTx(lockingHex, unlockingHex, spendTx, 0, prevOutput); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestMultiMethod_SpendWithOwner_ThresholdFail(t *testing.T) {
	ownerPriv, _ := ec.NewPrivateKey()
	backupPriv, _ := ec.NewPrivateKey()
	ownerPub := hex.EncodeToString(ownerPriv.PubKey().Compressed())
	backupPub := hex.EncodeToString(backupPriv.PubKey().Compressed())

	lockingHex, err := compileRúnar("multi-method", fmt.Sprintf(`{"owner":"%s","backup":"%s"}`, ownerPub, backupPub))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	const satoshis = uint64(10000)
	spendTx, prevOutput, err := buildSpendingTx(lockingHex, satoshis)
	if err != nil {
		t.Fatalf("build tx: %v", err)
	}

	sigHash, _ := spendTx.CalcInputSignatureHash(0, sighash.AllForkID)
	sig, _ := ownerPriv.Sign(sigHash)
	sigDER := sig.Serialize()
	sigWithFlag := append(sigDER, byte(sighash.AllForkID))

	// amount=3 → threshold = 3*2+1 = 7, NOT > 10 → should fail
	unlockingHex := encodePushBytes(sigWithFlag) + encodePushInt(3) + encodePushInt(0)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	if !scriptRejected(executeScriptWithTx(lockingHex, unlockingHex, spendTx, 0, prevOutput)) {
		t.Fatal("expected threshold failure but execution succeeded")
	}
}

// ---------------------------------------------------------------------------
// Part 5: Stateful Full Execution (OP_PUSH_TX)
// ---------------------------------------------------------------------------

// opPushTxPrivKey is k=1 — the OP_PUSH_TX private key (public key = generator G).
var opPushTxPrivKey *ec.PrivateKey

// curveOrderN is the secp256k1 curve order for low-S enforcement.
var curveOrderN, _ = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)

func init() {
	keyBytes := make([]byte, 32)
	keyBytes[31] = 1
	opPushTxPrivKey, _ = ec.PrivateKeyFromBytes(keyBytes)
}

// buildP2PKHLockingScript constructs OP_DUP OP_HASH160 <pkh> OP_EQUALVERIFY OP_CHECKSIG.
func buildP2PKHLockingScript(pkh []byte) *script.Script {
	// 76 a9 14 <20 bytes> 88 ac
	h := "76a914" + hex.EncodeToString(pkh) + "88ac"
	s, _ := script.NewFromHex(h)
	return s
}

// findCodeSeparatorOffset returns the byte offset of the nth OP_CODESEPARATOR (0xab)
// in the script hex, skipping occurrences inside push-data. n is 0-based.
func findCodeSeparatorOffset(scriptHex string, nth int) int {
	scriptBytes, _ := hex.DecodeString(scriptHex)
	count := 0
	for i := 0; i < len(scriptBytes); {
		op := scriptBytes[i]
		if op == 0xab { // OP_CODESEPARATOR
			if count == nth {
				return i
			}
			count++
			i++
		} else if op >= 0x01 && op <= 0x4b {
			// Direct push: skip op bytes of data
			i += 1 + int(op)
		} else if op == 0x4c { // OP_PUSHDATA1
			if i+1 < len(scriptBytes) {
				i += 2 + int(scriptBytes[i+1])
			} else {
				i++
			}
		} else if op == 0x4d { // OP_PUSHDATA2
			if i+2 < len(scriptBytes) {
				size := int(scriptBytes[i+1]) | int(scriptBytes[i+2])<<8
				i += 3 + size
			} else {
				i++
			}
		} else {
			i++
		}
	}
	return -1
}

// serializeBigintState encodes a bigint as 8-byte little-endian hex for state storage.
func serializeBigintState(n int64) string {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], uint64(n))
	return hex.EncodeToString(buf[:])
}

// deployedOutpointState is the compiler-owned last state field
// `_spentOutpointHash` as the SDKs deploy it: 32 zero bytes. A contract whose
// continuation commits to one output (SIGHASH_SINGLE) carries the field.
var deployedOutpointState = strings.Repeat("00", 32)

// spentOutpointState is the value the script writes into that field in the
// continuation: sha256 of the 36-byte outpoint being spent. Every spend in
// this package spends makeFundingTxID():0.
func spentOutpointState() string {
	var outpoint [36]byte // txid in wire order, then vout 0 as 4 LE bytes
	copy(outpoint[:32], makeFundingTxID()[:])
	h := sha256.Sum256(outpoint[:])
	return hex.EncodeToString(h[:])
}

func TestStateful_Increment(t *testing.T) {
	// D25: sighash type and change params come from the method's ABI (a
	// mutate-only contract commits under SIGHASH_SINGLE|FORKID, no change params).
	abi := compileRúnarMethodABI(t, "stateful-counter", "increment")
	// Step 1: Compile the stateful counter contract.
	// The codePart is the logic script without state — state is appended after OP_RETURN.
	codePartHex, err := compileRúnar("stateful-counter", `{"count":"0"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	codePartBytes, _ := hex.DecodeString(codePartHex)

	// Step 2: Build the full locking script: codePart + OP_RETURN + state(count=0).
	// State is count (8 bytes LE) and the 32-byte _spentOutpointHash, stored as raw bytes after OP_RETURN.
	initialStateHex := serializeBigintState(0) + deployedOutpointState
	fullLockingHex := codePartHex + "6a" + initialStateHex

	// Step 3: Build continuation output script with updated state (count=1).
	newStateHex := serializeBigintState(1) + spentOutpointState()
	continuationScriptHex := codePartHex + "6a" + newStateHex

	// Step 4: Find the OP_CODESEPARATOR for the increment method (method 0).
	// Method dispatch: DUP 0 NUMEQUAL IF DROP DUP CODESEP ...
	// The first OP_CODESEPARATOR in the code is for the increment method.
	codeSepOffset := findCodeSeparatorOffset(codePartHex, 0)
	if codeSepOffset < 0 {
		t.Fatal("OP_CODESEPARATOR not found in codePart")
	}

	// Step 5: Set satoshi amounts.
	prevSatoshis := uint64(10000)
	contSatoshis := uint64(10000) // F-024: the continuation carries the full input value
	changeSatoshis := uint64(500)

	// Step 6: Create a change address (P2PKH).
	changePKH := make([]byte, 20) // all-zeros is fine for testing

	// Step 7: Build the previous output (UTXO being spent).
	fullLockingScript, err := script.NewFromHex(fullLockingHex)
	if err != nil {
		t.Fatalf("parse full locking script: %v", err)
	}
	prevOutput := &transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: fullLockingScript,
	}

	// Step 8: Build the spending transaction.
	spendTx := transaction.NewTransaction()
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, prevOutput)
	addFeeFundingInput(spendTx, 1000) // pays the change and a 500-sat fee

	// Output 0: continuation (same codePart + OP_RETURN + count=1)
	contScript, _ := script.NewFromHex(continuationScriptHex)
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      contSatoshis,
		LockingScript: contScript,
	})

	// Output 1: P2PKH change
	p2pkhScript := buildP2PKHLockingScript(changePKH)
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      changeSatoshis,
		LockingScript: p2pkhScript,
	})

	// Step 9: Compute BIP-143 preimage using scriptCode = everything after OP_CODESEPARATOR.
	// The scriptCode includes the locking logic AFTER the separator, plus OP_RETURN + state.
	scriptCodeHex := fullLockingHex[(codeSepOffset+1)*2:]
	scriptCodeScript, _ := script.NewFromHex(scriptCodeHex)

	// Temporarily set the source output to use scriptCode for preimage computation.
	spendTx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: scriptCodeScript,
	})

	preimage, err := spendTx.CalcInputPreimage(0, abi.flag())
	if err != nil {
		t.Fatalf("calc preimage: %v", err)
	}

	// Step 10: BUG-100 — the injected stateful checkPreimage now derives the
	// OP_PUSH_TX signature ON-CHAIN from the preimage (the fixed 760-byte binding
	// blob) and OP_CHECKSIGs it against G, passing iff hash256(preimage) equals
	// the real tx sighash. The spender no longer supplies _opPushTxSig, so no
	// signing happens here and the sig is absent from the unlocking script.

	// Restore the source output to the full locking script for execution.
	spendTx.Inputs[0].SetSourceTxOutput(prevOutput)

	// Step 11: Build the unlocking script.
	// Stack layout (bottom to top / first pushed to last pushed):
	//   _codePart, _changePKH, _changeAmount, _newAmount, txPreimage, methodSelector
	unlockingHex := encodePushBytes(codePartBytes) + // _codePart
		abi.changePushes(changePKH, int64(changeSatoshis)) + // _changePKH, _changeAmount iff the method takes them
		encodePushInt(int64(contSatoshis)) + // _newAmount
		encodePushBytes(preimage) + // txPreimage
		encodePushInt(0) // methodSelector = 0 (increment)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	// Step 12: Execute the script with transaction context.
	if err := executeScriptWithTx(fullLockingHex, unlockingHex, spendTx, 0, prevOutput); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestStateful_Decrement(t *testing.T) {
	// D25: sighash type and change params come from the method's ABI (a
	// mutate-only contract commits under SIGHASH_SINGLE|FORKID, no change params).
	abi := compileRúnarMethodABI(t, "stateful-counter", "decrement")
	// Decrement from count=5 to count=4 (method selector = 1).
	codePartHex, err := compileRúnar("stateful-counter", `{"count":"0"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	codePartBytes, _ := hex.DecodeString(codePartHex)

	// Initial state: count=5
	fullLockingHex := codePartHex + "6a" + serializeBigintState(5) + deployedOutpointState
	// Continuation state: count=4
	continuationScriptHex := codePartHex + "6a" + serializeBigintState(4) + spentOutpointState()

	// R-010: there is exactly ONE OP_CODESEPARATOR, at offset 1 of the locking
	// script, shared by every method. It used to be emitted per method at the
	// method's entry, which hid the dispatch preamble and all preceding method
	// bodies from the preimage's scriptCode — and those are precisely the bytes
	// the spender-supplied `_codePart` claims to reproduce.
	codeSepOffset := findCodeSeparatorOffset(codePartHex, 0)
	if codeSepOffset < 0 {
		t.Fatal("OP_CODESEPARATOR not found")
	}

	prevSatoshis := uint64(10000)
	contSatoshis := uint64(10000) // F-024: the continuation carries the full input value
	changeSatoshis := uint64(500)
	changePKH := make([]byte, 20)

	fullLockingScript, _ := script.NewFromHex(fullLockingHex)
	prevOutput := &transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: fullLockingScript,
	}

	spendTx := transaction.NewTransaction()
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, prevOutput)
	addFeeFundingInput(spendTx, 1000) // pays the change and a 500-sat fee

	contScript, _ := script.NewFromHex(continuationScriptHex)
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      contSatoshis,
		LockingScript: contScript,
	})
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      changeSatoshis,
		LockingScript: buildP2PKHLockingScript(changePKH),
	})

	// scriptCode after the decrement method's OP_CODESEPARATOR
	scriptCodeHex := fullLockingHex[(codeSepOffset+1)*2:]
	scriptCodeScript, _ := script.NewFromHex(scriptCodeHex)
	spendTx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: scriptCodeScript,
	})

	preimage, _ := spendTx.CalcInputPreimage(0, abi.flag())

	// BUG-100: the injected checkPreimage derives the OP_PUSH_TX signature
	// on-chain from the preimage; the spender no longer supplies _opPushTxSig.
	spendTx.Inputs[0].SetSourceTxOutput(prevOutput)

	unlockingHex := encodePushBytes(codePartBytes) +
		abi.changePushes(changePKH, int64(changeSatoshis)) + // _changePKH, _changeAmount iff the method takes them
		encodePushInt(int64(contSatoshis)) +
		encodePushBytes(preimage) +
		encodePushInt(1) // methodSelector = 1 (decrement)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	if err := executeScriptWithTx(fullLockingHex, unlockingHex, spendTx, 0, prevOutput); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestStateful_WrongState_Fail(t *testing.T) {
	// D25: sighash type and change params come from the method's ABI (a
	// mutate-only contract commits under SIGHASH_SINGLE|FORKID, no change params).
	abi := compileRúnarMethodABI(t, "stateful-counter", "increment")
	// Increment from count=0, but build the continuation output with WRONG state (count=99).
	// The hashOutputs comparison should fail.
	codePartHex, err := compileRúnar("stateful-counter", `{"count":"0"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	codePartBytes, _ := hex.DecodeString(codePartHex)

	fullLockingHex := codePartHex + "6a" + serializeBigintState(0) + deployedOutpointState
	// WRONG: continuation should have count=1 but we use count=99
	continuationScriptHex := codePartHex + "6a" + serializeBigintState(99) + spentOutpointState()

	codeSepOffset := findCodeSeparatorOffset(codePartHex, 0)

	prevSatoshis := uint64(10000)
	contSatoshis := uint64(10000) // F-024: the continuation carries the full input value
	changeSatoshis := uint64(500)
	changePKH := make([]byte, 20)

	fullLockingScript, _ := script.NewFromHex(fullLockingHex)
	prevOutput := &transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: fullLockingScript,
	}

	spendTx := transaction.NewTransaction()
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, prevOutput)
	addFeeFundingInput(spendTx, 1000) // pays the change and a 500-sat fee

	contScript, _ := script.NewFromHex(continuationScriptHex)
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      contSatoshis,
		LockingScript: contScript,
	})
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      changeSatoshis,
		LockingScript: buildP2PKHLockingScript(changePKH),
	})

	scriptCodeHex := fullLockingHex[(codeSepOffset+1)*2:]
	scriptCodeScript, _ := script.NewFromHex(scriptCodeHex)
	spendTx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: scriptCodeScript,
	})

	preimage, _ := spendTx.CalcInputPreimage(0, abi.flag())

	// BUG-100: the injected checkPreimage derives the OP_PUSH_TX signature
	// on-chain from the preimage; the spender no longer supplies _opPushTxSig.
	// The preimage here is bound to the tx carrying the WRONG (count=99)
	// continuation output, so the state-continuation assert still fails.
	spendTx.Inputs[0].SetSourceTxOutput(prevOutput)

	unlockingHex := encodePushBytes(codePartBytes) +
		abi.changePushes(changePKH, int64(changeSatoshis)) + // _changePKH, _changeAmount iff the method takes them
		encodePushInt(int64(contSatoshis)) +
		encodePushBytes(preimage) +
		encodePushInt(0)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	// N-074: the continuation's hashOutputs compare is increment()'s LAST
	// expression, so a wrong state must surface as a false final stack value —
	// not as an abort at any earlier assert (on 9,000-of-10,000 amounts this
	// test used to "pass" by dying at F-024's value-conservation OP_VERIFY).
	res := executeScriptWithTxLocated(fullLockingHex, unlockingHex, spendTx, 0, prevOutput)
	if res.err == nil {
		t.Fatal("expected failure with wrong state but execution succeeded")
	}
	if !res.finalStackFalse {
		t.Fatalf("rejected for the WRONG reason: want the final hashOutputs compare to be false, got %s", res)
	}
}

// ---------------------------------------------------------------------------
// Part 5b: Intent-covenant intrinsics — real tx-context accept/reject
// differentials (audit P0 follow-up). These execute the compiled Bitcoin
// Script bytes of add-raw-output / intent-output-p2pkh /
// intent-prev-output-script on the real go-sdk interpreter with a hand-built
// transaction, closing the gap left by the ANF-interpreter-only coverage
// recorded in conformance/witnesses/coverage-ledger.json.
// ---------------------------------------------------------------------------

// TestRawOutput_ScriptExecution_Accept: RawOutputTest.sendToScript(scriptBytes)
// declares TWO outputs — this.addRawOutput(1000, scriptBytes) then the state
// continuation this.addOutput(0, count). The real tx's output set must be
// EXACTLY [rawOutput, continuation, change] in that order for the
// auto-injected hashOutputs assertion to hold. This builds that exact layout
// and executes on the real engine — a genuine accept/reject differential
// against compiled bytes (not merely the ANF-interpreter golden in
// conformance/anf-interpreter/expected/add-raw-output-publish.json).
func TestRawOutput_ScriptExecution_Accept(t *testing.T) {
	codePartHex, err := compileRúnar("add-raw-output", `{"count":"0"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	codePartBytes, _ := hex.DecodeString(codePartHex)

	// Raw output script bytes chosen by the spender — an arbitrary OP_RETURN
	// data push. add-raw-output never executes these bytes as a script, so
	// any bytes are valid here.
	rawScriptBytes, _ := hex.DecodeString("6a0548656c6c6f") // OP_RETURN "Hello"

	fullLockingHex := codePartHex + "6a" + serializeBigintState(0)
	continuationScriptHex := codePartHex + "6a" + serializeBigintState(1)

	codeSepOffset := findCodeSeparatorOffset(codePartHex, 0)
	if codeSepOffset < 0 {
		t.Fatal("OP_CODESEPARATOR not found in codePart")
	}

	prevSatoshis := uint64(10000)
	rawSatoshis := uint64(1000)
	contSatoshis := uint64(0) // addOutput(0n, count) — declared with zero satoshis
	changeSatoshis := uint64(8500)
	changePKH := make([]byte, 20)

	fullLockingScript, err := script.NewFromHex(fullLockingHex)
	if err != nil {
		t.Fatalf("parse full locking script: %v", err)
	}
	prevOutput := &transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: fullLockingScript,
	}

	spendTx := transaction.NewTransaction()
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, prevOutput)

	// Output 0: the raw output (present).
	rawScript := script.NewFromBytes(rawScriptBytes)
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      rawSatoshis,
		LockingScript: rawScript,
	})
	// Output 1: state continuation (count=1).
	contScript, _ := script.NewFromHex(continuationScriptHex)
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      contSatoshis,
		LockingScript: contScript,
	})
	// Output 2: P2PKH change.
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      changeSatoshis,
		LockingScript: buildP2PKHLockingScript(changePKH),
	})

	scriptCodeHex := fullLockingHex[(codeSepOffset+1)*2:]
	scriptCodeScript, _ := script.NewFromHex(scriptCodeHex)
	spendTx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: scriptCodeScript,
	})

	preimage, err := spendTx.CalcInputPreimage(0, sighash.AllForkID)
	if err != nil {
		t.Fatalf("calc preimage: %v", err)
	}

	spendTx.Inputs[0].SetSourceTxOutput(prevOutput)

	// Stack layout (bottom to top): _codePart, scriptBytes, _changePKH,
	// _changeAmount, txPreimage. No _newAmount (addRawOutput/addOutput
	// specify amounts explicitly); no method selector (single public method).
	unlockingHex := encodePushBytes(codePartBytes) +
		encodePushBytes(rawScriptBytes) +
		encodePushBytes(changePKH) +
		encodePushInt(int64(changeSatoshis)) +
		encodePushBytes(preimage)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	if err := executeScriptWithTx(fullLockingHex, unlockingHex, spendTx, 0, prevOutput); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

// TestRawOutput_ScriptExecution_Reject_RawOutputAbsent: same call, but the
// REAL tx omits the raw output (only continuation + change) while the
// unlocking script still claims the same scriptBytes witness. The
// auto-injected hashOutputs assertion must reject — a real accept/reject
// differential proving the raw-output binding is actually enforced by the
// compiled bytes, not merely asserted by the ANF interpreter.
func TestRawOutput_ScriptExecution_Reject_RawOutputAbsent(t *testing.T) {
	codePartHex, err := compileRúnar("add-raw-output", `{"count":"0"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	codePartBytes, _ := hex.DecodeString(codePartHex)

	rawScriptBytes, _ := hex.DecodeString("6a0548656c6c6f")

	fullLockingHex := codePartHex + "6a" + serializeBigintState(0)
	continuationScriptHex := codePartHex + "6a" + serializeBigintState(1)

	codeSepOffset := findCodeSeparatorOffset(codePartHex, 0)

	prevSatoshis := uint64(10000)
	contSatoshis := uint64(0)
	changeSatoshis := uint64(9500) // raw output's 1000 sats folded back into change
	changePKH := make([]byte, 20)

	fullLockingScript, _ := script.NewFromHex(fullLockingHex)
	prevOutput := &transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: fullLockingScript,
	}

	spendTx := transaction.NewTransaction()
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, prevOutput)

	// Raw output is ABSENT — only continuation + change appear on-chain.
	contScript, _ := script.NewFromHex(continuationScriptHex)
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      contSatoshis,
		LockingScript: contScript,
	})
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      changeSatoshis,
		LockingScript: buildP2PKHLockingScript(changePKH),
	})

	scriptCodeHex := fullLockingHex[(codeSepOffset+1)*2:]
	scriptCodeScript, _ := script.NewFromHex(scriptCodeHex)
	spendTx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: scriptCodeScript,
	})

	preimage, err := spendTx.CalcInputPreimage(0, sighash.AllForkID)
	if err != nil {
		t.Fatalf("calc preimage: %v", err)
	}

	spendTx.Inputs[0].SetSourceTxOutput(prevOutput)

	// Unlocking script still claims the raw output existed (same scriptBytes
	// witness as the accept case) but the real tx's outputs don't include it.
	unlockingHex := encodePushBytes(codePartBytes) +
		encodePushBytes(rawScriptBytes) +
		encodePushBytes(changePKH) +
		encodePushInt(int64(changeSatoshis)) +
		encodePushBytes(preimage)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	if !scriptRejected(executeScriptWithTx(fullLockingHex, unlockingHex, spendTx, 0, prevOutput)) {
		t.Fatal("expected rejection when the raw output is absent from the real tx, but execution succeeded")
	}
}

// TestIntentPrevOutputScript_ScriptExecution_Accept exercises
// IntentPrevOutputScript.bind(): extractPrevOutputScript(0n, this.expectedHash)
// asserts hash256(_prevOutScript_0) === expectedHash, where expectedHash is a
// constructor-baked readonly field. This is the witness-bridge pattern
// documented in docs/cross-covenant-pattern.md — the compiled Stack-IR only
// checks the hash of the caller-supplied witness against the pinned
// expectedHash; it does NOT itself introspect input 0's real prevout script
// (Bitcoin Script / BIP-143 has no such opcode for a non-current input). To
// give the test genuine (not just formally-passing) correspondence with
// "input 0's real prevout script", this builds a real TWO-INPUT transaction:
// input 0 carries an actual companion prevout whose locking script equals
// the witness bytes pushed at spend time, and input 1 carries the
// IntentPrevOutputScript contract's own UTXO (the one actually executed).
// This sidesteps the self-referential-hash impossibility noted in the prior
// coverage-ledger entry (expectedHash cannot equal
// hash256(a script that embeds expectedHash) — a quine) by pointing the
// witness at a DIFFERENT, independently-known prevout rather than the
// contract's own deployed script.
func TestIntentPrevOutputScript_ScriptExecution_Accept(t *testing.T) {
	// D25: sighash type and change params come from the method's ABI (a
	// mutate-only contract commits under SIGHASH_SINGLE|FORKID, no change params).
	abi := compileRúnarMethodABI(t, "intent-prev-output-script", "bind")
	// Companion prevout: input 0's real previous-output locking script.
	companionScript, err := hex.DecodeString("76a914" + strings.Repeat("11", 20) + "88ac")
	if err != nil {
		t.Fatalf("decode companion script: %v", err)
	}
	expectedHash := crypto.Sha256d(companionScript)

	codePartHex, err := compileRúnar("intent-prev-output-script",
		fmt.Sprintf(`{"expectedHash":"%s","count":"0"}`, hex.EncodeToString(expectedHash)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	codePartBytes, _ := hex.DecodeString(codePartHex)

	fullLockingHex := codePartHex + "6a" + serializeBigintState(0) + deployedOutpointState
	continuationScriptHex := codePartHex + "6a" + serializeBigintState(1) + spentOutpointState()

	codeSepOffset := findCodeSeparatorOffset(codePartHex, 0)
	if codeSepOffset < 0 {
		t.Fatal("OP_CODESEPARATOR not found in codePart")
	}

	prevSatoshis := uint64(10000)
	contSatoshis := uint64(10000) // F-024: the continuation carries the full input value
	changeSatoshis := uint64(500)
	changePKH := make([]byte, 20)

	fullLockingScript, err := script.NewFromHex(fullLockingHex)
	if err != nil {
		t.Fatalf("parse full locking script: %v", err)
	}
	contractPrevOutput := &transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: fullLockingScript,
	}
	companionPrevOutput := &transaction.TransactionOutput{
		Satoshis:      1000,
		LockingScript: script.NewFromBytes(companionScript),
	}

	spendTx := transaction.NewTransaction()
	// Input 0: the companion prevout referenced by extractPrevOutputScript(0n, ...).
	// Its own script is never executed by this test — only its outpoint (via
	// hashPrevouts) and locking-script bytes (as the witness source) matter.
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 1,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, companionPrevOutput)
	// Input 1: the contract's own UTXO — the one actually executed below.
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, contractPrevOutput)

	// The contract is input 1. Under ALL the covenant hashes [continuation,
	// change] from output 0; under SINGLE (D25) it hashes output[1] alone, so
	// the continuation goes at index 1 and the (uncommitted) change at 0.
	contScript, _ := script.NewFromHex(continuationScriptHex)
	contOut := &transaction.TransactionOutput{Satoshis: contSatoshis, LockingScript: contScript}
	changeOut := &transaction.TransactionOutput{Satoshis: changeSatoshis, LockingScript: buildP2PKHLockingScript(changePKH)}
	if abi.SigHashType&0x1f == 0x03 {
		spendTx.AddOutput(changeOut)
		spendTx.AddOutput(contOut)
	} else {
		spendTx.AddOutput(contOut)
		spendTx.AddOutput(changeOut)
	}

	scriptCodeHex := fullLockingHex[(codeSepOffset+1)*2:]
	scriptCodeScript, _ := script.NewFromHex(scriptCodeHex)
	spendTx.Inputs[1].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: scriptCodeScript,
	})

	preimage, err := spendTx.CalcInputPreimage(1, abi.flag())
	if err != nil {
		t.Fatalf("calc preimage: %v", err)
	}

	spendTx.Inputs[1].SetSourceTxOutput(contractPrevOutput)

	// Stack layout (bottom to top): _codePart, _changePKH, _changeAmount,
	// _newAmount, txPreimage, _prevOutScript_0. No method selector (single
	// public method).
	unlockingHex := encodePushBytes(codePartBytes) +
		abi.changePushes(changePKH, int64(changeSatoshis)) + // _changePKH, _changeAmount iff the method takes them
		encodePushInt(int64(contSatoshis)) +
		encodePushBytes(preimage) +
		encodePushBytes(companionScript)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[1].UnlockingScript = unlockScript

	if err := executeScriptWithTx(fullLockingHex, unlockingHex, spendTx, 1, contractPrevOutput); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

// TestIntentPrevOutputScript_ScriptExecution_Reject_WrongWitness: same setup
// as the accept case, but the unlocking script supplies DIFFERENT bytes for
// _prevOutScript_0 than the constructor-baked expectedHash commits to (a
// tampered/forged prevout-script claim). The real engine must reject.
func TestIntentPrevOutputScript_ScriptExecution_Reject_WrongWitness(t *testing.T) {
	// D25: sighash type and change params come from the method's ABI (a
	// mutate-only contract commits under SIGHASH_SINGLE|FORKID, no change params).
	abi := compileRúnarMethodABI(t, "intent-prev-output-script", "bind")
	companionScript, err := hex.DecodeString("76a914" + strings.Repeat("11", 20) + "88ac")
	if err != nil {
		t.Fatalf("decode companion script: %v", err)
	}
	expectedHash := crypto.Sha256d(companionScript)

	codePartHex, err := compileRúnar("intent-prev-output-script",
		fmt.Sprintf(`{"expectedHash":"%s","count":"0"}`, hex.EncodeToString(expectedHash)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	codePartBytes, _ := hex.DecodeString(codePartHex)

	fullLockingHex := codePartHex + "6a" + serializeBigintState(0) + deployedOutpointState
	continuationScriptHex := codePartHex + "6a" + serializeBigintState(1) + spentOutpointState()

	codeSepOffset := findCodeSeparatorOffset(codePartHex, 0)

	prevSatoshis := uint64(10000)
	contSatoshis := uint64(10000) // F-024: the continuation carries the full input value
	changeSatoshis := uint64(500)
	changePKH := make([]byte, 20)

	fullLockingScript, _ := script.NewFromHex(fullLockingHex)
	contractPrevOutput := &transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: fullLockingScript,
	}
	companionPrevOutput := &transaction.TransactionOutput{
		Satoshis:      1000,
		LockingScript: script.NewFromBytes(companionScript),
	}

	spendTx := transaction.NewTransaction()
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 1,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, companionPrevOutput)
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, contractPrevOutput)

	// The contract is input 1. Under ALL the covenant hashes [continuation,
	// change] from output 0; under SINGLE (D25) it hashes output[1] alone, so
	// the continuation goes at index 1 and the (uncommitted) change at 0.
	contScript, _ := script.NewFromHex(continuationScriptHex)
	contOut := &transaction.TransactionOutput{Satoshis: contSatoshis, LockingScript: contScript}
	changeOut := &transaction.TransactionOutput{Satoshis: changeSatoshis, LockingScript: buildP2PKHLockingScript(changePKH)}
	if abi.SigHashType&0x1f == 0x03 {
		spendTx.AddOutput(changeOut)
		spendTx.AddOutput(contOut)
	} else {
		spendTx.AddOutput(contOut)
		spendTx.AddOutput(changeOut)
	}

	scriptCodeHex := fullLockingHex[(codeSepOffset+1)*2:]
	scriptCodeScript, _ := script.NewFromHex(scriptCodeHex)
	spendTx.Inputs[1].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: scriptCodeScript,
	})

	preimage, err := spendTx.CalcInputPreimage(1, abi.flag())
	if err != nil {
		t.Fatalf("calc preimage: %v", err)
	}

	spendTx.Inputs[1].SetSourceTxOutput(contractPrevOutput)

	// Tampered witness: a script that does NOT hash to expectedHash.
	tamperedScript, _ := hex.DecodeString("76a914" + strings.Repeat("22", 20) + "88ac")

	unlockingHex := encodePushBytes(codePartBytes) +
		abi.changePushes(changePKH, int64(changeSatoshis)) + // _changePKH, _changeAmount iff the method takes them
		encodePushInt(int64(contSatoshis)) +
		encodePushBytes(preimage) +
		encodePushBytes(tamperedScript)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[1].UnlockingScript = unlockScript

	// N-074: must die at the witness check itself —
	// <expectedHash> OP_OVER OP_HASH256 OP_SWAP OP_EQUALVERIFY — not at any
	// other assert in the method.
	res := executeScriptWithTxLocated(fullLockingHex, unlockingHex, spendTx, 1, contractPrevOutput)
	requireRejectedAt(t, res, "hash256(_prevOutScript_0) == expectedHash",
		lockingGuardOffsets(fullLockingHex, "20"+hex.EncodeToString(expectedHash)+"78aa7c88", 36))
}

// TestIntentOutputP2PKH_GuardRejectsMutatingVariant verifies the typecheck guard
// (03-typecheck.ts + its 7-tier peers): a StatefulSmartContract method that calls
// requireOutputP2PKH(0, ...) AND mutates state without this.addOutput()/
// addRawOutput() is PERMANENTLY UNSPENDABLE — the implicit single-output state
// continuation already claims output 0 (the large codePart), so output 0 cannot
// also be the required 34-byte P2PKH (a codePart >= 253 bytes forces a 3-byte
// CompactSize length prefix, never the P2PKH template's 0x19). This variant used
// to compile to an un-spendable script (proven on the real go-sdk engine); it is
// now a compile-time error. The shipped intent-output-p2pkh fixture is the
// spendable TERMINAL form (requireOutputP2PKH(0), no state mutation), whose real
// requireOutputP2PKH accept/reject semantics are covered by the 7-tier
// intent-intrinsics interpreter tests + cross-tier hex conformance.
func TestIntentOutputP2PKH_GuardRejectsMutatingVariant(t *testing.T) {
	mutatingSource := `import { StatefulSmartContract, ByteString, requireOutputP2PKH } from 'runar-lang';
class IntentOutputP2PKH extends StatefulSmartContract {
  readonly bondPKH: ByteString;
  readonly bondAmount: bigint;
  count: bigint;
  constructor(bondPKH: ByteString, bondAmount: bigint, count: bigint) {
    super(bondPKH, bondAmount, count);
    this.bondPKH = bondPKH;
    this.bondAmount = bondAmount;
    this.count = count;
  }
  public payBond() {
    requireOutputP2PKH(0n, this.bondPKH, this.bondAmount);
    this.count = this.count + 1n;
  }
}`
	_, err := compileRúnarInline(mutatingSource,
		`{"bondPKH":"00112233445566778899aabbccddeeff00112233","bondAmount":"5000","count":"0"}`,
		"IntentOutputP2PKH.runar.ts")
	if err == nil {
		t.Fatal("expected the compiler to REJECT requireOutputP2PKH(0) + state mutation (permanently unspendable), but compilation succeeded")
	}
	if !strings.Contains(err.Error(), "permanently unspendable") {
		t.Fatalf("expected 'permanently unspendable' guard error, got: %v", err)
	}
	t.Logf("guard correctly rejected the unspendable requireOutputP2PKH(0)+mutation variant")
}

// ---------------------------------------------------------------------------
// Part 6: WOTS+ Full Execution (pure Go WOTS+ implementation)
// ---------------------------------------------------------------------------

// Legacy verifyWOTS constants (w=16, n=32; simplified tweak, not RFC 8391)
const (
	wotsW    = 16
	wotsN    = 32
	wotsLogW = 4
	wotsLen1 = 64 // ceil(8*N / LOG_W) = 256/4
	wotsLen2 = 3  // floor(log2(LEN1*(W-1)) / LOG_W) + 1
	wotsLen  = 67 // LEN1 + LEN2
)

// wotsSha256 computes SHA-256 of input.
func wotsSha256(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

// wotsF is the tweakable hash function F(pubSeed, chainIdx, stepIdx, msg).
func wotsF(pubSeed []byte, chainIdx, stepIdx int, msg []byte) []byte {
	input := make([]byte, wotsN+2+len(msg))
	copy(input, pubSeed)
	input[wotsN] = byte(chainIdx)
	input[wotsN+1] = byte(stepIdx)
	copy(input[wotsN+2:], msg)
	return wotsSha256(input)
}

// wotsChain applies the chain function from startStep for `steps` iterations.
func wotsChain(x []byte, startStep, steps int, pubSeed []byte, chainIdx int) []byte {
	current := make([]byte, len(x))
	copy(current, x)
	for j := startStep; j < startStep+steps; j++ {
		current = wotsF(pubSeed, chainIdx, j, current)
	}
	return current
}

// wotsExtractDigits extracts base-16 digits from a 32-byte hash.
func wotsExtractDigits(hash []byte) []int {
	digits := make([]int, 0, wotsLen1)
	for _, b := range hash {
		digits = append(digits, int((b>>4)&0x0f))
		digits = append(digits, int(b&0x0f))
	}
	return digits
}

// wotsChecksumDigits computes the checksum digits.
func wotsChecksumDigits(msgDigits []int) []int {
	sum := 0
	for _, d := range msgDigits {
		sum += (wotsW - 1) - d
	}
	digits := make([]int, wotsLen2)
	remaining := sum
	for i := wotsLen2 - 1; i >= 0; i-- {
		digits[i] = remaining % wotsW
		remaining /= wotsW
	}
	return digits
}

// wotsAllDigits returns all LEN=67 digits: 64 message + 3 checksum.
func wotsAllDigits(msgHash []byte) []int {
	msg := wotsExtractDigits(msgHash)
	csum := wotsChecksumDigits(msg)
	return append(msg, csum...)
}

// WOTSKeyPair holds a WOTS+ key pair.
type WOTSKeyPair struct {
	SK      [][]byte // 67 secret key elements, each 32 bytes
	PK      []byte   // 64-byte public key: pubSeed(32) || pkRoot(32)
	PubSeed []byte   // 32-byte public seed
}

// wotsKeygen generates a WOTS+ keypair.
func wotsKeygen(seed, pubSeed []byte) WOTSKeyPair {
	sk := make([][]byte, wotsLen)
	for i := 0; i < wotsLen; i++ {
		// Deterministic: sk[i] = SHA-256(seed || i)
		buf := make([]byte, wotsN+4)
		copy(buf, seed)
		buf[wotsN] = byte((i >> 24) & 0xff)
		buf[wotsN+1] = byte((i >> 16) & 0xff)
		buf[wotsN+2] = byte((i >> 8) & 0xff)
		buf[wotsN+3] = byte(i & 0xff)
		sk[i] = wotsSha256(buf)
	}

	// Compute chain endpoints
	endpoints := make([][]byte, wotsLen)
	for i := 0; i < wotsLen; i++ {
		endpoints[i] = wotsChain(sk[i], 0, wotsW-1, pubSeed, i)
	}

	// pkRoot = SHA-256(endpoint_0 || ... || endpoint_66)
	concat := make([]byte, wotsLen*wotsN)
	for i := 0; i < wotsLen; i++ {
		copy(concat[i*wotsN:], endpoints[i])
	}
	pkRoot := wotsSha256(concat)

	// pk = pubSeed(32) || pkRoot(32)
	pk := make([]byte, 2*wotsN)
	copy(pk, pubSeed)
	copy(pk[wotsN:], pkRoot)

	return WOTSKeyPair{SK: sk, PK: pk, PubSeed: pubSeed}
}

// wotsSign signs a message with WOTS+.
func wotsSign(msg []byte, sk [][]byte, pubSeed []byte) []byte {
	msgHash := wotsSha256(msg)
	digits := wotsAllDigits(msgHash)

	sig := make([]byte, wotsLen*wotsN)
	for i := 0; i < wotsLen; i++ {
		element := wotsChain(sk[i], 0, digits[i], pubSeed, i)
		copy(sig[i*wotsN:], element)
	}
	return sig
}

func TestWOTS_ScriptExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ script execution is slow, skipping in short mode")
	}

	// Generate WOTS+ keypair
	seed := make([]byte, 32)
	seed[0] = 0x42
	pubSeed := make([]byte, 32)
	pubSeed[0] = 0x01
	kp := wotsKeygen(seed, pubSeed)

	// Compile the WOTS+ contract with the public key
	lockingHex, err := compileRúnar("post-quantum-wots", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(kp.PK)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Sign a message
	msg := []byte("spend this UTXO")
	sig := wotsSign(msg, kp.SK, kp.PubSeed)

	// Unlocking: <msg> <sig>
	unlockingHex := encodePushBytes(msg) + encodePushBytes(sig)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestWOTS_ScriptExecution_TamperedSig(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ script execution is slow, skipping in short mode")
	}

	seed := make([]byte, 32)
	seed[0] = 0x42
	pubSeed := make([]byte, 32)
	pubSeed[0] = 0x01
	kp := wotsKeygen(seed, pubSeed)

	lockingHex, err := compileRúnar("post-quantum-wots", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(kp.PK)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	msg := []byte("spend this UTXO")
	sig := wotsSign(msg, kp.SK, kp.PubSeed)

	// Tamper with the signature
	tampered := make([]byte, len(sig))
	copy(tampered, sig)
	tampered[100] ^= 0xff

	unlockingHex := encodePushBytes(msg) + encodePushBytes(tampered)

	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with tampered signature but execution succeeded")
	}
}

func TestWOTS_ScriptExecution_WrongMessage(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ script execution is slow, skipping in short mode")
	}

	seed := make([]byte, 32)
	seed[0] = 0x42
	pubSeed := make([]byte, 32)
	pubSeed[0] = 0x01
	kp := wotsKeygen(seed, pubSeed)

	lockingHex, err := compileRúnar("post-quantum-wots", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(kp.PK)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	msg := []byte("original message")
	sig := wotsSign(msg, kp.SK, kp.PubSeed)
	wrongMsg := []byte("different message")

	unlockingHex := encodePushBytes(wrongMsg) + encodePushBytes(sig)

	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong message but execution succeeded")
	}
}

// ---------------------------------------------------------------------------
// Part 6b: Stateful + WOTS+ composition (stateful-wots-gate, GAP-407)
// ---------------------------------------------------------------------------
//
// examples/ts/stateful-wots-gate/StatefulWOTSGate.runar.ts composes the
// auto-injected stateful covenant (checkPreimage + 0x41 sighash pin + state
// continuation) with a WOTS+ one-time-signature gate in a single script —
// `advance(msg, sig, wotsPubKey)` requires verifyWOTS(msg, sig, wotsPubKey)
// before incrementing `count`. Before this test, this fixture was validated
// ONLY by a self-produced byte golden (coverage-ledger.json coveredBy:
// {kind: "codegen-golden", family: "wots"}) and never executed with a real
// tx-context spend on a real Bitcoin Script engine — unlike the plain
// stateful-counter fixture (executed by TestStateful_Increment above) and
// the plain post-quantum-wots fixture (executed by TestWOTS_ScriptExecution
// above), the COMPOSITION of the two (stateful preimage/continuation +
// WOTS+ verify sharing one script, one OP_CODESEPARATOR, one witness stack)
// was never exercised together. A composition-specific bug — e.g. wrong
// stack depth bookkeeping once the state-continuation ops interleave with
// the WOTS+ verify ops, or the wrong OP_CODESEPARATOR index — would not be
// caught by either fixture executing alone.
//
// `wotsPubKey` is a per-call WITNESS parameter (not a baked constructor
// arg / `this.field`), so this contract is intentionally "anyone who can
// produce some (msg, sig, wotsPubKey) triple valid under WOTS+" can spend —
// see the contract's own GAP-407 comment. That means the test is free to
// generate its own WOTS+ keypair; there is no fixed pubkey to bake in.
//
// HONESTY NOTE: same caveat as the SLH-DSA/WOTS+ sections above — the
// signature is generated by this file's own wotsKeygen/wotsSign helpers
// (already cross-checked against the TS reference by
// TestWOTS_GoReference_MatchesTS below), which is a self-referential check
// on the WOTS+ verify codegen, not a WOTS+ standard-conformance proof (WOTS+
// as implemented here has no published KAT to check against — see the
// BUG-101-class caveat in packages/runar-go's slh_dsa.go doc comment for the
// analogous SLH-DSA situation).

func TestStatefulWOTSGate_ScriptExecution(t *testing.T) {
	// D25: sighash type and change params come from the method's ABI (a
	// mutate-only contract commits under SIGHASH_SINGLE|FORKID, no change params).
	abi := compileRúnarMethodABI(t, "stateful-wots-gate", "advance")
	if testing.Short() {
		t.Skip("WOTS+ script execution is slow, skipping in short mode")
	}

	// Step 1: compile the composed stateful+WOTS+ contract.
	codePartHex, err := compileRúnar("stateful-wots-gate", `{"count":"0"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	codePartBytes, _ := hex.DecodeString(codePartHex)

	// Step 2: generate a WOTS+ keypair and a valid signature over an
	// arbitrary message — wotsPubKey is a witness, not baked into the script.
	seed := make([]byte, 32)
	seed[0] = 0x77
	pubSeed := make([]byte, 32)
	pubSeed[0] = 0x02
	kp := wotsKeygen(seed, pubSeed)
	msg := []byte("advance the stateful WOTS+ gate")
	sig := wotsSign(msg, kp.SK, kp.PubSeed)

	// Step 3: build full locking script (codePart + OP_RETURN + count=0) and
	// the continuation output (codePart + OP_RETURN + count=1), same
	// single-bigint-state convention as TestStateful_Increment.
	fullLockingHex := codePartHex + "6a" + serializeBigintState(0) + deployedOutpointState
	continuationScriptHex := codePartHex + "6a" + serializeBigintState(1) + spentOutpointState()

	// `advance` is the contract's only public method, so there is exactly
	// one OP_CODESEPARATOR (no method-selector dispatch table is emitted
	// for a single-public-method contract).
	codeSepOffset := findCodeSeparatorOffset(codePartHex, 0)
	if codeSepOffset < 0 {
		t.Fatal("OP_CODESEPARATOR not found in codePart")
	}

	prevSatoshis := uint64(10000)
	contSatoshis := uint64(10000) // F-024: the continuation carries the full input value
	changeSatoshis := uint64(500)
	changePKH := make([]byte, 20)

	fullLockingScript, err := script.NewFromHex(fullLockingHex)
	if err != nil {
		t.Fatalf("parse full locking script: %v", err)
	}
	prevOutput := &transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: fullLockingScript,
	}

	spendTx := transaction.NewTransaction()
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, prevOutput)
	addFeeFundingInput(spendTx, 1000) // pays the change and a 500-sat fee

	contScript, _ := script.NewFromHex(continuationScriptHex)
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      contSatoshis,
		LockingScript: contScript,
	})
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      changeSatoshis,
		LockingScript: buildP2PKHLockingScript(changePKH),
	})

	scriptCodeHex := fullLockingHex[(codeSepOffset+1)*2:]
	scriptCodeScript, _ := script.NewFromHex(scriptCodeHex)
	spendTx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: scriptCodeScript,
	})

	preimage, err := spendTx.CalcInputPreimage(0, abi.flag())
	if err != nil {
		t.Fatalf("calc preimage: %v", err)
	}

	spendTx.Inputs[0].SetSourceTxOutput(prevOutput)

	// Step 4: build the unlocking script. Witness param order (ANF-level
	// declared params [msg, sig, wotsPubKey, _changePKH, _changeAmount,
	// _newAmount, txPreimage], with _codePart unshifted at the front by
	// stack-lowering since the single-output continuation path uses
	// computeStateOutput — see packages/runar-compiler/src/passes/05-stack-lower.ts
	// methodUsesCodePart / lowerMethod):
	//   _codePart, msg, sig, wotsPubKey, _changePKH, _changeAmount, _newAmount, txPreimage
	// No methodSelector: a single-public-method contract emits no dispatch
	// table (packages/runar-compiler/src/passes/06-emit.ts: "Single public
	// method — no dispatch needed, emit its ops directly.").
	unlockingHex := encodePushBytes(codePartBytes) + // _codePart
		encodePushBytes(msg) + // msg
		encodePushBytes(sig) + // sig
		encodePushBytes(kp.PK) + // wotsPubKey
		abi.changePushes(changePKH, int64(changeSatoshis)) + // _changePKH, _changeAmount iff the method takes them
		encodePushInt(int64(contSatoshis)) + // _newAmount
		encodePushBytes(preimage) // txPreimage

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	if err := executeScriptWithTx(fullLockingHex, unlockingHex, spendTx, 0, prevOutput); err != nil {
		t.Fatalf("stateful-wots-gate execution failed: %v", err)
	}
}

func TestStatefulWOTSGate_ScriptExecution_TamperedSig(t *testing.T) {
	// D25: sighash type and change params come from the method's ABI (a
	// mutate-only contract commits under SIGHASH_SINGLE|FORKID, no change params).
	abi := compileRúnarMethodABI(t, "stateful-wots-gate", "advance")
	if testing.Short() {
		t.Skip("WOTS+ script execution is slow, skipping in short mode")
	}

	codePartHex, err := compileRúnar("stateful-wots-gate", `{"count":"0"}`)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	codePartBytes, _ := hex.DecodeString(codePartHex)

	seed := make([]byte, 32)
	seed[0] = 0x77
	pubSeed := make([]byte, 32)
	pubSeed[0] = 0x02
	kp := wotsKeygen(seed, pubSeed)
	msg := []byte("advance the stateful WOTS+ gate")
	sig := wotsSign(msg, kp.SK, kp.PubSeed)

	// Tamper with the WOTS+ signature — the state-continuation math (count
	// 0 -> 1) stays the same shape; only the signature bytes are corrupted.
	tampered := make([]byte, len(sig))
	copy(tampered, sig)
	tampered[100] ^= 0xff

	fullLockingHex := codePartHex + "6a" + serializeBigintState(0) + deployedOutpointState
	continuationScriptHex := codePartHex + "6a" + serializeBigintState(1) + spentOutpointState()

	codeSepOffset := findCodeSeparatorOffset(codePartHex, 0)
	if codeSepOffset < 0 {
		t.Fatal("OP_CODESEPARATOR not found in codePart")
	}

	prevSatoshis := uint64(10000)
	contSatoshis := uint64(10000) // F-024: the continuation carries the full input value
	changeSatoshis := uint64(500)
	changePKH := make([]byte, 20)

	fullLockingScript, err := script.NewFromHex(fullLockingHex)
	if err != nil {
		t.Fatalf("parse full locking script: %v", err)
	}
	prevOutput := &transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: fullLockingScript,
	}

	spendTx := transaction.NewTransaction()
	spendTx.AddInputWithOutput(&transaction.TransactionInput{
		SourceTXID:       makeFundingTxID(),
		SourceTxOutIndex: 0,
		SequenceNumber:   transaction.DefaultSequenceNumber,
	}, prevOutput)
	addFeeFundingInput(spendTx, 1000) // pays the change and a 500-sat fee

	contScript, _ := script.NewFromHex(continuationScriptHex)
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      contSatoshis,
		LockingScript: contScript,
	})
	spendTx.AddOutput(&transaction.TransactionOutput{
		Satoshis:      changeSatoshis,
		LockingScript: buildP2PKHLockingScript(changePKH),
	})

	scriptCodeHex := fullLockingHex[(codeSepOffset+1)*2:]
	scriptCodeScript, _ := script.NewFromHex(scriptCodeHex)
	spendTx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis:      prevSatoshis,
		LockingScript: scriptCodeScript,
	})

	preimage, err := spendTx.CalcInputPreimage(0, abi.flag())
	if err != nil {
		t.Fatalf("calc preimage: %v", err)
	}

	spendTx.Inputs[0].SetSourceTxOutput(prevOutput)

	unlockingHex := encodePushBytes(codePartBytes) +
		encodePushBytes(msg) +
		encodePushBytes(tampered) +
		encodePushBytes(kp.PK) +
		abi.changePushes(changePKH, int64(changeSatoshis)) + // _changePKH, _changeAmount iff the method takes them
		encodePushInt(int64(contSatoshis)) +
		encodePushBytes(preimage)

	unlockScript, _ := script.NewFromHex(unlockingHex)
	spendTx.Inputs[0].UnlockingScript = unlockScript

	// N-074: must die at verifyWOTS's final compare — the recomputed public
	// key against wotsPubKey:
	// OP_SHA256 OP_FROMALTSTACK OP_EQUAL OP_SWAP OP_DROP OP_VERIFY.
	res := executeScriptWithTxLocated(fullLockingHex, unlockingHex, spendTx, 0, prevOutput)
	requireRejectedAt(t, res, "assert(verifyWOTS(msg, sig, wotsPubKey))",
		lockingGuardOffsets(fullLockingHex, "a86c877c7569", 5))
}

// ---------------------------------------------------------------------------
// Part 7: SLH-DSA Full Execution (248 KB script, FIPS 205 SHA2-128s)
// ---------------------------------------------------------------------------

// SLH-DSA test vector generated from the TypeScript reference implementation
// using: slhKeygen(SLH_SHA2_128s, seed=0x42||0x00*47), slhSign(msg, sk)
// Verified: slhVerify(msg, sig, pk) === true
const slhdsaTestPK = "00000000000000000000000000000000b253ffb61412a32b56e07eb091eef8c0"
const slhdsaTestMsg = "736c682d647361207465737420766563746f72" // "slh-dsa test vector"
const slhdsaTestSigFile = "testdata/slhdsa-test-sig.hex"

func TestSLHDSA_ScriptExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA script execution is slow (~248 KB script), skipping in short mode")
	}

	// Read the signature from the test data file
	sigHexBytes, err := os.ReadFile(slhdsaTestSigFile)
	if err != nil {
		t.Fatalf("read SLH-DSA test signature: %v", err)
	}
	sigHex := strings.TrimSpace(string(sigHexBytes))

	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil {
		t.Fatalf("decode sig hex: %v", err)
	}
	if len(sigBytes) != 7856 {
		t.Fatalf("expected 7856-byte sig, got %d", len(sigBytes))
	}

	msgBytes, err := hex.DecodeString(slhdsaTestMsg)
	if err != nil {
		t.Fatalf("decode msg hex: %v", err)
	}

	// Compile contract with the test vector pubkey
	lockingHex, err := compileRúnar("post-quantum-slhdsa", fmt.Sprintf(`{"pubkey":"%s"}`, slhdsaTestPK))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("SLH-DSA locking script: %d bytes", len(lockingHex)/2)

	// Build unlocking script: <msg> <sig>
	unlockingHex := encodePushBytes(msgBytes) + encodePushBytes(sigBytes)

	// The SLH-DSA codegen uses runtime ADRS (treeAddr, keypair, hash fields
	// derived from the message digest at execution time). With a valid signature,
	// the script should execute successfully and leave true on the stack.
	//
	// NOTE: If the test signature in testdata/slhdsa-test-sig.hex was generated
	// with a different reference implementation version, it may need to be
	// regenerated.
	execErr := executeScript(lockingHex, unlockingHex)
	if execErr == nil {
		t.Log("SLH-DSA script execution succeeded with valid signature")
		return
	}

	t.Fatalf("SLH-DSA script execution failed: %v", execErr)
}

func TestSLHDSA_ScriptExecution_TamperedSig(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA script execution is slow (~248 KB script), skipping in short mode")
	}

	sigHexBytes, err := os.ReadFile(slhdsaTestSigFile)
	if err != nil {
		t.Fatalf("read SLH-DSA test signature: %v", err)
	}
	sigHex := strings.TrimSpace(string(sigHexBytes))

	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil {
		t.Fatalf("decode sig hex: %v", err)
	}

	msgBytes, err := hex.DecodeString(slhdsaTestMsg)
	if err != nil {
		t.Fatalf("decode msg hex: %v", err)
	}

	// Tamper with the signature
	tampered := make([]byte, len(sigBytes))
	copy(tampered, sigBytes)
	tampered[500] ^= 0xff

	lockingHex, err := compileRúnar("post-quantum-slhdsa", fmt.Sprintf(`{"pubkey":"%s"}`, slhdsaTestPK))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	unlockingHex := encodePushBytes(msgBytes) + encodePushBytes(tampered)

	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with tampered SLH-DSA signature but execution succeeded")
	}
}

func TestSLHDSA_ScriptExecution_WrongMessage(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA script execution is slow (~248 KB script), skipping in short mode")
	}

	sigHexBytes, err := os.ReadFile(slhdsaTestSigFile)
	if err != nil {
		t.Fatalf("read SLH-DSA test signature: %v", err)
	}
	sigHex := strings.TrimSpace(string(sigHexBytes))

	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil {
		t.Fatalf("decode sig hex: %v", err)
	}

	lockingHex, err := compileRúnar("post-quantum-slhdsa", fmt.Sprintf(`{"pubkey":"%s"}`, slhdsaTestPK))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Use a different message
	wrongMsg := []byte("wrong message for slh-dsa")
	unlockingHex := encodePushBytes(wrongMsg) + encodePushBytes(sigBytes)

	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong message but execution succeeded")
	}
}

// ---------------------------------------------------------------------------
// Part 7b: SLH-DSA — the other five FIPS 205 SHA2 parameter sets
// (audit findings #7/#8/#9)
// ---------------------------------------------------------------------------
//
// TestSLHDSA_ScriptExecution above only exercises SLH-DSA-SHA2-128s. Each of
// the other five parameter sets (128f, 192s, 192f, 256s, 256f) bakes a
// DIFFERENT set of per-parameter-set constants into the codegen — tree
// height h, hypertree layers d, subtree height h' (HP), FORS parameters k/a,
// WOTS+ chain count len, hash output size n — see
// packages/runar-compiler/src/passes/slh-dsa-codegen.ts and
// compilers/go/codegen/slh_dsa.go. Before this test, those five sets were
// validated ONLY by self-produced byte goldens (expected-script.hex) and were
// NEVER executed on a real Bitcoin Script engine
// (coverage-ledger.json coveredBy: codegen-golden).
//
// HONESTY NOTE (do not remove or weaken): the signature used below is
// generated by packages/runar-go's native SLH-DSA implementation
// (runar.SLHKeygen / runar.SLHSign) — the SAME reference algorithm the
// codegen mirrors, run with a deterministic seed. This is a
// SELF-REFERENTIAL check: it proves (or, as it turns out below, DISPROVES)
// that the COMPILED SCRIPT accepts a signature the reference implementation
// considers valid for its own keypair — a check for per-parameter-set
// CODEGEN MISCOMPILE. It does NOT prove FIPS 205 conformance of the
// underlying algorithm against the official NIST ACVP test vectors — that
// gap is tracked separately under issue #137 (the native reference
// implementation currently REJECTS the official ACVP vector).
//
// Cross-check: packages/runar-go/slh_dsa.go was verified to reproduce the
// TypeScript reference implementation's (packages/runar-testing/src/crypto/slh-dsa.ts)
// output byte-for-byte for parameter set 128s under the same deterministic
// seed (same public key AND same signature) — the TS-generated 128s
// signature is the one TestSLHDSA_ScriptExecution above already proves
// executes correctly on this same engine. That rules out "the Go reference
// impl used below is itself a second, independently-buggy implementation" —
// the same reference algorithm is shared, byte-for-byte, by both languages.
//
// *** REAL BUG FOUND — AND FIXED (audit #2) ***
//
// Writing this execution test immediately surfaced that the compiled script
// REJECTED a genuinely valid signature for FIVE of these six parameter sets
// (128f, 192f, 256f, and — with an additional independent bug stacked on
// top — 192s, 256s). This was exactly the audit's headline scenario: "a
// locking script that rejects every valid signature (funds permanently
// locked)... and ships GREEN" because nothing ever executed it. Root-caused
// by bisection (temporarily patching the compiled dist output — never the
// checked-in source — one hypothesis at a time and re-running the failing
// test) to TWO independent, pre-existing bugs in
// packages/runar-compiler/src/passes/slh-dsa-codegen.ts (and, confirmed by
// direct code inspection, byte-for-byte ported into
// compilers/go/codegen/slh_dsa.go — and, per this project's own cross-tier
// hex-parity invariant for non-allowlisted fixtures, necessarily present in
// ALL SEVEN compiler tiers, since post-quantum-slhdsa-{128f,192s,192f,256s,
// 256f} carry no `"compilers"` allowlist in source.json):
//
//  1. emitSLHHmsg — final-block concatenation order bug. The digest is
//     built by MGF1-style SHA-256 block expansion (`resultAcc`). For every
//     block except the last, the codegen correctly does
//     `rot; swap; OP_CAT; swap` to append the new block AFTER the
//     accumulator (resultAcc || block). For the LAST block, the codegen
//     instead does `swap; OP_CAT`, which — given the stack layout
//     [resultAcc, lastBlockTruncated] at that point — computes
//     `lastBlockTruncated || resultAcc` (bytes REVERSED) instead of
//     `resultAcc || lastBlockTruncated`. This only manifests when the
//     digest needs MORE THAN ONE 32-byte SHA-256 block, i.e. digestLen > 32.
//     SLH-DSA-SHA2-128s is the ONLY one of the six parameter sets whose
//     digestLen (mdLen+treeIdxLen+leafIdxLen = 21+7+2 = 30) fits in a single
//     block — every other parameter set (128f: 34, 192s: 39, 192f: 42,
//     256s: 47, 256f: 44 bytes) needs two blocks and hits this bug. This is
//     why ONLY 128s was ever proven to execute correctly: it is the one
//     parameter set that structurally never exercises the buggy branch.
//     Confirmed by an isolated experimental patch (dist-only, reverted) that
//     removed the erroneous trailing `swap`: 128f, 192f, and 256f then
//     PASSED outright.
//
//  2. emitSLHFors — FORS index bit-window size hardcoded to at most 2 bytes.
//     The per-iteration bit-slice extraction of the `a`-bit FORS leaf index
//     computes `take` (how many raw bytes to pull before shifting/masking)
//     as `a > bitsInFirst ? 2 : 1`, capping at 2 bytes unconditionally. That
//     is correct only when `bitOffset + a <= 16` for every iteration, which
//     always holds when `a <= 8` (max bitOffset 7, so 7+8=15) but is NOT
//     generally true for `a > 8`: the correct bound is
//     `take = ceil((bitOffset + a) / 8)`, which can require 3 bytes. SLH-DSA
//     -SHA2-128s (a=12) happens to ONLY ever land on bitOffset in {0, 4}
//     across its k=14 FORS trees (12 mod 8 = 4, so i*12 mod 8 cycles through
//     {0,4}), so bitOffset+a is always <= 16 and the bug never triggers —
//     pure alignment luck, not a correct general-case implementation.
//     192s and 256s (both a=14) DO hit the unlucky alignments (bitOffset 4
//     and 6 both occur, needing a 3rd byte) and so extract a corrupted FORS
//     index, producing a garbage FORS leaf/tree computation. Confirmed by an
//     isolated experimental patch (dist-only, reverted) that changed `take`
//     to `Math.ceil((bitOffset + a) / 8)`: 192s and 256s then PASSED (on top
//     of the bug-1 fix above, since both bugs stack for these two sets).
//
// Net effect per parameter set (bug 1 only vs. both bugs), all now FIXED:
//   128s: neither bug (digestLen<=32, lucky a=12 alignment)      -> always worked
//   128f: bug 1 only (digestLen=34>32, a=6<=8)                   -> was broken, now fixed
//   192f: bug 1 only (digestLen=42>32, a=8, max offset+a=15<=16) -> was broken, now fixed
//   256f: bug 1 only (digestLen=49>32, a=9, max offset+a=16<=16) -> was broken, now fixed
//   192s: bug 1 AND bug 2 (digestLen=39>32, a=14, unlucky align) -> was broken, now fixed
//   256s: bug 1 AND bug 2 (digestLen=47>32, a=14, unlucky align) -> was broken, now fixed
//
// BOTH bugs are now FIXED across all 7 tiers (see the SLH-DSA codegen fix
// committed alongside this test: packages/runar-compiler's slh-dsa-codegen.ts
// plus the byte-identical Go/Rust/Python/Ruby/Zig/Java ports; all five
// parameter sets' expected-script.hex goldens were regenerated fold-OFF and
// re-verified byte-identical across all 7 tiers). The five "ScriptExecution"
// (accept) tests below are therefore REAL assertions: the compiled script
// MUST accept a genuinely valid runar signature. This proves INTERNAL
// consistency (runar signer <-> on-chain verifier), the funds-relevant
// property. It is NOT a FIPS-205 conformance check: true conformance for the
// 192/256 sets additionally requires MGF1-SHA-512, which Bitcoin Script cannot
// express (no OP_SHA512) — that remains the separate #137 gap, and the runar
// SLH-DSA is a documented SHA-256-only variant.
//
// The TamperedSig / WrongMessage ("reject") tests are now full-strength: with
// the accept path fixed, a passing reject test genuinely demonstrates
// tamper-detection (the script accepts the valid signature and rejects the
// corrupted / wrong-message one).

// slhdsaAllParamSetsSeedByte is the deterministic seed[0] byte shared by
// every parameter set's test vector below (seed[1:] is zero), matching the
// convention used for the 128s vector (testdata/generate-slhdsa-sig.mjs).
const slhdsaAllParamSetsSeedByte = 0x42

// slhdsaAllParamSetsMsg is the fixed test message signed for every
// parameter set below (identical bytes to the 128s vector's "slh-dsa test
// vector" — see slhdsaTestMsg).
var slhdsaAllParamSetsMsg = []byte("slh-dsa test vector")

// slhdsaGenerateTestVector deterministically generates an SLH-DSA keypair
// and a valid signature over slhdsaAllParamSetsMsg for the given parameter
// set, using packages/runar-go's native reference implementation. See the
// HONESTY NOTE above: this is a real signature from a real (independently
// cross-checked) implementation, not a mock — but proving the compiled
// script accepts/rejects it correctly is a codegen-miscompile check, not a
// FIPS 205 conformance check.
func slhdsaGenerateTestVector(params runar.SLHParams) (pk, sig []byte) {
	seed := make([]byte, 3*params.N)
	seed[0] = slhdsaAllParamSetsSeedByte
	kp := runar.SLHKeygen(params, seed)
	sig = runar.SLHSign(params, slhdsaAllParamSetsMsg, kp.SK)
	return kp.PK, sig
}

// slhdsaAssertValidAccept asserts the compiled script ACCEPTS a genuinely
// valid runar signature (the funds-relevant internal-consistency property).
// Shared by the five accept-path tests below.
func slhdsaAssertValidAccept(t *testing.T, setName string, execErr error) {
	t.Helper()
	if execErr != nil {
		t.Fatalf("SLH-DSA-%s script REJECTED a genuinely valid signature: %v", setName, execErr)
	}
}

// --- SLH-DSA-SHA2-128f (fixture: post-quantum-slhdsa-128f) ---

func TestSLHDSA128f_ScriptExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-128f script execution is slow, skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_128f)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-128f", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("SLH-DSA-128f locking script: %d bytes", len(lockingHex)/2)
	unlockingHex := encodePushBytes(slhdsaAllParamSetsMsg) + encodePushBytes(sig)
	slhdsaAssertValidAccept(t, "128f", executeScript(lockingHex, unlockingHex))
}

func TestSLHDSA128f_ScriptExecution_TamperedSig(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-128f script execution is slow, skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_128f)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-128f", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	tampered := make([]byte, len(sig))
	copy(tampered, sig)
	tampered[500] ^= 0xff
	unlockingHex := encodePushBytes(slhdsaAllParamSetsMsg) + encodePushBytes(tampered)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with tampered SLH-DSA-128f signature but execution succeeded")
	}
}

func TestSLHDSA128f_ScriptExecution_WrongMessage(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-128f script execution is slow, skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_128f)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-128f", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	wrongMsg := []byte("wrong message for slh-dsa-128f")
	unlockingHex := encodePushBytes(wrongMsg) + encodePushBytes(sig)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong message but execution succeeded")
	}
}

// --- SLH-DSA-SHA2-192s (fixture: post-quantum-slhdsa-192s) ---

func TestSLHDSA192s_ScriptExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-192s script execution is slow, skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_192s)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-192s", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("SLH-DSA-192s locking script: %d bytes", len(lockingHex)/2)
	unlockingHex := encodePushBytes(slhdsaAllParamSetsMsg) + encodePushBytes(sig)
	slhdsaAssertValidAccept(t, "192s", executeScript(lockingHex, unlockingHex))
}

func TestSLHDSA192s_ScriptExecution_TamperedSig(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-192s script execution is slow, skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_192s)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-192s", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	tampered := make([]byte, len(sig))
	copy(tampered, sig)
	tampered[500] ^= 0xff
	unlockingHex := encodePushBytes(slhdsaAllParamSetsMsg) + encodePushBytes(tampered)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with tampered SLH-DSA-192s signature but execution succeeded")
	}
}

func TestSLHDSA192s_ScriptExecution_WrongMessage(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-192s script execution is slow, skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_192s)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-192s", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	wrongMsg := []byte("wrong message for slh-dsa-192s")
	unlockingHex := encodePushBytes(wrongMsg) + encodePushBytes(sig)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong message but execution succeeded")
	}
}

// --- SLH-DSA-SHA2-192f (fixture: post-quantum-slhdsa-192f) ---

func TestSLHDSA192f_ScriptExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-192f script execution is slow (~788 KB script), skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_192f)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-192f", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("SLH-DSA-192f locking script: %d bytes", len(lockingHex)/2)
	unlockingHex := encodePushBytes(slhdsaAllParamSetsMsg) + encodePushBytes(sig)
	slhdsaAssertValidAccept(t, "192f", executeScript(lockingHex, unlockingHex))
}

func TestSLHDSA192f_ScriptExecution_TamperedSig(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-192f script execution is slow (~788 KB script), skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_192f)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-192f", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	tampered := make([]byte, len(sig))
	copy(tampered, sig)
	tampered[500] ^= 0xff
	unlockingHex := encodePushBytes(slhdsaAllParamSetsMsg) + encodePushBytes(tampered)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with tampered SLH-DSA-192f signature but execution succeeded")
	}
}

func TestSLHDSA192f_ScriptExecution_WrongMessage(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-192f script execution is slow (~788 KB script), skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_192f)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-192f", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	wrongMsg := []byte("wrong message for slh-dsa-192f")
	unlockingHex := encodePushBytes(wrongMsg) + encodePushBytes(sig)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong message but execution succeeded")
	}
}

// --- SLH-DSA-SHA2-256s (fixture: post-quantum-slhdsa-256s) ---

func TestSLHDSA256s_ScriptExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-256s script execution is slow, skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_256s)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-256s", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("SLH-DSA-256s locking script: %d bytes", len(lockingHex)/2)
	unlockingHex := encodePushBytes(slhdsaAllParamSetsMsg) + encodePushBytes(sig)
	slhdsaAssertValidAccept(t, "256s", executeScript(lockingHex, unlockingHex))
}

func TestSLHDSA256s_ScriptExecution_TamperedSig(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-256s script execution is slow, skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_256s)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-256s", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	tampered := make([]byte, len(sig))
	copy(tampered, sig)
	tampered[500] ^= 0xff
	unlockingHex := encodePushBytes(slhdsaAllParamSetsMsg) + encodePushBytes(tampered)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with tampered SLH-DSA-256s signature but execution succeeded")
	}
}

func TestSLHDSA256s_ScriptExecution_WrongMessage(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-256s script execution is slow, skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_256s)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-256s", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	wrongMsg := []byte("wrong message for slh-dsa-256s")
	unlockingHex := encodePushBytes(wrongMsg) + encodePushBytes(sig)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong message but execution succeeded")
	}
}

// --- SLH-DSA-SHA2-256f (fixture: post-quantum-slhdsa-256f) ---

func TestSLHDSA256f_ScriptExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-256f script execution is slow (~730 KB script, minutes on the go-sdk interpreter), skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_256f)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-256f", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	t.Logf("SLH-DSA-256f locking script: %d bytes", len(lockingHex)/2)
	unlockingHex := encodePushBytes(slhdsaAllParamSetsMsg) + encodePushBytes(sig)
	slhdsaAssertValidAccept(t, "256f", executeScript(lockingHex, unlockingHex))
}

func TestSLHDSA256f_ScriptExecution_TamperedSig(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-256f script execution is slow (~730 KB script, minutes on the go-sdk interpreter), skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_256f)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-256f", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	tampered := make([]byte, len(sig))
	copy(tampered, sig)
	tampered[500] ^= 0xff
	unlockingHex := encodePushBytes(slhdsaAllParamSetsMsg) + encodePushBytes(tampered)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with tampered SLH-DSA-256f signature but execution succeeded")
	}
}

func TestSLHDSA256f_ScriptExecution_WrongMessage(t *testing.T) {
	if testing.Short() {
		t.Skip("SLH-DSA-256f script execution is slow (~730 KB script, minutes on the go-sdk interpreter), skipping in short mode")
	}
	pk, sig := slhdsaGenerateTestVector(runar.SLH_SHA2_256f)
	lockingHex, err := compileRúnar("post-quantum-slhdsa-256f", fmt.Sprintf(`{"pubkey":"%s"}`, hex.EncodeToString(pk)))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	wrongMsg := []byte("wrong message for slh-dsa-256f")
	unlockingHex := encodePushBytes(wrongMsg) + encodePushBytes(sig)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong message but execution succeeded")
	}
}

// ---------------------------------------------------------------------------
// WOTS+ verification helper (used to sanity-check our Go implementation
// matches the TS reference)
// ---------------------------------------------------------------------------

func TestWOTS_GoReference_MatchesTS(t *testing.T) {
	// Use the same deterministic seed as the TS tests
	seed := make([]byte, 32)
	seed[0] = 0x42
	pubSeed := make([]byte, 32)
	pubSeed[0] = 0x01

	kp := wotsKeygen(seed, pubSeed)

	// Verify the pubkey is 64 bytes
	if len(kp.PK) != 64 {
		t.Fatalf("expected 64-byte pubkey, got %d", len(kp.PK))
	}

	// First 32 bytes should be pubSeed
	if hex.EncodeToString(kp.PK[:32]) != hex.EncodeToString(pubSeed) {
		t.Fatal("pubkey first 32 bytes don't match pubSeed")
	}

	// Sign and verify locally
	msg := []byte("test message")
	sig := wotsSign(msg, kp.SK, kp.PubSeed)

	if len(sig) != wotsLen*wotsN {
		t.Fatalf("expected %d-byte sig, got %d", wotsLen*wotsN, len(sig))
	}

	// Verify: continue each chain from sig to endpoint
	msgHash := wotsSha256(msg)
	digits := wotsAllDigits(msgHash)

	endpoints := make([][]byte, wotsLen)
	for i := 0; i < wotsLen; i++ {
		sigElement := sig[i*wotsN : (i+1)*wotsN]
		remaining := (wotsW - 1) - digits[i]
		endpoints[i] = wotsChain(sigElement, digits[i], remaining, pubSeed, i)
	}

	concat := make([]byte, wotsLen*wotsN)
	for i := 0; i < wotsLen; i++ {
		copy(concat[i*wotsN:], endpoints[i])
	}
	computedPkRoot := wotsSha256(concat)
	expectedPkRoot := kp.PK[wotsN:]

	if hex.EncodeToString(computedPkRoot) != hex.EncodeToString(expectedPkRoot) {
		t.Fatal("WOTS+ Go reference: verification failed — pkRoot mismatch")
	}
}

// ---------------------------------------------------------------------------
// Part 8: EC Primitives Script Execution
// ---------------------------------------------------------------------------

// encodePushBigInt encodes a *big.Int as a Bitcoin script number push (little-endian sign-magnitude).
func encodePushBigInt(n *big.Int) string {
	if n.Sign() == 0 {
		return "00" // OP_0
	}
	if n.IsInt64() {
		v := n.Int64()
		if v >= 1 && v <= 16 {
			return fmt.Sprintf("%02x", 0x50+v)
		}
	}

	// Convert to little-endian sign-magnitude
	abs := new(big.Int).Abs(n)
	absBytes := abs.Bytes() // big-endian
	// Reverse to little-endian
	le := make([]byte, len(absBytes))
	for i, b := range absBytes {
		le[len(absBytes)-1-i] = b
	}

	// Add sign bit
	if le[len(le)-1]&0x80 != 0 {
		if n.Sign() < 0 {
			le = append(le, 0x80)
		} else {
			le = append(le, 0x00)
		}
	} else if n.Sign() < 0 {
		le[len(le)-1] |= 0x80
	}

	return encodePushBytes(le)
}

// encodePushPoint encodes a secp256k1 point as a 64-byte push (x[32]||y[32] big-endian).
func encodePushPoint(x, y *big.Int) string {
	pt := make([]byte, 64)
	xBytes := x.Bytes()
	yBytes := y.Bytes()
	copy(pt[32-len(xBytes):32], xBytes)
	copy(pt[64-len(yBytes):64], yBytes)
	return encodePushBytes(pt)
}

// secp256k1 field prime
var ecFieldP, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f", 16)

// secp256k1 generator point
var ecGenX, _ = new(big.Int).SetString("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", 16)
var ecGenY, _ = new(big.Int).SetString("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8", 16)

func TestECPrimitives_CheckX(t *testing.T) {
	pt := encodePushPoint(ecGenX, ecGenY)
	// Remove the push prefix to get raw 64-byte hex for constructor arg
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// checkX(expectedX) — method index 0
	unlockingHex := encodePushBigInt(ecGenX) + encodePushInt(0)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
	_ = pt // used for documentation
}

func TestECPrimitives_CheckY(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// checkY(expectedY) — method index 1
	unlockingHex := encodePushBigInt(ecGenY) + encodePushInt(1)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckOnCurve(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// checkOnCurve() — method index 2
	unlockingHex := encodePushInt(2)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckNegateY(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	// p - Gy
	negY := new(big.Int).Sub(ecFieldP, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// checkNegateY(expectedNegY) — method index 3
	unlockingHex := encodePushBigInt(negY) + encodePushInt(3)
	t.Logf("negY = %064x", negY)
	t.Logf("unlocking hex len = %d", len(unlockingHex)/2)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckModReduce(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// checkModReduce(value=-7, modulus=5, expected=3) — method index 4
	unlockingHex := encodePushInt(-7) + encodePushInt(5) + encodePushInt(3) + encodePushInt(4)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckX_Fail(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Pass wrong expected value (42 instead of Gx) — should fail
	unlockingHex := encodePushInt(42) + encodePushInt(0)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong expected X but execution succeeded")
	}
}

// secp256k1 curve order
var ecOrderN, _ = new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)

func TestECPrimitives_CheckAdd(t *testing.T) {
	// Use G as this.pt, add 2G to get 3G (distinct points, avoids doubling edge case)
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	curve := ec.S256()
	twoGx, twoGy := curve.Double(ecGenX, ecGenY)
	threeGx, threeGy := curve.Add(ecGenX, ecGenY, twoGx, twoGy)

	// checkAdd(other=2G, expectedX=3Gx, expectedY=3Gy) — method index 5
	otherHex := fmt.Sprintf("%064x%064x", twoGx, twoGy)
	unlockingHex := encodePushBytes(hexToBytes(otherHex)) +
		encodePushBigInt(threeGx) +
		encodePushBigInt(threeGy) +
		encodePushInt(5)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckMul(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	curve := ec.S256()
	scalar := big.NewInt(7)
	rx, ry := curve.ScalarMult(ecGenX, ecGenY, scalar.Bytes())

	unlockingHex := encodePushBigInt(scalar) +
		encodePushBigInt(rx) +
		encodePushBigInt(ry) +
		encodePushInt(6)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckMulGen(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	curve := ec.S256()
	scalar := big.NewInt(42)
	rx, ry := curve.ScalarBaseMult(scalar.Bytes())

	unlockingHex := encodePushBigInt(scalar) +
		encodePushBigInt(rx) +
		encodePushBigInt(ry) +
		encodePushInt(7)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckMakePoint(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// checkMakePoint(x=Gx, y=Gy, expectedX=Gx, expectedY=Gy) — method index 8
	unlockingHex := encodePushBigInt(ecGenX) +
		encodePushBigInt(ecGenY) +
		encodePushBigInt(ecGenX) +
		encodePushBigInt(ecGenY) +
		encodePushInt(8)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckEncodeCompressed(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Build expected compressed key: 02 or 03 prefix + 32-byte x
	prefix := byte(0x02)
	if ecGenY.Bit(0) == 1 {
		prefix = 0x03
	}
	xBytes := make([]byte, 32)
	xb := ecGenX.Bytes()
	copy(xBytes[32-len(xb):], xb)
	compressed := append([]byte{prefix}, xBytes...)

	// checkEncodeCompressed(expected) — method index 9
	unlockingHex := encodePushBytes(compressed) + encodePushInt(9)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckMulIdentity(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// checkMulIdentity() — method index 10
	// ecMul(G, 1) should return G
	unlockingHex := encodePushInt(10)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckNegateRoundtrip(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// checkNegateRoundtrip() — method index 11
	unlockingHex := encodePushInt(11)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckAddOnCurve(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Compute 2*G to use as "other" point
	curve := ec.S256()
	twoGx, twoGy := curve.Double(ecGenX, ecGenY)
	otherHex := fmt.Sprintf("%064x%064x", twoGx, twoGy)

	// checkAddOnCurve(other=2G) — method index 12
	unlockingHex := encodePushBytes(hexToBytes(otherHex)) + encodePushInt(12)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckMulGenOnCurve(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// checkMulGenOnCurve(scalar=42) — method index 13
	unlockingHex := encodePushBigInt(big.NewInt(42)) + encodePushInt(13)
	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestECPrimitives_CheckAdd_Fail(t *testing.T) {
	ptHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)

	lockingHex, err := compileRúnar("ec-primitives", fmt.Sprintf(`{"pt":"%s"}`, ptHex))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	// Pass wrong expected coordinates — should fail
	otherHex := fmt.Sprintf("%064x%064x", ecGenX, ecGenY)
	unlockingHex := encodePushBytes(hexToBytes(otherHex)) +
		encodePushBigInt(big.NewInt(42)) +
		encodePushBigInt(big.NewInt(42)) +
		encodePushInt(5)
	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong expected point but execution succeeded")
	}
}

func hexToBytes(h string) []byte {
	b, _ := hex.DecodeString(h)
	return b
}

// ---------------------------------------------------------------------------
// Part 9: SHA-256 Compression Script Execution (go-sdk interpreter)
// ---------------------------------------------------------------------------
// These tests verify sha256Compress codegen correctness using the Go BSV SDK
// interpreter, which correctly handles OP_LSHIFT/OP_RSHIFT on byte arrays.

// compileRúnarInline compiles an inline Rúnar source string with constructor args.
func compileRúnarInline(source, argsJSON, fileName string) (string, error) {
	// Escape backticks in source for template literal
	escaped := strings.ReplaceAll(source, "`", "\\`")
	escaped = strings.ReplaceAll(escaped, "$", "\\$")
	code := fmt.Sprintf(`
(async () => {
const { compile, parse } = await import('./packages/runar-compiler/dist/index.js');
const src = `+"`%s`"+`;
// Coerce by DECLARED property type, never by shape — see compileRúnar.
const declared = new Map();
for (const p of (parse(src, '%s').contract?.properties ?? [])) {
  declared.set(p.name, typeof p.type === 'string' ? p.type : p.type?.name);
}
const args = {};
for (const [k, v] of Object.entries(JSON.parse('%s'))) {
  args[k] = (declared.get(k) === 'bigint' && typeof v === 'string') ? BigInt(v) : v;
}
const r = compile(src, { fileName: '%s', constructorArgs: args });
if (!r.success || !r.scriptHex) {
  const errs = r.diagnostics.filter(d => d.severity === 'error').map(d => d.message).join('\\n');
  process.stderr.write(errs);
  process.exit(1);
}
process.stdout.write(r.scriptHex);
})();
`, escaped, fileName, argsJSON, fileName)

	cmd := exec.Command("node", "-e", code)
	cmd.Dir = ".." // project root
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("compilation failed: %w\n%s", err, string(out))
	}
	return strings.TrimSpace(string(out)), nil
}

// sha256Pad pads a message (hex) to SHA-256 blocks per FIPS 180-4 Section 5.1.1.
func sha256Pad(msgHex string) string {
	msgBytes := len(msgHex) / 2
	bitLen := msgBytes * 8

	padded := msgHex + "80"
	for (len(padded)/2)%64 != 56 {
		padded += "00"
	}
	padded += fmt.Sprintf("%016x", bitLen)
	return padded
}

const sha256Init = "6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19"

const sha256CompressSource = `
class Sha256CompressTest extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public verify(state: ByteString, block: ByteString) {
    const result = sha256Compress(state, block);
    assert(result === this.expected);
  }
}
`

const sha256CrossVerifySource = `
class Sha256CrossVerify extends SmartContract {
  readonly initState: ByteString;

  constructor(initState: ByteString) {
    super(initState);
    this.initState = initState;
  }

  public verify(message: ByteString, paddedBlock: ByteString) {
    const compressed = sha256Compress(this.initState, paddedBlock);
    const native = sha256(message);
    assert(compressed === native);
  }
}
`

const sha256TwoBlockSource = `
class Sha256TwoBlock extends SmartContract {
  readonly initState: ByteString;

  constructor(initState: ByteString) {
    super(initState);
    this.initState = initState;
  }

  public verify(message: ByteString, block1: ByteString, block2: ByteString) {
    const mid = sha256Compress(this.initState, block1);
    const final = sha256Compress(mid, block2);
    const native = sha256(message);
    assert(final === native);
  }
}
`

func TestSha256Compress_ABC(t *testing.T) {
	block := "6162638000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000018"
	expected := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

	lockingHex, err := compileRúnarInline(sha256CompressSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Sha256CompressTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	stateBytes, _ := hex.DecodeString(sha256Init)
	blockBytes, _ := hex.DecodeString(block)
	unlockingHex := encodePushBytes(stateBytes) + encodePushBytes(blockBytes)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestSha256Compress_Empty(t *testing.T) {
	block := "8000000000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000000"
	expected := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	lockingHex, err := compileRúnarInline(sha256CompressSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Sha256CompressTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	stateBytes, _ := hex.DecodeString(sha256Init)
	blockBytes, _ := hex.DecodeString(block)
	unlockingHex := encodePushBytes(stateBytes) + encodePushBytes(blockBytes)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestSha256Compress_RejectsWrongHash(t *testing.T) {
	block := "6162638000000000000000000000000000000000000000000000000000000000" +
		"0000000000000000000000000000000000000000000000000000000000000018"
	expected := "0000000000000000000000000000000000000000000000000000000000000000"

	lockingHex, err := compileRúnarInline(sha256CompressSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Sha256CompressTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	stateBytes, _ := hex.DecodeString(sha256Init)
	blockBytes, _ := hex.DecodeString(block)
	unlockingHex := encodePushBytes(stateBytes) + encodePushBytes(blockBytes)

	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong hash but execution succeeded")
	}
}

func TestSha256Compress_CrossVerify(t *testing.T) {
	// Cross-verify sha256Compress against OP_SHA256 for several messages
	messages := []struct {
		name string
		hex  string
	}{
		{"abc", "616263"},
		{"empty", ""},
		{"one byte 0x42", "42"},
		{"55 bytes (max single-block)", strings.Repeat("aa", 55)},
		{"Hello, SHA-256!", hex.EncodeToString([]byte("Hello, SHA-256!"))},
	}

	for _, msg := range messages {
		t.Run(msg.name, func(t *testing.T) {
			padded := sha256Pad(msg.hex)
			if len(padded)/2 != 64 {
				t.Fatalf("expected single 64-byte block, got %d bytes", len(padded)/2)
			}

			lockingHex, err := compileRúnarInline(sha256CrossVerifySource,
				fmt.Sprintf(`{"initState":"%s"}`, sha256Init), "Sha256CrossVerify.runar.ts")
			if err != nil {
				t.Fatalf("compile: %v", err)
			}

			msgBytes, _ := hex.DecodeString(msg.hex)
			paddedBytes, _ := hex.DecodeString(padded)
			unlockingHex := encodePushBytes(msgBytes) + encodePushBytes(paddedBytes)

			if err := executeScript(lockingHex, unlockingHex); err != nil {
				t.Fatalf("execution failed: %v", err)
			}
		})
	}
}

func TestSha256Compress_TwoBlock(t *testing.T) {
	// Two-block messages that require chained compression
	messages := []struct {
		name string
		hex  string
	}{
		{"56 bytes", strings.Repeat("bb", 56)},
		{"64 bytes", strings.Repeat("cc", 64)},
		{"100 bytes", strings.Repeat("dd", 100)},
	}

	for _, msg := range messages {
		t.Run(msg.name, func(t *testing.T) {
			padded := sha256Pad(msg.hex)
			if len(padded)/2 != 128 {
				t.Fatalf("expected 128-byte padded result, got %d bytes", len(padded)/2)
			}

			block1 := padded[:128] // first 64 bytes
			block2 := padded[128:] // second 64 bytes

			lockingHex, err := compileRúnarInline(sha256TwoBlockSource,
				fmt.Sprintf(`{"initState":"%s"}`, sha256Init), "Sha256TwoBlock.runar.ts")
			if err != nil {
				t.Fatalf("compile: %v", err)
			}

			msgBytes, _ := hex.DecodeString(msg.hex)
			block1Bytes, _ := hex.DecodeString(block1)
			block2Bytes, _ := hex.DecodeString(block2)
			unlockingHex := encodePushBytes(msgBytes) + encodePushBytes(block1Bytes) + encodePushBytes(block2Bytes)

			if err := executeScript(lockingHex, unlockingHex); err != nil {
				t.Fatalf("execution failed: %v", err)
			}
		})
	}
}

func TestSha256Compress_NonInitialState(t *testing.T) {
	// Use the hash of "abc" as initial state for a second compression
	midState := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	block := sha256Pad(strings.Repeat("ff", 10))

	// Compute expected via Go's reference: sha256Compress(midState, block)
	expected := referenceSha256Compress(midState, block)

	lockingHex, err := compileRúnarInline(sha256CompressSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Sha256CompressTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	stateBytes, _ := hex.DecodeString(midState)
	blockBytes, _ := hex.DecodeString(block)
	unlockingHex := encodePushBytes(stateBytes) + encodePushBytes(blockBytes)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

// referenceSha256Compress implements one SHA-256 compression round in pure Go.
func referenceSha256Compress(stateHex, blockHex string) string {
	rotr := func(x uint32, n uint) uint32 { return (x >> n) | (x << (32 - n)) }

	stateBytes, _ := hex.DecodeString(stateHex)
	blockBytes, _ := hex.DecodeString(blockHex)

	var H [8]uint32
	for i := 0; i < 8; i++ {
		H[i] = binary.BigEndian.Uint32(stateBytes[i*4:])
	}

	var W [64]uint32
	for i := 0; i < 16; i++ {
		W[i] = binary.BigEndian.Uint32(blockBytes[i*4:])
	}
	for t := 16; t < 64; t++ {
		s0 := rotr(W[t-15], 7) ^ rotr(W[t-15], 18) ^ (W[t-15] >> 3)
		s1 := rotr(W[t-2], 17) ^ rotr(W[t-2], 19) ^ (W[t-2] >> 10)
		W[t] = s1 + W[t-7] + s0 + W[t-16]
	}

	K := [64]uint32{
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
		0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
		0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
		0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
		0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
		0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
		0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
		0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
		0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
	}

	a, b, c, d, e, f, g, h := H[0], H[1], H[2], H[3], H[4], H[5], H[6], H[7]
	for t := 0; t < 64; t++ {
		S1 := rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
		ch := (e & f) ^ (^e & g)
		T1 := h + S1 + ch + K[t] + W[t]
		S0 := rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
		maj := (a & b) ^ (a & c) ^ (b & c)
		T2 := S0 + maj
		h = g
		g = f
		f = e
		e = d + T1
		d = c
		c = b
		b = a
		a = T1 + T2
	}

	result := make([]byte, 32)
	finals := [8]uint32{a + H[0], b + H[1], c + H[2], d + H[3], e + H[4], f + H[5], g + H[6], h + H[7]}
	for i, v := range finals {
		binary.BigEndian.PutUint32(result[i*4:], v)
	}
	return hex.EncodeToString(result)
}

// ---------------------------------------------------------------------------
// Part 10: SHA-256 Finalize Script Execution (go-sdk interpreter)
// ---------------------------------------------------------------------------
// These tests verify sha256Finalize codegen correctness. sha256Finalize
// handles FIPS 180-4 padding internally and branches between 1-block
// (remaining <= 55 bytes) and 2-block (56-119 bytes) paths.

const sha256FinalizeSource = `
class Sha256FinalizeTest extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public verify(state: ByteString, remaining: ByteString, msgBitLen: bigint) {
    const result = sha256Finalize(state, remaining, msgBitLen);
    assert(result === this.expected);
  }
}
`

const sha256FinalizeCrossVerifySource = `
class Sha256FinalizeCrossVerify extends SmartContract {
  readonly initState: ByteString;

  constructor(initState: ByteString) {
    super(initState);
    this.initState = initState;
  }

  public verify(message: ByteString, msgBitLen: bigint) {
    const finalized = sha256Finalize(this.initState, message, msgBitLen);
    const native = sha256(message);
    assert(finalized === native);
  }
}
`

const sha256FinalizeChainedSource = `
class Sha256FinalizeChained extends SmartContract {
  readonly initState: ByteString;

  constructor(initState: ByteString) {
    super(initState);
    this.initState = initState;
  }

  public verify(fullMessage: ByteString, firstBlock: ByteString, remaining: ByteString, totalBitLen: bigint) {
    const mid = sha256Compress(this.initState, firstBlock);
    const final = sha256Finalize(mid, remaining, totalBitLen);
    const native = sha256(fullMessage);
    assert(final === native);
  }
}
`

func TestSha256Finalize_ABC(t *testing.T) {
	expected := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

	lockingHex, err := compileRúnarInline(sha256FinalizeSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Sha256FinalizeTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	stateBytes, _ := hex.DecodeString(sha256Init)
	remaining, _ := hex.DecodeString("616263") // "abc" = 3 bytes
	unlockingHex := encodePushBytes(stateBytes) + encodePushBytes(remaining) + encodePushInt(24)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestSha256Finalize_Empty(t *testing.T) {
	expected := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	lockingHex, err := compileRúnarInline(sha256FinalizeSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Sha256FinalizeTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	stateBytes, _ := hex.DecodeString(sha256Init)
	unlockingHex := encodePushBytes(stateBytes) + encodePushBytes([]byte{}) + encodePushInt(0)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestSha256Finalize_RejectsWrongHash(t *testing.T) {
	expected := "0000000000000000000000000000000000000000000000000000000000000000"

	lockingHex, err := compileRúnarInline(sha256FinalizeSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Sha256FinalizeTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	stateBytes, _ := hex.DecodeString(sha256Init)
	remaining, _ := hex.DecodeString("616263")
	unlockingHex := encodePushBytes(stateBytes) + encodePushBytes(remaining) + encodePushInt(24)

	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong hash but execution succeeded")
	}
}

func TestSha256Finalize_CrossVerify(t *testing.T) {
	messages := []struct {
		name string
		hex  string
		bits int64
	}{
		{"abc", "616263", 24},
		{"empty", "", 0},
		{"one byte 0x42", "42", 8},
		{"55 bytes (max single-block)", strings.Repeat("aa", 55), 440},
		{"Hello, SHA-256!", hex.EncodeToString([]byte("Hello, SHA-256!")), int64(len("Hello, SHA-256!") * 8)},
	}

	for _, msg := range messages {
		t.Run(msg.name, func(t *testing.T) {
			lockingHex, err := compileRúnarInline(sha256FinalizeCrossVerifySource,
				fmt.Sprintf(`{"initState":"%s"}`, sha256Init), "Sha256FinalizeCrossVerify.runar.ts")
			if err != nil {
				t.Fatalf("compile: %v", err)
			}

			msgBytes, _ := hex.DecodeString(msg.hex)
			unlockingHex := encodePushBytes(msgBytes) + encodePushInt(msg.bits)

			if err := executeScript(lockingHex, unlockingHex); err != nil {
				t.Fatalf("execution failed: %v", err)
			}
		})
	}
}

func TestSha256Finalize_TwoBlock(t *testing.T) {
	messages := []struct {
		name string
		hex  string
		bits int64
	}{
		{"56 bytes (min two-block)", strings.Repeat("bb", 56), 448},
		{"64 bytes", strings.Repeat("cc", 64), 512},
		{"100 bytes", strings.Repeat("dd", 100), 800},
	}

	for _, msg := range messages {
		t.Run(msg.name, func(t *testing.T) {
			lockingHex, err := compileRúnarInline(sha256FinalizeCrossVerifySource,
				fmt.Sprintf(`{"initState":"%s"}`, sha256Init), "Sha256FinalizeCrossVerify.runar.ts")
			if err != nil {
				t.Fatalf("compile: %v", err)
			}

			msgBytes, _ := hex.DecodeString(msg.hex)
			unlockingHex := encodePushBytes(msgBytes) + encodePushInt(msg.bits)

			if err := executeScript(lockingHex, unlockingHex); err != nil {
				t.Fatalf("execution failed: %v", err)
			}
		})
	}
}

func TestSha256Finalize_Chained(t *testing.T) {
	// 120-byte message: compress first 64 bytes, finalize remaining 56
	fullMsg := strings.Repeat("ee", 120)
	firstBlock := fullMsg[:128] // first 64 bytes (128 hex chars)
	remaining := fullMsg[128:]  // remaining 56 bytes
	totalBitLen := int64(960)   // 120 * 8

	lockingHex, err := compileRúnarInline(sha256FinalizeChainedSource,
		fmt.Sprintf(`{"initState":"%s"}`, sha256Init), "Sha256FinalizeChained.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	fullMsgBytes, _ := hex.DecodeString(fullMsg)
	firstBlockBytes, _ := hex.DecodeString(firstBlock)
	remainingBytes, _ := hex.DecodeString(remaining)
	unlockingHex := encodePushBytes(fullMsgBytes) +
		encodePushBytes(firstBlockBytes) +
		encodePushBytes(remainingBytes) +
		encodePushInt(totalBitLen)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Part 11: BLAKE3 Script Execution (go-sdk interpreter)
// ---------------------------------------------------------------------------

const blake3CompressSource = `
class Blake3CompressTest extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public verify(chainingValue: ByteString, block: ByteString) {
    const result = blake3Compress(chainingValue, block);
    assert(result === this.expected);
  }
}
`

const blake3HashSource = `
class Blake3HashTest extends SmartContract {
  readonly expected: ByteString;

  constructor(expected: ByteString) {
    super(expected);
    this.expected = expected;
  }

  public verify(message: ByteString) {
    const result = blake3Hash(message);
    assert(result === this.expected);
  }
}
`

// referenceBlake3Compress implements BLAKE3 single-block compression in pure Go.
// Matches the on-chain codegen which hardcodes blockLen=64, counter=0, flags=11.
// Chaining-value/message words and the digest are little-endian (standard BLAKE3, BUG-101).
func referenceBlake3Compress(cvHex, blockHex string, blockLen uint32) string {
	blake3IV := [8]uint32{
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	}
	msgPerm := [16]int{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

	rotr := func(x uint32, n uint) uint32 { return (x >> n) | (x << (32 - n)) }
	add := func(a, b uint32) uint32 { return a + b }

	gFunc := func(state *[16]uint32, a, b, c, d int, mx, my uint32) {
		state[a] = add(add(state[a], state[b]), mx)
		state[d] = rotr(state[d]^state[a], 16)
		state[c] = add(state[c], state[d])
		state[b] = rotr(state[b]^state[c], 12)
		state[a] = add(add(state[a], state[b]), my)
		state[d] = rotr(state[d]^state[a], 8)
		state[c] = add(state[c], state[d])
		state[b] = rotr(state[b]^state[c], 7)
	}

	roundFunc := func(state *[16]uint32, m [16]uint32) {
		gFunc(state, 0, 4, 8, 12, m[0], m[1])
		gFunc(state, 1, 5, 9, 13, m[2], m[3])
		gFunc(state, 2, 6, 10, 14, m[4], m[5])
		gFunc(state, 3, 7, 11, 15, m[6], m[7])
		gFunc(state, 0, 5, 10, 15, m[8], m[9])
		gFunc(state, 1, 6, 11, 12, m[10], m[11])
		gFunc(state, 2, 7, 8, 13, m[12], m[13])
		gFunc(state, 3, 4, 9, 14, m[14], m[15])
	}

	cvBytes, _ := hex.DecodeString(cvHex)
	blockBytes, _ := hex.DecodeString(blockHex)

	var cv [8]uint32
	for i := 0; i < 8; i++ {
		cv[i] = binary.LittleEndian.Uint32(cvBytes[i*4:])
	}

	var m [16]uint32
	for i := 0; i < 16; i++ {
		m[i] = binary.LittleEndian.Uint32(blockBytes[i*4:])
	}

	state := [16]uint32{
		cv[0], cv[1], cv[2], cv[3],
		cv[4], cv[5], cv[6], cv[7],
		blake3IV[0], blake3IV[1], blake3IV[2], blake3IV[3],
		0, 0, blockLen, 11, // counter=0, counter_hi=0, blockLen, flags=CHUNK_START|CHUNK_END|ROOT
	}

	msg := m
	for r := 0; r < 7; r++ {
		roundFunc(&state, msg)
		if r < 6 {
			var permuted [16]uint32
			for i, pi := range msgPerm {
				permuted[i] = msg[pi]
			}
			msg = permuted
		}
	}

	result := make([]byte, 32)
	for i := 0; i < 8; i++ {
		w := state[i] ^ state[i+8]
		binary.LittleEndian.PutUint32(result[i*4:], w)
	}
	return hex.EncodeToString(result)
}

// referenceBlake3Hash computes BLAKE3 hash of a message <= 64 bytes.
func referenceBlake3Hash(msgHex string) string {
	// blockLen = actual message byte length (standard BLAKE3, not the fixed 64 of blake3Compress)
	blockLen := uint32(len(msgHex) / 2)
	// Zero-pad to 64 bytes (128 hex chars)
	padded := msgHex
	for len(padded) < 128 {
		padded += "0"
	}
	blake3IVHex := "67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b"
	return referenceBlake3Compress(blake3IVHex, padded, blockLen)
}

func TestBlake3Compress_Empty(t *testing.T) {
	block := strings.Repeat("00", 64)
	blake3IVHex := "67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b"
	expected := referenceBlake3Compress(blake3IVHex, block, 64)

	lockingHex, err := compileRúnarInline(blake3CompressSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Blake3CompressTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	cvBytes, _ := hex.DecodeString(blake3IVHex)
	blockBytes, _ := hex.DecodeString(block)
	unlockingHex := encodePushBytes(cvBytes) + encodePushBytes(blockBytes)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestBlake3Compress_ABC(t *testing.T) {
	block := "616263" + strings.Repeat("00", 61)
	blake3IVHex := "67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b"
	expected := referenceBlake3Compress(blake3IVHex, block, 64)

	lockingHex, err := compileRúnarInline(blake3CompressSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Blake3CompressTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	cvBytes, _ := hex.DecodeString(blake3IVHex)
	blockBytes, _ := hex.DecodeString(block)
	unlockingHex := encodePushBytes(cvBytes) + encodePushBytes(blockBytes)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestBlake3Compress_RejectsWrongHash(t *testing.T) {
	block := strings.Repeat("00", 64)
	expected := strings.Repeat("00", 32)

	lockingHex, err := compileRúnarInline(blake3CompressSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Blake3CompressTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	blake3IVHex := "67e6096a85ae67bb72f36e3c3af54fa57f520e518c68059babd9831f19cde05b"
	cvBytes, _ := hex.DecodeString(blake3IVHex)
	blockBytes, _ := hex.DecodeString(block)
	unlockingHex := encodePushBytes(cvBytes) + encodePushBytes(blockBytes)

	if !scriptRejected(executeScript(lockingHex, unlockingHex)) {
		t.Fatal("expected script failure with wrong hash but execution succeeded")
	}
}

func TestBlake3Compress_NonIVChaining(t *testing.T) {
	customCV := strings.Repeat("deadbeef", 8)
	block := strings.Repeat("ff", 64)
	expected := referenceBlake3Compress(customCV, block, 64)

	lockingHex, err := compileRúnarInline(blake3CompressSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Blake3CompressTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	cvBytes, _ := hex.DecodeString(customCV)
	blockBytes, _ := hex.DecodeString(block)
	unlockingHex := encodePushBytes(cvBytes) + encodePushBytes(blockBytes)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestBlake3Hash_Empty(t *testing.T) {
	expected := referenceBlake3Hash("")

	lockingHex, err := compileRúnarInline(blake3HashSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Blake3HashTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	unlockingHex := encodePushBytes([]byte{})

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestBlake3Hash_ABC(t *testing.T) {
	expected := referenceBlake3Hash("616263")

	lockingHex, err := compileRúnarInline(blake3HashSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Blake3HashTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	msgBytes, _ := hex.DecodeString("616263")
	unlockingHex := encodePushBytes(msgBytes)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

func TestBlake3Hash_FullBlock(t *testing.T) {
	msg := strings.Repeat("cd", 64)
	expected := referenceBlake3Hash(msg)

	lockingHex, err := compileRúnarInline(blake3HashSource,
		fmt.Sprintf(`{"expected":"%s"}`, expected), "Blake3HashTest.runar.ts")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	msgBytes, _ := hex.DecodeString(msg)
	unlockingHex := encodePushBytes(msgBytes)

	if err := executeScript(lockingHex, unlockingHex); err != nil {
		t.Fatalf("execution failed: %v", err)
	}
}

// Ensure the binary and big packages are used.
var _ = binary.LittleEndian

// ---------------------------------------------------------------------------
// verifyWOTSPlus (RFC 8391 WOTS+ + XMSS L-tree): hybrid wallet, real crypto
// ---------------------------------------------------------------------------
//
// post-quantum-wots-plus is PostQuantumWOTSPlusWallet: ECDSA checkSig over the
// real BIP-143 sighash, then verifyWOTSPlus(sha256(ecdsaSig), wotsSig,
// wotsPubKey) against an XMSS-leaf public key. The WOTS+ signer is runar-go's
// RFC 8391 implementation, itself pinned to the RFC reference implementation
// (packages/runar-go/wots_plus_test.go, tests/vectors/wots-rfc8391/). The
// script runs on go-sdk's interpreter, an engine independent of the TS VM
// that grades the reference vectors.

type wotsPlusSpend struct {
	ecdsaPriv *ec.PrivateKey
	kp        runar.WOTSPlusKeyPair
	locking   string
}

func newWotsPlusSpend(t *testing.T) wotsPlusSpend {
	t.Helper()
	priv, err := ec.NewPrivateKey()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	ots := make([]byte, 20)
	ots[19] = 9 // OTS address type 0, index 9
	lt := make([]byte, 20)
	lt[15], lt[19] = 1, 9 // L-tree address type 1, index 9
	kp := runar.WotsPlusKeygen(bytesOf(0x5c, 32), bytesOf(0x3a, 32), ots, lt)
	args := fmt.Sprintf(`{"ecdsaPubKeyHash":"%s","wotsPubKeyHash":"%s"}`,
		hex.EncodeToString(crypto.Hash160(priv.PubKey().Compressed())),
		hex.EncodeToString(crypto.Sha256(kp.PubKey)))
	locking, err := compileRúnar("post-quantum-wots-plus", args)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return wotsPlusSpend{ecdsaPriv: priv, kp: kp, locking: locking}
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// run spends the output; tweak may alter (wotsSig, wotsPubKey) after an
// honest signature over sha256(ecdsaSig) was produced.
func (s wotsPlusSpend) run(t *testing.T, tweak func(wotsSig, wotsPubKey []byte) ([]byte, []byte)) error {
	t.Helper()
	tx, prev, err := buildSpendingTx(s.locking, 10000)
	if err != nil {
		t.Fatalf("build tx: %v", err)
	}
	h, err := tx.CalcInputSignatureHash(0, sighash.AllForkID)
	if err != nil {
		t.Fatalf("sighash: %v", err)
	}
	sig, err := s.ecdsaPriv.Sign(h)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	ecdsaSig := append(sig.Serialize(), byte(sighash.AllForkID))
	digest := sha256.Sum256(ecdsaSig)
	wotsSig := runar.WotsPlusSign(digest[:], s.kp)
	wotsPk := append([]byte{}, s.kp.PubKey...)
	if tweak != nil {
		wotsSig, wotsPk = tweak(wotsSig, wotsPk)
	}
	unlocking := encodePushBytes(wotsSig) + encodePushBytes(wotsPk) +
		encodePushBytes(ecdsaSig) + encodePushBytes(s.ecdsaPriv.PubKey().Compressed())
	us, _ := script.NewFromHex(unlocking)
	tx.Inputs[0].UnlockingScript = us
	return executeScriptWithTx(s.locking, unlocking, tx, 0, prev)
}

func TestWOTSPlus_ScriptExecution(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ script execution is slow, skipping in short mode")
	}
	if err := newWotsPlusSpend(t).run(t, nil); err != nil {
		t.Fatalf("honest hybrid spend rejected: %v", err)
	}
}

func TestWOTSPlus_ScriptExecution_TamperedSig(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ script execution is slow, skipping in short mode")
	}
	s := newWotsPlusSpend(t)
	for _, at := range []int{0, 1000, 2143} {
		err := s.run(t, func(sig, pk []byte) ([]byte, []byte) {
			sig[at] ^= 1
			return sig, pk
		})
		if !scriptRejected(err) {
			t.Fatalf("WOTS+ signature with byte %d flipped was not rejected (err=%v)", at, err)
		}
	}
}

func TestWOTSPlus_ScriptExecution_WrongMessage(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ script execution is slow, skipping in short mode")
	}
	s := newWotsPlusSpend(t)
	// A WOTS+ signature over some other digest: right key, wrong message.
	err := s.run(t, func(_, pk []byte) ([]byte, []byte) {
		return runar.WotsPlusSign(bytesOf(0x77, 32), s.kp), pk
	})
	if !scriptRejected(err) {
		t.Fatalf("WOTS+ signature over a different digest was not rejected (err=%v)", err)
	}
}

func TestWOTSPlus_ScriptExecution_WrongLengths(t *testing.T) {
	if testing.Short() {
		t.Skip("WOTS+ script execution is slow, skipping in short mode")
	}
	s := newWotsPlusSpend(t)
	cases := map[string]func(sig, pk []byte) ([]byte, []byte){
		"sig + 0x00": func(sig, pk []byte) ([]byte, []byte) { return append(sig, 0), pk },
		"sig - 1":    func(sig, pk []byte) ([]byte, []byte) { return sig[:len(sig)-1], pk },
	}
	for name, tweak := range cases {
		if err := s.run(t, tweak); !scriptRejected(err) {
			t.Fatalf("%s: not rejected (err=%v)", name, err)
		}
	}
}
