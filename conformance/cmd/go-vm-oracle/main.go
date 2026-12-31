package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	bsvscript "github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

type oracleResult struct {
	Name     string  `json:"name"`
	Accepted bool    `json:"accepted"`
	Error    *string `json:"error"`
}

// runGoSdkSpend mirrors @bsv/sdk Spend's synthetic single-input spend context
// (version=2, sourceTXID=00*32, sourceOutputIndex=0, sourceSatoshis=100000,
// sequence=0xffffffff, lockTime=0, zero outputs) with post-Genesis +
// post-Chronicle + ForkID enabled.
func runGoSdkSpend(unlockHex, lockHex string, txVersion uint32) (accepted bool, errMsg *string) {
	unlockBytes, err := hex.DecodeString(strings.TrimSpace(unlockHex))
	if err != nil {
		msg := "invalid unlock hex: " + err.Error()
		return false, &msg
	}
	lockBytes, err := hex.DecodeString(strings.TrimSpace(lockHex))
	if err != nil {
		msg := "invalid lock hex: " + err.Error()
		return false, &msg
	}

	unlockScript := bsvscript.NewFromBytes(unlockBytes)
	lockScript := bsvscript.NewFromBytes(lockBytes)

	prevOut := &transaction.TransactionOutput{
		Satoshis:      100_000,
		LockingScript: lockScript,
	}
	tx := transaction.NewTransaction()
	tx.Version = txVersion
	tx.LockTime = 0
	tx.Inputs = []*transaction.TransactionInput{{
		SourceTXID:       &chainhash.Hash{},
		SourceTxOutIndex: 0,
		SequenceNumber:   0xffffffff,
	}}

	// Catch any defensive panic from malformed scripts so batch mode never aborts.
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprintf("panic: %v", r)
			accepted = false
			errMsg = &msg
		}
	}()

	opts := []interpreter.ExecutionOptionFunc{
		interpreter.WithTx(tx, 0, prevOut),
		interpreter.WithScripts(lockScript, unlockScript),
	}
	if txVersion >= 2 {
		opts = append(opts,
			interpreter.WithAfterGenesis(),
			interpreter.WithAfterChronicle(),
			interpreter.WithForkID(),
		)
	} else {
		// Wave 66: strict nVersion=1 BSV consensus flags matching @bsv/sdk transactionVersion=1
		// and Lean BsvExecFlags.nVersion1 (MINIMALDATA + CLEANSTACK + NULLDUMMY + NULLFAIL + Genesis + ForkID).
		opts = append(opts, interpreter.WithFlags(
			scriptflag.Bip16|
				scriptflag.UTXOAfterGenesis|
				scriptflag.EnableSighashForkID|
				scriptflag.VerifySigPushOnly|
				scriptflag.VerifyMinimalData|
				scriptflag.VerifyCleanStack|
				scriptflag.StrictMultiSig|
				scriptflag.VerifyNullFail,
		))
	}
	execErr := interpreter.NewEngine().Execute(opts...)
	if execErr != nil {
		msg := execErr.Error()
		return false, &msg
	}
	return true, nil
}

func main() {
	batchPath := flag.String("batch", "", "path to TSV manifest (<name>\\t<unlockHex>\\t<lockHex>)")
	txVersion := flag.Uint("tx-version", 2, "transaction nVersion (1 = strict MINIMALDATA, 2 = Chronicle)")
	flag.Parse()

	if *batchPath == "" {
		fmt.Fprintln(os.Stderr, "usage: go-vm-oracle [-tx-version 1|2] --batch <manifest.tsv>")
		os.Exit(2)
	}

	f, err := os.Open(*batchPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open manifest: %v\n", err)
		os.Exit(2)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	// Allow very large script lines (up to 16 MiB).
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()

	enc := json.NewEncoder(out)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			fmt.Fprintf(os.Stderr, "malformed TSV line: %q\n", line)
			os.Exit(2)
		}
		name, unlockHex, lockHex := parts[0], parts[1], parts[2]
		ok, errMsg := runGoSdkSpend(unlockHex, lockHex, uint32(*txVersion))
		if err := enc.Encode(oracleResult{
			Name:     name,
			Accepted: ok,
			Error:    errMsg,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "encode json: %v\n", err)
			os.Exit(2)
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "scan manifest: %v\n", err)
		os.Exit(2)
	}
}
