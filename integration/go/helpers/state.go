package helpers

import (
	"encoding/hex"
	"fmt"

	"github.com/bsv-blockchain/go-sdk/transaction"

	runar "github.com/icellan/runar/packages/runar-go"
)

// ReadOnChainState fetches txid from the node and decodes the state section
// of its outputIndex'th output using the artifact's state field layout.
//
// This reads the ACTUAL bytes the network accepted — not the SDK's in-memory
// state model (RunarContract.GetState()). RunarContract's auto-computed next
// state is derived by running the contract's ANF off-chain, the same IR the
// compiled Script executes; a miscompilation that makes the on-chain script
// commit a wrong-but-accepted state can produce an off-chain prediction that
// silently agrees with it (see PALMER-1 / commit 23ef2d2b, "the off-chain
// interpreter agreed... because it evaluates the same ANF"). Decoding the
// state section straight out of the broadcast transaction's script bytes
// does not go through that computation at all, so it can catch a divergence
// the in-memory model cannot.
func ReadOnChainState(artifact *runar.RunarArtifact, txid string, outputIndex int) (map[string]interface{}, error) {
	// Not the verbose form: Teranode's fails for the whole transaction when the
	// state bytes of any output do not parse as opcodes.
	rawHex, err := GetRawTransactionHex(txid)
	if err != nil {
		return nil, fmt.Errorf("ReadOnChainState: getrawtransaction %s: %w", txid, err)
	}
	tx, err := transaction.NewTransactionFromHex(rawHex)
	if err != nil {
		return nil, fmt.Errorf("ReadOnChainState: parsing tx %s: %w", txid, err)
	}
	if outputIndex < 0 || outputIndex >= len(tx.Outputs) {
		return nil, fmt.Errorf("ReadOnChainState: tx %s has no output %d", txid, outputIndex)
	}
	scriptHex := hex.EncodeToString(*tx.Outputs[outputIndex].LockingScript)
	if scriptHex == "" {
		return nil, fmt.Errorf("ReadOnChainState: tx %s output %d: empty locking script", txid, outputIndex)
	}

	state, err := runar.ExtractStateFromScript(artifact, scriptHex)
	if err != nil {
		return nil, fmt.Errorf("ReadOnChainState: tx %s output %d: decoding state section: %w", txid, outputIndex, err)
	}
	if state == nil {
		return nil, fmt.Errorf("ReadOnChainState: tx %s output %d: script has no decodable state section", txid, outputIndex)
	}
	return state, nil
}
