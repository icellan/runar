package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	gocompiler "github.com/icellan/runar/compilers/go/compiler"
	runar "github.com/icellan/runar/packages/runar-go"
)

const betSats = 1000
const blackjackPayout = betSats * 3 / 2  // 3:2 payout for blackjack
const houseSats = blackjackPayout        // house stakes enough to cover a blackjack win
const contractSats = betSats + houseSats // total locked in the contract

type ContractState struct {
	PlayerIndex   int    `json:"playerIndex"`
	LockingScript string `json:"-"`
	ContractTxid  string `json:"contractTxid"`
	ContractVout  uint32 `json:"-"`
	SettleTxid    string `json:"settleTxid,omitempty"`
	SettleTxHex   string `json:"-"` // the settle tx as broadcast; its outputs are what the parties received (F-0220)
	Outcome       string `json:"outcome,omitempty"`
	RabinSigHex   string `json:"rabinSig,omitempty"`
	RabinPadHex   string `json:"rabinPadding,omitempty"`

	artifact *runar.RunarArtifact // what the SDK needs to spend the contract
}

func encodeScriptNumber(n *big.Int) []byte {
	if n.Sign() == 0 {
		return nil
	}

	negative := n.Sign() < 0
	absVal := new(big.Int).Abs(n)

	var bytes []byte
	mask := big.NewInt(0xff)
	tmp := new(big.Int).Set(absVal)

	for tmp.Sign() > 0 {
		bytes = append(bytes, byte(new(big.Int).And(tmp, mask).Int64()))
		tmp.Rsh(tmp, 8)
	}

	if bytes[len(bytes)-1]&0x80 != 0 {
		if negative {
			bytes = append(bytes, 0x80)
		} else {
			bytes = append(bytes, 0x00)
		}
	} else if negative {
		bytes[len(bytes)-1] |= 0x80
	}

	return bytes
}

func deployPlayerContract(player *Wallet, playerUTXO *UTXO, house *Wallet, houseUTXO *UTXO, oraclePubKey *big.Int, oracleThreshold int64) (*ContractState, *UTXO, *UTXO, error) {
	compiled, err := compileBlackjackArtifact(player.PubKeyHex, house.PubKeyHex, oraclePubKey, oracleThreshold, betSats)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("compile: %w", err)
	}
	scriptHex := compiled.Script
	artifact, err := sdkArtifact(compiled)
	if err != nil {
		return nil, nil, nil, err
	}

	txHex, err := buildDualFundingTx(player, house, playerUTXO, houseUTXO, scriptHex, betSats, houseSats)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("build funding tx: %w", err)
	}

	txid, err := broadcastTx(txHex)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("broadcast: %w", err)
	}

	// F-0220: the change comes from the funding tx this app built, not from a
	// node lookup that can fail while the spent inputs stay tracked.
	var newPlayerUTXO, newHouseUTXO *UTXO
	playerUTXOs, err := outputsPaying(txHex, player.P2PKH)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(playerUTXOs) > 0 {
		newPlayerUTXO = playerUTXOs[0]
	}
	houseUTXOs, err := outputsPaying(txHex, house.P2PKH)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(houseUTXOs) > 0 {
		newHouseUTXO = houseUTXOs[0]
	}

	cs := &ContractState{
		LockingScript: scriptHex,
		ContractTxid:  txid,
		ContractVout:  0,
		artifact:      artifact,
	}

	return cs, newPlayerUTXO, newHouseUTXO, nil
}

// sdkArtifact converts the compiler's artifact to the SDK's type through the
// JSON both sides define.
func sdkArtifact(compiled *gocompiler.Artifact) (*runar.RunarArtifact, error) {
	raw, err := gocompiler.ArtifactToJSON(compiled)
	if err != nil {
		return nil, fmt.Errorf("serialise artifact: %w", err)
	}
	artifact := &runar.RunarArtifact{}
	if err := json.Unmarshal(raw, artifact); err != nil {
		return nil, fmt.Errorf("read artifact: %w", err)
	}
	return artifact, nil
}

// settleProvider is the SDK's view of the node for a settle call. The SDK only
// broadcasts here: a settle tx has the contract as its single input, so no
// coins are looked up. Broadcast goes through broadcastTx to keep its
// acknowledgment check (F-0223) and deadline (F-1163).
type settleProvider struct{}

func (settleProvider) Broadcast(tx *transaction.Transaction) (string, error) {
	return broadcastTx(tx.String())
}

// GetTransaction always fails, so FinalizeCall returns the transaction it built
// instead of a node lookup that can come back empty (F-0220).
func (settleProvider) GetTransaction(string) (*runar.TransactionData, error) {
	return nil, errNotUsedBySettle
}

func (settleProvider) GetUtxos(string) ([]runar.UTXO, error)       { return nil, errNotUsedBySettle }
func (settleProvider) GetContractUtxo(string) (*runar.UTXO, error) { return nil, errNotUsedBySettle }
func (settleProvider) GetRawTransaction(string) (string, error)    { return "", errNotUsedBySettle }
func (settleProvider) GetFeeRate() (int64, error)                  { return 0, errNotUsedBySettle }
func (settleProvider) GetNetwork() string                          { return "regtest" }

var errNotUsedBySettle = errors.New("not used by a settle call")

// settle spends the contract through the runar-go SDK. args are the method's
// arguments with nil for each Sig and for the preimage; signers holds one wallet
// per Sig, in argument order. outputs is the exact output set the method
// asserts. Like the funding transactions, the spend pays no fee.
func (cs *ContractState) settle(method string, args []any, signers []*Wallet, outputs []runar.TerminalOutput) (string, error) {
	contract, err := runar.FromUtxo(cs.artifact, runar.UTXO{
		Txid:        cs.ContractTxid,
		OutputIndex: int(cs.ContractVout),
		Satoshis:    contractSats,
		Script:      cs.LockingScript,
	})
	if err != nil {
		return "", err
	}
	signer, err := runar.NewLocalSigner(hex.EncodeToString(signers[0].PrivKey.Serialize()))
	if err != nil {
		return "", err
	}
	prepared, err := contract.PrepareCall(method, args, settleProvider{}, signer, &runar.CallOptions{TerminalOutputs: outputs})
	if err != nil {
		return "", err
	}
	if len(prepared.SigIndices) != len(signers) {
		return "", fmt.Errorf("%s takes %d signatures, have %d signers", method, len(prepared.SigIndices), len(signers))
	}

	digest, err := hex.DecodeString(prepared.Sighash)
	if err != nil {
		return "", fmt.Errorf("decode sighash: %w", err)
	}
	signatures := make(map[int]string, len(signers))
	for i, w := range signers {
		sig, err := w.PrivKey.Sign(digest)
		if err != nil {
			return "", fmt.Errorf("sign: %w", err)
		}
		signatures[prepared.SigIndices[i]] = hex.EncodeToString(append(sig.Serialize(), byte(sighash.AllForkID)))
	}

	txid, tx, err := contract.FinalizeCall(prepared, signatures, settleProvider{})
	if err != nil {
		return "", err
	}
	cs.SettleTxid = txid
	cs.SettleTxHex = tx.Raw
	return txid, nil
}

// settleWithOracle settles with an outcome the oracle attested to, signed by
// the party the method names.
func (cs *ContractState) settleWithOracle(method string, signer *Wallet, outcomeType, nonce int64, rabinSig *RabinSignature, outputs []runar.TerminalOutput) (string, error) {
	padding := hex.EncodeToString(encodeScriptNumber(rabinSig.Padding))
	txid, err := cs.settle(method, []any{outcomeType, nonce, rabinSig.Sig, padding, nil, nil}, []*Wallet{signer}, outputs)
	if err != nil {
		return "", err
	}
	cs.RabinSigHex = hex.EncodeToString(rabinSig.Sig.Bytes())
	cs.RabinPadHex = hex.EncodeToString(rabinSig.Padding.Bytes())
	return txid, nil
}

// settleBlackjack: player gets all contractSats (3:2 payout).
func settleBlackjack(cs *ContractState, player *Wallet, outcomeType int64, nonce int64, rabinSig *RabinSignature) (string, error) {
	return cs.settleWithOracle("settleBlackjack", player, outcomeType, nonce, rabinSig, []runar.TerminalOutput{
		{ScriptHex: player.P2PKH, Satoshis: contractSats},
	})
}

// settleWin: player gets 2*bet, house gets remainder.
func settleWin(cs *ContractState, player, house *Wallet, outcomeType int64, nonce int64, rabinSig *RabinSignature) (string, error) {
	return cs.settleWithOracle("settleWin", player, outcomeType, nonce, rabinSig, []runar.TerminalOutput{
		{ScriptHex: player.P2PKH, Satoshis: betSats * 2},
		{ScriptHex: house.P2PKH, Satoshis: contractSats - betSats*2},
	})
}

// settleLoss: house takes all contractSats.
func settleLoss(cs *ContractState, house *Wallet, outcomeType int64, nonce int64, rabinSig *RabinSignature) (string, error) {
	return cs.settleWithOracle("settleLoss", house, outcomeType, nonce, rabinSig, []runar.TerminalOutput{
		{ScriptHex: house.P2PKH, Satoshis: contractSats},
	})
}

// settlePush: both parties sign cancel, each gets their stake back.
func settlePush(cs *ContractState, player, house *Wallet) (string, error) {
	return cs.settle("cancel", []any{nil, nil, nil}, []*Wallet{player, house}, []runar.TerminalOutput{
		{ScriptHex: player.P2PKH, Satoshis: betSats},
		{ScriptHex: house.P2PKH, Satoshis: houseSats},
	})
}
