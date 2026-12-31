//go:build integration

package integration

import (
	"sync"
	"testing"

	"runar-integration/helpers"

	runar "github.com/icellan/runar/packages/runar-go"
)

var auctionArtifact *runar.RunarArtifact
var auctionOnce sync.Once

func getAuctionArtifact(t *testing.T) *runar.RunarArtifact {
	auctionOnce.Do(func() {
		var err error
		auctionArtifact, err = helpers.CompileToSDKArtifact(
			"examples/ts/auction/Auction.runar.ts",
			map[string]interface{}{},
		)
		if err != nil {
			t.Fatalf("compile Auction: %v", err)
		}
	})
	return auctionArtifact
}

func deployAuction(t *testing.T, auctioneer, bidder *helpers.Wallet, highestBid, deadline int64) (*runar.RunarContract, *helpers.Wallet) {
	t.Helper()

	artifact := getAuctionArtifact(t)
	t.Logf("Auction script: %d bytes", len(artifact.Script)/2)

	// Constructor params: auctioneer, highestBidder, highestBid, deadline
	contract := runar.NewRunarContract(artifact, []interface{}{
		auctioneer.PubKeyHex(), bidder.PubKeyHex(), int64(highestBid), int64(deadline),
	})

	funder := helpers.NewWallet()
	helpers.RPCCall("importaddress", funder.Address, "", false)
	_, errF := helpers.FundWallet(funder, 1.0)
	if errF != nil {
		t.Fatalf("fund: %v", errF)
	}

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, err := helpers.SDKSignerFromWallet(funder)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	_, _, err = contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 5000})
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}

	return contract, funder
}

func TestAuction_Close(t *testing.T) {
	// Deploy auction, then close it with the auctioneer's signature.
	// Uses method index 1 (close).
	auctioneer := helpers.NewWallet()
	bidder := helpers.NewWallet()

	// deadline=0 keeps extractLocktime trivially satisfied. close() also
	// asserts extractSequence !== 0xffffffff, and the SDK only defaults
	// sequence to 0xfffffffe when CallOptions.Locktime is set and non-zero
	// (issue #131 / resolveInputSequence). A zero/nil locktime leaves the
	// input final, the script leaves false on the stack, and the node
	// rejects the spend.
	contract, _ := deployAuction(t, auctioneer, bidder, 1000, 0)

	// close(sig) via SDK terminal call — method 1. The close method verifies
	// checkSig but doesn't addOutput, so we use TerminalOutputs.
	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, err := helpers.SDKSignerFromWallet(auctioneer)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	lt := uint32(1)
	callOpts := &runar.CallOptions{
		Locktime: &lt,
		TerminalOutputs: []runar.TerminalOutput{
			{ScriptHex: auctioneer.P2PKHScript(), Satoshis: 4500},
		},
	}
	txid, _, err := contract.Call(
		"close",
		[]interface{}{nil}, // sig placeholder — auto-signed by SDK
		provider, signer, callOpts,
	)
	if err != nil {
		t.Fatalf("close failed: %v", err)
	}
	t.Logf("close TX: %s", txid)
}

func TestAuction_Compile(t *testing.T) {
	artifact := getAuctionArtifact(t)
	if artifact.ContractName != "Auction" {
		t.Fatalf("expected contract name Auction, got %s", artifact.ContractName)
	}
	t.Logf("Auction compiled: %d bytes", len(artifact.Script)/2)
}

func TestAuction_Deploy(t *testing.T) {
	auctioneer := helpers.NewWallet()
	bidder := helpers.NewWallet()

	artifact := getAuctionArtifact(t)

	contract := runar.NewRunarContract(artifact, []interface{}{
		auctioneer.PubKeyHex(), bidder.PubKeyHex(), int64(1000), int64(1000000),
	})

	funder := helpers.NewWallet()
	helpers.RPCCall("importaddress", funder.Address, "", false)
	_, errF := helpers.FundWallet(funder, 1.0)
	if errF != nil {
		t.Fatalf("fund: %v", errF)
	}

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer, err := helpers.SDKSignerFromWallet(funder)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}

	txid, _, err := contract.Deploy(provider, signer, runar.DeployOptions{Satoshis: 5000})
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if len(txid) != 64 {
		t.Fatalf("expected 64-char txid, got %d", len(txid))
	}
	t.Logf("deployed: %s", txid)
}

func TestAuction_DeployZeroBid(t *testing.T) {
	auctioneer := helpers.NewWallet()
	bidder := helpers.NewWallet()
	contract, _ := deployAuction(t, auctioneer, bidder, 0, 1000000)
	utxo := contract.GetCurrentUtxo()
	if utxo == nil {
		t.Fatalf("no UTXO after deploy")
	}
	t.Logf("deployed with zero bid")
}

func TestAuction_DeploySameKey(t *testing.T) {
	wallet := helpers.NewWallet()
	contract, _ := deployAuction(t, wallet, wallet, 1000, 1000000)
	utxo := contract.GetCurrentUtxo()
	if utxo == nil {
		t.Fatalf("no UTXO after deploy")
	}
	t.Logf("deployed with same key as auctioneer and bidder")
}

func TestAuction_WrongSigner_Rejected(t *testing.T) {
	auctioneer := helpers.NewWallet()
	bidder := helpers.NewWallet()
	attacker := helpers.NewWallet()

	// deadline=0 allows close at any block time (locktime always satisfied).
	contract, _ := deployAuction(t, auctioneer, bidder, 1000, 0)

	// close(sig) through the SDK, exactly as TestAuction_Close does it
	// (Locktime set, so the input sequence is non-final and close()'s
	// extractSequence guard is satisfied). The attacker's signature must be
	// refused and the auctioneer's accepted for the SAME transaction: see
	// assertOnlyOwnerSigSpends (F-0013).
	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()

	lt := uint32(1)
	callOpts := &runar.CallOptions{
		Locktime: &lt,
		TerminalOutputs: []runar.TerminalOutput{
			{ScriptHex: attacker.P2PKHScript(), Satoshis: 4500},
		},
	}
	assertOnlyOwnerSigSpends(t, contract, provider, "close", []interface{}{nil}, callOpts, auctioneer, attacker)
}

// fundedSigner funds w on the node and returns an SDK signer for it.
func fundedSigner(t *testing.T, w *helpers.Wallet) runar.Signer {
	t.Helper()
	helpers.RPCCall("importaddress", w.Address, "", false)
	if _, err := helpers.FundWallet(w, 1.0); err != nil {
		t.Fatalf("fund: %v", err)
	}
	signer, err := helpers.SDKSignerFromWallet(w)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	return signer
}

// expectNodeRejects makes a call that the node must refuse in the script.
func expectNodeRejects(t *testing.T, what string, contract *runar.RunarContract, provider *helpers.BatchRPCProvider, signer runar.Signer, method string, args []interface{}, opts *runar.CallOptions) {
	t.Helper()
	before := provider.BroadcastAttempts
	_, _, err := contract.Call(method, args, provider, signer, opts)
	if bad := helpers.CheckNodeRejected(provider, before, err, helpers.ScriptVerifyFailed); bad != nil {
		t.Fatalf("%s: not a node rejection: %v", what, bad)
	}
}

// TestAuction_Bid spends Auction.bid on the node (F-0303). Every refused bid
// below differs from an accepted one in a single value, and the contract UTXO
// they fail to spend is the one the accepted bid then spends.
func TestAuction_Bid(t *testing.T) {
	const pot, highest = int64(5000), int64(1000)
	first := helpers.NewWallet()
	bidder := helpers.NewWallet()
	contract, _ := deployAuction(t, helpers.NewWallet(), first, highest, 1000000)
	artifact := getAuctionArtifact(t)

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	signer := fundedSigner(t, bidder)

	bid := func(amount int64) []interface{} { return []interface{}{nil, bidder.PubKeyHex(), amount} }
	pays := func(amount int64) *runar.CallOptions { return &runar.CallOptions{Satoshis: pot + amount} }

	expectNodeRejects(t, "bid below the highest", contract, provider, signer, "bid", bid(highest-1), pays(highest-1))
	expectNodeRejects(t, "bid equal to the highest", contract, provider, signer, "bid", bid(highest), pays(highest))
	expectNodeRejects(t, "bid paid one satoshi short", contract, provider, signer, "bid", bid(highest+1), pays(highest))

	txid, _, err := contract.Call("bid", bid(highest+1), provider, signer, pays(highest+1))
	if err != nil {
		t.Fatalf("a fully paid higher bid must be accepted: %v", err)
	}
	if _, err := helpers.AssertOnChainState(artifact, txid, 0, map[string]interface{}{
		"highestBidder": bidder.PubKeyHex(), "highestBid": highest + 1,
	}); err != nil {
		t.Fatalf("on-chain state after bid: %v", err)
	}
	if got := contract.GetCurrentUtxo().Satoshis; got != pot+highest+1 {
		t.Fatalf("pot after bid = %d, want %d", got, pot+highest+1)
	}

	// The new state is what the next bid is measured against.
	pot2 := pot + highest + 1
	expectNodeRejects(t, "second bid equal to the first", contract, provider, signer, "bid", bid(highest+1),
		&runar.CallOptions{Satoshis: pot2 + highest + 1})
	if _, _, err := contract.Call("bid", bid(highest+2), provider, signer,
		&runar.CallOptions{Satoshis: pot2 + highest + 2}); err != nil {
		t.Fatalf("second, higher bid must be accepted: %v", err)
	}
}

// TestAuction_Bid_WrongSigner_Rejected: a bid naming a key the spender does not
// hold is refused, and the same transaction signed by that key is accepted.
func TestAuction_Bid_WrongSigner_Rejected(t *testing.T) {
	bidder := helpers.NewWallet()
	contract, _ := deployAuction(t, helpers.NewWallet(), helpers.NewWallet(), 1000, 1000000)

	provider := helpers.NewBatchRPCProvider()
	defer provider.MineAll()
	fundedSigner(t, bidder)

	assertOnlyOwnerSigSpends(t, contract, provider, "bid",
		[]interface{}{nil, bidder.PubKeyHex(), int64(2000)},
		&runar.CallOptions{Satoshis: 7000}, bidder, helpers.NewWallet())
}
