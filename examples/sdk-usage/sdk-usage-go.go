//go:build ignore

// sdk-usage-go.go -- Go SDK usage examples for eight representative Rúnar
// contracts: P2PKH, Escrow, Counter, FungibleToken, NFT, Auction,
// OraclePriceFeed and CovenantVault.
//
// R-243: this used to say "all 8 Rúnar contracts". Eight is the right count for
// this file; the catalogue is roughly eighty contract directories per tree
// across nine surfaces. See examples/README.md.
//
// It uses two in-tree Go modules:
//   - github.com/icellan/runar/compilers/go/compiler -- compiles the
//     .runar.ts sources to an artifact;
//   - github.com/icellan/runar/packages/runar-go     -- the deployment SDK
//     (RunarContract, MockProvider, LocalSigner, ...).
// The compiler's Artifact and the SDK's RunarArtifact share one JSON shape, so
// the compiled artifact crosses the package boundary by a JSON round-trip (the
// same pattern as examples/go/bsv20-token/BSV20Token_test.go).
//
// Every section runs against runar.NewMockProvider, which validates each
// broadcast by executing the real scripts. Swap in WhatsOnChainProvider,
// GorillaPoolProvider, RPCProvider or WalletProvider for real networks.
//
// The pattern, for every contract:
//   - runar.NewRunarContract(artifact, ctorArgs): one arg per constructor
//     parameter, in declaration order (int64 / *big.Int for bigint, hex string
//     for byte types).
//   - Deploy(provider, signer, DeployOptions{Satoshis}): the locking script is
//     the compiled code with the constructor args spliced in at the artifact's
//     constructorSlots, followed (stateful contracts only) by OP_RETURN and the
//     serialized mutable state.
//   - Call(method, args, provider, signer, *CallOptions): args are the method's
//     own params in declaration order. nil for a Sig param means "sign with
//     signer"; nil for a stateless contract's SigHashPreimage param means
//     "compute the BIP-143 preimage". Stateful contracts never take the
//     preimage / change / continuation params as args -- the SDK supplies them.
//
// Run from this directory (the repo go.work resolves both modules):
//   go run sdk-usage-go.go
// tests/f0103-sdk-usage-references-compile.test.ts vets this file.

package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"path/filepath"
	"runtime"

	"github.com/icellan/runar/compilers/go/compiler"
	runar "github.com/icellan/runar/packages/runar-go"
)

// =========================================================================
// Helpers
// =========================================================================

// repoRoot locates the repository root from this file's location, so the
// example runs from any working directory.
func repoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// compileContract compiles a contract (path relative to the repo root) and
// converts the compiler's artifact into the SDK's RunarArtifact.
func compileContract(rel string) *runar.RunarArtifact {
	a, err := compiler.CompileFromSource(filepath.Join(repoRoot(), rel))
	if err != nil {
		log.Fatalf("compile %s: %v", rel, err)
	}
	raw, err := compiler.ArtifactToJSON(a)
	if err != nil {
		log.Fatalf("marshal %s: %v", rel, err)
	}
	var art runar.RunarArtifact
	if err := json.Unmarshal(raw, &art); err != nil {
		log.Fatalf("unmarshal %s: %v", rel, err)
	}
	fmt.Printf("Compiled %s: %d bytes\n", art.ContractName, len(art.Script)/2)
	return &art
}

// Deterministic test keys -- never use these for real funds.
const (
	aliceKey = "0000000000000000000000000000000000000000000000000000000000000a11"
	bobKey   = "0000000000000000000000000000000000000000000000000000000000000b0b"
	carolKey = "0000000000000000000000000000000000000000000000000000000000000ca1"
)

func signer(key string) *runar.LocalSigner {
	s, err := runar.NewLocalSigner(key)
	must(err)
	return s
}

func pubKey(s runar.Signer) string {
	pk, err := s.GetPublicKey()
	must(err)
	return pk
}

var fundingCounter int

// fund gives the signer a spendable P2PKH UTXO in the mock provider. In
// production the provider looks the wallet's UTXOs up on chain instead.
func fund(p *runar.MockProvider, s runar.Signer, satoshis int64) {
	fundingCounter++
	addr, err := s.GetAddress()
	must(err)
	p.AddUtxo(addr, runar.UTXO{
		Txid:        fmt.Sprintf("%064x", fundingCounter),
		OutputIndex: 0,
		Satoshis:    satoshis,
		Script:      runar.BuildP2PKHScript(pubKey(s)),
	})
}

// hash160Hex is hash160(pubkey) as hex -- the value an Addr param holds.
func hash160Hex(pubKeyHex string) string {
	b, err := hex.DecodeString(pubKeyHex)
	must(err)
	return hex.EncodeToString([]byte(runar.Hash160(runar.PubKey(b))))
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func banner(title string) {
	fmt.Printf("\n========================================\n  %s\n========================================\n", title)
}

// =========================================================================
// 1. P2PKH -- stateless, unlock(sig Sig, pubKey PubKey)
// =========================================================================

func exampleP2PKH() {
	banner("1. P2PKH")
	artifact := compileContract("examples/ts/p2pkh/P2PKH.runar.ts")
	provider := runar.NewMockProvider("testnet")
	alice := signer(aliceKey)
	fund(provider, alice, 1_000_000)

	// Constructor: (pubKeyHash Addr)
	contract := runar.NewRunarContract(artifact, []interface{}{hash160Hex(pubKey(alice))})
	_, _, err := contract.Deploy(provider, alice, runar.DeployOptions{Satoshis: 10_000})
	must(err)

	// Unlocking script: <sig> <pubKey>. One public method, so no selector.
	txid, _, err := contract.Call("unlock", []interface{}{nil, pubKey(alice)}, provider, alice, nil)
	must(err)
	fmt.Println("spent:", txid)
}

// =========================================================================
// 2. Escrow -- stateless, two methods with two signatures each:
//      release(sellerSig Sig, arbiterSig Sig)
//      refund(buyerSig Sig, arbiterSig Sig)
// =========================================================================

func exampleEscrow() {
	banner("2. Escrow")
	artifact := compileContract("examples/ts/escrow/Escrow.runar.ts")
	provider := runar.NewMockProvider("testnet")
	buyer, seller, arbiter := signer(aliceKey), signer(bobKey), signer(carolKey)
	fund(provider, buyer, 1_000_000)
	fund(provider, seller, 1_000_000)

	// Constructor: (buyer PubKey, seller PubKey, arbiter PubKey)
	escrow := runar.NewRunarContract(artifact, []interface{}{
		pubKey(buyer), pubKey(seller), pubKey(arbiter),
	})
	_, _, err := escrow.Deploy(provider, buyer, runar.DeployOptions{Satoshis: 20_000})
	must(err)

	// Call() signs every nil Sig with ONE signer. release() needs the seller
	// AND the arbiter, so: PrepareCall builds the tx (funding inputs signed by
	// the seller), each party signs the contract input, FinalizeCall injects
	// the signatures and broadcasts. Escrow is stateless, so the signatures
	// cover input 0 under the full locking script.
	lockingScript := escrow.GetLockingScript()
	prepared, err := escrow.PrepareCall("release", []interface{}{nil, nil}, provider, seller, nil)
	must(err)
	sellerSig, err := seller.Sign(prepared.TxHex, 0, lockingScript, 20_000, nil)
	must(err)
	arbiterSig, err := arbiter.Sign(prepared.TxHex, 0, lockingScript, 20_000, nil)
	must(err)
	txid, _, err := escrow.FinalizeCall(prepared, map[int]string{
		prepared.SigIndices[0]: sellerSig,
		prepared.SigIndices[1]: arbiterSig,
	}, provider)
	must(err)
	// Unlocking script: <sellerSig> <arbiterSig> <0>; the last push selects
	// the method by its index among the public methods (release=0, refund=1).
	fmt.Println("released:", txid)
}

// =========================================================================
// 3. Counter -- stateful: increment(), decrement()
// =========================================================================

func exampleCounter() {
	banner("3. Counter (stateful)")
	artifact := compileContract("examples/ts/stateful-counter/Counter.runar.ts")
	provider := runar.NewMockProvider("testnet")
	alice := signer(aliceKey)
	fund(provider, alice, 1_000_000)

	// Constructor: (count bigint). Locking script = code + OP_RETURN + state.
	counter := runar.NewRunarContract(artifact, []interface{}{int64(0)})
	_, _, err := counter.Deploy(provider, alice, runar.DeployOptions{Satoshis: 5_000})
	must(err)

	// No user args: the SDK supplies the BIP-143 preimage (the OP_PUSH_TX
	// signature is derived on-chain from it) and the change params, and works
	// out the next state by interpreting the method.
	_, _, err = counter.Call("increment", []interface{}{}, provider, alice, nil)
	must(err)
	fmt.Println("after increment:", counter.GetState())
	_, _, err = counter.Call("decrement", []interface{}{}, provider, alice, nil)
	must(err)
	fmt.Println("after decrement:", counter.GetState())
}

// =========================================================================
// 4. FungibleToken -- stateful, multi-output
//      transfer(sig Sig, to PubKey, amount bigint, outputSatoshis bigint)
// =========================================================================

func exampleFungibleToken() {
	banner("4. FungibleToken")
	artifact := compileContract("examples/ts/token-ft/FungibleTokenExample.runar.ts")
	provider := runar.NewMockProvider("testnet")
	alice, bob := signer(aliceKey), signer(bobKey)
	fund(provider, alice, 1_000_000)

	// Constructor: (owner PubKey, balance bigint, mergeBalance bigint, tokenId ByteString)
	tokenID := hex.EncodeToString([]byte("RUNAR-FT-0001"))
	token := runar.NewRunarContract(artifact, []interface{}{
		pubKey(alice), int64(1000), int64(0), tokenID,
	})
	_, _, err := token.Deploy(provider, alice, runar.DeployOptions{Satoshis: 1})
	must(err)

	// transfer() calls addOutput twice: 300 to Bob, 700 back to Alice. Each
	// continuation output carries its own state, given in output order.
	txid, _, err := token.Call("transfer", []interface{}{nil, pubKey(bob), int64(300), int64(1)},
		provider, alice, &runar.CallOptions{
			Outputs: []runar.OutputSpec{
				{Satoshis: 1, State: map[string]interface{}{"owner": pubKey(bob), "balance": int64(300), "mergeBalance": int64(0)}},
				{Satoshis: 1, State: map[string]interface{}{"owner": pubKey(alice), "balance": int64(700), "mergeBalance": int64(0)}},
			},
		})
	must(err)
	fmt.Println("transfer:", txid)
}

// =========================================================================
// 5. NFT -- stateful
//      transfer(sig Sig, newOwner PubKey, outputSatoshis bigint)
//      burn(sig Sig)
// =========================================================================

func exampleNFT() {
	banner("5. SimpleNFT")
	artifact := compileContract("examples/ts/token-nft/NFTExample.runar.ts")
	provider := runar.NewMockProvider("testnet")
	alice, bob := signer(aliceKey), signer(bobKey)
	fund(provider, alice, 1_000_000)
	fund(provider, bob, 1_000_000)

	// Constructor: (owner PubKey, tokenId ByteString, metadata ByteString)
	nft := runar.NewRunarContract(artifact, []interface{}{
		pubKey(alice),
		hex.EncodeToString([]byte("RUNAR-NFT-0001")),
		hex.EncodeToString([]byte("ipfs://QmExample")),
	})
	_, _, err := nft.Deploy(provider, alice, runar.DeployOptions{Satoshis: 1})
	must(err)

	_, _, err = nft.Call("transfer", []interface{}{nil, pubKey(bob), int64(1)}, provider, alice, nil)
	must(err)
	fmt.Println("owner after transfer:", nft.GetState()["owner"])

	// burn has no continuation output: the token is destroyed.
	txid, _, err := nft.Call("burn", []interface{}{nil}, provider, bob, nil)
	must(err)
	fmt.Println("burned:", txid)
}

// =========================================================================
// 6. Auction -- stateful
//      bid(sig Sig, bidder PubKey, bidAmount bigint)
//      close(sig Sig)
// =========================================================================

func exampleAuction() {
	banner("6. Auction")
	artifact := compileContract("examples/ts/auction/Auction.runar.ts")
	provider := runar.NewMockProvider("testnet")
	auctioneer, bidder := signer(aliceKey), signer(bobKey)
	fund(provider, auctioneer, 1_000_000)
	fund(provider, bidder, 1_000_000)

	// Constructor: (auctioneer, highestBidder, highestBid, deadline). The
	// deadline is a block height compared against the closing tx's nLockTime.
	const deadline = 800_000
	auction := runar.NewRunarContract(artifact, []interface{}{
		pubKey(auctioneer), pubKey(auctioneer), int64(0), int64(deadline),
	})
	_, _, err := auction.Deploy(provider, auctioneer, runar.DeployOptions{Satoshis: 1_000})
	must(err)

	// bid() requires continuationAmount() >= current amount + bidAmount, so the
	// continuation output (Satoshis) carries the old pot plus the bid. There is
	// no deadline check in bid(): nLockTime is a NOT-BEFORE, so a script can
	// require "not before T" but never "before T". Bidding stays open until
	// the auctioneer closes.
	_, _, err = auction.Call("bid", []interface{}{nil, pubKey(bidder), int64(5_000)},
		provider, bidder, &runar.CallOptions{Satoshis: 1_000 + 5_000})
	must(err)
	fmt.Println("after bid:", auction.GetState())

	// close() requires nLockTime >= deadline (a block height, < 500000000)
	// and a non-final input sequence; setting Locktime makes the SDK stamp it
	// and default every input's nSequence to 0xfffffffe. The tx is mineable
	// only once the chain reaches the deadline.
	lt := uint32(deadline)
	txid, _, err := auction.Call("close", []interface{}{nil}, provider, auctioneer,
		&runar.CallOptions{Locktime: &lt})
	must(err)
	fmt.Println("closed:", txid)
}

// =========================================================================
// 7. OraclePriceFeed -- stateless, Rabin signature
//      settle(price bigint, rabinSig RabinSig, padding ByteString, sig Sig)
// =========================================================================

func exampleOraclePriceFeed() {
	banner("7. OraclePriceFeed")
	artifact := compileContract("examples/ts/oracle-price/OraclePriceFeed.runar.ts")
	provider := runar.NewMockProvider("testnet")
	receiver := signer(aliceKey)
	fund(provider, receiver, 1_000_000)

	// The oracle's Rabin public key is the modulus n = p*q. runar-go ships a
	// TEST key pair; a real oracle uses its own large primes.
	p, q := runar.RabinTestP(), runar.RabinTestQ()
	n := new(big.Int).Mul(p, q)

	// Constructor: (oraclePubKey RabinPubKey, receiver PubKey)
	oracle := runar.NewRunarContract(artifact, []interface{}{n, pubKey(receiver)})
	_, _, err := oracle.Deploy(provider, receiver, runar.DeployOptions{Satoshis: 10_000})
	must(err)

	// The oracle signs num2bin(price, 8): 8 bytes, little-endian. On-chain:
	//   (rabinSig^2 + padding) mod n == SHA256(msg) mod n
	// with 0 <= padding < 65536 and rabinSig < n.
	price := int64(65_000)
	msg := []byte(runar.Num2Bin(price, 8))
	sig, _ := runar.RabinSign(msg, p, q)
	_, padding := runar.RabinSignToBytes(msg, p, q) // padding as LE bytes (ByteString)

	txid, _, err := oracle.Call("settle",
		[]interface{}{price, sig, hex.EncodeToString([]byte(padding)), nil},
		provider, receiver, nil)
	must(err)
	fmt.Println("settled:", txid)
}

// =========================================================================
// 8. CovenantVault -- stateless contract that calls checkPreimage itself
//      spend(sig Sig, txPreimage SigHashPreimage)
// =========================================================================

func exampleCovenantVault() {
	banner("8. CovenantVault")
	artifact := compileContract("examples/ts/covenant-vault/CovenantVault.runar.ts")
	provider := runar.NewMockProvider("testnet")
	owner, recipient := signer(aliceKey), signer(bobKey)
	fund(provider, owner, 1_000_000)

	// Constructor: (owner PubKey, recipient Addr, minAmount bigint)
	recipientPKH := hash160Hex(pubKey(recipient))
	const minAmount = 1_000
	vault := runar.NewRunarContract(artifact, []interface{}{pubKey(owner), recipientPKH, int64(minAmount)})
	_, _, err := vault.Deploy(provider, owner, runar.DeployOptions{Satoshis: 1_500})
	must(err)

	// spend() requires the tx's outputs to be EXACTLY one P2PKH output paying
	// minAmount to recipient (hash256 of that output == hashOutputs in the
	// preimage), so the call is terminal: TerminalOutputs fixes the output set
	// and the fee comes out of the contract balance. Both args are nil: sign
	// with owner, compute the preimage.
	txid, _, err := vault.Call("spend", []interface{}{nil, nil}, provider, owner, &runar.CallOptions{
		TerminalOutputs: []runar.TerminalOutput{
			{ScriptHex: runar.BuildP2PKHScript(recipientPKH), Satoshis: minAmount},
		},
	})
	must(err)
	fmt.Println("vault paid recipient:", txid)
}

func main() {
	exampleP2PKH()
	exampleEscrow()
	exampleCounter()
	exampleFungibleToken()
	exampleNFT()
	exampleAuction()
	exampleOraclePriceFeed()
	exampleCovenantVault()
	fmt.Println("\nAll examples completed.")
}
