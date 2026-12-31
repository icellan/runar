const std = @import("std");
const runar = @import("runar");

const Auction = @import("auction/Auction.runar.zig").Auction;
const BitwiseOps = @import("bitwise-ops/BitwiseOps.runar.zig").BitwiseOps;
const BabyBearExt4Demo = @import("babybear-ext4/BabyBearExt4Demo.runar.zig").BabyBearExt4Demo;
const Blake3Test = @import("blake3/Blake3Test.runar.zig").Blake3Test;
const BSV20Token = @import("bsv20-token/BSV20Token.runar.zig").BSV20Token;
const BSV21Token = @import("bsv21-token/BSV21Token.runar.zig").BSV21Token;
const ConvergenceProof = @import("convergence-proof/ConvergenceProof.runar.zig").ConvergenceProof;
const CrossCovenantRef = @import("cross-covenant/CrossCovenantRef.runar.zig").CrossCovenantRef;
const CovenantVault = @import("covenant-vault/CovenantVault.runar.zig").CovenantVault;
const ECDemo = @import("ec-demo/ECDemo.runar.zig").ECDemo;
const FunctionPatterns = @import("function-patterns/FunctionPatterns.runar.zig").FunctionPatterns;
const MathDemo = @import("math-demo/MathDemo.runar.zig").MathDemo;
const math_demo_vectors = @import("math-demo/onchain_vectors.zig");
const function_patterns_vectors = @import("function-patterns/onchain_vectors.zig");
const OraclePriceFeed = @import("oracle-price/OraclePriceFeed.runar.zig").OraclePriceFeed;
const OrdinalNFT = @import("ordinal-nft/OrdinalNFT.runar.zig").OrdinalNFT;
const P2Blake3PKH = @import("p2blake3pkh/P2Blake3PKH.runar.zig").P2Blake3PKH;
const P2PKH = @import("p2pkh/P2PKH.runar.zig").P2PKH;
const PostQuantumWallet = @import("post-quantum-wallet/PostQuantumWallet.runar.zig").PostQuantumWallet;
const PostQuantumWOTSNaiveInsecure = @import("post-quantum-wots-naive-INSECURE/PostQuantumWOTSNaiveInsecure.runar.zig").PostQuantumWOTSNaiveInsecure;
const PostQuantumWOTSPlusWallet = @import("post-quantum-wots-plus-wallet/PostQuantumWOTSPlusWallet.runar.zig").PostQuantumWOTSPlusWallet;
const BoundedCounter = @import("property-initializers/BoundedCounter.runar.zig").BoundedCounter;
// SchnorrZKP omitted — see examples/zig/schnorr-zkp/SchnorrZKP_test.zig
// for the BUG-001 rationale (native i64 Bigint can't hold the 256-bit
// secp256k1 group order embedded in the malleability gate).
const ShiftOps = @import("shift-ops/ShiftOps.runar.zig").ShiftOps;
const Sha256CompressTest = @import("sha256-compress/Sha256CompressTest.runar.zig").Sha256CompressTest;
const Sha256FinalizeTest = @import("sha256-finalize/Sha256FinalizeTest.runar.zig").Sha256FinalizeTest;
const sphincs_fixtures = @import("sphincs-wallet/fixtures.zig");
const SPHINCSWallet = @import("sphincs-wallet/SPHINCSWallet.runar.zig").SPHINCSWallet;
const StateCovenant = @import("state-covenant/StateCovenant.runar.zig").StateCovenant;
const EndToEndPriceBet = @import("price_bet_example").PriceBet;
const state_covenant_witness = @import("state-covenant/witness.zig");
const IntentCurrentBlockHeight = @import("intent-current-block-height/IntentCurrentBlockHeight.runar.zig").IntentCurrentBlockHeight;
const IntentOutputP2PKH = @import("intent-output-p2pkh/IntentOutputP2PKH.runar.zig").IntentOutputP2PKH;
const IntentPrevOutputScript = @import("intent-prev-output-script/IntentPrevOutputScript.runar.zig").IntentPrevOutputScript;
const ByteBuiltins = @import("byte-builtins/ByteBuiltins.runar.zig").ByteBuiltins;
const P256EncodeNegate = @import("p256-encode-negate/P256EncodeNegate.runar.zig").P256EncodeNegate;
const p256_vectors = @import("p256-encode-negate/vectors.zig");
const P384EncodeNegate = @import("p384-encode-negate/P384EncodeNegate.runar.zig").P384EncodeNegate;
const p384_vectors = @import("p384-encode-negate/vectors.zig");
const Counter = @import("stateful-counter/Counter.runar.zig").Counter;
const Stateful = @import("stateful/Stateful.runar.zig").Stateful;
const AnnotatedVault = @import("annotated-vault/AnnotatedVault.runar.zig").AnnotatedVault;
const CountdownLoop = @import("countdown-loop/CountdownLoop.runar.zig").CountdownLoop;
const LoopShapes = @import("loop-shapes/LoopShapes.runar.zig").LoopShapes;
const ParamShadowBranchArm = @import("param-shadow-branch-arm/ParamShadowBranchArm.runar.zig").ParamShadowBranchArm;
const PropertyShadow = @import("property-shadow/PropertyShadow.runar.zig").PropertyShadow;
const R1K1Wallet = @import("r1-k1-wallet/R1K1Wallet.runar.zig").R1K1Wallet;
const Selector = @import("selector/Selector.runar.zig").Selector;
const SingleCounter = @import("sighash-single-stateful/SingleCounter.runar.zig").SingleCounter;
const StatefulWOTSGate = @import("stateful-wots-gate/StatefulWOTSGate.runar.zig").StatefulWOTSGate;
const TerminalVarlenRead = @import("terminal-varlen-read/TerminalVarlenRead.runar.zig").TerminalVarlenRead;
const WalletToken = @import("token-wallet-naive-INSECURE/WalletToken.runar.zig").WalletToken;
const SLHDSANaive128f = @import("post-quantum-slhdsa-naive-INSECURE-128f/PostQuantumSLHDSANaiveInsecure128f.runar.zig").PostQuantumSLHDSANaiveInsecure128f;
const SLHDSANaive192f = @import("post-quantum-slhdsa-naive-INSECURE-192f/PostQuantumSLHDSANaiveInsecure192f.runar.zig").PostQuantumSLHDSANaiveInsecure192f;
const SLHDSANaive192s = @import("post-quantum-slhdsa-naive-INSECURE-192s/PostQuantumSLHDSANaiveInsecure192s.runar.zig").PostQuantumSLHDSANaiveInsecure192s;
const SLHDSANaive256f = @import("post-quantum-slhdsa-naive-INSECURE-256f/PostQuantumSLHDSANaiveInsecure256f.runar.zig").PostQuantumSLHDSANaiveInsecure256f;
const SLHDSANaive256s = @import("post-quantum-slhdsa-naive-INSECURE-256s/PostQuantumSLHDSANaiveInsecure256s.runar.zig").PostQuantumSLHDSANaiveInsecure256s;
const TicTacToe = @import("tic-tac-toe/TicTacToe.runar.zig").TicTacToe;
const FungibleTokenExample = @import("token-ft/FungibleTokenExample.runar.zig").FungibleToken;
const ft_pair = @import("token-ft/pair_fixture.zig");
const NFTExample = @import("token-nft/NFTExample.runar.zig").SimpleNFT;

pub const assert_panic_tag = "RUNAR_ASSERT_PANIC";

pub fn panic(msg: []const u8, st: ?*std.builtin.StackTrace, addr: ?usize) noreturn {
    _ = st;
    if (std.mem.eql(u8, msg, runar.assertFailureMessage)) {
        std.debug.print("{s}:{s}\n", .{ assert_panic_tag, msg });
    }
    std.debug.defaultPanic(msg, addr);
}

pub fn main(init: std.process.Init) !void {
    var args_iter = std.process.Args.Iterator.init(init.minimal.args);
    _ = args_iter.next();
    const probe_case = args_iter.next() orelse return error.MissingProbeCase;
    try runCase(probe_case);
}

/// F-033 on-chain vectors: run one natively. `run` announces
/// `F033_VECTOR_CALL` right before the contract call, so a probe that dies
/// earlier (bad index, JSON error) cannot pass as the call aborting.
fn runVector(comptime vectors: type, index_text: []const u8) !void {
    const index = try std.fmt.parseInt(usize, index_text, 10);
    _ = try vectors.run(std.heap.page_allocator, index, true);
}

fn runCase(probe_case: []const u8) !void {
    if (std.mem.startsWith(u8, probe_case, "math-demo-vector:")) return runVector(math_demo_vectors, probe_case["math-demo-vector:".len..]);
    if (std.mem.startsWith(u8, probe_case, "function-patterns-vector:")) return runVector(function_patterns_vectors, probe_case["function-patterns-vector:".len..]);
    if (std.mem.eql(u8, probe_case, "p2pkh-wrong-pubkey")) return probeP2PKHWrongPubkey();
    if (std.mem.eql(u8, probe_case, "p2pkh-wrong-sig")) return probeP2PKHWrongSig();
    if (std.mem.eql(u8, probe_case, "p2blake3pkh-wrong-pubkey")) return probeP2Blake3PKHWrongPubkey();
    if (std.mem.eql(u8, probe_case, "p2blake3pkh-wrong-sig")) return probeP2Blake3PKHWrongSig();
    if (std.mem.eql(u8, probe_case, "bsv20-token-wrong-pubkey")) return probeBSV20TokenWrongPubkey();
    if (std.mem.eql(u8, probe_case, "bsv20-token-wrong-sig")) return probeBSV20TokenWrongSig();
    if (std.mem.eql(u8, probe_case, "bsv21-token-wrong-pubkey")) return probeBSV21TokenWrongPubkey();
    if (std.mem.eql(u8, probe_case, "bsv21-token-wrong-sig")) return probeBSV21TokenWrongSig();
    if (std.mem.eql(u8, probe_case, "ordinal-nft-wrong-pubkey")) return probeOrdinalNFTWrongPubkey();
    if (std.mem.eql(u8, probe_case, "ordinal-nft-wrong-sig")) return probeOrdinalNFTWrongSig();
    if (std.mem.eql(u8, probe_case, "babybear-ext4-mul-control")) return probeBabyBearExt4Mul(4);
    if (std.mem.eql(u8, probe_case, "babybear-ext4-mul-mut-0")) return probeBabyBearExt4Mul(0);
    if (std.mem.eql(u8, probe_case, "babybear-ext4-mul-mut-1")) return probeBabyBearExt4Mul(1);
    if (std.mem.eql(u8, probe_case, "babybear-ext4-mul-mut-2")) return probeBabyBearExt4Mul(2);
    if (std.mem.eql(u8, probe_case, "babybear-ext4-mul-mut-3")) return probeBabyBearExt4Mul(3);
    if (std.mem.eql(u8, probe_case, "babybear-ext4-fold-control")) return probeBabyBearExt4Fold(4);
    if (std.mem.eql(u8, probe_case, "babybear-ext4-fold-mut-0")) return probeBabyBearExt4Fold(0);
    if (std.mem.eql(u8, probe_case, "babybear-ext4-fold-mut-1")) return probeBabyBearExt4Fold(1);
    if (std.mem.eql(u8, probe_case, "babybear-ext4-fold-mut-2")) return probeBabyBearExt4Fold(2);
    if (std.mem.eql(u8, probe_case, "babybear-ext4-fold-mut-3")) return probeBabyBearExt4Fold(3);
    if (std.mem.eql(u8, probe_case, "bitwise-ops-wrong-shift")) return probeBitwiseOpsWrongShift();
    if (std.mem.eql(u8, probe_case, "bitwise-ops-wrong-bitwise")) return probeBitwiseOpsWrongBitwise();
    if (std.mem.eql(u8, probe_case, "shift-ops-wrong-left")) return probeShiftOpsWrongLeft();
    if (std.mem.eql(u8, probe_case, "shift-ops-wrong-right")) return probeShiftOpsWrongRight();
    if (std.mem.eql(u8, probe_case, "blake3-hash-mismatch")) return probeBlake3HashMismatch();
    if (std.mem.eql(u8, probe_case, "blake3-compress-mismatch")) return probeBlake3CompressMismatch();
    if (std.mem.eql(u8, probe_case, "sha256-compress-mismatch")) return probeSha256CompressMismatch();
    if (std.mem.eql(u8, probe_case, "sha256-finalize-mismatch")) return probeSha256FinalizeMismatch();
    if (std.mem.eql(u8, probe_case, "cross-covenant-valid-control")) return probeCrossCovenant(xc_output_hex, xc_root_hex, true, true, runar.ALICE);
    if (std.mem.eql(u8, probe_case, "cross-covenant-tampered-output")) return probeCrossCovenant(xc_tampered_hex, xc_root_hex, false, true, runar.ALICE);
    if (std.mem.eql(u8, probe_case, "cross-covenant-wrong-root")) return probeCrossCovenant(xc_output_hex, xc_wrong_root_hex, true, false, runar.ALICE);
    if (std.mem.eql(u8, probe_case, "cross-covenant-wrong-sig")) return probeCrossCovenant(xc_output_hex, xc_root_hex, true, true, runar.BOB);
    if (std.mem.eql(u8, probe_case, "function-patterns-wrong-owner")) return probeFunctionPatternsWrongOwner();
    if (std.mem.eql(u8, probe_case, "function-patterns-overdraw")) return probeFunctionPatternsOverdraw();
    if (std.mem.eql(u8, probe_case, "math-demo-overdraw")) return probeMathDemoOverdraw();
    if (std.mem.eql(u8, probe_case, "bounded-counter-overflow")) return probeBoundedCounterOverflow();
    if (std.mem.eql(u8, probe_case, "bounded-counter-inactive")) return probeBoundedCounterInactive();
    if (std.mem.eql(u8, probe_case, "counter-underflow")) return probeCounterUnderflow();
    if (std.mem.eql(u8, probe_case, "auction-bid-too-low")) return probeAuctionBidTooLow();
    if (std.mem.eql(u8, probe_case, "auction-bid-unpaid")) return probeAuctionBidWithContinuation(10000);
    if (std.mem.eql(u8, probe_case, "auction-bid-short")) return probeAuctionBidWithContinuation(10000 + 150 - 1);
    if (std.mem.eql(u8, probe_case, "auction-close-too-early")) return probeAuctionCloseTooEarly();
    if (std.mem.eql(u8, probe_case, "auction-close-final-sequence")) return probeAuctionCloseFinalSequence();
    if (std.mem.eql(u8, probe_case, "auction-close-timestamp-locktime")) return probeAuctionCloseTimestampLocktime();
    if (std.mem.eql(u8, probe_case, "auction-close-wrong-sig")) return probeAuctionCloseWrongSig();
    if (std.mem.eql(u8, probe_case, "covenant-vault-wrong-output")) return probeCovenantVaultWrongOutput();
    if (std.mem.eql(u8, probe_case, "covenant-vault-wrong-sig")) return probeCovenantVaultWrongSig();
    if (std.mem.eql(u8, probe_case, "covenant-vault-control")) return probeCovenantVaultControl();
    if (std.mem.eql(u8, probe_case, "covenant-vault-zero-outputs")) return probeCovenantVaultZeroOutputs();
    if (std.mem.eql(u8, probe_case, "covenant-vault-extra-output")) return probeCovenantVaultExtraOutput();
    if (std.mem.eql(u8, probe_case, "covenant-vault-prepended-output")) return probeCovenantVaultPrependedOutput();
    if (std.mem.eql(u8, probe_case, "covenant-vault-amount-minus-one")) return probeCovenantVaultAmountMinusOne();
    if (std.mem.eql(u8, probe_case, "covenant-vault-amount-plus-one")) return probeCovenantVaultAmountPlusOne();
    if (std.mem.eql(u8, probe_case, "oracle-price-wrong-rabin-proof")) return probeOraclePriceWrongRabinProof();
    if (std.mem.eql(u8, probe_case, "oracle-price-below-threshold")) return probeOraclePriceBelowThreshold();
    if (std.mem.eql(u8, probe_case, "oracle-price-wrong-receiver-sig")) return probeOraclePriceWrongReceiverSig();
    if (std.mem.eql(u8, probe_case, "tictactoe-join-twice")) return probeTicTacToeJoinTwice();
    if (std.mem.eql(u8, probe_case, "tictactoe-join-unpaid")) return probeTicTacToeJoinWithContinuation(10000);
    if (std.mem.eql(u8, probe_case, "tictactoe-join-short")) return probeTicTacToeJoinWithContinuation(10000 + ttt_joinable_bet - 1);
    if (std.mem.eql(u8, probe_case, "tictactoe-join-over")) return probeTicTacToeJoinWithContinuation(10000 + ttt_joinable_bet + 1);
    if (std.mem.eql(u8, probe_case, "tictactoe-move-wrong-player")) return probeTicTacToeMoveWrongPlayer();
    if (std.mem.eql(u8, probe_case, "tictactoe-move-occupied-cell")) return probeTicTacToeMoveOccupiedCell();
    if (std.mem.eql(u8, probe_case, "tictactoe-move-ninth-mark")) return probeTicTacToeMoveNinthMark();
    if (std.mem.eql(u8, probe_case, "tictactoe-cancel-before-join-wrong-sig")) return probeTicTacToeCancelBeforeJoinWrongSig();
    if (std.mem.eql(u8, probe_case, "tictactoe-cancel-before-join-wrong-output")) return probeTicTacToeCancelBeforeJoinWrongOutput();
    if (std.mem.eql(u8, probe_case, "tictactoe-cancel-wrong-sig-x")) return probeTicTacToeCancelWrongSigX();
    if (std.mem.eql(u8, probe_case, "tictactoe-cancel-wrong-sig-o")) return probeTicTacToeCancelWrongSigO();
    if (std.mem.eql(u8, probe_case, "tictactoe-cancel-wrong-output")) return probeTicTacToeCancelWrongOutput();
    if (std.mem.eql(u8, probe_case, "tictactoe-move-and-win-wrong-sig")) return probeTicTacToeMoveAndWinWrongSig();
    if (std.mem.eql(u8, probe_case, "tictactoe-move-and-win-wrong-output")) return probeTicTacToeMoveAndWinWrongOutput();
    if (std.mem.eql(u8, probe_case, "tictactoe-move-and-tie-wrong-sig")) return probeTicTacToeMoveAndTieWrongSig();
    if (std.mem.eql(u8, probe_case, "tictactoe-move-and-tie-wrong-output")) return probeTicTacToeMoveAndTieWrongOutput();
    if (std.mem.eql(u8, probe_case, "token-ft-transfer-too-much")) return probeTokenFTTransferTooMuch();
    if (std.mem.eql(u8, probe_case, "token-ft-transfer-wrong-sig")) return probeTokenFTTransferWrongSig();
    if (std.mem.eql(u8, probe_case, "token-ft-merge-prevouts-mismatch")) return probeTokenFTMergePrevoutsMismatch();
    if (std.mem.eql(u8, probe_case, "token-ft-merge-dummy-parent")) return probeTokenFTMergeDummyParent();
    if (std.mem.eql(u8, probe_case, "token-ft-merge-companion-code-differs")) return probeTokenFTMergeCompanionCodeDiffers();
    if (std.mem.eql(u8, probe_case, "token-ft-merge-other-balance-high")) return probeTokenFTMergeOtherBalance(1);
    if (std.mem.eql(u8, probe_case, "token-ft-merge-other-balance-low")) return probeTokenFTMergeOtherBalance(-1);
    if (std.mem.eql(u8, probe_case, "token-ft-send-wrong-sig")) return probeTokenFTSendWrongSig();
    if (std.mem.eql(u8, probe_case, "token-ft-merge-wrong-sig")) return probeTokenFTMergeWrongSig();
    if (std.mem.eql(u8, probe_case, "token-ft-transfer-zero-satoshis")) return probeTokenFTTransferZeroSatoshis();
    if (std.mem.eql(u8, probe_case, "token-ft-send-zero-satoshis")) return probeTokenFTSendZeroSatoshis();
    if (std.mem.eql(u8, probe_case, "token-ft-merge-zero-satoshis")) return probeTokenFTMergeZeroSatoshis();
    if (std.mem.eql(u8, probe_case, "token-nft-transfer-wrong-sig")) return probeTokenNFTTransferWrongSig();
    if (std.mem.eql(u8, probe_case, "token-nft-transfer-invalid-satoshis")) return probeTokenNFTTransferInvalidSatoshis();
    if (std.mem.eql(u8, probe_case, "token-nft-burn-wrong-sig")) return probeTokenNFTBurnWrongSig();
    if (std.mem.eql(u8, probe_case, "token-nft-successor-old-owner-sig")) return probeTokenNFTSuccessorOldOwnerSig();
    if (std.mem.eql(u8, probe_case, "ec-demo-wrong-x")) return probeECDemoWrongX();
    if (std.mem.eql(u8, probe_case, "ec-demo-wrong-encoding")) return probeECDemoWrongEncoding();
    if (std.mem.eql(u8, probe_case, "convergence-proof-invalid-point")) return probeConvergenceProofInvalidPoint();
    if (std.mem.eql(u8, probe_case, "convergence-proof-wrong-delta")) return probeConvergenceProofWrongDelta();
    if (std.mem.eql(u8, probe_case, "convergence-proof-wrong-sig")) return probeConvergenceProofWrongSig();
    if (std.mem.eql(u8, probe_case, "post-quantum-wallet-wrong-ecdsa-pubkey")) return probePostQuantumWalletWrongECDSAPubkey();
    if (std.mem.eql(u8, probe_case, "post-quantum-wallet-wrong-ecdsa-sig")) return probePostQuantumWalletWrongECDSASig();
    if (std.mem.eql(u8, probe_case, "post-quantum-wallet-wrong-wots-key")) return probePostQuantumWalletWrongWOTSKey();
    if (std.mem.eql(u8, probe_case, "post-quantum-wallet-invalid-wots-proof")) return probePostQuantumWalletInvalidWOTSProof();
    if (std.mem.eql(u8, probe_case, "post-quantum-wots-naive-valid-control")) return probeWOTSNaiveValidControl();
    if (std.mem.eql(u8, probe_case, "post-quantum-wots-naive-tampered-sig")) return probeWOTSNaiveTamperedSig();
    if (std.mem.eql(u8, probe_case, "post-quantum-wots-naive-wrong-message")) return probeWOTSNaiveWrongMessage();
    if (std.mem.eql(u8, probe_case, "post-quantum-wots-plus-wallet-invalid-proof")) return probeWOTSPlusWalletInvalidProof();
    if (std.mem.eql(u8, probe_case, "post-quantum-wots-plus-wallet-wrong-digest")) return probeWOTSPlusWalletWrongDigest();
    if (std.mem.eql(u8, probe_case, "sphincs-wallet-wrong-ecdsa-pubkey")) return probeSPHINCSWalletWrongECDSAPubkey();
    if (std.mem.eql(u8, probe_case, "sphincs-wallet-wrong-ecdsa-sig")) return probeSPHINCSWalletWrongECDSASig();
    if (std.mem.eql(u8, probe_case, "sphincs-wallet-wrong-slhdsa-key")) return probeSPHINCSWalletWrongSLHDSAKey();
    if (std.mem.eql(u8, probe_case, "sphincs-wallet-invalid-slhdsa-proof")) return probeSPHINCSWalletInvalidSLHDSAProof();
    // schnorr-zkp-invalid-r-point omitted — see SchnorrZKP_test.zig (BUG-001).
    if (std.mem.eql(u8, probe_case, "price-bet-end2end-settle-control")) return probePriceBetEndToEndSettle(60_000, 60_000);
    if (std.mem.eql(u8, probe_case, "price-bet-end2end-settle-proof-for-other-price")) return probePriceBetEndToEndSettle(60_000, 30_000);
    if (std.mem.eql(u8, probe_case, "state-covenant-block-not-increasing")) return probeStateCovenantBlockNotIncreasing();
    if (std.mem.eql(u8, probe_case, "state-covenant-wrong-prestate-root")) return probeStateCovenantWrongPreStateRoot();
    if (std.mem.eql(u8, probe_case, "state-covenant-wrong-babybear-proof")) return probeStateCovenantWrongBabyBearProof();
    if (std.mem.eql(u8, probe_case, "state-covenant-wrong-merkle-proof")) return probeStateCovenantWrongMerkleProof();
    if (std.mem.eql(u8, probe_case, "state-covenant-wrong-batch-hash")) return probeStateCovenantWrongBatchHash();
    if (std.mem.eql(u8, probe_case, "state-covenant-wrong-sig")) return probeStateCovenantWrongSig();
    if (std.mem.eql(u8, probe_case, "annotated-vault-wrong-sig")) return probeAnnotatedVaultWrongSig();
    if (std.mem.eql(u8, probe_case, "countdown-loop-wrong-target")) return probeCountdownLoopWrongTarget();
    if (std.mem.eql(u8, probe_case, "loop-shapes-wrong-target")) return probeLoopShapesWrongTarget();
    if (std.mem.eql(u8, probe_case, "param-shadow-branch-arm-flagged-wrong-count")) return probeParamShadowFlaggedWrongCount();
    if (std.mem.eql(u8, probe_case, "property-shadow-wrong-target")) return probePropertyShadowWrongTarget();
    if (std.mem.eql(u8, probe_case, "property-shadow-count-not-greater")) return probePropertyShadowCountNotGreater();
    if (std.mem.eql(u8, probe_case, "r1-k1-wallet-wrong-k1-key")) return probeR1K1WrongKey();
    if (std.mem.eql(u8, probe_case, "r1-k1-wallet-wrong-k1-sig")) return probeR1K1WrongSig();
    if (std.mem.eql(u8, probe_case, "selector-out-of-range")) return probeSelectorOutOfRange();
    if (std.mem.eql(u8, probe_case, "sighash-single-stateful-reset-zero")) return probeSingleCounterResetZero();
    if (std.mem.eql(u8, probe_case, "stateful-increment-at-ceiling-control")) return probeStatefulIncrementAtCeilingControl();
    if (std.mem.eql(u8, probe_case, "stateful-increment-past-ceiling")) return probeStatefulIncrementPastCeiling();
    if (std.mem.eql(u8, probe_case, "stateful-wots-gate-tampered-sig")) return probeStatefulWOTSGateTamperedSig();
    if (std.mem.eql(u8, probe_case, "terminal-varlen-read-too-short")) return probeTerminalVarlenReadTooShort();
    if (std.mem.eql(u8, probe_case, "token-wallet-transfer-wrong-sig")) return probeWalletTokenTransferWrongSig();
    if (std.mem.eql(u8, probe_case, "token-wallet-transfer-short-addr")) return probeWalletTokenTransferShortAddr();
    if (std.mem.eql(u8, probe_case, "token-wallet-merge-wrong-sig")) return probeWalletTokenMergeWrongSig();
    if (std.mem.eql(u8, probe_case, "token-wallet-merge-other-holder")) return probeWalletTokenMergeOtherHolder();
    if (std.mem.eql(u8, probe_case, "token-wallet-merge-negative-supply")) return probeWalletTokenMergeNegativeSupply();
    if (std.mem.eql(u8, probe_case, "slhdsa-naive-128f-malformed-sig")) return probeSLHDSANaiveMalformedSig(SLHDSANaive128f);
    if (std.mem.eql(u8, probe_case, "slhdsa-naive-192f-malformed-sig")) return probeSLHDSANaiveMalformedSig(SLHDSANaive192f);
    if (std.mem.eql(u8, probe_case, "slhdsa-naive-192s-malformed-sig")) return probeSLHDSANaiveMalformedSig(SLHDSANaive192s);
    if (std.mem.eql(u8, probe_case, "slhdsa-naive-256f-malformed-sig")) return probeSLHDSANaiveMalformedSig(SLHDSANaive256f);
    if (std.mem.eql(u8, probe_case, "slhdsa-naive-256s-malformed-sig")) return probeSLHDSANaiveMalformedSig(SLHDSANaive256s);
    if (std.mem.eql(u8, probe_case, "intent-current-block-height-before-deadline")) return probeIntentCurrentBlockHeightBeforeDeadline();
    if (std.mem.eql(u8, probe_case, "intent-current-block-height-final-sequence")) return probeIntentCurrentBlockHeightFinalSequence();
    if (std.mem.eql(u8, probe_case, "intent-current-block-height-timestamp-locktime")) return probeIntentCurrentBlockHeightTimestampLocktime();
    if (std.mem.eql(u8, probe_case, "intent-output-p2pkh-wrong-pkh")) return probeIntentOutputP2PKHWrongPkh();
    if (std.mem.eql(u8, probe_case, "intent-output-p2pkh-wrong-amount")) return probeIntentOutputP2PKHWrongAmount();
    if (std.mem.eql(u8, probe_case, "intent-output-p2pkh-no-outputs")) return probeIntentOutputP2PKHNoOutputs();
    if (std.mem.eql(u8, probe_case, "intent-output-p2pkh-match-only-at-index-1")) return probeIntentOutputP2PKHMatchOnlyAtIndex1();
    if (std.mem.eql(u8, probe_case, "intent-output-p2pkh-index-0-wrong-script-form")) return probeIntentOutputP2PKHIndex0WrongScriptForm();
    if (std.mem.eql(u8, probe_case, "intent-prev-output-script-wrong-hash")) return probeIntentPrevOutputScriptWrongHash();
    if (std.mem.eql(u8, probe_case, "intent-prev-output-script-no-witness")) return probeIntentPrevOutputScriptNoWitness();
    if (std.mem.eql(u8, probe_case, "intent-prev-output-script-empty-witness")) return probeIntentPrevOutputScriptEmptyWitness();
    if (std.mem.eql(u8, probe_case, "byte-builtins-split-wrong")) return probeByteBuiltinsSplitWrong();
    if (std.mem.eql(u8, probe_case, "byte-builtins-int2str-wrong")) return probeByteBuiltinsInt2StrWrong();
    if (std.mem.eql(u8, probe_case, "byte-builtins-reverse-wrong")) return probeByteBuiltinsReverseWrong();
    if (std.mem.eql(u8, probe_case, "byte-builtins-sha256-wrong")) return probeByteBuiltinsSha256Wrong();
    if (std.mem.eql(u8, probe_case, "byte-builtins-ripemd-wrong")) return probeByteBuiltinsRipemdWrong();
    if (std.mem.eql(u8, probe_case, "p256-encode-negate-wrong-negation")) return probeP256EncodeNegateWrongNegation();
    if (std.mem.eql(u8, probe_case, "p256-encode-negate-wrong-prefix")) return probeP256EncodeNegateWrongPrefix();
    if (std.mem.eql(u8, probe_case, "p256-encode-negate-negate-then-encode-wrong")) return probeP256EncodeNegateNegateThenEncodeWrong();
    if (std.mem.eql(u8, probe_case, "p384-encode-negate-wrong-negation")) return probeP384EncodeNegateWrongNegation();
    if (std.mem.eql(u8, probe_case, "p384-encode-negate-wrong-prefix")) return probeP384EncodeNegateWrongPrefix();
    if (std.mem.eql(u8, probe_case, "p384-encode-negate-negate-then-encode-wrong")) return probeP384EncodeNegateNegateThenEncodeWrong();
    return error.UnknownProbeCase;
}

fn probeByteBuiltinsSplitWrong() !void {
    const c = ByteBuiltins.init("", "");
    c.checkSplit("abcdef", 2, "bcdef");
}

fn probeByteBuiltinsInt2StrWrong() !void {
    const c = ByteBuiltins.init("", "");
    c.checkInt2Str(258, 4, &[_]u8{ 0x01, 0x02, 0x00, 0x00 });
}

fn probeByteBuiltinsReverseWrong() !void {
    const c = ByteBuiltins.init("", "");
    c.checkReverse("abc", "abc");
}

fn probeByteBuiltinsSha256Wrong() !void {
    const c = ByteBuiltins.init(runar.sha256("abc"), runar.ripemd160("abc"));
    c.checkSha256("abd");
}

fn probeByteBuiltinsRipemdWrong() !void {
    const c = ByteBuiltins.init(runar.sha256("abc"), runar.ripemd160("abc"));
    c.checkRipemd("abd");
}

fn probeP256EncodeNegateWrongNegation() !void {
    const c = P256EncodeNegate.init(p256_vectors.neg_g_compressed);
    c.checkNegate(p256_vectors.g, p256_vectors.g);
}

fn probeP256EncodeNegateWrongPrefix() !void {
    const c = P256EncodeNegate.init(p256_vectors.neg_g_compressed);
    c.checkEncode(p256_vectors.g, p256_vectors.neg_g_compressed);
}

fn probeP256EncodeNegateNegateThenEncodeWrong() !void {
    const c = P256EncodeNegate.init(p256_vectors.g_compressed);
    c.checkNegateThenEncode(p256_vectors.g);
}

fn probeP384EncodeNegateWrongNegation() !void {
    const c = P384EncodeNegate.init(p384_vectors.neg_g_compressed);
    c.checkNegate(p384_vectors.g, p384_vectors.g);
}

fn probeP384EncodeNegateWrongPrefix() !void {
    const c = P384EncodeNegate.init(p384_vectors.neg_g_compressed);
    c.checkEncode(p384_vectors.g, p384_vectors.neg_g_compressed);
}

fn probeP384EncodeNegateNegateThenEncodeWrong() !void {
    const c = P384EncodeNegate.init(p384_vectors.g_compressed);
    c.checkNegateThenEncode(p384_vectors.g);
}

fn probeIntentCurrentBlockHeightBeforeDeadline() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    _ = runar.setMockBlockHeight(99);
    var c = IntentCurrentBlockHeight.init(100, 0);
    c.spend(ctx);
}

fn probeIntentCurrentBlockHeightFinalSequence() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    _ = runar.setMockBlockHeight(100);
    _ = runar.setMockSequence(0xffffffff);
    var c = IntentCurrentBlockHeight.init(100, 0);
    c.spend(ctx);
}

// An nLockTime of 500000000 is a Unix timestamp: currentBlockHeight() refuses
// it even though it is above the deadline.
fn probeIntentCurrentBlockHeightTimestampLocktime() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    _ = runar.setMockBlockHeight(500000000);
    var c = IntentCurrentBlockHeight.init(100, 0);
    c.spend(ctx);
}

fn probeIntentOutputP2PKHWrongPkh() !void {
    _ = runar.setMockSerialisedOutputs(runar.buildChangeOutput(runar.hash160(runar.BOB.pubKey), 5000));
    var c = IntentOutputP2PKH.init(runar.hash160(runar.ALICE.pubKey), 5000, 0);
    c.payBond();
}

fn probeIntentOutputP2PKHWrongAmount() !void {
    _ = runar.setMockSerialisedOutputs(runar.buildChangeOutput(runar.hash160(runar.ALICE.pubKey), 4999));
    var c = IntentOutputP2PKH.init(runar.hash160(runar.ALICE.pubKey), 5000, 0);
    c.payBond();
}

fn probeIntentOutputP2PKHNoOutputs() !void {
    var c = IntentOutputP2PKH.init(runar.hash160(runar.ALICE.pubKey), 5000, 0);
    c.payBond();
}

// F-1261: the exact payment exists, but only at output 1; output 0 pays a
// DIFFERENT recipient with a well-formed P2PKH. requireOutputP2PKH(0, ...) must
// look at output 0 only, so this must abort.
fn probeIntentOutputP2PKHMatchOnlyAtIndex1() !void {
    const alice = runar.hash160(runar.ALICE.pubKey);
    const decoy = runar.buildChangeOutput(runar.hash160(runar.BOB.pubKey), 5000);
    const exact = runar.buildChangeOutput(alice, 5000);
    _ = runar.setMockSerialisedOutputs(runar.cat(decoy, exact));
    var c = IntentOutputP2PKH.init(alice, 5000, 0);
    c.payBond();
}

// F-1261: output 0 carries the right amount and the right 20-byte hash but a
// DIFFERENT locking-script form (a 23-byte P2SH-shaped script, a9 14 <hash> 87,
// instead of the 25-byte P2PKH 76 a9 14 <hash> 88 ac); the exact P2PKH payment
// is only the next output. The 34-byte window at offset 0 therefore spills into
// output 1's bytes and cannot equal the P2PKH encoding, so this must abort.
fn probeIntentOutputP2PKHIndex0WrongScriptForm() !void {
    const alice = runar.hash160(runar.ALICE.pubKey);
    const p2sh_shaped = runar.cat(
        runar.cat(runar.num2bin(@as(i64, 5000), 8), runar.hexToBytes("17a914")),
        runar.cat(alice, runar.hexToBytes("87")),
    );
    const exact = runar.buildChangeOutput(alice, 5000);
    _ = runar.setMockSerialisedOutputs(runar.cat(p2sh_shaped, exact));
    var c = IntentOutputP2PKH.init(alice, 5000, 0);
    c.payBond();
}

fn probeIntentPrevOutputScriptWrongHash() !void {
    _ = runar.setMockPrevOutputScript(0, "attacker-script");
    var c = IntentPrevOutputScript.init(runar.hash256("prev-output-script"), 0);
    c.bind();
}

fn probeIntentPrevOutputScriptNoWitness() !void {
    var c = IntentPrevOutputScript.init(runar.hash256("prev-output-script"), 0);
    c.bind();
}

fn probeIntentPrevOutputScriptEmptyWitness() !void {
    _ = runar.setMockPrevOutputScript(0, "");
    var c = IntentPrevOutputScript.init(runar.hash256(""), 0);
    c.bind();
}

fn probeAnnotatedVaultWrongSig() !void {
    const c = AnnotatedVault.init("", runar.ALICE.pubKey, 5);
    c.withdraw(runar.signTestMessage(runar.BOB));
}

fn probeCountdownLoopWrongTarget() !void {
    CountdownLoop.init(15).verify(0);
}

fn probeLoopShapesWrongTarget() !void {
    LoopShapes.init(19).verify(0);
}

fn probeParamShadowFlaggedWrongCount() !void {
    var c = ParamShadowBranchArm.init(1);
    c.set(4, true);
}

fn probePropertyShadowWrongTarget() !void {
    var c = PropertyShadow.init(6, 1);
    c.bump(4);
}

fn probePropertyShadowCountNotGreater() !void {
    var c = PropertyShadow.init(6, 0);
    c.bump(5);
}

fn probeR1K1WrongKey() !void {
    const c = R1K1Wallet.init(runar.hash160("r1"), runar.hash160(runar.ALICE.pubKey));
    c.recoverK1(runar.signTestMessage(runar.BOB), runar.BOB.pubKey);
}

fn probeR1K1WrongSig() !void {
    const c = R1K1Wallet.init(runar.hash160("r1"), runar.hash160(runar.ALICE.pubKey));
    c.recoverK1(runar.signTestMessage(runar.BOB), runar.ALICE.pubKey);
}

fn probeSelectorOutOfRange() !void {
    var c = Selector.init(1, 2);
    c.set(2, 7);
}

fn probeSingleCounterResetZero() !void {
    var c = SingleCounter.init(0);
    c.reset();
}

// F-0856: the naive WOTS example had no rejection test. The control spends a
// valid signature with the same key/message plumbing, so the two attacked
// probes below differ from it only in the tampered byte / the message.
fn probeWOTSNaiveValidControl() !void {
    const seed = [_]u8{0x42} ** 32;
    const pub_seed = [_]u8{0x13} ** 32;
    const wots_pub_key = runar.testing.wotsPublicKeyFromSeed(&seed, &pub_seed);
    const wots_sig = runar.testing.wotsSignDeterministic("naive-wots-spend", &seed, &pub_seed);
    const c = PostQuantumWOTSNaiveInsecure.init(&wots_pub_key);
    c.spend("naive-wots-spend", &wots_sig);
}

fn probeWOTSNaiveTamperedSig() !void {
    const seed = [_]u8{0x42} ** 32;
    const pub_seed = [_]u8{0x13} ** 32;
    const wots_pub_key = runar.testing.wotsPublicKeyFromSeed(&seed, &pub_seed);
    var wots_sig = runar.testing.wotsSignDeterministic("naive-wots-spend", &seed, &pub_seed);
    wots_sig[17] ^= 0xff;
    const c = PostQuantumWOTSNaiveInsecure.init(&wots_pub_key);
    c.spend("naive-wots-spend", &wots_sig);
}

fn probeWOTSNaiveWrongMessage() !void {
    const seed = [_]u8{0x42} ** 32;
    const pub_seed = [_]u8{0x13} ** 32;
    const wots_pub_key = runar.testing.wotsPublicKeyFromSeed(&seed, &pub_seed);
    const wots_sig = runar.testing.wotsSignDeterministic("naive-wots-spend", &seed, &pub_seed);
    const c = PostQuantumWOTSNaiveInsecure.init(&wots_pub_key);
    c.spend("a-different-message", &wots_sig);
}

/// F-1148 control: the ceiling is inclusive, so reaching maxCount exactly runs
/// to completion. Pairs with `probeStatefulIncrementPastCeiling`, which differs
/// only by one unit of `amount`.
fn probeStatefulIncrementAtCeilingControl() !void {
    var c = Stateful.init(0, 10);
    c.increment(10);
}

/// F-1148: from (count = 10, maxCount = 10) `increment(1)` must abort through
/// `runar.assert(self.count <= self.maxCount)`.
fn probeStatefulIncrementPastCeiling() !void {
    var c = Stateful.init(10, 10);
    c.increment(1);
}

fn probeStatefulWOTSGateTamperedSig() !void {
    const seed = [_]u8{0x42} ** 32;
    const pub_seed = [_]u8{0x13} ** 32;
    const wots_pub_key = runar.testing.wotsPublicKeyFromSeed(&seed, &pub_seed);
    var wots_sig = runar.testing.wotsSignDeterministic("gate-message", &seed, &pub_seed);
    wots_sig[17] ^= 0xff;
    var c = StatefulWOTSGate.init(4);
    c.advance("gate-message", &wots_sig, &wots_pub_key);
}

fn probeTerminalVarlenReadTooShort() !void {
    const c = TerminalVarlenRead.init("hello");
    c.reveal(5);
}

fn probeWalletTokenTransferWrongSig() !void {
    const c = WalletToken.init(100, runar.ALICE.pubKey);
    c.transfer(runar.signTestMessage(runar.BOB), runar.hash160(runar.BOB.pubKey));
}

fn probeWalletTokenTransferShortAddr() !void {
    const c = WalletToken.init(100, runar.ALICE.pubKey);
    c.transfer(runar.signTestMessage(runar.ALICE), runar.hash160(runar.BOB.pubKey)[0..19]);
}

fn probeWalletTokenMergeWrongSig() !void {
    var c = WalletToken.init(100, runar.ALICE.pubKey);
    c.merge(runar.signTestMessage(runar.BOB), 50, runar.ALICE.pubKey);
}

fn probeWalletTokenMergeOtherHolder() !void {
    var c = WalletToken.init(100, runar.ALICE.pubKey);
    c.merge(runar.signTestMessage(runar.ALICE), 50, runar.BOB.pubKey);
}

fn probeWalletTokenMergeNegativeSupply() !void {
    var c = WalletToken.init(100, runar.ALICE.pubKey);
    c.merge(runar.signTestMessage(runar.ALICE), -1, runar.ALICE.pubKey);
}

fn probeSLHDSANaiveMalformedSig(comptime Contract: type) !void {
    const c = Contract.init("slhdsa-pub-key-bytes-fake");
    c.spend("message", "not-a-signature");
}

fn payoutOutput(amount: i64, pub_key: []const u8) []const u8 {
    return runar.buildChangeOutput(runar.hash160(pub_key), amount);
}

fn buildVaultOutput(recipient: []const u8, min_amount: i64) []const u8 {
    return runar.buildChangeOutput(recipient, min_amount);
}

fn findRabinPadding(message: []const u8, modulus: []const u8) ![]const u8 {
    var pad_value: u16 = 0;
    while (pad_value <= std.math.maxInt(u8)) : (pad_value += 1) {
        const candidate = [_]u8{ @truncate(pad_value) };
        if (runar.verifyRabinSig(message, &[_]u8{0x00}, &candidate, modulus)) {
            return std.heap.page_allocator.dupe(u8, &candidate);
        }
    }
    return error.PaddingNotFound;
}

fn probeP2PKHWrongPubkey() !void {
    const contract = P2PKH.init(runar.hash160(runar.ALICE.pubKey));
    contract.unlock(runar.signTestMessage(runar.ALICE), runar.BOB.pubKey);
}

fn probeP2PKHWrongSig() !void {
    const contract = P2PKH.init(runar.hash160(runar.ALICE.pubKey));
    contract.unlock(runar.signTestMessage(runar.BOB), runar.ALICE.pubKey);
}

fn probeP2Blake3PKHWrongPubkey() !void {
    const contract = P2Blake3PKH.init(runar.blake3Hash(runar.ALICE.pubKey));
    contract.unlock(runar.signTestMessage(runar.ALICE), runar.BOB.pubKey);
}

fn probeP2Blake3PKHWrongSig() !void {
    const contract = P2Blake3PKH.init(runar.blake3Hash(runar.ALICE.pubKey));
    contract.unlock(runar.signTestMessage(runar.BOB), runar.ALICE.pubKey);
}

fn probeBSV20TokenWrongPubkey() !void {
    const contract = BSV20Token.init(runar.hash160(runar.ALICE.pubKey));
    contract.unlock(runar.signTestMessage(runar.ALICE), runar.BOB.pubKey);
}

fn probeBSV20TokenWrongSig() !void {
    const contract = BSV20Token.init(runar.hash160(runar.ALICE.pubKey));
    contract.unlock(runar.signTestMessage(runar.BOB), runar.ALICE.pubKey);
}

fn probeBSV21TokenWrongPubkey() !void {
    const contract = BSV21Token.init(runar.hash160(runar.ALICE.pubKey));
    contract.unlock(runar.signTestMessage(runar.ALICE), runar.BOB.pubKey);
}

fn probeBSV21TokenWrongSig() !void {
    const contract = BSV21Token.init(runar.hash160(runar.ALICE.pubKey));
    contract.unlock(runar.signTestMessage(runar.BOB), runar.ALICE.pubKey);
}

fn probeOrdinalNFTWrongPubkey() !void {
    const contract = OrdinalNFT.init(runar.hash160(runar.ALICE.pubKey));
    contract.unlock(runar.signTestMessage(runar.ALICE), runar.BOB.pubKey);
}

fn probeOrdinalNFTWrongSig() !void {
    const contract = OrdinalNFT.init(runar.hash160(runar.ALICE.pubKey));
    contract.unlock(runar.signTestMessage(runar.BOB), runar.ALICE.pubKey);
}

fn probeBlake3HashMismatch() !void {
    const contract = Blake3Test.init(runar.blake3Hash("abc"));
    contract.verifyHash("abd");
}

fn probeBlake3CompressMismatch() !void {
    const state = runar.sha256("state");
    const block = [_]u8{'a'} ** 64;
    const wrong_block = [_]u8{'b'} ** 64;
    const contract = Blake3Test.init(runar.blake3Compress(state, &block));
    contract.verifyCompress(state, &wrong_block);
}

fn probeSha256CompressMismatch() !void {
    const state = runar.sha256("state");
    const block = [_]u8{'a'} ** 64;
    const wrong_block = [_]u8{'b'} ** 64;
    const contract = Sha256CompressTest.init(runar.sha256Compress(state, &block));
    contract.verify(state, &wrong_block);
}

fn probeSha256FinalizeMismatch() !void {
    const state = runar.sha256("state");
    const contract = Sha256FinalizeTest.init(runar.sha256Finalize(state, "abc", 24));
    contract.verify(state, "abd", 24);
}

fn probeFunctionPatternsWrongOwner() !void {
    var contract = FunctionPatterns.init(runar.ALICE.pubKey, 1000);
    contract.deposit(runar.signTestMessage(runar.BOB), 250);
}

fn probeFunctionPatternsOverdraw() !void {
    var contract = FunctionPatterns.init(runar.ALICE.pubKey, 1000);
    contract.withdraw(runar.signTestMessage(runar.ALICE), 980, 500);
}

// F-167: a wrong caller-supplied result must trip the contract's assert.
fn probeBitwiseOpsWrongShift() !void {
    const c = BitwiseOps.init(12, 10);
    c.testShift(49, 6);
}

fn probeBitwiseOpsWrongBitwise() !void {
    const c = BitwiseOps.init(12, 10);
    c.testBitwise(14, 8, 6);
}

fn probeShiftOpsWrongLeft() !void {
    const c = ShiftOps.init(12);
    c.testShift(97, 3);
}

fn probeShiftOpsWrongRight() !void {
    const c = ShiftOps.init(12);
    c.testShift(96, 2);
}

fn probeMathDemoOverdraw() !void {
    var demo = MathDemo.init(1000);
    demo.withdrawWithFee(980, 500);
}

fn probeBoundedCounterOverflow() !void {
    var counter = BoundedCounter.init(10);
    counter.increment(11);
}

fn probeBoundedCounterInactive() !void {
    var counter = BoundedCounter{ .count = 0, .maxCount = 10, .active = false };
    counter.increment(1);
}

fn probeCounterUnderflow() !void {
    var counter = Counter.init(0);
    counter.decrement();
}

fn probeAuctionBidTooLow() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var auction = Auction.init(runar.ALICE.pubKey, runar.ALICE.pubKey, 100, 500);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{ .locktime = 499 }));
    // Paid (N-027), so the only failing assert is `bidAmount > highestBid`.
    _ = runar.setMockContinuationAmount(10000 + 100);
    auction.bid(ctx, runar.signTestMessage(runar.BOB), runar.BOB.pubKey, 100);
}

// N-027: carrying the pot forward unpaid passes F-024's `>= input` floor but
// not bid's `continuationAmount() >= extractAmount(ctx.txPreimage) + bidAmount`.
fn probeAuctionBidWithContinuation(amount: i64) !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var auction = Auction.init(runar.ALICE.pubKey, runar.ALICE.pubKey, 100, 500);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{ .locktime = 499 }));
    _ = runar.setMockContinuationAmount(amount);
    auction.bid(ctx, runar.signTestMessage(runar.BOB), runar.BOB.pubKey, 150);
}

fn probeAuctionCloseTooEarly() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const auction = Auction.init(runar.ALICE.pubKey, runar.BOB.pubKey, 150, 500);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{ .locktime = 499 }));
    auction.close(ctx, runar.signTestMessage(runar.ALICE));
}

fn probeAuctionCloseFinalSequence() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const auction = Auction.init(runar.ALICE.pubKey, runar.BOB.pubKey, 150, 500);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{ .locktime = 500 }));
    _ = runar.setMockSequence(0xffffffff);
    auction.close(ctx, runar.signTestMessage(runar.ALICE));
}

fn probeAuctionCloseTimestampLocktime() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const auction = Auction.init(runar.ALICE.pubKey, runar.BOB.pubKey, 150, 500);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{ .locktime = 500000000 }));
    auction.close(ctx, runar.signTestMessage(runar.ALICE));
}

fn probeAuctionCloseWrongSig() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const auction = Auction.init(runar.ALICE.pubKey, runar.BOB.pubKey, 150, 500);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{ .locktime = 500 }));
    auction.close(ctx, runar.signTestMessage(runar.BOB));
}

// F-1028 / F-1030: independently computed BabyBear Ext4 vectors (p = 2013265921,
// quartic extension x^4 = 11). The mul vector comes from a plain-Python schoolbook
// product + reduction that shares no code with the repo (the same reference
// reproduces all 226 vectors of tests/vectors/babybear_ext4_mul.json); the fold
// vector is the Plonky3-generated "generator power: x = g^1" row of
// tests/vectors/fri_colinearity.json. `mutated` 0..3 adds one to that single expected
// coordinate (mod p); 4 leaves the tuple unmodified (the control, which must exit 0).
fn probeBabyBearExt4Mul(mutated: usize) !void {
    const p: i64 = 2013265921;
    const a = [_]i64{ 2013265920, 2013265919, 2013265900, 1234567 };
    const b = [_]i64{ 2013265919, 2013265918, 7, 2013265800 };
    var e = [_]i64{ 1972526257, 95089617, 370057285, 2010796957 };
    if (mutated < 4) e[mutated] = @mod(e[mutated] + 1, p);
    const c = BabyBearExt4Demo.init();
    c.checkMul(a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3], e[0], e[1], e[2], e[3]);
}

fn probeBabyBearExt4Fold(mutated: usize) !void {
    const p: i64 = 2013265921;
    const fx = [_]i64{ 1082605915, 1318806220, 797456116, 1030451475 };
    const fnx = [_]i64{ 1911913, 1095584267, 552172615, 686283703 };
    const alpha = [_]i64{ 151366831, 679764828, 1591477843, 518711627 };
    var eg = [_]i64{ 1199941803, 1032289871, 927308593, 1013705011 };
    if (mutated < 4) eg[mutated] = @mod(eg[mutated] + 1, p);
    const c = BabyBearExt4Demo.init();
    c.checkFriFold(
        31,
        fx[0], fx[1], fx[2], fx[3],
        fnx[0], fnx[1], fnx[2], fnx[3],
        alpha[0], alpha[1], alpha[2], alpha[3],
        eg[0], eg[1], eg[2], eg[3],
    );
}

fn probeCovenantVaultWrongOutput() !void {
    const recipient = runar.BOB.pubKeyHash;
    const vault = CovenantVault.init(runar.ALICE.pubKey, recipient, 5000);
    const preimage = runar.mockPreimage(.{
        .outputHash = runar.hash256("wrong-output"),
    });
    vault.spend(runar.signTestMessage(runar.ALICE), preimage);
}

fn probeCovenantVaultWrongSig() !void {
    const recipient = runar.BOB.pubKeyHash;
    const vault = CovenantVault.init(runar.ALICE.pubKey, recipient, 5000);
    const expected_output = buildVaultOutput(recipient, 5000);
    const preimage = runar.mockPreimage(.{
        .outputHash = runar.hash256(expected_output),
    });
    vault.spend(runar.signTestMessage(runar.BOB), preimage);
}

// -- Adversarial output-shape probes ----------------------------------------
//
// These build the *contract-shaped* expected output: num2bin(amount, 8) ‖
// 0x19 76 a9 14 ‖ pkh ‖ 88 ac, decoded with `runar.hexToBytes` exactly as
// CovenantVault.runar.zig and the happy-path helper in CovenantVault_test.zig
// build it, so the adversarial cases differ from the accepted output in
// exactly the attacker-controlled dimension (count / order / value).
//
// F-0443: this helper used to concatenate the ASCII strings "1976a914" and
// "88ac" (8 + 4 bytes instead of 4 + 2), so its output never matched the
// contract's and every probe below aborted whatever the output shape: the
// probes could not detect a regression in the covenant's output check. The
// `covenant-vault-control` case proves the unmodified helper output is
// accepted.
fn covenantExpectedOutput(recipient: []const u8, amount: i64) []const u8 {
    const script_prefix = runar.cat(runar.hexToBytes("1976a914"), recipient);
    const p2pkh_script = runar.cat(script_prefix, runar.hexToBytes("88ac"));
    return runar.cat(runar.num2bin(amount, 8), p2pkh_script);
}

/// F-0443 control: the required output alone, built by the same helper the
/// adversarial probes use, must be ACCEPTED (the process exits 0).
fn probeCovenantVaultControl() !void {
    const recipient = runar.BOB.pubKeyHash;
    const vault = CovenantVault.init(runar.ALICE.pubKey, recipient, 5000);
    const preimage = runar.mockPreimage(.{
        .outputHash = runar.hash256(covenantExpectedOutput(recipient, 5000)),
    });
    vault.spend(runar.signTestMessage(runar.ALICE), preimage);
}

fn probeCovenantVaultZeroOutputs() !void {
    const recipient = runar.BOB.pubKeyHash;
    const vault = CovenantVault.init(runar.ALICE.pubKey, recipient, 5000);
    // hashOutputs commits to *no* outputs at all (n-1).
    const preimage = runar.mockPreimage(.{
        .outputHash = runar.hash256(""),
    });
    vault.spend(runar.signTestMessage(runar.ALICE), preimage);
}

fn probeCovenantVaultExtraOutput() !void {
    const recipient = runar.BOB.pubKeyHash;
    const vault = CovenantVault.init(runar.ALICE.pubKey, recipient, 5000);
    const required = covenantExpectedOutput(recipient, 5000);
    const extra_pkh = [_]u8{0xcc} ** 20;
    const extra = covenantExpectedOutput(&extra_pkh, 1000);
    const preimage = runar.mockPreimage(.{
        .outputHash = runar.hash256(runar.cat(required, extra)),
    });
    vault.spend(runar.signTestMessage(runar.ALICE), preimage);
}

// F-1023: this probe used to be named "reordered", but the contract commits to a
// SINGLE required output, so there is no accepted multi-output baseline to reorder.
// The case changes two dimensions at once versus the control (output count 1 -> 2
// AND the required entry's position 0 -> 1); a rejection therefore cannot be
// attributed to order alone, and the name now says what it does: an unauthorised
// output placed BEFORE the required one. (`covenant-vault-extra-output` is the same
// count change with the extra entry placed AFTER.) An order-only probe would need a
// fixture whose baseline accepts two outputs; CovenantVault does not.
fn probeCovenantVaultPrependedOutput() !void {
    const recipient = runar.BOB.pubKeyHash;
    const vault = CovenantVault.init(runar.ALICE.pubKey, recipient, 5000);
    const required = covenantExpectedOutput(recipient, 5000);
    const other_pkh = [_]u8{0xcc} ** 20;
    const other = covenantExpectedOutput(&other_pkh, 5000);
    // Place the unauthorised output BEFORE the required one.
    const preimage = runar.mockPreimage(.{
        .outputHash = runar.hash256(runar.cat(other, required)),
    });
    vault.spend(runar.signTestMessage(runar.ALICE), preimage);
}

fn probeCovenantVaultAmountMinusOne() !void {
    const recipient = runar.BOB.pubKeyHash;
    const vault = CovenantVault.init(runar.ALICE.pubKey, recipient, 5000);
    const candidate = covenantExpectedOutput(recipient, 4999);
    const preimage = runar.mockPreimage(.{
        .outputHash = runar.hash256(candidate),
    });
    vault.spend(runar.signTestMessage(runar.ALICE), preimage);
}

fn probeCovenantVaultAmountPlusOne() !void {
    const recipient = runar.BOB.pubKeyHash;
    const vault = CovenantVault.init(runar.ALICE.pubKey, recipient, 5000);
    const candidate = covenantExpectedOutput(recipient, 5001);
    const preimage = runar.mockPreimage(.{
        .outputHash = runar.hash256(candidate),
    });
    vault.spend(runar.signTestMessage(runar.ALICE), preimage);
}

fn probeOraclePriceWrongRabinProof() !void {
    const oracle_pub_key = [_]u8{0xfb};
    const contract = OraclePriceFeed.init(&oracle_pub_key, runar.ALICE.pubKey);
    const price: i64 = 60_000;
    const msg = runar.num2bin(price, 8);
    const padding = try findRabinPadding(msg, &oracle_pub_key);
    defer std.heap.page_allocator.free(padding);
    contract.settle(price, &[_]u8{0x01}, padding, runar.signTestMessage(runar.ALICE));
}

fn probeOraclePriceBelowThreshold() !void {
    const oracle_pub_key = [_]u8{0xfb};
    const contract = OraclePriceFeed.init(&oracle_pub_key, runar.ALICE.pubKey);
    const price: i64 = 50_000;
    const msg = runar.num2bin(price, 8);
    const padding = try findRabinPadding(msg, &oracle_pub_key);
    defer std.heap.page_allocator.free(padding);
    contract.settle(price, &[_]u8{0x00}, padding, runar.signTestMessage(runar.ALICE));
}

fn probeOraclePriceWrongReceiverSig() !void {
    const oracle_pub_key = [_]u8{0xfb};
    const contract = OraclePriceFeed.init(&oracle_pub_key, runar.ALICE.pubKey);
    const price: i64 = 60_000;
    const msg = runar.num2bin(price, 8);
    const padding = try findRabinPadding(msg, &oracle_pub_key);
    defer std.heap.page_allocator.free(padding);
    contract.settle(price, &[_]u8{0x00}, padding, runar.signTestMessage(runar.BOB));
}

/// F-0097: join also asserts extractAmount(txPreimage) == betAmount, and the
/// off-chain extractAmount is 10000, so every probe that must get PAST join (to
/// fail at a later assert) declares a 10000 bet. With the old 100 bet those
/// probes would abort at the F-0097 assert and pass vacuously.
const ttt_joinable_bet: i64 = 10000;

/// Join paying exactly the bet: extractAmount (the input, player X's bet) is
/// 10000 off-chain, so the continuation is 10000 + betAmount (N-027).
fn ticTacToeJoinPaying(game: *TicTacToe, ctx: runar.StatefulContext, joiner: runar.TestKeyPair) void {
    const prev = runar.setMockContinuationAmount(10000 + game.betAmount);
    defer _ = runar.setMockContinuationAmount(prev);
    game.join(ctx, joiner.pubKey, runar.signTestMessage(joiner));
}

fn probeTicTacToeJoinTwice() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    var game = TicTacToe.init(runar.ALICE.pubKey, ttt_joinable_bet);
    ticTacToeJoinPaying(&game, ctx, runar.BOB);
    ticTacToeJoinPaying(&game, ctx, runar.CHARLIE);
}

// N-027: carrying the input forward unpaid passes F-024's `>= input` floor but
// not join's `continuationAmount() == extractAmount(ctx.txPreimage) + betAmount`.
fn probeTicTacToeJoinWithContinuation(amount: i64) !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    var game = TicTacToe.init(runar.ALICE.pubKey, ttt_joinable_bet);
    _ = runar.setMockContinuationAmount(amount);
    game.join(ctx, runar.BOB.pubKey, runar.signTestMessage(runar.BOB));
}

fn probeTicTacToeMoveWrongPlayer() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    var game = TicTacToe.init(runar.ALICE.pubKey, ttt_joinable_bet);
    ticTacToeJoinPaying(&game, ctx, runar.BOB);
    game.move(0, runar.BOB.pubKey, runar.signTestMessage(runar.BOB));
}

fn probeTicTacToeMoveOccupiedCell() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    var game = TicTacToe.init(runar.ALICE.pubKey, ttt_joinable_bet);
    ticTacToeJoinPaying(&game, ctx, runar.BOB);
    game.move(0, runar.ALICE.pubKey, runar.signTestMessage(runar.ALICE));
    game.move(0, runar.BOB.pubKey, runar.signTestMessage(runar.BOB));
}

fn probeTicTacToeMoveNinthMark() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    var game = TicTacToe.init(runar.ALICE.pubKey, ttt_joinable_bet);
    ticTacToeJoinPaying(&game, ctx, runar.BOB);
    for ([_]i64{ 0, 1, 2, 4, 3, 5, 7, 6 }, 0..) |position, i| {
        const who = if (i % 2 == 0) runar.ALICE else runar.BOB;
        game.move(position, who.pubKey, runar.signTestMessage(who));
    }
    game.move(8, runar.ALICE.pubKey, runar.signTestMessage(runar.ALICE));
}

fn probeTicTacToeCancelBeforeJoinWrongSig() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const game = TicTacToe.init(runar.ALICE.pubKey, 100);
    const payout = payoutOutput(100, runar.ALICE.pubKey);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .outputHash = runar.hash256(payout),
    }));
    game.cancelBeforeJoin(ctx, runar.signTestMessage(runar.BOB), runar.hash160(runar.BOB.pubKey), 0);
}

fn probeTicTacToeCancelBeforeJoinWrongOutput() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const game = TicTacToe.init(runar.ALICE.pubKey, 100);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .outputHash = runar.hash256("wrong-output"),
    }));
    game.cancelBeforeJoin(ctx, runar.signTestMessage(runar.ALICE), runar.hash160(runar.BOB.pubKey), 0);
}

fn probeTicTacToeCancelWrongSigX() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var game = TicTacToe.init(runar.ALICE.pubKey, ttt_joinable_bet);
    const out1 = payoutOutput(ttt_joinable_bet, runar.ALICE.pubKey);
    const out2 = payoutOutput(ttt_joinable_bet, runar.BOB.pubKey);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .outputHash = runar.hash256(runar.cat(out1, out2)),
    }));
    ticTacToeJoinPaying(&game, ctx, runar.BOB);
    game.cancel(ctx, runar.signTestMessage(runar.CHARLIE), runar.signTestMessage(runar.BOB), runar.hash160(runar.CHARLIE.pubKey), 0);
}

fn probeTicTacToeCancelWrongSigO() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var game = TicTacToe.init(runar.ALICE.pubKey, ttt_joinable_bet);
    const out1 = payoutOutput(ttt_joinable_bet, runar.ALICE.pubKey);
    const out2 = payoutOutput(ttt_joinable_bet, runar.BOB.pubKey);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .outputHash = runar.hash256(runar.cat(out1, out2)),
    }));
    ticTacToeJoinPaying(&game, ctx, runar.BOB);
    game.cancel(ctx, runar.signTestMessage(runar.ALICE), runar.signTestMessage(runar.CHARLIE), runar.hash160(runar.CHARLIE.pubKey), 0);
}

fn probeTicTacToeCancelWrongOutput() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var game = TicTacToe.init(runar.ALICE.pubKey, ttt_joinable_bet);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .outputHash = runar.hash256("wrong-output"),
    }));
    ticTacToeJoinPaying(&game, ctx, runar.BOB);
    game.cancel(ctx, runar.signTestMessage(runar.ALICE), runar.signTestMessage(runar.BOB), runar.hash160(runar.CHARLIE.pubKey), 0);
}

fn probeTicTacToeMoveAndWinWrongSig() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const game = TicTacToe{ .playerX = runar.ALICE.pubKey, .betAmount = 100, .playerO = runar.BOB.pubKey, .c0 = 1, .c1 = 1, .c3 = 2, .c4 = 2, .turn = 1, .status = 1 };
    const payout = payoutOutput(200, runar.ALICE.pubKey);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .outputHash = runar.hash256(payout),
    }));
    game.moveAndWin(ctx, 2, runar.ALICE.pubKey, runar.signTestMessage(runar.BOB), runar.hash160(runar.CHARLIE.pubKey), 0);
}

fn probeTicTacToeMoveAndWinWrongOutput() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const game = TicTacToe{ .playerX = runar.ALICE.pubKey, .betAmount = 100, .playerO = runar.BOB.pubKey, .c0 = 1, .c1 = 1, .c3 = 2, .c4 = 2, .turn = 1, .status = 1 };
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .outputHash = runar.hash256("wrong-output"),
    }));
    game.moveAndWin(ctx, 2, runar.ALICE.pubKey, runar.signTestMessage(runar.ALICE), runar.hash160(runar.CHARLIE.pubKey), 0);
}

fn probeTicTacToeMoveAndTieWrongSig() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const game = TicTacToe{ .playerX = runar.ALICE.pubKey, .betAmount = 100, .playerO = runar.BOB.pubKey, .c0 = 1, .c1 = 2, .c2 = 1, .c3 = 1, .c4 = 1, .c5 = 2, .c6 = 2, .c7 = 1, .turn = 2, .status = 1 };
    const out1 = payoutOutput(100, runar.ALICE.pubKey);
    const out2 = payoutOutput(100, runar.BOB.pubKey);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .outputHash = runar.hash256(runar.cat(out1, out2)),
    }));
    game.moveAndTie(ctx, 8, runar.BOB.pubKey, runar.signTestMessage(runar.ALICE), runar.hash160(runar.CHARLIE.pubKey), 0);
}

fn probeTicTacToeMoveAndTieWrongOutput() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    const game = TicTacToe{ .playerX = runar.ALICE.pubKey, .betAmount = 100, .playerO = runar.BOB.pubKey, .c0 = 1, .c1 = 2, .c2 = 1, .c3 = 1, .c4 = 1, .c5 = 2, .c6 = 2, .c7 = 1, .turn = 2, .status = 1 };
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .outputHash = runar.hash256("wrong-output"),
    }));
    game.moveAndTie(ctx, 8, runar.BOB.pubKey, runar.signTestMessage(runar.BOB), runar.hash160(runar.CHARLIE.pubKey), 0);
}

fn probeTokenFTTransferTooMuch() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 40, 10, "token");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    token.transfer(ctx, runar.signTestMessage(runar.ALICE), runar.BOB.pubKey, 51, 1);
}

fn probeTokenFTTransferWrongSig() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 40, 10, "token");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    token.transfer(ctx, runar.signTestMessage(runar.BOB), runar.BOB.pubKey, 30, 1);
}

fn probeTokenFTMergePrevoutsMismatch() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 25, 5, "token");
    const first = [_]u8{'a'} ** 36;
    const second = [_]u8{'b'} ** 36;
    const all_prevouts = first ++ second;
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .hashPrevouts = runar.hash256("wrong-prevouts"),
        .outpoint = first[0..],
    }));
    const dummy_parent = [_]u8{0} ** 64;
    token.merge(ctx, runar.signTestMessage(runar.ALICE), 12, all_prevouts[0..], dummy_parent[0..], 1);
}

/// F-1154: the valid pair fixture of FungibleTokenExample_test.zig (30 first, 70
/// second, accepted in-process) with ONE change: one byte of the companion's
/// code body differs. Lengths, outpoints, parent hash and totals stay
/// consistent, so only the code-prefix identity assertion can refuse it.
fn probeTokenFTMergeCompanionCodeDiffers() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 30, 0, "token");
    const p = ft_pair.prepare(30, 0, 50, 20, true, true);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .hashPrevouts = runar.hash256(p.all_prevouts[0..]),
        .outpoint = p.my_outpoint[0..],
        .scriptCode = p.my_script[2..],
    }));
    token.merge(ctx, runar.signTestMessage(runar.ALICE), p.other_total, p.all_prevouts[0..], p.other_parent[0..], 1);
}

/// F-0848: the valid pair fixture (30 first, 70 second, accepted in-process) with
/// ONE change: otherBalance is off by `delta`. It stays positive, so the
/// `otherBalance >= 0` check passes and only the balance guard can refuse it.
fn probeTokenFTMergeOtherBalance(delta: i64) !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 30, 0, "token");
    const p = ft_pair.prepare(30, 0, 50, 20, true, false);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .hashPrevouts = runar.hash256(p.all_prevouts[0..]),
        .outpoint = p.my_outpoint[0..],
        .scriptCode = p.my_script[2..],
    }));
    token.merge(ctx, runar.signTestMessage(runar.ALICE), p.other_total + delta, p.all_prevouts[0..], p.other_parent[0..], 1);
}

/// F-1156: `send` from the owner's perspective with BOB's signature. The
/// accepted control is the in-process "send records a single full-balance
/// output" test, which differs only in the signature.
fn probeTokenFTSendWrongSig() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 25, 5, "token");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    token.send(ctx, runar.signTestMessage(runar.BOB), runar.BOB.pubKey, 1);
}

/// F-1156: `merge` over the valid pair fixture (30 first, 70 second, accepted
/// in-process with the owner's signature) with BOB's signature. Every other
/// argument is the accepted control's, so only the owner check can refuse it.
fn probeTokenFTMergeWrongSig() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 30, 0, "token");
    const p = ft_pair.prepare(30, 0, 50, 20, true, false);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .hashPrevouts = runar.hash256(p.all_prevouts[0..]),
        .outpoint = p.my_outpoint[0..],
        .scriptCode = p.my_script[2..],
    }));
    token.merge(ctx, runar.signTestMessage(runar.BOB), p.other_total, p.all_prevouts[0..], p.other_parent[0..], 1);
}

/// F-1157: the funding guard `outputSatoshis >= 1`. Each probe is the accepted
/// in-process call of the same method (outputSatoshis 1) with only the funding
/// changed to 0, owner signature valid.
fn probeTokenFTTransferZeroSatoshis() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 40, 10, "token");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    token.transfer(ctx, runar.signTestMessage(runar.ALICE), runar.BOB.pubKey, 30, 0);
}

fn probeTokenFTSendZeroSatoshis() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 25, 5, "token");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    token.send(ctx, runar.signTestMessage(runar.ALICE), runar.BOB.pubKey, 0);
}

fn probeTokenFTMergeZeroSatoshis() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 30, 0, "token");
    const p = ft_pair.prepare(30, 0, 50, 20, true, false);
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .hashPrevouts = runar.hash256(p.all_prevouts[0..]),
        .outpoint = p.my_outpoint[0..],
        .scriptCode = p.my_script[2..],
    }));
    token.merge(ctx, runar.signTestMessage(runar.ALICE), p.other_total, p.all_prevouts[0..], p.other_parent[0..], 0);
}

fn probeTokenFTMergeDummyParent() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var token = FungibleTokenExample.init(runar.ALICE.pubKey, 25, 5, "token");
    const first = [_]u8{'a'} ** 36;
    const second = [_]u8{'b'} ** 36;
    const all_prevouts = first ++ second;
    const dummy_parent = [_]u8{0} ** 64;
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{
        .hashPrevouts = runar.hash256(all_prevouts[0..]),
        .outpoint = first[0..],
    }));
    token.merge(ctx, runar.signTestMessage(runar.ALICE), 12, all_prevouts[0..], dummy_parent[0..], 1);
}

fn probeTokenNFTTransferWrongSig() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var nft = NFTExample.init(runar.ALICE.pubKey, "token", "metadata");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    nft.transfer(ctx, runar.signTestMessage(runar.BOB), runar.BOB.pubKey, 1);
}

fn probeTokenNFTTransferInvalidSatoshis() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var nft = NFTExample.init(runar.ALICE.pubKey, "token", "metadata");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    nft.transfer(ctx, runar.signTestMessage(runar.ALICE), runar.BOB.pubKey, 0);
}

/// F-1160: transfer ALICE -> BOB, rebuild the successor from the produced
/// output, then spend it with ALICE's (the previous owner's) signature. The
/// accepted control is the in-process test that spends the same successor with
/// BOB's signature.
fn probeTokenNFTSuccessorOldOwnerSig() !void {
    var runtime = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime.deinit();
    var nft = NFTExample.init(runar.ALICE.pubKey, "token", "metadata");
    const ctx = try runar.StatefulContext.init(&runtime, runar.mockPreimage(.{}));
    nft.transfer(ctx, runar.signTestMessage(runar.ALICE), runar.BOB.pubKey, 1);
    const produced_owner = switch (ctx.outputs()[0].values[0]) {
        .bytes => |bytes| bytes,
        else => return error.UnexpectedOutputValue,
    };

    var successor = NFTExample.init(produced_owner, nft.tokenId, nft.metadata);
    var runtime2 = runar.StatefulSmartContract.init(std.heap.page_allocator);
    defer runtime2.deinit();
    const ctx2 = try runar.StatefulContext.init(&runtime2, runar.mockPreimage(.{}));
    successor.transfer(ctx2, runar.signTestMessage(runar.ALICE), runar.ALICE.pubKey, 1);
}

fn probeTokenNFTBurnWrongSig() !void {
    const nft = NFTExample.init(runar.ALICE.pubKey, "token", "metadata");
    nft.burn(runar.signTestMessage(runar.BOB));
}

fn probeECDemoWrongX() !void {
    const point = runar.ecMulGen(3);
    const contract = ECDemo.init(point);
    contract.checkX(runar.ecPointX(point) + 1);
}

fn probeECDemoWrongEncoding() !void {
    const point = runar.ecMulGen(3);
    const contract = ECDemo.init(point);
    const compressed = runar.ecEncodeCompressed(point);
    var wrong = try std.heap.page_allocator.dupe(u8, compressed);
    defer std.heap.page_allocator.free(wrong);
    wrong[wrong.len - 1] ^= 0x01;
    contract.checkEncodeCompressed(wrong);
}

fn probeConvergenceProofInvalidPoint() !void {
    const bad_point = [_]u8{0x01} ** 64;
    const contract = ConvergenceProof.init(&bad_point, runar.ecMulGen(2), runar.ALICE.pubKey);
    contract.proveConvergence(runar.signTestMessage(runar.ALICE), 3);
}

fn probeConvergenceProofWrongDelta() !void {
    const contract = ConvergenceProof.init(runar.ecMulGen(5), runar.ecMulGen(2), runar.ALICE.pubKey);
    contract.proveConvergence(runar.signTestMessage(runar.ALICE), 2);
}

fn probeConvergenceProofWrongSig() !void {
    const contract = ConvergenceProof.init(runar.ecMulGen(5), runar.ecMulGen(2), runar.ALICE.pubKey);
    contract.proveConvergence(runar.signTestMessage(runar.BOB), 3);
}

fn probePostQuantumWalletWrongECDSAPubkey() !void {
    const ecdsa_sig = runar.signTestMessage(runar.ALICE);
    const seed = [_]u8{0x42} ** 32;
    const pub_seed = [_]u8{0x13} ** 32;
    const wots_pub_key = runar.testing.wotsPublicKeyFromSeed(&seed, &pub_seed);
    const wots_sig = runar.testing.wotsSignDeterministic(ecdsa_sig, &seed, &pub_seed);
    const contract = PostQuantumWallet.init(runar.hash160(runar.ALICE.pubKey), runar.hash160(&wots_pub_key));
    contract.spend(&wots_sig, &wots_pub_key, ecdsa_sig, runar.BOB.pubKey);
}

fn probePostQuantumWalletWrongECDSASig() !void {
    const ecdsa_sig = runar.signTestMessage(runar.ALICE);
    const seed = [_]u8{0x42} ** 32;
    const pub_seed = [_]u8{0x13} ** 32;
    const wots_pub_key = runar.testing.wotsPublicKeyFromSeed(&seed, &pub_seed);
    const wots_sig = runar.testing.wotsSignDeterministic(ecdsa_sig, &seed, &pub_seed);
    const contract = PostQuantumWallet.init(runar.hash160(runar.ALICE.pubKey), runar.hash160(&wots_pub_key));
    contract.spend(&wots_sig, &wots_pub_key, runar.signTestMessage(runar.BOB), runar.ALICE.pubKey);
}

fn probePostQuantumWalletWrongWOTSKey() !void {
    const ecdsa_sig = runar.signTestMessage(runar.ALICE);
    const seed = [_]u8{0x42} ** 32;
    const pub_seed = [_]u8{0x13} ** 32;
    const wots_pub_key = runar.testing.wotsPublicKeyFromSeed(&seed, &pub_seed);
    const wrong_pub_key = runar.testing.wotsPublicKeyFromSeed(&([_]u8{0x43} ** 32), &pub_seed);
    const wots_sig = runar.testing.wotsSignDeterministic(ecdsa_sig, &seed, &pub_seed);
    const contract = PostQuantumWallet.init(runar.hash160(runar.ALICE.pubKey), runar.hash160(&wots_pub_key));
    contract.spend(&wots_sig, &wrong_pub_key, ecdsa_sig, runar.ALICE.pubKey);
}

fn probePostQuantumWalletInvalidWOTSProof() !void {
    const ecdsa_sig = runar.signTestMessage(runar.ALICE);
    const seed = [_]u8{0x42} ** 32;
    const pub_seed = [_]u8{0x13} ** 32;
    const wots_pub_key = runar.testing.wotsPublicKeyFromSeed(&seed, &pub_seed);
    var wots_sig = runar.testing.wotsSignDeterministic(ecdsa_sig, &seed, &pub_seed);
    wots_sig[17] ^= 0xff;
    const contract = PostQuantumWallet.init(runar.hash160(runar.ALICE.pubKey), runar.hash160(&wots_pub_key));
    contract.spend(&wots_sig, &wots_pub_key, ecdsa_sig, runar.ALICE.pubKey);
}

const wp_ots = [_]u8{0} ** 19 ++ [_]u8{3};
const wp_lt = [_]u8{0} ** 15 ++ [_]u8{1} ++ [_]u8{0} ** 3 ++ [_]u8{3};
const wp_sk = [_]u8{0x42} ** 32;
const wp_ps = [_]u8{0x13} ** 32;

fn probeWOTSPlusWalletInvalidProof() !void {
    const ecdsa_sig = runar.signTestMessage(runar.ALICE);
    const wots_pub_key = runar.testing.wotsPlusKeygen(&wp_sk, &wp_ps, &wp_ots, &wp_lt);
    var wots_sig = runar.testing.wotsPlusSign(runar.sha256(ecdsa_sig), &wp_sk, &wp_ps, &wp_ots);
    wots_sig[100] ^= 0xff;
    const contract = PostQuantumWOTSPlusWallet.init(runar.hash160(runar.ALICE.pubKey), runar.sha256(&wots_pub_key));
    contract.spend(&wots_sig, &wots_pub_key, ecdsa_sig, runar.ALICE.pubKey);
}

fn probeWOTSPlusWalletWrongDigest() !void {
    const ecdsa_sig = runar.signTestMessage(runar.ALICE);
    const wots_pub_key = runar.testing.wotsPlusKeygen(&wp_sk, &wp_ps, &wp_ots, &wp_lt);
    const wots_sig = runar.testing.wotsPlusSign(&([_]u8{0x77} ** 32), &wp_sk, &wp_ps, &wp_ots);
    const contract = PostQuantumWOTSPlusWallet.init(runar.hash160(runar.ALICE.pubKey), runar.sha256(&wots_pub_key));
    contract.spend(&wots_sig, &wots_pub_key, ecdsa_sig, runar.ALICE.pubKey);
}

fn probeSPHINCSWalletWrongECDSAPubkey() !void {
    const ecdsa_sig = runar.signTestMessage(runar.ALICE);
    const slhdsa_sig = try runar.hex.decodeAlloc(std.heap.page_allocator, sphincs_fixtures.slhdsa_sig_hex);
    defer std.heap.page_allocator.free(slhdsa_sig);
    const contract = SPHINCSWallet.init(runar.hash160(runar.ALICE.pubKey), runar.hash160(&sphincs_fixtures.slhdsa_pub_key));
    contract.spend(slhdsa_sig, &sphincs_fixtures.slhdsa_pub_key, ecdsa_sig, runar.BOB.pubKey);
}

fn probeSPHINCSWalletWrongECDSASig() !void {
    const slhdsa_sig = try runar.hex.decodeAlloc(std.heap.page_allocator, sphincs_fixtures.slhdsa_sig_hex);
    defer std.heap.page_allocator.free(slhdsa_sig);
    const contract = SPHINCSWallet.init(runar.hash160(runar.ALICE.pubKey), runar.hash160(&sphincs_fixtures.slhdsa_pub_key));
    contract.spend(slhdsa_sig, &sphincs_fixtures.slhdsa_pub_key, runar.signTestMessage(runar.BOB), runar.ALICE.pubKey);
}

fn probeSPHINCSWalletWrongSLHDSAKey() !void {
    const ecdsa_sig = runar.signTestMessage(runar.ALICE);
    const slhdsa_sig = try runar.hex.decodeAlloc(std.heap.page_allocator, sphincs_fixtures.slhdsa_sig_hex);
    defer std.heap.page_allocator.free(slhdsa_sig);
    var wrong_pub_key = sphincs_fixtures.slhdsa_pub_key;
    wrong_pub_key[0] ^= 0xff;
    const contract = SPHINCSWallet.init(runar.hash160(runar.ALICE.pubKey), runar.hash160(&sphincs_fixtures.slhdsa_pub_key));
    contract.spend(slhdsa_sig, &wrong_pub_key, ecdsa_sig, runar.ALICE.pubKey);
}

fn probeSPHINCSWalletInvalidSLHDSAProof() !void {
    const ecdsa_sig = runar.signTestMessage(runar.ALICE);
    var slhdsa_sig = try runar.hex.decodeAlloc(std.heap.page_allocator, sphincs_fixtures.slhdsa_sig_hex);
    defer std.heap.page_allocator.free(slhdsa_sig);
    slhdsa_sig[17] ^= 0xff;
    const contract = SPHINCSWallet.init(runar.hash160(runar.ALICE.pubKey), runar.hash160(&sphincs_fixtures.slhdsa_pub_key));
    contract.spend(slhdsa_sig, &sphincs_fixtures.slhdsa_pub_key, ecdsa_sig, runar.ALICE.pubKey);
}

// probeSchnorrZKPInvalidRPoint deleted — see SchnorrZKP_test.zig (BUG-001).

// F-168: one deliberately invalid input per `advanceState` assertion, each
// built from the same valid witness (state_covenant_witness.valid()) with
// exactly one field corrupted, so the panic is attributable to the named
// assertion and not an earlier one in the sequence.

/// F-1165: examples/end2end-example/zig/PriceBet.runar.zig `settle` at a positive
/// price above the strike (50_000), alice's winning-branch signature VALID, with a
/// Rabin proof the oracle issued for `proof_price`. With proof_price == price it is
/// the accepted control; with another price only the oracle assertion's message
/// binding is wrong.
fn probePriceBetEndToEndSettle(price: i64, proof_price: i64) !void {
    const bet = EndToEndPriceBet.init(
        runar.ALICE.pubKey,
        runar.BOB.pubKey,
        &runar.testing.rabin_test_key_n,
        50_000,
    );
    const proof = runar.testing.oraclePriceProof(proof_price).?;
    bet.settle(
        price,
        proof.sig,
        proof.padding,
        runar.signTestMessage(runar.ALICE),
        runar.signTestMessage(runar.ALICE),
    );
}

fn probeStateCovenantBlockNotIncreasing() !void {
    const w = state_covenant_witness.valid();
    // Init the covenant's blockNumber at the same value as newBlockNumber:
    // `newBlockNumber > self.blockNumber` is false (equal, not greater).
    var c = StateCovenant.init(w.preStateRoot, w.newBlockNumber, w.verifyingKeyHash, runar.ALICE.pubKey);
    c.advanceState(runar.signTestMessage(runar.ALICE), w.newStateRoot, w.newBlockNumber, w.batchDataHash, w.preStateRoot, w.proofFieldA, w.proofFieldB, w.proofFieldC, w.merkleLeaf, w.merkleProof, w.merkleIndex);
}

fn probeStateCovenantWrongPreStateRoot() !void {
    const w = state_covenant_witness.valid();
    var c = StateCovenant.init(w.preStateRoot, 0, w.verifyingKeyHash, runar.ALICE.pubKey);
    const wrong_pre_state_root = "zz" ** 32;
    c.advanceState(runar.signTestMessage(runar.ALICE), w.newStateRoot, w.newBlockNumber, w.batchDataHash, wrong_pre_state_root, w.proofFieldA, w.proofFieldB, w.proofFieldC, w.merkleLeaf, w.merkleProof, w.merkleIndex);
}

fn probeStateCovenantWrongBabyBearProof() !void {
    const w = state_covenant_witness.valid();
    var c = StateCovenant.init(w.preStateRoot, 0, w.verifyingKeyHash, runar.ALICE.pubKey);
    c.advanceState(runar.signTestMessage(runar.ALICE), w.newStateRoot, w.newBlockNumber, w.batchDataHash, w.preStateRoot, w.proofFieldA, w.proofFieldB, w.proofFieldC + 1, w.merkleLeaf, w.merkleProof, w.merkleIndex);
}

fn probeStateCovenantWrongMerkleProof() !void {
    const w = state_covenant_witness.valid();
    var c = StateCovenant.init(w.preStateRoot, 0, w.verifyingKeyHash, runar.ALICE.pubKey);
    const wrong_leaf = "zz" ** 32;
    c.advanceState(runar.signTestMessage(runar.ALICE), w.newStateRoot, w.newBlockNumber, w.batchDataHash, w.preStateRoot, w.proofFieldA, w.proofFieldB, w.proofFieldC, wrong_leaf, w.merkleProof, w.merkleIndex);
}

fn probeStateCovenantWrongBatchHash() !void {
    const w = state_covenant_witness.valid();
    var c = StateCovenant.init(w.preStateRoot, 0, w.verifyingKeyHash, runar.ALICE.pubKey);
    const wrong_batch_hash = "zz" ** 32;
    c.advanceState(runar.signTestMessage(runar.ALICE), w.newStateRoot, w.newBlockNumber, wrong_batch_hash, w.preStateRoot, w.proofFieldA, w.proofFieldB, w.proofFieldC, w.merkleLeaf, w.merkleProof, w.merkleIndex);
}

fn probeStateCovenantWrongSig() !void {
    const w = state_covenant_witness.valid();
    var c = StateCovenant.init(w.preStateRoot, 0, w.verifyingKeyHash, runar.ALICE.pubKey);
    c.advanceState(runar.signTestMessage(runar.BOB), w.newStateRoot, w.newBlockNumber, w.batchDataHash, w.preStateRoot, w.proofFieldA, w.proofFieldB, w.proofFieldC, w.merkleLeaf, w.merkleProof, w.merkleIndex);
}

// F-1252: CrossCovenantRef.verifyAndExtract checks two independent conditions,
// the hash256 digest of the whole argument and the extracted root. Each probe
// breaks exactly one and keeps the other valid, and `digest_matches` /
// `root_matches` state which; the probe evaluates both from the bytes BEFORE it
// calls the contract and returns error.FixtureError (no assertion marker, so
// expectAssertFailure fails and expectProbeSucceeds fails) when the fixture
// does not have that shape. Both contract asserts print the same marker, so the
// isolation comes from these preconditions, not from the abort text.
const xc_root_hex = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
const xc_output_hex = "aabbccddee0011223344556677889900" ++ xc_root_hex ++ "0102030405060708";
const xc_tampered_hex = "ffbbccddee0011223344556677889900" ++ xc_root_hex ++ "0102030405060708";
const xc_wrong_root_hex = "0000000000000000000000000000000000000000000000000000000000000000";

fn probeCrossCovenant(
    comptime output_hex: []const u8,
    comptime expected_root_hex: []const u8,
    comptime digest_matches: bool,
    comptime root_matches: bool,
    signer: anytype,
) !void {
    const digest = runar.hash256(runar.hexToBytes(xc_output_hex));
    const output = runar.hexToBytes(output_hex);
    const expected_root = runar.hexToBytes(expected_root_hex);
    if (runar.bytesEq(runar.hash256(output), digest) != digest_matches) return error.FixtureError;
    if (runar.bytesEq(runar.substr(output, 16, 32), expected_root) != root_matches) return error.FixtureError;
    const contract = CrossCovenantRef.init(digest, runar.ALICE.pubKey);
    contract.verifyAndExtract(runar.signTestMessage(signer), output, expected_root, 16);
}
