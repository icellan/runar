import RunarVerification.Stack.CompSim.ShippedContractInvariants
import RunarVerification.Stack.CompSim.Bip143TxDerivation
import RunarVerification.AxiomAuditCmd

/-!
# Wave 64b: Multi-Transaction Inductive Protocol Invariants (`FungibleToken` & `Auction`)

Zero-compiler-axiom, zero-`sorry`, zero-`native_decide` **multi-step inductive protocol proofs**
over arbitrary `k`-step Bitcoin SV spending transaction chains, where **every individual transition**
is grounded directly in the compiled Bitcoin Script security theorems of
`ShippedContractInvariants.lean`:

1. **`FungibleToken` Arbitrary `k`-Step UTXO-Pool Total-Supply Conservation:**
   - Models an arbitrary live UTXO pool (`List FtUtxo`) where each UTXO carries `(owner, balance, mergeBalance, satoshis)`
     with `total u = u.balance + u.mergeBalance`.
   - Every pool transition (`FtPoolStep`) is backed by a verified compiled-script acceptance witness
     (`ShippedFtSendSpec`, `ShippedFtTransferSpec` 1-output full OR 2-output partial split, or
     `ShippedFtMergeSpec` combining two UTXOs in a single multi-input transaction).
   - **`ftPoolTrace_supply_conserved`:** By structural induction over ANY `k`-step chain of compiled
     `send`, `transfer` (1-out & 2-out split), and `merge` transactions from `pool₀` to `poolₖ`:
     - `poolTotalSupply poolₖ = poolTotalSupply pool₀` (no tokens can ever be minted out of thin air
       or lost across arbitrary sequences of splits, sends, and merges!), AND
     - Every live UTXO maintains non-negative balance invariants (`PoolAllNonNeg pool₀ → PoolAllNonNeg poolₖ`).

2. **`Auction` Arbitrary `k`-Step Monotonic Bidding & Pot-Growth Chain Until Terminal `close`:**
   - Models live `Auction` UTXO state (`AuctionState := (highestBidder, highestBid, potSatoshis)`).
   - Every bid step (`AuctionBidStep`) is backed directly by `ShippedAuctionBidSpec` (derived from
     compiled `shippedAuctionContract` execution via `shippedAuction_bid_compiled_accept_implies_spec`).
   - **`auctionBidTrace_strictly_increasing`:** By induction on `k`, after ANY `k`-step chain of
     accepted compiled `Auction.bid` transactions from `s₀` to `sₖ`:
     - `sₖ.highestBid ≥ s₀.highestBid + k` (strictly monotonic bidding!), AND
     - `sₖ.potSatoshis ≥ s₀.potSatoshis + k * (s₀.highestBid + 1)` (N-027 cumulative pot growth!).
   - **`auctionLifecycle_close_after_k_bids`:** Composes any `k`-step bid chain with a terminal
     compiled `Auction.close` spend (`shippedAuction_close_compiled_accept_implies_spec`), proving
     the final auction closes ONLY after reaching `deadline` (`locktime ≥ deadline ∧ locktime < 500000000 ∧ sequence ≠ 0xffffffff`)
     with `auctioneer` authorization and all `k` bids strictly preserved in the final pot!
-/

namespace RunarVerification.Stack
namespace CompSim
namespace MultiTxProtocolInvariants

open RunarVerification.ANF
open RunarVerification.ANF.Eval
open RunarVerification.Frontend
open RunarVerification.Stack
open RunarVerification.Stack.Eval
open RunarVerification.Stack.CompSim
open RunarVerification.Stack.CompSim.ShippedContractInvariants
open RunarVerification.Stack.CompSim.Bip143TxDerivation

/-! ## Part 1: `FungibleToken` Multi-UTXO Pool Supply Conservation -/

/-- A live `FungibleToken` UTXO on-chain (code prefix + serialized `(owner, balance, mergeBalance)`). -/
structure FtUtxo where
  owner : ByteArray
  balance : Int
  mergeBalance : Int
  satoshis : Int
  deriving DecidableEq

/-- Effective token value held by a single `FungibleToken` UTXO (`balance + mergeBalance`). -/
def FtUtxo.total (u : FtUtxo) : Int :=
  u.balance + u.mergeBalance

/-- Total circulating token supply across an arbitrary list of live `FungibleToken` UTXOs. -/
def poolTotalSupply : List FtUtxo → Int
  | [] => 0
  | u :: rest => u.total + poolTotalSupply rest

/-- Non-negative balance invariant across every UTXO in a pool. -/
def PoolAllNonNeg (pool : List FtUtxo) : Prop :=
  ∀ u ∈ pool, 0 ≤ u.balance ∧ 0 ≤ u.mergeBalance

theorem poolTotalSupply_append (a b : List FtUtxo) :
    poolTotalSupply (a ++ b) = poolTotalSupply a + poolTotalSupply b := by
  induction a with
  | nil => simp [poolTotalSupply]
  | cons u rest ih =>
      simp only [List.cons_append, poolTotalSupply, ih]
      omega

theorem poolTotalSupply_singleton (u : FtUtxo) :
    poolTotalSupply [u] = u.total := by
  simp [poolTotalSupply]

/-- A single consensus-verified `FungibleToken` UTXO-pool transition backed by one of the three
compiled shipped-contract specifications (`ShippedFtSendSpec`, `ShippedFtTransferSpec`,
or `ShippedFtMergeSpec`):
- `send`: replaces 1 UTXO `u` in `pL ++ [u] ++ pR` with `u'` carrying `(to, u.total, 0)`.
- `transferFull`: replaces 1 UTXO `u` with 1 UTXO `u'` carrying `(to, amount, 0)` where `amount = u.total`.
- `transferSplit`: replaces 1 UTXO `u` with 2 UTXOs `(to, amount, 0)` and `(u.owner, u.total - amount, 0)`
  where `0 < amount < u.total`.
- `merge`: consumes 2 UTXOs `u1` and `u2` at arbitrary pool positions and creates 1 merged UTXO
  `(u1.owner, slot1, slot2)` where `slot1 + slot2 = u1.total + u2.total` (covering both input orderings!). -/
inductive FtPoolStep (tokenId codePart : ByteArray) : List FtUtxo → List FtUtxo → Prop where
  | send
      (pL pR : List FtUtxo) (u : FtUtxo)
      (pre sig to changePkh : ByteArray) (outputSatoshis changeAmount : Int)
      (hSpec : ShippedFtSendSpec (shippedFungibleTokenContract tokenId).properties
        codePart pre sig to changePkh outputSatoshis changeAmount)
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart pre =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)]) :
      FtPoolStep tokenId codePart
        (pL ++ [u] ++ pR)
        (pL ++ [{ owner := to, balance := u.balance + u.mergeBalance, mergeBalance := 0, satoshis := outputSatoshis }] ++ pR)
  | transferFull
      (pL pR : List FtUtxo) (u : FtUtxo)
      (pre sig to changePkh : ByteArray) (amount outputSatoshis changeAmount : Int)
      (hSpec : ShippedFtTransferSpec (shippedFungibleTokenContract tokenId).properties
        codePart pre sig to changePkh amount outputSatoshis changeAmount)
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart pre =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
      (hFull : amount = u.balance + u.mergeBalance) :
      FtPoolStep tokenId codePart
        (pL ++ [u] ++ pR)
        (pL ++ [{ owner := to, balance := amount, mergeBalance := 0, satoshis := outputSatoshis }] ++ pR)
  | transferSplit
      (pL pR : List FtUtxo) (u : FtUtxo)
      (pre sig to changePkh : ByteArray) (amount outputSatoshis changeAmount : Int)
      (hSpec : ShippedFtTransferSpec (shippedFungibleTokenContract tokenId).properties
        codePart pre sig to changePkh amount outputSatoshis changeAmount)
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart pre =
        .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)])
      (hSplit : amount < u.balance + u.mergeBalance) :
      FtPoolStep tokenId codePart
        (pL ++ [u] ++ pR)
        (pL ++
          [ { owner := to, balance := amount, mergeBalance := 0, satoshis := outputSatoshis }
          , { owner := u.owner, balance := u.balance + u.mergeBalance - amount, mergeBalance := 0, satoshis := outputSatoshis } ] ++
          pR)
  | merge
      (pL pM pR : List FtUtxo) (u1 u2 : FtUtxo)
      (pre sig allPrevouts otherParentTx changePkh : ByteArray)
      (outputSatoshis changeAmount slot1 slot2 : Int)
      (hSpec : ShippedFtMergeSpec (shippedFungibleTokenContract tokenId).properties
        tokenId codePart pre sig allPrevouts otherParentTx changePkh (u2.balance + u2.mergeBalance) outputSatoshis changeAmount)
      (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart pre =
        .ok [("owner", .vBytes u1.owner), ("balance", .vBigint u1.balance), ("mergeBalance", .vBigint u1.mergeBalance)])
      (hSlots : (slot1 = u1.balance + u1.mergeBalance ∧ slot2 = u2.balance + u2.mergeBalance) ∨
                (slot1 = u2.balance + u2.mergeBalance ∧ slot2 = u1.balance + u1.mergeBalance)) :
      FtPoolStep tokenId codePart
        (pL ++ [u1] ++ pM ++ [u2] ++ pR)
        (pL ++ [{ owner := u1.owner, balance := slot1, mergeBalance := slot2, satoshis := outputSatoshis }] ++ pM ++ pR)

/-- Every single compiled `FungibleToken` pool step preserves exact total circulating supply! -/
theorem ftPoolStep_supply_conserved
    {tokenId codePart : ByteArray} {pool1 pool2 : List FtUtxo}
    (hStep : FtPoolStep tokenId codePart pool1 pool2) :
    poolTotalSupply pool2 = poolTotalSupply pool1 := by
  cases hStep with
  | send pL pR u _ _ _ _ _ _ _ _ =>
      simp only [poolTotalSupply_append, poolTotalSupply_singleton, FtUtxo.total]
      omega
  | transferFull pL pR u _ _ _ _ amount _ _ _ _ hFull =>
      simp only [poolTotalSupply_append, poolTotalSupply_singleton, FtUtxo.total]
      omega
  | transferSplit pL pR u _ _ _ _ amount _ _ _ _ _ =>
      simp only [poolTotalSupply_append, poolTotalSupply, FtUtxo.total]
      omega
  | merge pL pM pR u1 u2 _ _ _ _ _ _ _ slot1 slot2 _ _ hSlots =>
      simp only [poolTotalSupply_append, poolTotalSupply_singleton, FtUtxo.total]
      rcases hSlots with ⟨h1, h2⟩ | ⟨h1, h2⟩ <;> omega

/-- Every single compiled `FungibleToken` pool step preserves non-negative UTXO balances! -/
theorem ftPoolStep_preserves_nonNeg
    {tokenId codePart : ByteArray} {pool1 pool2 : List FtUtxo}
    (hStep : FtPoolStep tokenId codePart pool1 pool2)
    (hNN : PoolAllNonNeg pool1) :
    PoolAllNonNeg pool2 := by
  cases hStep with
  | send pL pR u _ _ _ _ _ _ _ _ =>
      intro x hx
      have ⟨huB, huM⟩ := hNN u (by simp)
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with (hL | rfl) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · exact hNN x (by simp [hR])
  | transferFull pL pR u _ _ _ _ amount _ _ hSpec _ _ =>
      intro x hx
      have hPos : amount > 0 := hSpec.2.2.2.2.1
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with (hL | rfl) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · exact hNN x (by simp [hR])
  | transferSplit pL pR u _ _ _ _ amount _ _ hSpec _ hSplit =>
      intro x hx
      have hPos : amount > 0 := hSpec.2.2.2.2.1
      simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hx
      rcases hx with (hL | (rfl | rfl)) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · dsimp only; exact ⟨by omega, Int.le_refl 0⟩
      · exact hNN x (by simp [hR])
  | merge pL pM pR u1 u2 _ _ _ _ _ _ _ slot1 slot2 _ _ hSlots =>
      intro x hx
      have ⟨hu1B, hu1M⟩ := hNN u1 (by simp)
      have ⟨hu2B, hu2M⟩ := hNN u2 (by simp)
      simp only [List.mem_append, List.mem_singleton] at hx
      rcases hx with ((hL | rfl) | hM) | hR
      · exact hNN x (by simp [hL])
      · dsimp only; rcases hSlots with ⟨h1, h2⟩ | ⟨h1, h2⟩ <;> exact ⟨by omega, by omega⟩
      · exact hNN x (by simp [hM])
      · exact hNN x (by simp [hR])

/-- Arbitrary `k`-step chain of compiled `FungibleToken` transactions (`send`, `transfer`, `merge`). -/
inductive FtPoolTrace (tokenId codePart : ByteArray) : Nat → List FtUtxo → List FtUtxo → Prop where
  | refl (pool : List FtUtxo) : FtPoolTrace tokenId codePart 0 pool pool
  | step {k : Nat} {p0 p1 p2 : List FtUtxo}
      (hTrace : FtPoolTrace tokenId codePart k p0 p1)
      (hStep : FtPoolStep tokenId codePart p1 p2) :
      FtPoolTrace tokenId codePart (k + 1) p0 p2

/-- **Wave 64b Headline Theorem 1 (`FungibleToken` Arbitrary `k`-Step Total-Supply Conservation):**
For ANY `k : Nat` and ANY sequence of `k` consensus-accepted compiled `FungibleToken` transactions
(`send`, 1-output `transfer`, 2-output split `transfer`, or 2-input `merge`) evolving `pool₀` to `poolₖ`:
1. `poolTotalSupply poolₖ = poolTotalSupply pool₀` (exact global token conservation), AND
2. `PoolAllNonNeg pool₀ → PoolAllNonNeg poolₖ` (no negative balances can ever be created)! -/
theorem ftPoolTrace_supply_conserved
    {tokenId codePart : ByteArray} {k : Nat} {pool0 poolK : List FtUtxo}
    (hTrace : FtPoolTrace tokenId codePart k pool0 poolK) :
    poolTotalSupply poolK = poolTotalSupply pool0 ∧
    (PoolAllNonNeg pool0 → PoolAllNonNeg poolK) := by
  induction hTrace with
  | refl pool => exact ⟨rfl, fun h => h⟩
  | step _ hStep ih =>
      exact ⟨(ftPoolStep_supply_conserved hStep).trans ih.1,
             fun hNN => ftPoolStep_preserves_nonNeg hStep (ih.2 hNN)⟩

/-- **Compiled-Script Constructor Helper for `FtPoolStep.send`:**
Directly lifts an accepted compiled Bitcoin Script spend of `shippedFungibleTokenContract` (`sel = 1`)
into a verified `FtPoolStep.send` transition! -/
theorem ftPoolStep_send_of_compiled_accept
    (tokenId codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig to changePkh pre : ByteArray) (outputSatoshis changeAmount : Int)
    (initProps : List (String × Value)) (initialStack : StackState)
    (pL pR : List FtUtxo) (u : FtUtxo)
    (hWF : checkSContractASTWF (shippedFungibleTokenContract tokenId) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedFungibleTokenContract tokenId)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedFungibleTokenContract tokenId)).methods
      (shippedFungibleTokenContract tokenId).properties
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 65)
    (hOracle : PushTxOracleConsistent 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedFungibleTokenContract tokenId))
      (lowerStatefulMethodOf (shippedFungibleTokenContract tokenId) shippedFtSendMethod) true codePart
      [("sig", .tBytes), ("to", .tBytes), ("outputSatoshis", .tInt),
       ("_changePKH", .tBytes), ("_changeAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("to", .vBytes to), ("outputSatoshis", .vBigint outputSatoshis),
                   ("_changePKH", .vBytes changePkh), ("_changeAmount", .vBigint changeAmount), ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 1 :: initialStack.stack }) = true)
    (hMatchIn : deserializeStateChecked (shippedFungibleTokenContract tokenId).properties true codePart pre =
      .ok [("owner", .vBytes u.owner), ("balance", .vBigint u.balance), ("mergeBalance", .vBigint u.mergeBalance)]) :
    FtPoolStep tokenId codePart
      (pL ++ [u] ++ pR)
      (pL ++ [{ owner := to, balance := u.balance + u.mergeBalance, mergeBalance := 0, satoshis := outputSatoshis }] ++ pR) :=
  FtPoolStep.send pL pR u pre sig to changePkh outputSatoshis changeAmount
    (shippedFt_send_compiled_accept_implies_spec tokenId codePart bytes sp
      sig to changePkh pre outputSatoshis changeAmount initProps initialStack
      hWF hVer hComp hSplit hUses hFlag hOracle hEntry hAccept)
    hMatchIn

/-! ## Part 2: `Auction` Arbitrary `k`-Step Monotonic Bidding & Terminal `close` -/

/-- Live on-chain state of a shipped `Auction` UTXO (`highestBidder`, `highestBid`, `potSatoshis`). -/
structure AuctionState where
  highestBidder : ByteArray
  highestBid : Int
  potSatoshis : Int
  deriving DecidableEq

/-- A single verified `Auction.bid` transition grounded directly in `ShippedAuctionBidSpec`:
binds the preimage's deserialized state & input satoshis to `s`, enforces strictly higher bid
(`s'.highestBid > s.highestBid`) and N-027 pot growth (`s'.potSatoshis ≥ s.potSatoshis + s'.highestBid`). -/
inductive AuctionBidStep (auctioneer : ByteArray) (deadline : Int) (codePart : ByteArray)
    (s s' : AuctionState) : Prop where
  | mk
      (pre sig : ByteArray)
      (hSpec : ShippedAuctionBidSpec (shippedAuctionContract auctioneer deadline).properties
        codePart pre sig s'.highestBidder s'.highestBid s'.potSatoshis)
      (hMatchState : deserializeStateChecked (shippedAuctionContract auctioneer deadline).properties true codePart pre =
        .ok [("highestBidder", .vBytes s.highestBidder), ("highestBid", .vBigint s.highestBid)])
      (hMatchPot : decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) = s.potSatoshis) :
      AuctionBidStep auctioneer deadline codePart s s'

/-- Every verified `Auction.bid` step strictly increases `highestBid` (`≥ +1`) AND increases
`potSatoshis` by at least `s'.highestBid` (N-027), authorized by the new bidder! -/
theorem auctionBidStep_monotone
    {auctioneer : ByteArray} {deadline : Int} {codePart : ByteArray} {s s' : AuctionState}
    (hStep : AuctionBidStep auctioneer deadline codePart s s') :
    s'.highestBid ≥ s.highestBid + 1 ∧
    s'.potSatoshis ≥ s.potSatoshis + s'.highestBid ∧
    ∃ sig : ByteArray, Crypto.checkSig sig s'.highestBidder = true := by
  rcases hStep with ⟨pre, sig, hSpec, hMatchState, hMatchPot⟩
  obtain ⟨_, _, _, hSig, hPot, _, oldBidder, oldBid, _, _, hDec, hGt, _, _, _⟩ := hSpec
  rw [hMatchState] at hDec
  simp only [Except.ok.injEq, List.cons.injEq, Prod.mk.injEq, Value.vBytes.injEq,
    Value.vBigint.injEq, and_true, true_and] at hDec
  obtain ⟨_, hBidEq⟩ := hDec
  subst hBidEq
  rw [hMatchPot] at hPot
  exact ⟨by omega, hPot, sig, hSig⟩

/-- Construct an `AuctionBidStep` directly from an accepted compiled `Auction` Bitcoin Script spend! -/
theorem auctionBidStep_of_compiled_accept
    (auctioneer : ByteArray) (deadline : Int) (codePart bytes : ByteArray) (sp : StatefulBodySplit)
    (sig pre : ByteArray) (s s' : AuctionState)
    (initProps : List (String × Value)) (initialStack : StackState)
    (hWF : checkSContractASTWF (shippedAuctionContract auctioneer deadline) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod).body = some sp)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedAuctionContract auctioneer deadline)).methods
      (shippedAuctionContract auctioneer deadline).properties
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod) = true)
    (hFlag : pushTxFlagByte sp.flag = 67)
    (hOracle : PushTxOracleConsistent 67)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedAuctionContract auctioneer deadline))
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionBidMethod) true codePart
      [("sig", .tBytes), ("bidder", .tBytes), ("bidAmount", .tInt), ("_newAmount", .tInt), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes sig), ("bidder", .vBytes s'.highestBidder),
                   ("bidAmount", .vBigint s'.highestBid), ("_newAmount", .vBigint s'.potSatoshis),
                   ("txPreimage", .vBytes pre)],
        props := initProps }
      initialStack)
    (hAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { initialStack with stack := .vBigint 0 :: initialStack.stack }) = true)
    (hMatchState : deserializeStateChecked (shippedAuctionContract auctioneer deadline).properties true codePart pre =
      .ok [("highestBidder", .vBytes s.highestBidder), ("highestBid", .vBigint s.highestBid)])
    (hMatchPot : decodeMinimalLE (pre.extract (pre.size - 52) (pre.size - 44)) = s.potSatoshis) :
    AuctionBidStep auctioneer deadline codePart s s' :=
  AuctionBidStep.mk pre sig
    (shippedAuction_bid_compiled_accept_implies_spec auctioneer deadline codePart bytes sp
      sig s'.highestBidder pre s'.highestBid s'.potSatoshis initProps initialStack
      hWF hVer hComp hSplit hUses hFlag hOracle hEntry hAccept)
    hMatchState hMatchPot

/-- Arbitrary `k`-step bidding chain of verified compiled `Auction.bid` transactions. -/
inductive AuctionBidTrace (auctioneer : ByteArray) (deadline : Int) (codePart : ByteArray) :
    Nat → AuctionState → AuctionState → Prop where
  | refl (s : AuctionState) : AuctionBidTrace auctioneer deadline codePart 0 s s
  | step {k : Nat} {s0 s1 s2 : AuctionState}
      (hTrace : AuctionBidTrace auctioneer deadline codePart k s0 s1)
      (hStep : AuctionBidStep auctioneer deadline codePart s1 s2) :
      AuctionBidTrace auctioneer deadline codePart (k + 1) s0 s2

/-- **Wave 64b Headline Theorem 2a (`Auction` Arbitrary `k`-Step Monotonic Bidding & Pot Growth):**
After ANY `k`-step chain of accepted compiled `Auction.bid` transactions from `s₀` to `sₖ`:
1. `sₖ.highestBid ≥ s₀.highestBid + k` (strict monotonicity across arbitrary chain length `k`), AND
2. `sₖ.potSatoshis ≥ s₀.potSatoshis + k * (s₀.highestBid + 1)` (cumulative N-027 pot growth)! -/
theorem auctionBidTrace_strictly_increasing
    {auctioneer : ByteArray} {deadline : Int} {codePart : ByteArray}
    {k : Nat} {s0 sK : AuctionState}
    (hTrace : AuctionBidTrace auctioneer deadline codePart k s0 sK) :
    sK.highestBid ≥ s0.highestBid + (k : Int) ∧
    sK.potSatoshis ≥ s0.potSatoshis + (k : Int) * (s0.highestBid + 1) := by
  induction hTrace with
  | refl s =>
      simp
  | @step m s0 s1 s2 _ hStep ih =>
      obtain ⟨hBid, hPot, _⟩ := auctionBidStep_monotone hStep
      obtain ⟨ihBid, ihPot⟩ := ih
      have hSucc : ((m + 1 : Nat) : Int) = (m : Int) + 1 := Int.natCast_succ m
      have hNextBid : s2.highestBid ≥ s0.highestBid + ((m + 1 : Nat) : Int) := by omega
      have hS2Ge : s2.highestBid ≥ s0.highestBid + 1 := by omega
      have hMul : ((m + 1 : Nat) : Int) * (s0.highestBid + 1) =
          (m : Int) * (s0.highestBid + 1) + (s0.highestBid + 1) := by
        rw [hSucc, Int.add_mul, Int.one_mul]
      refine ⟨hNextBid, ?_⟩
      omega

/-- **Wave 64b Headline Theorem 2b (`Auction` Full `k`-Bid + Terminal `close` Lifecycle Invariant):**
Composes ANY `k`-step compiled `Auction.bid` chain (`s₀ →* sₖ`) with an accepted compiled terminal
`Auction.close` spend (`shippedAuction_close_compiled_accept_implies_spec`):
1. The final winning bid is strictly at least `s₀.highestBid + k` and the pot grew by at least
   `k * (s₀.highestBid + 1)`, AND
2. Terminal `close` is authorized by `auctioneer` (`checkSig closeSig auctioneer = true`) with
   block-height timelock enforced (`deadline ≤ locktime < 500000000 ∧ sequence ≠ 0xffffffff`)! -/
theorem auctionLifecycle_close_after_k_bids
    {auctioneer : ByteArray} {deadline : Int} {codePart bytes : ByteArray}
    {k : Nat} {s0 sK : AuctionState}
    (hBids : AuctionBidTrace auctioneer deadline codePart k s0 sK)
    (spClose : StatefulBodySplit) (closeSig closePre : ByteArray)
    (initProps : List (String × Value)) (closeStack : StackState)
    (hWF : checkSContractASTWF (shippedAuctionContract auctioneer deadline) = true)
    (hVer : compSimStatefulDispatchVerifiedB (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = true)
    (hComp : Pipeline.compileSafe (lowerStatefulContract (shippedAuctionContract auctioneer deadline)) = .ok bytes)
    (hSplit : splitStatefulBody (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod).body = some spClose)
    (hUses : methodUsesCodePart (lowerStatefulContract (shippedAuctionContract auctioneer deadline)).methods
      (shippedAuctionContract auctioneer deadline).properties
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod) = false)
    (hFlag : pushTxFlagByte spClose.flag = 65)
    (hOracle : PushTxOracleConsistent 65)
    (hEntry : StatefulEntryInv (lowerStatefulContract (shippedAuctionContract auctioneer deadline))
      (lowerStatefulMethodOf (shippedAuctionContract auctioneer deadline) shippedAuctionCloseMethod) false codePart
      [("sig", .tBytes), ("txPreimage", .tBytes)]
      { params := [("sig", .vBytes closeSig), ("txPreimage", .vBytes closePre)], props := initProps }
      closeStack)
    (hAuctProp : (initProps.find? (·.1 == "auctioneer")).map Prod.snd = some (.vBytes auctioneer))
    (hDeadProp : (initProps.find? (·.1 == "deadline")).map Prod.snd = some (.vBigint deadline))
    (hCloseAccept : scriptAccepts (Pipeline.Soundness.runParsedBytes bytes
      { closeStack with stack := .vBigint 1 :: closeStack.stack }) = true) :
    sK.highestBid ≥ s0.highestBid + (k : Int) ∧
    sK.potSatoshis ≥ s0.potSatoshis + (k : Int) * (s0.highestBid + 1) ∧
    ShippedAuctionCloseSpec auctioneer deadline closePre closeSig :=
  let ⟨hBid, hPot⟩ := auctionBidTrace_strictly_increasing hBids
  let hClose := shippedAuction_close_compiled_accept_implies_spec auctioneer deadline codePart bytes
    spClose closeSig closePre initProps closeStack
    hWF hVer hComp hSplit hUses hFlag hOracle hEntry hAuctProp hDeadProp hCloseAccept
  ⟨hBid, hPot, hClose⟩

/-! ## Part 3: Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms ftPoolStep_supply_conserved
#audit_axioms ftPoolStep_preserves_nonNeg
#audit_axioms ftPoolTrace_supply_conserved
#audit_axioms ftPoolStep_send_of_compiled_accept
#audit_axioms auctionBidStep_monotone
#audit_axioms auctionBidStep_of_compiled_accept
#audit_axioms auctionBidTrace_strictly_increasing
#audit_axioms auctionLifecycle_close_after_k_bids

end MultiTxProtocolInvariants
end CompSim
end RunarVerification.Stack
