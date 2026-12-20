/-
  RunarVerification/Crypto/Secp256k1Primality.lean

  Wave 49a: Zero-Axiom, Zero-`native_decide` Kernel-Checked Primality Proofs of
  secp256k1's Field Modulus `FIELD_P = 2^256 - 2^32 - 977` AND Group Order
  `CURVE_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141`!

  Proves BOTH `FieldPPrime` and `CurveNPrime` from scratch via elementary `Nat`/`Int`
  number theory (no Mathlib, zero axioms, zero `sorry`, zero `partial def`, zero
  `native_decide`):
  1. **Trial division (`checkSmallPrime_sound`)** for small primes `< 10000`.
  2. **Pocklington's `N - 1` Criterion (`pocklington_prime`)** via Freshman's Dream
     Fermat's Little Theorem + Bézout/order prime-power divisibility — certifies
     `CURVE_N` directly via a 7-node all-base-2 certificate tree!
  3. **Morrison's `N + 1` Criterion (`morrison_prime`)** via Frobenius in `(Z/rZ)[√D]`
     on the norm-1 subgroup `a² - D·b² ≡ 1 (mod r)` — certifies `FIELD_P` in one step
     from the 56-digit prime factor `q56 ∣ (FIELD_P + 1)` (`(q56 - 1)² > FIELD_P`)!
  4. **Brillhart–Lehmer–Selfridge Combined `N - 1` + `N + 1` Criterion (`bls_prime`)**
     using `F1 ∣ (q56 - 1)`, `F2 ∣ (q56 + 1)`, and CRT residue `r0 > √q56` — certifies
     `q56` from primes `≤ 280009321` (all trivially certified by 1-step Pocklington)!

  All headline theorems are `#audit_axioms`-gated (`native_decide in TCB: false`).
-/

import RunarVerification.Crypto.Secp256k1GroupLaw
import RunarVerification.AxiomAuditCmd

namespace RunarVerification.Crypto.Secp256k1Primality

open RunarVerification.Crypto.Secp256k1
open RunarVerification.Crypto.Secp256k1GroupLaw (FieldPPrime CurveNPrime)

private theorem dvd_sub_one_of_mod_eq_one {r x : Nat} (hr : 1 < r) (hx : 1 ≤ x) (hMod : x % r = 1) :
    r ∣ x - 1 := by
  have hSplit : x = (x - 1) + 1 := (Nat.sub_add_cancel hx).symm
  have h1 : ((x - 1) % r + 1) % r = 1 := by
    rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod, ← hSplit, hMod]
  have hB : (x - 1) % r < r := Nat.mod_lt _ (by omega)
  have h0 : (x - 1) % r = 0 := by
    by_cases hLt : (x - 1) % r + 1 < r
    · rw [Nat.mod_eq_of_lt hLt] at h1; omega
    · have hEq : (x - 1) % r + 1 = r := by omega
      rw [hEq, Nat.mod_self] at h1; omega
  exact Nat.dvd_of_mod_eq_zero h0

/-! ## 1. Elementary `Nat` Primality, Bézout / Euclid's Lemma & Smallest Prime Divisor -/

/-- Textbook `Nat` primality: `1 < p` with no nontrivial proper divisor. -/
def IsPrimeNat (p : Nat) : Prop :=
  1 < p ∧ ∀ d : Nat, 1 < d → d < p → ¬(d ∣ p)

/-- Extended Euclidean algorithm returning `(x, y : Int)` with `a * x + b * y = gcd a b`. -/
def extGcd : Nat → Nat → Int × Int
  | 0, _ => (0, 1)
  | a + 1, b =>
      let (x', y') := extGcd (b % (a + 1)) (a + 1)
      (y' - Int.ofNat (b / (a + 1)) * x', x')
termination_by a _ => a
decreasing_by
  exact Nat.mod_lt b (Nat.succ_pos a)

theorem extGcd_spec (a b : Nat) :
    let (x, y) := extGcd a b
    (a : Int) * x + (b : Int) * y = (Nat.gcd a b : Int) := by
  induction a using Nat.strongRecOn generalizing b with
  | ind a ih =>
      cases a with
      | zero =>
          simp only [extGcd, Nat.gcd_zero_left, Int.natCast_zero, Int.zero_mul, Int.zero_add, Int.mul_one]
      | succ a' =>
          have hLt : b % (a' + 1) < a' + 1 := Nat.mod_lt b (Nat.succ_pos a')
          have hRec := ih (b % (a' + 1)) hLt (a' + 1)
          simp only [extGcd]
          rw [Nat.gcd_rec (a' + 1) b]
          let p := extGcd (b % (a' + 1)) (a' + 1)
          have hSpec : ((b % (a' + 1) : Nat) : Int) * p.1 + ((a' + 1 : Nat) : Int) * p.2 =
              (Nat.gcd (b % (a' + 1)) (a' + 1) : Int) := hRec
          have hDiv : (b : Int) = ((a' + 1 : Nat) : Int) * ((b / (a' + 1) : Nat) : Int) + ((b % (a' + 1) : Nat) : Int) := by
            have hN : b = (a' + 1) * (b / (a' + 1)) + b % (a' + 1) := (Nat.div_add_mod b (a' + 1)).symm
            omega
          have hStep : ((a' + 1 : Nat) : Int) * (p.2 - Int.ofNat (b / (a' + 1)) * p.1) + (b : Int) * p.1 =
              ((b % (a' + 1) : Nat) : Int) * p.1 + ((a' + 1 : Nat) : Int) * p.2 := by
            rw [hDiv, Int.mul_sub, Int.add_mul]
            have h1 : ((a' + 1 : Nat) : Int) * (Int.ofNat (b / (a' + 1)) * p.1) =
                ((a' + 1 : Nat) : Int) * ((b / (a' + 1) : Nat) : Int) * p.1 := by
              rw [Int.ofNat_eq_natCast, Int.mul_assoc]
            rw [h1]; omega
          rw [hStep, hSpec]

theorem coprime_dvd_of_dvd_mul {a b c : Nat} (hCop : Nat.gcd a b = 1) (hDvd : a ∣ b * c) :
    a ∣ c := by
  by_cases ha : a = 0
  · subst ha
    have hb1 : b = 1 := by simpa [Nat.gcd_zero_left] using hCop
    subst hb1; simpa using hDvd
  · obtain ⟨k, hk⟩ := hDvd
    have hBez := extGcd_spec a b
    rw [hCop] at hBez
    let p := extGcd a b
    have hBez' : (a : Int) * p.1 + (b : Int) * p.2 = (1 : Int) := hBez
    have hEq : (a : Int) * (p.1 * (c : Int) + p.2 * (k : Int)) = (c : Int) := by
      have hBC : (b : Int) * (c : Int) = (a : Int) * (k : Int) := by
        have : ((b * c : Nat) : Int) = ((a * k : Nat) : Int) := congrArg Int.ofNat hk
        simpa [Int.natCast_mul] using this
      calc (a : Int) * (p.1 * (c : Int) + p.2 * (k : Int))
          = ((a : Int) * p.1) * (c : Int) + ((a : Int) * (k : Int)) * p.2 := by
              rw [Int.mul_add]; congr 1 <;> ac_rfl
        _ = ((a : Int) * p.1) * (c : Int) + ((b : Int) * (c : Int)) * p.2 := by rw [← hBC]
        _ = ((a : Int) * p.1 + (b : Int) * p.2) * (c : Int) := by
              rw [Int.add_mul]; congr 1; ac_rfl
        _ = (1 : Int) * (c : Int) := by rw [hBez']
        _ = (c : Int) := Int.one_mul _
    have hNonneg : 0 ≤ p.1 * (c : Int) + p.2 * (k : Int) := by
      apply Classical.byContradiction; intro hNeg
      have hL : (a : Int) * (p.1 * (c : Int) + p.2 * (k : Int)) < 0 := by
        have hA : (0 : Int) < (a : Int) := by omega
        exact Int.mul_neg_of_pos_of_neg hA (by omega)
      omega
    refine ⟨(p.1 * (c : Int) + p.2 * (k : Int)).toNat, ?_⟩
    have hCast : ((p.1 * (c : Int) + p.2 * (k : Int)).toNat : Int) = p.1 * (c : Int) + p.2 * (k : Int) :=
      Int.toNat_of_nonneg hNonneg
    have hProd : ((a * (p.1 * (c : Int) + p.2 * (k : Int)).toNat : Nat) : Int) = (c : Int) := by
      rw [Int.natCast_mul, hCast]; exact hEq
    exact Int.ofNat.inj hProd.symm

theorem coprime_mul_dvd {a b n : Nat} (hCop : Nat.gcd a b = 1) (ha : a ∣ n) (hb : b ∣ n) :
    a * b ∣ n := by
  obtain ⟨k, rfl⟩ := ha
  have hBk : b ∣ k := coprime_dvd_of_dvd_mul (by rw [Nat.gcd_comm]; exact hCop) hb
  obtain ⟨m, rfl⟩ := hBk
  exact ⟨m, by rw [Nat.mul_assoc]⟩

theorem euclid_of_isPrimeNat {p : Nat} (hp : IsPrimeNat p) :
    ∀ a b : Nat, p ∣ a * b → p ∣ a ∨ p ∣ b := by
  intro a b hDvd
  by_cases ha : p ∣ a
  · exact Or.inl ha
  · right
    have hGcd1 : Nat.gcd p a = 1 := by
      have hDvdP : Nat.gcd p a ∣ p := Nat.gcd_dvd_left p a
      have hDvdA : Nat.gcd p a ∣ a := Nat.gcd_dvd_right p a
      have hPos : 0 < Nat.gcd p a := Nat.gcd_pos_of_pos_left a (by have := hp.1; omega)
      have hLe : Nat.gcd p a ≤ p := Nat.le_of_dvd (by have := hp.1; omega) hDvdP
      by_cases hEqP : Nat.gcd p a = p
      · exact False.elim (ha (hEqP ▸ hDvdA))
      · by_cases hEq1 : Nat.gcd p a = 1
        · exact hEq1
        · exact False.elim (hp.2 (Nat.gcd p a) (by omega) (by omega) hDvdP)
    exact coprime_dvd_of_dvd_mul hGcd1 hDvd

theorem dvd_gcd_mul {x y z : Nat} (h : x ∣ y * z) : x ∣ Nat.gcd x y * z := by
  by_cases hx : x = 0
  · subst hx; simpa using h
  · let g := Nat.gcd x y
    have hgPos : 0 < g := Nat.gcd_pos_of_pos_left y (by omega)
    obtain ⟨x', hx'⟩ := Nat.gcd_dvd_left x y
    obtain ⟨y', hy'⟩ := Nat.gcd_dvd_right x y
    have hCop : Nat.gcd x' y' = 1 := by
      have hMul := Nat.gcd_mul_left g x' y'
      rw [← hx', ← hy'] at hMul
      have hG : g = g * Nat.gcd x' y' := hMul
      have h1 : g * 1 = g * Nat.gcd x' y' := by rw [Nat.mul_one]; exact hG
      exact (Nat.mul_left_cancel hgPos h1).symm
    obtain ⟨k, hk⟩ := h
    have hMul : g * (y' * z) = g * (x' * k) := by
      calc g * (y' * z) = (g * y') * z := (Nat.mul_assoc _ _ _).symm
        _ = y * z := by rw [← hy']
        _ = x * k := hk
        _ = (g * x') * k := by rw [hx']
        _ = g * (x' * k) := Nat.mul_assoc _ _ _
    have hDvdZ : x' ∣ z := coprime_dvd_of_dvd_mul hCop ⟨k, Nat.mul_left_cancel hgPos hMul⟩
    obtain ⟨m, hm⟩ := hDvdZ
    have hx'' : x = g * x' := hx'
    exact ⟨m, by change g * z = x * m; rw [hx'', hm, Nat.mul_assoc]⟩

theorem prime_pow_gcd_dichotomy {q : Nat} (hq : IsPrimeNat q) :
    ∀ (k d : Nat), d ∣ q ^ k → d = q ^ k ∨ (k > 0 ∧ d ∣ q ^ (k - 1))
  | 0, d, hDvd => by
      left
      simp only [Nat.pow_zero] at hDvd ⊢
      exact Nat.eq_one_of_dvd_one hDvd
  | k + 1, d, hDvd => by
      by_cases hQ : q ∣ d
      · obtain ⟨d', rfl⟩ := hQ
        have hDvd' : d' ∣ q ^ k := by
          obtain ⟨m, hm⟩ := hDvd
          refine ⟨m, ?_⟩
          have hPow : q ^ (k + 1) = q * q ^ k := by rw [Nat.pow_succ, Nat.mul_comm]
          rw [hPow, Nat.mul_assoc] at hm
          exact Nat.mul_left_cancel (by have := hq.1; omega) hm
        rcases prime_pow_gcd_dichotomy hq k d' hDvd' with rfl | ⟨_, hSub⟩
        · left; rw [Nat.pow_succ, Nat.mul_comm]
        · right
          refine ⟨Nat.succ_pos k, ?_⟩
          obtain ⟨m, hm⟩ := hSub
          refine ⟨m, ?_⟩
          simp only [Nat.add_sub_cancel]
          have h1 : k = (k - 1) + 1 := by omega
          conv => lhs; rw [h1, Nat.pow_succ, Nat.mul_comm]
          rw [hm, Nat.mul_assoc]
      · right
        refine ⟨Nat.succ_pos k, ?_⟩
        have hGcd1 : Nat.gcd q d = 1 := by
          have hDP := Nat.gcd_dvd_left q d
          have hDD := Nat.gcd_dvd_right q d
          have hPos : 0 < Nat.gcd q d := Nat.gcd_pos_of_pos_left d (by have := hq.1; omega)
          have hLe := Nat.le_of_dvd (by have := hq.1; omega) hDP
          by_cases hEq : Nat.gcd q d = q
          · exact False.elim (hQ (hEq ▸ hDD))
          · by_cases h1 : Nat.gcd q d = 1
            · exact h1
            · exact False.elim (hq.2 (Nat.gcd q d) (by omega) (by omega) hDP)
        have hDvd1 : d ∣ 1 := by
          have hPow : ∀ j, d ∣ q ^ j → d ∣ 1 := by
            intro j
            induction j with
            | zero => intro h; exact h
            | succ j' ih =>
                intro hJ
                rw [Nat.pow_succ, Nat.mul_comm] at hJ
                have hCopD : Nat.gcd d q = 1 := by rw [Nat.gcd_comm]; exact hGcd1
                exact ih (coprime_dvd_of_dvd_mul hCopD hJ)
          exact hPow (k + 1) hDvd
        exact Nat.dvd_trans hDvd1 (Nat.one_dvd _)

/-- Any `n > 1` that is NOT prime has a prime divisor `r ≤ √n` (`r * r ≤ n`). -/
theorem exists_prime_divisor_le_sqrt {n : Nat} (hGt1 : 1 < n) (hNotPrime : ¬IsPrimeNat n) :
    ∃ r : Nat, IsPrimeNat r ∧ r ∣ n ∧ r * r ≤ n := by
  have hExistsMin : ∀ m, 1 < m → ∃ p, IsPrimeNat p ∧ p ∣ m := by
    intro m
    induction m using Nat.strongRecOn with
    | ind m ih =>
        intro hm1
        by_cases hp : IsPrimeNat m
        · exact ⟨m, hp, Nat.dvd_refl m⟩
        · have hEx : ∃ d, 1 < d ∧ d < m ∧ d ∣ m := by
            apply Classical.byContradiction; intro hAll
            apply hp
            refine ⟨hm1, fun d hd1 hdm hdvd => hAll ⟨d, hd1, hdm, hdvd⟩⟩
          obtain ⟨d, hd1, hdm, hdvd⟩ := hEx
          obtain ⟨p, hpp, hpd⟩ := ih d hdm hd1
          exact ⟨p, hpp, Nat.dvd_trans hpd hdvd⟩
  have hExDiv : ∃ d, 1 < d ∧ d < n ∧ d ∣ n := by
    apply Classical.byContradiction; intro hAll
    apply hNotPrime
    refine ⟨hGt1, fun d hd1 hdn hdvd => hAll ⟨d, hd1, hdn, hdvd⟩⟩
  obtain ⟨d, hd1, hdn, hdvd⟩ := hExDiv
  obtain ⟨q, hq⟩ := hdvd
  have hqGt1 : 1 < q := by
    cases q with
    | zero => simp at hq; omega
    | succ q' =>
        cases q' with
        | zero => simp at hq; omega
        | succ _ => omega
  by_cases hLe : d ≤ q
  · obtain ⟨r, hrP, hrD⟩ := hExistsMin d hd1
    have hrLeD : r ≤ d := Nat.le_of_dvd (by omega) hrD
    refine ⟨r, hrP, Nat.dvd_trans hrD ⟨q, hq⟩, ?_⟩
    calc r * r ≤ d * d := Nat.mul_le_mul hrLeD hrLeD
      _ ≤ d * q := Nat.mul_le_mul_left d hLe
      _ = n := hq.symm
  · obtain ⟨r, hrP, hrQ⟩ := hExistsMin q hqGt1
    have hrLeQ : r ≤ q := Nat.le_of_dvd (by omega) hrQ
    refine ⟨r, hrP, Nat.dvd_trans hrQ ⟨d, by rw [Nat.mul_comm]; exact hq⟩, ?_⟩
    calc r * r ≤ q * q := Nat.mul_le_mul hrLeQ hrLeQ
      _ ≤ d * q := Nat.mul_le_mul_right q (by omega)
      _ = n := hq.symm

/-! ## 2. Small-Prime Trial-Division Verifier (`checkSmallPrime`) -/

def checkNoDivisorFrom (n d fuel : Nat) : Bool :=
  match fuel with
  | 0 => decide (n < d * d)
  | fuel' + 1 =>
      if n < d * d then true
      else if n % d == 0 then false
      else checkNoDivisorFrom n (d + 1) fuel'

def checkSmallPrime (n : Nat) : Bool :=
  decide (1 < n) && checkNoDivisorFrom n 2 (n + 1)

private theorem checkNoDivisorFrom_sound (n : Nat) :
    ∀ (fuel d : Nat), checkNoDivisorFrom n d fuel = true →
      ∀ k, d ≤ k → k * k ≤ n → ¬(k ∣ n)
  | 0, d, h, k, hdk, hkk => by
      simp only [checkNoDivisorFrom, decide_eq_true_eq] at h
      have : d * d ≤ k * k := Nat.mul_le_mul hdk hdk
      omega
  | fuel + 1, d, h, k, hdk, hkk => by
      unfold checkNoDivisorFrom at h
      by_cases hLt : n < d * d
      · have : d * d ≤ k * k := Nat.mul_le_mul hdk hdk
        omega
      · simp only [hLt, ↓reduceIte] at h
        cases hMod : (n % d == 0) with
        | true => simp [hMod] at h
        | false =>
            simp only [hMod, Bool.false_eq_true, ↓reduceIte] at h
            by_cases hEq : k = d
            · subst hEq
              intro hdvd
              have h0 : n % k = 0 := Nat.mod_eq_zero_of_dvd hdvd
              simp [h0] at hMod
            · exact checkNoDivisorFrom_sound n fuel (d + 1) h k (by omega) hkk

theorem checkSmallPrime_sound (n : Nat) (h : checkSmallPrime n = true) : IsPrimeNat n := by
  unfold checkSmallPrime at h
  simp only [Bool.and_eq_true, decide_eq_true_eq] at h
  apply Classical.byContradiction; intro hNot
  obtain ⟨r, hrP, hrDvd, hrSq⟩ := exists_prime_divisor_le_sqrt h.1 hNot
  exact checkNoDivisorFrom_sound n (n + 1) 2 h.2 r (by have := hrP.1; omega) hrSq hrDvd

/-! ## 3. Fermat's Little Theorem & Fast Modular Exponentiation (`powMod`) -/

private def binomP : Nat → Nat → Nat
  | _, 0 => 1
  | 0, _ + 1 => 0
  | n + 1, k + 1 => binomP n k + binomP n (k + 1)

private theorem binomP_gt : ∀ m j, m < j → binomP m j = 0
  | 0, 0, h => absurd h (Nat.lt_irrefl 0)
  | 0, _ + 1, _ => rfl
  | m + 1, 0, h => absurd h (Nat.not_lt_zero _)
  | m + 1, j + 1, h => by
      simp only [binomP, binomP_gt m j (by omega), binomP_gt m (j + 1) (by omega)]

private theorem binomP_self : ∀ n : Nat, binomP n n = 1
  | 0 => rfl
  | n + 1 => by simp only [binomP, binomP_self n, binomP_gt n (n + 1) (by omega)]

private theorem binomP_one : ∀ m : Nat, binomP m 1 = m
  | 0 => rfl
  | m + 1 => by simp only [binomP, binomP_one m]; omega

private theorem binomP_mul_eq : ∀ n k : Nat, (k + 1) * binomP (n + 1) (k + 1) = (n + 1) * binomP n k
  | 0, 0 => rfl
  | 0, _ + 1 => by simp [binomP]
  | n + 1, 0 => by rw [binomP_one (n + 2)]; simp [binomP]
  | n + 1, k + 1 => by
      have ih1 := binomP_mul_eq n k
      have ih2 := binomP_mul_eq n (k + 1)
      have hStep : binomP (n + 2) (k + 2) = binomP (n + 1) (k + 1) + binomP (n + 1) (k + 2) := rfl
      rw [hStep, Nat.mul_add]
      have hL1 : (k + 2) * binomP (n + 1) (k + 1) =
          (k + 1) * binomP (n + 1) (k + 1) + binomP (n + 1) (k + 1) := by
        have : k + 2 = (k + 1) + 1 := by omega
        rw [this, Nat.add_mul, Nat.one_mul]
      rw [hL1, ih1, ih2]
      have hB : binomP (n + 1) (k + 1) = binomP n k + binomP n (k + 1) := rfl
      rw [hB, Nat.mul_add]
      have h1 : (n + 2) * binomP n k = (n + 1) * binomP n k + binomP n k := by
        have : n + 2 = (n + 1) + 1 := by omega
        rw [this, Nat.add_mul, Nat.one_mul]
      have h2 : (n + 2) * binomP n (k + 1) = (n + 1) * binomP n (k + 1) + binomP n (k + 1) := by
        have : n + 2 = (n + 1) + 1 := by omega
        rw [this, Nat.add_mul, Nat.one_mul]
      rw [h1, h2]; omega

private theorem prime_dvd_binomP {r : Nat} (hr : IsPrimeNat r) (k : Nat)
    (hk0 : 0 < k) (hkr : k < r) : r ∣ binomP r k := by
  obtain ⟨r', hr'⟩ : ∃ r', r = r' + 1 := ⟨r - 1, by have := hr.1; omega⟩
  obtain ⟨k', hk'⟩ : ∃ k', k = k' + 1 := ⟨k - 1, by omega⟩
  have hMul := binomP_mul_eq r' k'
  rw [← hr', ← hk'] at hMul
  have hDvd : r ∣ k * binomP r k := ⟨binomP r' k', hMul⟩
  rcases euclid_of_isPrimeNat hr k (binomP r k) hDvd with hK | hB
  · exfalso; have hLe := Nat.le_of_dvd hk0 hK; omega
  · exact hB

private def binomSumP (a b n : Nat) : Nat → Nat
  | 0 => binomP n 0 * a ^ 0 * b ^ n
  | k + 1 => binomSumP a b n k + binomP n (k + 1) * a ^ (k + 1) * b ^ (n - (k + 1))

private theorem binomSumP_succ_nat (a b : Nat) :
    ∀ n : Nat, (a + b) ^ n = binomSumP a b n n
  | 0 => by simp [binomSumP, binomP]
  | n + 1 => by
      rw [Nat.pow_succ, binomSumP_succ_nat a b n]
      have hDist : ∀ k, k ≤ n →
          binomSumP a b n k * (a + b) =
          binomSumP a b (n + 1) k + binomP n k * a ^ (k + 1) * b ^ (n - k) := by
        intro k
        induction k with
        | zero =>
            intro _
            simp only [binomSumP, binomP, Nat.pow_zero, Nat.one_mul, Nat.sub_zero, Nat.mul_add]
            rw [Nat.pow_one, Nat.mul_comm (b ^ n) a, Nat.pow_succ, Nat.add_comm]
        | succ k' ih =>
            intro hle
            simp only [binomSumP, Nat.add_mul]
            rw [ih (by omega)]
            have hT : binomP n (k' + 1) * a ^ (k' + 1) * b ^ (n - (k' + 1)) * (a + b) =
                binomP n (k' + 1) * a ^ (k' + 1) * b ^ (n - k') +
                binomP n (k' + 1) * a ^ (k' + 1 + 1) * b ^ (n - (k' + 1)) := by
              rw [Nat.mul_add]
              have h1 : binomP n (k' + 1) * a ^ (k' + 1) * b ^ (n - (k' + 1)) * a =
                  binomP n (k' + 1) * a ^ (k' + 1 + 1) * b ^ (n - (k' + 1)) := by
                have ha : a ^ (k' + 1 + 1) = a ^ (k' + 1) * a := Nat.pow_succ a (k' + 1)
                rw [ha]; ac_rfl
              have h2 : binomP n (k' + 1) * a ^ (k' + 1) * b ^ (n - (k' + 1)) * b =
                  binomP n (k' + 1) * a ^ (k' + 1) * b ^ (n - k') := by
                have hb : n - k' = (n - (k' + 1)) + 1 := by omega
                have hbp : b ^ (n - k') = b ^ (n - (k' + 1)) * b := by rw [hb, Nat.pow_succ]
                rw [hbp]; ac_rfl
              rw [h1, h2, Nat.add_comm]
            rw [hT]
            have hMid : binomP n k' * a ^ (k' + 1) * b ^ (n - k') +
                binomP n (k' + 1) * a ^ (k' + 1) * b ^ (n - k') =
                binomP (n + 1) (k' + 1) * a ^ (k' + 1) * b ^ (n + 1 - (k' + 1)) := by
              have hSub : n + 1 - (k' + 1) = n - k' := by omega
              rw [hSub, show binomP (n + 1) (k' + 1) = binomP n k' + binomP n (k' + 1) from rfl]
              rw [Nat.add_mul, Nat.add_mul]
            omega
      rw [hDist n (Nat.le_refl n)]
      simp only [binomSumP, binomP_self, Nat.sub_self, Nat.pow_zero, Nat.mul_one, Nat.one_mul]

private theorem binomSumP_mod_prime {r : Nat} (hr : IsPrimeNat r) (a b : Nat) :
    ∀ k, k < r → binomSumP a b r k % r = b ^ r % r
  | 0, _ => by simp [binomSumP, binomP]
  | k + 1, hlt => by
      simp only [binomSumP]
      rw [Nat.add_mod, binomSumP_mod_prime hr a b k (by omega)]
      have hDvd : r ∣ binomP r (k + 1) := prime_dvd_binomP hr (k + 1) (Nat.succ_pos k) hlt
      have hZero : (binomP r (k + 1) * a ^ (k + 1) * b ^ (r - (k + 1))) % r = 0 :=
        Nat.mod_eq_zero_of_dvd (Nat.dvd_trans hDvd (Nat.dvd_trans (Nat.dvd_mul_right _ _) (Nat.dvd_mul_right _ _)))
      rw [hZero, Nat.add_zero, Nat.mod_mod]

theorem freshman_dream_nat {r : Nat} (hr : IsPrimeNat r) (a b : Nat) :
    (a + b) ^ r % r = (a ^ r + b ^ r) % r := by
  have h1 := binomSumP_succ_nat a b r
  have hPos : 0 < r := by have := hr.1; omega
  obtain ⟨r', hr'⟩ : ∃ r', r = r' + 1 := ⟨r - 1, by omega⟩
  rw [h1]
  conv => lhs; rw [hr']
  simp only [binomSumP, ← hr', binomP_self, Nat.sub_self, Nat.pow_zero, Nat.one_mul, Nat.mul_one]
  rw [Nat.add_mod, binomSumP_mod_prime hr a b r' (by omega), Nat.add_comm, ← Nat.add_mod]

theorem fermat_little_pow {r : Nat} (hr : IsPrimeNat r) (a : Nat) :
    a ^ r % r = a % r := by
  induction a with
  | zero =>
      have hPos : 0 < r := by have := hr.1; omega
      rw [Nat.zero_pow hPos]
  | succ a' ih =>
      rw [show a' + 1 = a' + 1 from rfl, freshman_dream_nat hr a' 1, Nat.one_pow]
      rw [Nat.add_mod, ih, ← Nat.add_mod]

theorem fermat_little_nat {r : Nat} (hr : IsPrimeNat r) {a : Nat} (hNdvd : ¬(r ∣ a)) :
    a ^ (r - 1) % r = 1 := by
  have hPos : 0 < r := by have := hr.1; omega
  have hF := fermat_little_pow hr a
  have hSplit : a ^ r = a * a ^ (r - 1) := by
    have hE : r = (r - 1) + 1 := by omega
    conv => lhs; rw [hE, Nat.pow_succ, Nat.mul_comm]
  rw [hSplit] at hF
  have hMod : (a * a ^ (r - 1)) % r = (a * 1) % r := by simpa [Nat.mul_one] using hF
  have haPos : 0 < a := by cases a with | zero => exact False.elim (hNdvd (Nat.dvd_zero r)) | succ _ => omega
  have hGe1 : 1 ≤ a ^ (r - 1) := Nat.one_le_pow _ _ haPos
  have hLe : a * 1 ≤ a * a ^ (r - 1) := Nat.mul_le_mul_left a hGe1
  have hL : r ∣ a * a ^ (r - 1) - a * 1 := by
    have h0 : (a * a ^ (r - 1) - a * 1) % r = 0 := by
      have h1 : a * a ^ (r - 1) = (a * a ^ (r - 1) - a * 1) + a * 1 := (Nat.sub_add_cancel hLe).symm
      have h2 : ((a * a ^ (r - 1) - a * 1) % r + (a * 1) % r) % r = (a * 1) % r := by
        rw [← Nat.add_mod, ← h1, hMod]
      have hb1 : (a * a ^ (r - 1) - a * 1) % r < r := Nat.mod_lt _ hPos
      have hb2 : (a * 1) % r < r := Nat.mod_lt _ hPos
      by_cases hSum : (a * a ^ (r - 1) - a * 1) % r + (a * 1) % r < r
      · rw [Nat.mod_eq_of_lt hSum] at h2; omega
      · have hM : ((a * a ^ (r - 1) - a * 1) % r + (a * 1) % r) % r =
            (a * a ^ (r - 1) - a * 1) % r + (a * 1) % r - r := by
          rw [Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega)]
        rw [hM] at h2; omega
    exact Nat.dvd_of_mod_eq_zero h0
  rw [← Nat.mul_sub] at hL
  rcases euclid_of_isPrimeNat hr a (a ^ (r - 1) - 1) hL with hA | hB
  · exact False.elim (hNdvd hA)
  · have hEq : a ^ (r - 1) = (a ^ (r - 1) - 1) + 1 := (Nat.sub_add_cancel hGe1).symm
    rw [hEq, Nat.add_mod, Nat.mod_eq_zero_of_dvd hB, Nat.zero_add, Nat.mod_mod, Nat.mod_eq_of_lt hr.1]

/-- Clean binary modular exponentiation `powMod a e m = a ^ e % m`. -/
def powModLoop (m : Nat) : Nat → Nat → Nat → Nat → Nat
  | 0, _, _, acc => acc
  | fuel + 1, b, e, acc =>
      if e == 0 then acc
      else
        let acc' := if e % 2 == 1 then (acc * b) % m else acc
        powModLoop m fuel ((b * b) % m) (e / 2) acc'

def powMod (a e m : Nat) : Nat :=
  powModLoop m 260 (a % m) e (1 % m)

private theorem powModLoop_spec (m : Nat) :
    ∀ (fuel b e acc : Nat), e < 2 ^ fuel → acc < m →
      powModLoop m fuel b e acc = (acc * b ^ e) % m
  | 0, b, e, acc, hlt, hAcc => by
      have he : e = 0 := by simp at hlt; omega
      subst he; simp [powModLoop, Nat.mod_eq_of_lt hAcc]
  | fuel + 1, b, e, acc, hlt, hAcc => by
      unfold powModLoop
      by_cases h0 : e = 0
      · subst h0; simp [Nat.mod_eq_of_lt hAcc]
      · have hNe : (e == 0) = false := beq_false_of_ne h0
        simp only [hNe, Bool.false_eq_true, ↓reduceIte]
        have hHalf : e / 2 < 2 ^ fuel := by
          have : 2 ^ (fuel + 1) = 2 * 2 ^ fuel := by rw [Nat.pow_succ, Nat.mul_comm]
          omega
        have hmPos : 0 < m := by omega
        by_cases hOdd : e % 2 = 1
        · have hOddB : (e % 2 == 1) = true := beq_iff_eq.mpr hOdd
          simp only [hOddB, ↓reduceIte]
          rw [powModLoop_spec m fuel ((b * b) % m) (e / 2) ((acc * b) % m) hHalf (Nat.mod_lt _ hmPos)]
          have hE : e = 1 + 2 * (e / 2) := by omega
          conv => rhs; rw [hE, Nat.pow_add, Nat.pow_one, Nat.pow_mul]
          rw [Nat.mul_mod, Nat.mod_mod, Nat.pow_mod, Nat.mod_mod, ← Nat.pow_mod, ← Nat.mul_mod]
          congr 1; rw [Nat.pow_two]; ac_rfl
        · have hOddB : (e % 2 == 1) = false := beq_false_of_ne hOdd
          simp only [hOddB, Bool.false_eq_true, ↓reduceIte]
          rw [powModLoop_spec m fuel ((b * b) % m) (e / 2) acc hHalf hAcc]
          have hE : e = 2 * (e / 2) := by omega
          conv => rhs; rw [hE, Nat.pow_mul]
          rw [Nat.mul_mod, Nat.pow_mod, Nat.mod_mod, ← Nat.pow_mod, ← Nat.mul_mod, Nat.pow_two]

theorem powMod_spec {a e m : Nat} (hm : 1 < m) (he : e < 2 ^ 260) :
    powMod a e m = (a ^ e) % m := by
  unfold powMod
  rw [powModLoop_spec m 260 (a % m) e (1 % m) he (Nat.mod_lt _ (by omega))]
  rw [Nat.mod_eq_of_lt hm, Nat.one_mul, ← Nat.pow_mod]

/-! ## 4. Pocklington `N - 1` Engine & Proof of `prime_curveN` -/

private theorem pow_mod_gcd_eq_one {r a : Nat} (hr : 1 < r) :
    ∀ (x y : Nat), a ^ x % r = 1 → a ^ y % r = 1 → a ^ (Nat.gcd x y) % r = 1 := by
  intro x
  induction x using Nat.strongRecOn with
  | ind x ih =>
      intro y hx hy
      cases x with
      | zero => simpa [Nat.gcd_zero_left] using hy
      | succ x' =>
          have hMod : a ^ (y % (x' + 1)) % r = 1 := by
            have hDiv : y = (x' + 1) * (y / (x' + 1)) + y % (x' + 1) := (Nat.div_add_mod y (x' + 1)).symm
            have hMult : a ^ ((x' + 1) * (y / (x' + 1))) % r = 1 := by
              rw [Nat.pow_mul, Nat.pow_mod, hx, Nat.one_pow, Nat.mod_eq_of_lt hr]
            rw [hDiv, Nat.pow_add, Nat.mul_mod, hMult, Nat.one_mul, Nat.mod_mod] at hy
            exact hy
          rw [Nat.gcd_rec (x' + 1) y]
          exact ih (y % (x' + 1)) (Nat.mod_lt y (Nat.succ_pos x')) (x' + 1) hMod hx

private theorem pow_mod_mul_eq_one {r a d m : Nat} (hr : 1 < r)
    (hd : a ^ d % r = 1) (hDvd : d ∣ m) : a ^ m % r = 1 := by
  obtain ⟨k, rfl⟩ := hDvd
  rw [Nat.pow_mul, Nat.pow_mod, hd, Nat.one_pow, Nat.mod_eq_of_lt hr]

/-- Core Pocklington prime-power divisibility lemma:
if `r` and `q` are primes, `q^k ∣ M`, `a^M ≡ 1 (mod r)`, and `a^(M/q) ≢ 1 (mod r)`,
then `q^k ∣ (r - 1)`. -/
theorem pocklington_prime_pow_dvd {r q k M a : Nat}
    (hr : IsPrimeNat r) (hq : IsPrimeNat q) (hk : 0 < k) (hDvdM : q ^ k ∣ M)
    (hPow1 : a ^ M % r = 1) (hPowNe : a ^ (M / q) % r ≠ 1) :
    q ^ k ∣ (r - 1) := by
  have hNotDvdA : ¬(r ∣ a) := by
    intro hA
    have hMPos : 0 < M := by
      cases M with
      | zero => simp at hPowNe; exact False.elim (hPowNe (Nat.mod_eq_of_lt hr.1))
      | succ _ => omega
    have h0 : a ^ M % r = 0 := by
      obtain ⟨M', rfl⟩ : ∃ M', M = M' + 1 := ⟨M - 1, by omega⟩
      rw [Nat.pow_succ, Nat.mul_mod, Nat.mod_eq_zero_of_dvd hA, Nat.mul_zero, Nat.zero_mod]
    omega
  have hFlt : a ^ (r - 1) % r = 1 := fermat_little_nat hr hNotDvdA
  let d := Nat.gcd M (r - 1)
  have hPowD : a ^ d % r = 1 := pow_mod_gcd_eq_one hr.1 M (r - 1) hPow1 hFlt
  have hDvdDM : d ∣ M := Nat.gcd_dvd_left M (r - 1)
  have hDvdDR : d ∣ r - 1 := Nat.gcd_dvd_right M (r - 1)
  obtain ⟨M', hM'⟩ := hDvdM
  let g := Nat.gcd d (q ^ k)
  rcases prime_pow_gcd_dichotomy hq k g (Nat.gcd_dvd_right d (q ^ k)) with hEq | ⟨_, hSub⟩
  · exact Nat.dvd_trans (hEq ▸ Nat.gcd_dvd_left d (q ^ k)) hDvdDR
  · exfalso
    have hDvdSub : d ∣ q ^ (k - 1) * M' := by
      have h1 : d ∣ g * M' := dvd_gcd_mul (hM' ▸ hDvdDM)
      exact Nat.dvd_trans h1 (Nat.mul_dvd_mul_right hSub M')
    have hMq : M / q = q ^ (k - 1) * M' := by
      have hQk : q ^ k = q * q ^ (k - 1) := by
        have hk1 : k = (k - 1) + 1 := by omega
        conv => lhs; rw [hk1, Nat.pow_succ, Nat.mul_comm]
      rw [hM', hQk, Nat.mul_assoc, Nat.mul_div_right _ (by have := hq.1; omega)]
    rw [← hMq] at hDvdSub
    exact hPowNe (pow_mod_mul_eq_one hr.1 hPowD hDvdSub)

/-- Helper: extract `a ^ M % r = 1` and `a ^ (M / q) % r ≠ 1` from mod-`N` witnesses for any prime `r ∣ N`. -/
private theorem nminus1_witness_to_prime_div {N r q k a : Nat}
    (hN1 : 1 < N) (hNlt : N < 2 ^ 260) (hr : IsPrimeNat r) (hrN : r ∣ N)
    (hq : IsPrimeNat q) (hk : 0 < k) (hQkDvd : q ^ k ∣ N - 1)
    (hW1 : powMod a (N - 1) N = 1)
    (hW2 : Nat.gcd (powMod a ((N - 1) / q) N + N - 1) N = 1) :
    q ^ k ∣ r - 1 := by
  have hPow1N : a ^ (N - 1) % N = 1 := by
    rw [← powMod_spec hN1 (by omega)]; exact hW1
  have hPow1R : a ^ (N - 1) % r = 1 := by
    rw [← Nat.mod_mod_of_dvd _ hrN, hPow1N, Nat.mod_eq_of_lt hr.1]
  have hPowNeR : a ^ ((N - 1) / q) % r ≠ 1 := by
    intro hEq1
    have hPowQ : powMod a ((N - 1) / q) N = a ^ ((N - 1) / q) % N :=
      powMod_spec hN1 (by have : (N - 1) / q ≤ N - 1 := Nat.div_le_self _ _; omega)
    have hModR : (powMod a ((N - 1) / q) N) % r = 1 := by
      rw [hPowQ, Nat.mod_mod_of_dvd _ hrN, hEq1]
    have hDvdSub : r ∣ powMod a ((N - 1) / q) N + N - 1 := by
      have hLHS : (powMod a ((N - 1) / q) N + N) % r = 1 := by
        rw [Nat.add_mod, hModR, Nat.mod_eq_zero_of_dvd hrN, Nat.add_zero, Nat.mod_eq_of_lt hr.1]
      exact dvd_sub_one_of_mod_eq_one hr.1 (by omega) hLHS
    have hDvdGcd : r ∣ Nat.gcd (powMod a ((N - 1) / q) N + N - 1) N :=
      Nat.dvd_gcd hDvdSub hrN
    rw [hW2] at hDvdGcd
    have := Nat.le_of_dvd (by omega) hDvdGcd
    have := hr.1; omega
  exact pocklington_prime_pow_dvd hr hq hk hQkDvd hPow1R hPowNeR

/-- Single-factor Pocklington step: `q^k ∣ (N - 1)` and `(q^k)^2 > N` with witness `a`. -/
theorem pocklington_one {N q k a : Nat}
    (hN1 : 1 < N) (hNlt : N < 2 ^ 260) (hq : IsPrimeNat q) (hk : 0 < k)
    (hDvd : (N - 1) % q ^ k = 0) (hSq : N < q ^ k * q ^ k)
    (hW1 : powMod a (N - 1) N = 1)
    (hW2 : Nat.gcd (powMod a ((N - 1) / q) N + N - 1) N = 1) :
    IsPrimeNat N := by
  apply Classical.byContradiction; intro hNot
  obtain ⟨r, hrP, hrN, hrSq⟩ := exists_prime_divisor_le_sqrt hN1 hNot
  have hDiv := nminus1_witness_to_prime_div hN1 hNlt hrP hrN hq hk (Nat.dvd_of_mod_eq_zero hDvd) hW1 hW2
  have hLe : q ^ k ≤ r - 1 := Nat.le_of_dvd (by have := hrP.1; omega) hDiv
  have hSqLe : q ^ k * q ^ k ≤ r * r := Nat.mul_le_mul (by omega) (by omega)
  omega

/-- Two-factor Pocklington step: coprime `q1^k1, q2^k2 ∣ (N - 1)` with `(q1^k1 * q2^k2)^2 > N`. -/
theorem pocklington_two {N q1 k1 a1 q2 k2 a2 : Nat}
    (hN1 : 1 < N) (hNlt : N < 2 ^ 260)
    (hq1 : IsPrimeNat q1) (hk1 : 0 < k1) (hDvd1 : (N - 1) % q1 ^ k1 = 0)
    (hW11 : powMod a1 (N - 1) N = 1) (hW12 : Nat.gcd (powMod a1 ((N - 1) / q1) N + N - 1) N = 1)
    (hq2 : IsPrimeNat q2) (hk2 : 0 < k2) (hDvd2 : (N - 1) % q2 ^ k2 = 0)
    (hW21 : powMod a2 (N - 1) N = 1) (hW22 : Nat.gcd (powMod a2 ((N - 1) / q2) N + N - 1) N = 1)
    (hCop : Nat.gcd (q1 ^ k1) (q2 ^ k2) = 1)
    (hSq : N < (q1 ^ k1 * q2 ^ k2) * (q1 ^ k1 * q2 ^ k2)) :
    IsPrimeNat N := by
  apply Classical.byContradiction; intro hNot
  obtain ⟨r, hrP, hrN, hrSq⟩ := exists_prime_divisor_le_sqrt hN1 hNot
  have h1 := nminus1_witness_to_prime_div hN1 hNlt hrP hrN hq1 hk1 (Nat.dvd_of_mod_eq_zero hDvd1) hW11 hW12
  have h2 := nminus1_witness_to_prime_div hN1 hNlt hrP hrN hq2 hk2 (Nat.dvd_of_mod_eq_zero hDvd2) hW21 hW22
  have hProd := coprime_mul_dvd hCop h1 h2
  have hLe : q1 ^ k1 * q2 ^ k2 ≤ r - 1 := Nat.le_of_dvd (by have := hrP.1; omega) hProd
  have hSqLe : (q1 ^ k1 * q2 ^ k2) * (q1 ^ k1 * q2 ^ k2) ≤ r * r := Nat.mul_le_mul (by omega) (by omega)
  omega

/-- Three-factor Pocklington step (for `29047611873442575647497758179`). -/
theorem pocklington_three {N q1 k1 a1 q2 k2 a2 q3 k3 a3 : Nat}
    (hN1 : 1 < N) (hNlt : N < 2 ^ 260)
    (hq1 : IsPrimeNat q1) (hk1 : 0 < k1) (hDvd1 : (N - 1) % q1 ^ k1 = 0)
    (hW11 : powMod a1 (N - 1) N = 1) (hW12 : Nat.gcd (powMod a1 ((N - 1) / q1) N + N - 1) N = 1)
    (hq2 : IsPrimeNat q2) (hk2 : 0 < k2) (hDvd2 : (N - 1) % q2 ^ k2 = 0)
    (hW21 : powMod a2 (N - 1) N = 1) (hW22 : Nat.gcd (powMod a2 ((N - 1) / q2) N + N - 1) N = 1)
    (hq3 : IsPrimeNat q3) (hk3 : 0 < k3) (hDvd3 : (N - 1) % q3 ^ k3 = 0)
    (hW31 : powMod a3 (N - 1) N = 1) (hW32 : Nat.gcd (powMod a3 ((N - 1) / q3) N + N - 1) N = 1)
    (hCop12 : Nat.gcd (q1 ^ k1) (q2 ^ k2) = 1)
    (hCop123 : Nat.gcd (q1 ^ k1 * q2 ^ k2) (q3 ^ k3) = 1)
    (hSq : N < (q1 ^ k1 * q2 ^ k2 * q3 ^ k3) * (q1 ^ k1 * q2 ^ k2 * q3 ^ k3)) :
    IsPrimeNat N := by
  apply Classical.byContradiction; intro hNot
  obtain ⟨r, hrP, hrN, hrSq⟩ := exists_prime_divisor_le_sqrt hN1 hNot
  have h1 := nminus1_witness_to_prime_div hN1 hNlt hrP hrN hq1 hk1 (Nat.dvd_of_mod_eq_zero hDvd1) hW11 hW12
  have h2 := nminus1_witness_to_prime_div hN1 hNlt hrP hrN hq2 hk2 (Nat.dvd_of_mod_eq_zero hDvd2) hW21 hW22
  have h3 := nminus1_witness_to_prime_div hN1 hNlt hrP hrN hq3 hk3 (Nat.dvd_of_mod_eq_zero hDvd3) hW31 hW32
  have hProd := coprime_mul_dvd hCop123 (coprime_mul_dvd hCop12 h1 h2) h3
  have hLe : q1 ^ k1 * q2 ^ k2 * q3 ^ k3 ≤ r - 1 := Nat.le_of_dvd (by have := hrP.1; omega) hProd
  have hLeR : q1 ^ k1 * q2 ^ k2 * q3 ^ k3 ≤ r := by omega
  have hSqLe := Nat.mul_le_mul hLeR hLeR
  omega

-- 7-node all-base-2 Pocklington primality certificate for `CURVE_N`!
private theorem prime_2 : IsPrimeNat 2 := checkSmallPrime_sound 2 (by decide +kernel)
private theorem prime_293 : IsPrimeNat 293 := checkSmallPrime_sound 293 (by decide +kernel)
private theorem prime_1871 : IsPrimeNat 1871 := checkSmallPrime_sound 1871 (by decide +kernel)
private theorem prime_4051 : IsPrimeNat 4051 := checkSmallPrime_sound 4051 (by decide +kernel)
private theorem prime_9349 : IsPrimeNat 9349 := checkSmallPrime_sound 9349 (by decide +kernel)

private theorem prime_1627771 : IsPrimeNat 1627771 :=
  pocklington_one (q := 1871) (k := 1) (a := 2)
    (by decide +kernel) (by decide +kernel) prime_1871 (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)

private theorem prime_297159362677 : IsPrimeNat 297159362677 :=
  pocklington_one (q := 1627771) (k := 1) (a := 2)
    (by decide +kernel) (by decide +kernel) prime_1627771 (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)

private theorem prime_29047611873442575647497758179 :
    IsPrimeNat 29047611873442575647497758179 :=
  pocklington_three
    (q1 := 297159362677) (k1 := 1) (a1 := 2)
    (q2 := 293) (k2 := 1) (a2 := 2)
    (q3 := 2) (k3 := 1) (a3 := 2)
    (by decide +kernel) (by decide +kernel)
    prime_297159362677 (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)
    prime_293 (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)
    prime_2 (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel)

private theorem prime_341948486974166000522343609283189 :
    IsPrimeNat 341948486974166000522343609283189 :=
  pocklington_one (q := 29047611873442575647497758179) (k := 1) (a := 2)
    (by decide +kernel) (by decide +kernel) prime_29047611873442575647497758179 (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)

private theorem prime_44706919 : IsPrimeNat 44706919 :=
  pocklington_one (q := 9349) (k := 1) (a := 2)
    (by decide +kernel) (by decide +kernel) prime_9349 (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)

private theorem prime_174723607534414371449 : IsPrimeNat 174723607534414371449 :=
  pocklington_two
    (q1 := 44706919) (k1 := 1) (a1 := 2)
    (q2 := 4051) (k2 := 1) (a2 := 2)
    (by decide +kernel) (by decide +kernel)
    prime_44706919 (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)
    prime_4051 (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)
    (by decide +kernel) (by decide +kernel)

/-- **Wave 49a Headline Theorem 1 (`isPrimeNat_curveN` / `prime_curveN`):**
Unconditional, zero-axiom, zero-`native_decide` primality proof of secp256k1's group order
`CURVE_N` via a 7-node Pocklington certificate! -/
theorem isPrimeNat_curveN : IsPrimeNat CURVE_N.toNat := by
  have hVal : CURVE_N.toNat =
      115792089237316195423570985008687907852837564279074904382605163141518161494337 := by
    unfold CURVE_N; decide +kernel
  rw [hVal]
  exact pocklington_two
    (q1 := 341948486974166000522343609283189) (k1 := 1) (a1 := 2)
    (q2 := 174723607534414371449) (k2 := 1) (a2 := 2)
    (by decide +kernel) (by decide +kernel)
    prime_341948486974166000522343609283189 (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)
    prime_174723607534414371449 (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)
    (by decide +kernel) (by decide +kernel)

/-- Unconditional proof of `Secp256k1GroupLaw.CurveNPrime` (zero axioms, zero `native_decide`). -/
theorem prime_curveN : CurveNPrime := isPrimeNat_curveN.2

/-! ## 5. Quadratic Ring `(Z/mZ)[√D]`, Morrison `N + 1`, & BLS Combined Primality for `FIELD_P` -/

/-- Element `(a, b)` of `(Z/mZ)[√D]` representing `a + b√D`. -/
abbrev QElem := Nat × Nat

def qAdd (m : Nat) (x y : QElem) : QElem :=
  ((x.1 + y.1) % m, (x.2 + y.2) % m)

def qMul (m D : Nat) (x y : QElem) : QElem :=
  ((x.1 * y.1 + (x.2 * y.2 % m) * D) % m, (x.1 * y.2 + x.2 * y.1) % m)

def qNorm (m : Nat) (x : QElem) : QElem := (x.1 % m, x.2 % m)

def qPowNat (m D : Nat) (u : QElem) : Nat → QElem
  | 0 => (1 % m, 0)
  | e + 1 => qMul m D (qPowNat m D u e) u

def qPowLoop (m D : Nat) : Nat → QElem → Nat → QElem → QElem
  | 0, _, _, acc => acc
  | fuel + 1, b, e, acc =>
      if e == 0 then acc
      else
        let acc' := if e % 2 == 1 then qMul m D acc b else acc
        qPowLoop m D fuel (qMul m D b b) (e / 2) acc'

def qPow (m D : Nat) (u : QElem) (e : Nat) : QElem :=
  qPowLoop m D 260 (qNorm m u) e (1 % m, 0)

private theorem qMul_comm (m D : Nat) (x y : QElem) : qMul m D x y = qMul m D y x := by
  unfold qMul; apply Prod.ext <;> simp only
  · congr 1; rw [Nat.mul_comm x.1 y.1, Nat.mul_comm x.2 y.2]
  · congr 1; rw [Nat.mul_comm x.1 y.2, Nat.mul_comm x.2 y.1, Nat.add_comm]

private theorem qMul_norm_left (m D : Nat) (x y : QElem) :
    qMul m D (qNorm m x) y = qMul m D x y := by
  unfold qMul qNorm; refine Prod.ext ?_ ?_ <;> dsimp only
  · have h1 : (x.1 % m * y.1) % m = (x.1 * y.1) % m := by
      rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
    have h2 : (x.2 % m * y.2) % m = (x.2 * y.2) % m := by
      rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
    rw [h2, Nat.add_mod, h1, ← Nat.add_mod]
  · rw [Nat.add_mod, Nat.mul_mod (x.1 % m), Nat.mod_mod, ← Nat.mul_mod,
        Nat.mul_mod (x.2 % m), Nat.mod_mod, ← Nat.mul_mod, ← Nat.add_mod]

private theorem qMul_norm_right (m D : Nat) (x y : QElem) :
    qMul m D x (qNorm m y) = qMul m D x y := by
  rw [qMul_comm, qMul_norm_left, qMul_comm]

private theorem qMul_assoc (m D : Nat) (x y z : QElem) :
    qMul m D (qMul m D x y) z = qMul m D x (qMul m D y z) := by
  have h1 : ∀ a b c : Nat, ((a % m) * b + c) % m = (a * b + c) % m := fun a b c => by
    rw [Nat.add_mod, Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod, ← Nat.add_mod]
  have h2 : ∀ a b c : Nat, (a + (b % m) * c) % m = (a + b * c) % m := fun a b c => by
    rw [Nat.add_mod, Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod, ← Nat.add_mod]
  have h3 : ∀ a b c : Nat, (a * (b % m) + c) % m = (a * b + c) % m := fun a b c => by
    rw [Nat.add_mod, Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod, ← Nat.add_mod]
  have h4 : ∀ a b c : Nat, (a + b * (c % m)) % m = (a + b * c) % m := fun a b c => by
    rw [Nat.add_mod, Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod, ← Nat.add_mod]
  have hML : ∀ a b : Nat, ((a % m) * b) % m = (a * b) % m := fun a b => by
    rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
  have hMR : ∀ a b : Nat, (a * (b % m)) % m = (a * b) % m := fun a b => by
    rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
  unfold qMul; refine Prod.ext ?_ ?_ <;> dsimp only
  · rw [h1, h2, h3, h2]
    have hML2 : ∀ a b c : Nat, ((a % m) * b * c) % m = (a * b * c) % m := fun a b c => by
      calc ((a % m) * b * c) % m
          = ((((a % m) * b) % m) * (c % m)) % m := Nat.mul_mod _ _ _
        _ = ((a * b % m) * (c % m)) % m := by rw [hML a b]
        _ = (a * b * c) % m := (Nat.mul_mod _ _ _).symm
    have hMR2 : ∀ a b c : Nat, (a * (b % m) * c) % m = (a * b * c) % m := fun a b c => by
      calc (a * (b % m) * c) % m
          = (((a * (b % m)) % m) * (c % m)) % m := Nat.mul_mod _ _ _
        _ = ((a * b % m) * (c % m)) % m := by rw [hMR a b]
        _ = (a * b * c) % m := (Nat.mul_mod _ _ _).symm
    have hL : ((x.1 * y.1 + (x.2 * y.2 % m) * D) * z.1 + (x.1 * y.2 + x.2 * y.1) % m * z.2 * D) % m =
        ((x.1 * y.1 + x.2 * y.2 * D) * z.1 + (x.1 * y.2 + x.2 * y.1) * z.2 * D) % m := by
      rw [Nat.add_mod, Nat.mul_mod _ z.1, h2, ← Nat.mul_mod, hML2, ← Nat.add_mod]
    have hR : (x.1 * (y.1 * z.1 + (y.2 * z.2 % m) * D) + x.2 * ((y.1 * z.2 + y.2 * z.1) % m) * D) % m =
        (x.1 * (y.1 * z.1 + y.2 * z.2 * D) + x.2 * (y.1 * z.2 + y.2 * z.1) * D) % m := by
      rw [Nat.add_mod, Nat.mul_mod x.1, h2, ← Nat.mul_mod, hMR2, ← Nat.add_mod]
    rw [hL, hR]; congr 1
    simp only [Nat.add_mul, Nat.mul_add]
    have a1 : x.1 * y.1 * z.1 = x.1 * (y.1 * z.1) := by ac_rfl
    have a2 : x.2 * y.2 * D * z.1 = x.2 * (y.2 * z.1) * D := by ac_rfl
    have a3 : x.1 * y.2 * z.2 * D = x.1 * (y.2 * z.2 * D) := by ac_rfl
    have a4 : x.2 * y.1 * z.2 * D = x.2 * (y.1 * z.2) * D := by ac_rfl
    rw [a1, a2, a3, a4]; omega
  · rw [h1, h2, h3, h4]
    have hL : ((x.1 * y.1 + (x.2 * y.2 % m) * D) * z.2 + (x.1 * y.2 + x.2 * y.1) * z.1) % m =
        ((x.1 * y.1 + x.2 * y.2 * D) * z.2 + (x.1 * y.2 + x.2 * y.1) * z.1) % m := by
      rw [Nat.add_mod, Nat.mul_mod _ z.2, h2, ← Nat.mul_mod, ← Nat.add_mod]
    have hR : (x.1 * (y.1 * z.2 + y.2 * z.1) + x.2 * (y.1 * z.1 + (y.2 * z.2 % m) * D)) % m =
        (x.1 * (y.1 * z.2 + y.2 * z.1) + x.2 * (y.1 * z.1 + y.2 * z.2 * D)) % m := by
      rw [Nat.add_mod, Nat.mul_mod x.2, h2, ← Nat.mul_mod, ← Nat.add_mod]
    rw [hL, hR]; congr 1
    simp only [Nat.add_mul, Nat.mul_add]
    have b1 : x.1 * y.1 * z.2 = x.1 * (y.1 * z.2) := by ac_rfl
    have b2 : x.2 * y.2 * D * z.2 = x.2 * (y.2 * z.2 * D) := by ac_rfl
    have b3 : x.1 * y.2 * z.1 = x.1 * (y.2 * z.1) := by ac_rfl
    have b4 : x.2 * y.1 * z.1 = x.2 * (y.1 * z.1) := by ac_rfl
    rw [b1, b2, b3, b4]; omega

private theorem qMul_one_left (m D : Nat) (x : QElem) :
    qMul m D (1 % m, 0) x = qNorm m x := by
  unfold qMul qNorm; apply Prod.ext <;> dsimp only
  · rw [Nat.zero_mul, Nat.zero_mod, Nat.zero_mul, Nat.add_zero, Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod, Nat.one_mul]
  · rw [Nat.zero_mul, Nat.add_zero, Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod, Nat.one_mul]

private theorem qMul_one_right (m D : Nat) (x : QElem) :
    qMul m D x (1 % m, 0) = qNorm m x := by
  rw [qMul_comm, qMul_one_left]

private theorem qPowNat_norm (m D : Nat) (u : QElem) :
    ∀ e, qNorm m (qPowNat m D u e) = qPowNat m D u e
  | 0 => by simp [qPowNat, qNorm]
  | _ + 1 => by simp [qPowNat, qMul, qNorm]

private theorem qPowNat_add (m D : Nat) (u : QElem) (a : Nat) :
    ∀ b, qPowNat m D u (a + b) = qMul m D (qPowNat m D u a) (qPowNat m D u b)
  | 0 => by rw [Nat.add_zero, qPowNat, qMul_one_right, qPowNat_norm]
  | b + 1 => by rw [← Nat.add_assoc, qPowNat, qPowNat_add m D u a b, qMul_assoc]; rfl

private theorem qPowNat_mul (m D : Nat) (u : QElem) (a : Nat) :
    ∀ b, qPowNat m D u (a * b) = qPowNat m D (qPowNat m D u a) b
  | 0 => rfl
  | b + 1 => by rw [Nat.mul_succ, qPowNat_add, qPowNat_mul m D u a b]; rfl

private theorem qPowNat_norm_base (m D : Nat) (u : QElem) :
    ∀ e, qPowNat m D (qNorm m u) e = qPowNat m D u e
  | 0 => rfl
  | e + 1 => by simp only [qPowNat, qPowNat_norm_base m D u e, qMul_norm_right]

private theorem qPowLoop_spec (m D : Nat) :
    ∀ (fuel : Nat) (b : QElem) (e : Nat) (acc : QElem), e < 2 ^ fuel → qNorm m acc = acc →
      qPowLoop m D fuel b e acc = qMul m D acc (qPowNat m D b e)
  | 0, b, e, acc, hlt, hAcc => by
      have he : e = 0 := by simp at hlt; omega
      subst he; simp [qPowLoop, qPowNat, qMul_one_right, hAcc]
  | fuel + 1, b, e, acc, hlt, hAcc => by
      unfold qPowLoop
      by_cases h0 : e = 0
      · subst h0; simp [qPowNat, qMul_one_right, hAcc]
      · have hNe : (e == 0) = false := beq_false_of_ne h0
        simp only [hNe, Bool.false_eq_true, ↓reduceIte]
        have hHalf : e / 2 < 2 ^ fuel := by
          have : 2 ^ (fuel + 1) = 2 * 2 ^ fuel := by rw [Nat.pow_succ, Nat.mul_comm]
          omega
        have hSqPow : qPowNat m D (qMul m D b b) (e / 2) = qPowNat m D b (2 * (e / 2)) := by
          rw [qPowNat_mul]
          have h2 : qPowNat m D b 2 = qMul m D b b := by
            simp only [qPowNat, qMul_one_left, qMul_norm_left]
          rw [h2]
        by_cases hOdd : e % 2 = 1
        · have hOddB : (e % 2 == 1) = true := beq_iff_eq.mpr hOdd
          simp only [hOddB, ↓reduceIte]
          have hNormA : qNorm m (qMul m D acc b) = qMul m D acc b := by simp [qMul, qNorm]
          rw [qPowLoop_spec m D fuel (qMul m D b b) (e / 2) (qMul m D acc b) hHalf hNormA]
          rw [hSqPow, qMul_assoc]
          have hE : e = 1 + 2 * (e / 2) := by omega
          conv => rhs; rw [hE, qPowNat_add]
          have h1 : qPowNat m D b 1 = qNorm m b := by simp [qPowNat, qMul_one_left]
          rw [h1, qMul_norm_left]
        · have hOddB : (e % 2 == 1) = false := beq_false_of_ne hOdd
          simp only [hOddB, Bool.false_eq_true, ↓reduceIte]
          rw [qPowLoop_spec m D fuel (qMul m D b b) (e / 2) acc hHalf hAcc, hSqPow]
          have hE : e = 2 * (e / 2) := by omega
          conv => rhs; rw [hE]

theorem qPow_spec {m D : Nat} (u : QElem) {e : Nat} (he : e < 2 ^ 260) :
    qPow m D u e = qPowNat m D u e := by
  unfold qPow
  rw [qPowLoop_spec m D 260 (qNorm m u) e (1 % m, 0) he (by simp [qNorm])]
  rw [qMul_one_left, qPowNat_norm, qPowNat_norm_base]

private theorem qNorm_mod_dvd {N r : Nat} (hrN : r ∣ N) (x : QElem) :
    qNorm r (qNorm N x) = qNorm r x := by
  simp [qNorm, Nat.mod_mod_of_dvd _ hrN]

private theorem qMul_mod_dvd {N r D : Nat} (hrN : r ∣ N) (x y : QElem) :
    qNorm r (qMul N D x y) = qMul r D x y := by
  unfold qNorm qMul; refine Prod.ext ?_ ?_ <;> dsimp only
  · have h2 : ((x.2 * y.2 % N) * D) % r = ((x.2 * y.2 % r) * D) % r := by
      calc ((x.2 * y.2 % N) * D) % r
          = ((x.2 * y.2 % N % r) * (D % r)) % r := Nat.mul_mod _ _ _
        _ = ((x.2 * y.2 % r) * (D % r)) % r := by rw [Nat.mod_mod_of_dvd _ hrN]
        _ = ((x.2 * y.2 % r % r) * (D % r)) % r := by rw [Nat.mod_mod]
        _ = ((x.2 * y.2 % r) * D) % r := (Nat.mul_mod _ _ _).symm
    rw [Nat.mod_mod_of_dvd _ hrN, Nat.add_mod, h2, ← Nat.add_mod]
  · exact Nat.mod_mod_of_dvd _ hrN

private theorem qPowNat_mod_dvd {N r D : Nat} (hrN : r ∣ N) (u : QElem) :
    ∀ e, qNorm r (qPowNat N D u e) = qPowNat r D u e
  | 0 => by simp [qPowNat, qNorm, Nat.mod_mod_of_dvd _ hrN]
  | e + 1 => by
      simp only [qPowNat]
      rw [qMul_mod_dvd hrN, ← qMul_norm_left, qPowNat_mod_dvd hrN u e]

private theorem qAdd_comm (m : Nat) (x y : QElem) : qAdd m x y = qAdd m y x := by
  unfold qAdd; apply Prod.ext <;> dsimp only <;> rw [Nat.add_comm]

private theorem qAdd_assoc (m : Nat) (x y z : QElem) :
    qAdd m (qAdd m x y) z = qAdd m x (qAdd m y z) := by
  unfold qAdd; apply Prod.ext <;> dsimp only
  · rw [Nat.add_mod ((x.1 + y.1) % m), Nat.mod_mod, ← Nat.add_mod,
        Nat.add_mod x.1, Nat.mod_mod, ← Nat.add_mod, Nat.add_assoc]
  · rw [Nat.add_mod ((x.2 + y.2) % m), Nat.mod_mod, ← Nat.add_mod,
        Nat.add_mod x.2, Nat.mod_mod, ← Nat.add_mod, Nat.add_assoc]

private theorem qAdd_norm_left (m : Nat) (x y : QElem) : qAdd m (qNorm m x) y = qAdd m x y := by
  unfold qAdd qNorm; apply Prod.ext <;> dsimp only <;> rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod]

private theorem qAdd_norm_right (m : Nat) (x y : QElem) : qAdd m x (qNorm m y) = qAdd m x y := by
  rw [qAdd_comm, qAdd_norm_left, qAdd_comm]

private theorem qMul_add_right (m D : Nat) (x y z : QElem) :
    qMul m D (qAdd m x y) z = qAdd m (qMul m D x z) (qMul m D y z) := by
  have hM : ∀ a b : Nat, ((a % m) * b) % m = (a * b) % m := fun a b => by
    rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
  have hA : ∀ a b : Nat, (a + b % m) % m = (a + b) % m := fun a b => by
    rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod]
  have hAL : ∀ a b : Nat, (a % m + b) % m = (a + b) % m := fun a b => by
    rw [Nat.add_mod, Nat.mod_mod, ← Nat.add_mod]
  have hM2 : ∀ a b c : Nat, (a + (b % m) * c) % m = (a + b * c) % m := fun a b c => by
    rw [Nat.add_mod, hM, ← Nat.add_mod]
  unfold qMul qAdd; refine Prod.ext ?_ ?_ <;> dsimp only
  · have hL : ((x.1 + y.1) % m * z.1 + ((x.2 + y.2) % m * z.2 % m) * D) % m =
        ((x.1 + y.1) * z.1 + (x.2 + y.2) * z.2 * D) % m := by
      have h2 : ((x.2 + y.2) % m * z.2 % m * D) % m = ((x.2 + y.2) * z.2 * D) % m := by
        calc ((x.2 + y.2) % m * z.2 % m * D) % m
            = (((x.2 + y.2) % m * z.2 % m % m) * (D % m)) % m := Nat.mul_mod _ _ _
          _ = (((x.2 + y.2) % m * z.2 % m) * (D % m)) % m := by rw [Nat.mod_mod]
          _ = (((x.2 + y.2) * z.2 % m) * (D % m)) % m := by rw [hM (x.2 + y.2) z.2]
          _ = ((x.2 + y.2) * z.2 * D) % m := (Nat.mul_mod _ _ _).symm
      rw [Nat.add_mod, hM, h2, ← Nat.add_mod]
    have hR : ((x.1 * z.1 + (x.2 * z.2 % m) * D) % m + (y.1 * z.1 + (y.2 * z.2 % m) * D) % m) % m =
        ((x.1 * z.1 + x.2 * z.2 * D) + (y.1 * z.1 + y.2 * z.2 * D)) % m := by
      rw [hAL, hA, Nat.add_mod, hM2, hM2, ← Nat.add_mod]
    rw [hL, hR]; congr 1; simp only [Nat.add_mul]; omega
  · rw [hAL, hA, Nat.add_mod ((x.1 + y.1) % m * z.2), hM, hM, ← Nat.add_mod]
    congr 1; simp only [Nat.add_mul]; omega

private theorem qMul_add_left (m D : Nat) (x y z : QElem) :
    qMul m D x (qAdd m y z) = qAdd m (qMul m D x y) (qMul m D x z) := by
  rw [qMul_comm, qMul_add_right, qMul_comm, qMul_comm m D z x]

private def qScale (m : Nat) (c : Nat) (x : QElem) : QElem :=
  ((c * x.1) % m, (c * x.2) % m)

private theorem qScale_eq_mul (m D c : Nat) (x : QElem) :
    qScale m c x = qMul m D (c, 0) x := by
  simp [qScale, qMul]

private theorem qAdd_zero_left (m : Nat) (x : QElem) : qAdd m (0, 0) x = qNorm m x := by
  simp [qAdd, qNorm]

private theorem qAdd_zero_right (m : Nat) (x : QElem) : qAdd m x (0, 0) = qNorm m x := by
  simp [qAdd, qNorm]

private theorem qScale_add (m c1 c2 : Nat) (x : QElem) :
    qAdd m (qScale m c1 x) (qScale m c2 x) = qScale m (c1 + c2) x := by
  unfold qAdd qScale; apply Prod.ext <;>
    (simp only [← Nat.add_mod, ← Nat.add_mul])

private theorem qScale_mul_assoc (m D c : Nat) (x y : QElem) :
    qMul m D (qScale m c x) y = qScale m c (qMul m D x y) := by
  rw [qScale_eq_mul m D c x, qScale_eq_mul m D c _, qMul_assoc]

private def qBinomSum (m D : Nat) (x y : QElem) (n : Nat) : Nat → QElem
  | 0 => qScale m (binomP n 0) (qMul m D (qPowNat m D x 0) (qPowNat m D y n))
  | k + 1 => qAdd m (qBinomSum m D x y n k)
      (qScale m (binomP n (k + 1)) (qMul m D (qPowNat m D x (k + 1)) (qPowNat m D y (n - (k + 1)))))

private theorem qBinomSum_eq (m D : Nat) (x y : QElem) :
    ∀ n : Nat, qPowNat m D (qAdd m x y) n = qBinomSum m D x y n n
  | 0 => by simp [qPowNat, qBinomSum, binomP, qScale, qMul]
  | n + 1 => by
      rw [qPowNat, qBinomSum_eq m D x y n]
      have hDist : ∀ k, k ≤ n →
          qMul m D (qBinomSum m D x y n k) (qAdd m x y) =
          qAdd m (qBinomSum m D x y (n + 1) k)
            (qScale m (binomP n k) (qMul m D (qPowNat m D x (k + 1)) (qPowNat m D y (n - k)))) := by
        intro k
        induction k with
        | zero =>
            intro _
            simp only [qBinomSum, binomP, Nat.sub_zero, qPowNat, qMul_one_left, qPowNat_norm]
            rw [qScale_mul_assoc, qMul_add_left]
            have hScale1 : ∀ z, qScale m 1 z = qNorm m z := fun z => by simp [qScale, qNorm]
            rw [hScale1, hScale1, hScale1, qAdd_norm_left, qAdd_norm_right, qAdd_comm]
            have hT1 : qMul m D (qPowNat m D y n) y = qPowNat m D y (n + 1) := rfl
            have hT2 : qMul m D (qPowNat m D y n) x = qMul m D (qNorm m x) (qPowNat m D y n) := by
              rw [qMul_comm, qMul_norm_left]
            have hNA : qNorm m (qAdd m (qPowNat m D y (n + 1)) (qMul m D (qNorm m x) (qPowNat m D y n))) =
                qAdd m (qPowNat m D y (n + 1)) (qMul m D (qNorm m x) (qPowNat m D y n)) := by
              simp [qAdd, qNorm]
            rw [hT1, hT2, hNA, qPowNat_norm]
        | succ k' ih =>
            intro hle
            simp only [qBinomSum]
            rw [qMul_add_right, ih (by omega)]
            have hStep :
                qMul m D (qScale m (binomP n (k' + 1)) (qMul m D (qPowNat m D x (k' + 1)) (qPowNat m D y (n - (k' + 1))))) (qAdd m x y) =
                qAdd m
                  (qScale m (binomP n (k' + 1)) (qMul m D (qPowNat m D x (k' + 1)) (qPowNat m D y (n - k'))))
                  (qScale m (binomP n (k' + 1)) (qMul m D (qPowNat m D x (k' + 2)) (qPowNat m D y (n - (k' + 1))))) := by
              rw [qScale_mul_assoc, qMul_add_left]
              have hScDist : ∀ c a b, qScale m c (qAdd m a b) = qAdd m (qScale m c a) (qScale m c b) := fun c a b => by
                rw [qScale_eq_mul m D c _, qScale_eq_mul m D c _, qScale_eq_mul m D c _, qMul_add_left]
              rw [hScDist, qAdd_comm]
              congr 2
              · have hSub : n - k' = (n - (k' + 1)) + 1 := by omega
                rw [qMul_assoc, hSub]; rfl
              · rw [qMul_assoc, qMul_comm m D _ x, ← qMul_assoc]; rfl
            rw [hStep]
            have hAssoc4 : ∀ a b c d : QElem,
                qAdd m (qAdd m a b) (qAdd m c d) = qAdd m (qAdd m a (qAdd m b c)) d := fun a b c d => by
              rw [qAdd_assoc, qAdd_assoc, qAdd_assoc]
            rw [hAssoc4, qScale_add]
            have hSub : n + 1 - (k' + 1) = n - k' := by omega
            rw [hSub]; rfl
      rw [hDist n (Nat.le_refl n)]
      simp only [qBinomSum, binomP_self, Nat.sub_self, qPowNat, qMul_one_right]

private theorem qBinomSum_mod_prime {r D : Nat} (hr : IsPrimeNat r) (x y : QElem) :
    ∀ k, k < r → qBinomSum r D x y r k = qPowNat r D y r
  | 0, _ => by
      simp only [qBinomSum, binomP, qPowNat, qMul_one_left, qPowNat_norm]
      have hN := qPowNat_norm r D y r
      have hS : qScale r 1 (qPowNat r D y r) = qNorm r (qPowNat r D y r) := by
        simp [qScale, qNorm]
      rw [hS, hN]
  | k + 1, hlt => by
      simp only [qBinomSum, qBinomSum_mod_prime hr x y k (by omega)]
      have hDvd : r ∣ binomP r (k + 1) := prime_dvd_binomP hr (k + 1) (Nat.succ_pos k) hlt
      have hZero : qScale r (binomP r (k + 1))
          (qMul r D (qPowNat r D x (k + 1)) (qPowNat r D y (r - (k + 1)))) = (0, 0) := by
        unfold qScale
        have h1 : (binomP r (k + 1) * (qMul r D (qPowNat r D x (k + 1)) (qPowNat r D y (r - (k + 1)))).1) % r = 0 :=
          Nat.mod_eq_zero_of_dvd (Nat.dvd_trans hDvd (Nat.dvd_mul_right _ _))
        have h2 : (binomP r (k + 1) * (qMul r D (qPowNat r D x (k + 1)) (qPowNat r D y (r - (k + 1)))).2) % r = 0 :=
          Nat.mod_eq_zero_of_dvd (Nat.dvd_trans hDvd (Nat.dvd_mul_right _ _))
        exact Prod.ext h1 h2
      rw [hZero, qAdd_zero_right, qPowNat_norm]

/-- Freshman's Dream in `(Z/rZ)[√D]` for any prime `r`: `(x + y)^r = x^r + y^r`. -/
theorem qFreshman_dream {r D : Nat} (hr : IsPrimeNat r) (x y : QElem) :
    qPowNat r D (qAdd r x y) r = qAdd r (qPowNat r D x r) (qPowNat r D y r) := by
  have hPos : 0 < r := by have := hr.1; omega
  obtain ⟨r', hr'⟩ : ∃ r', r = r' + 1 := ⟨r - 1, by omega⟩
  rw [qBinomSum_eq r D x y r]
  have hEqB : qBinomSum r D x y r r = qBinomSum r D x y r (r' + 1) := by congr 1
  rw [hEqB]
  simp only [qBinomSum, ← hr', binomP_self, Nat.sub_self, qPowNat, qMul_one_right]
  rw [qBinomSum_mod_prime hr x y r' (by omega), qAdd_comm]
  have hXR : qNorm r (qMul r D (qPowNat r D x r') x) = qPowNat r D x r := by
    have hPow : qPowNat r D x r = qMul r D (qPowNat r D x r') x := by
      have : qPowNat r D x r = qPowNat r D x (r' + 1) := by congr 1
      rw [this]; rfl
    rw [← hPow, qPowNat_norm]
  rw [hXR]
  have h1 : qScale r 1 (qPowNat r D x r) = qPowNat r D x r := by
    have hS : qScale r 1 (qPowNat r D x r) = qNorm r (qPowNat r D x r) := by simp [qScale, qNorm]
    rw [hS, qPowNat_norm]
  rw [h1]

private theorem qPowNat_fst_only (r D a : Nat) :
    ∀ e, qPowNat r D (a, 0) e = (a ^ e % r, 0)
  | 0 => rfl
  | e + 1 => by
      simp only [qPowNat, qPowNat_fst_only r D a e, qMul, Nat.zero_mul, Nat.mul_zero,
        Nat.add_zero, Nat.zero_mod]
      rw [Nat.pow_succ, Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]

private theorem qPowNat_snd_even (r D b : Nat) :
    ∀ k, qPowNat r D (0, b) (2 * k) = ((b ^ (2 * k) * D ^ k) % r, 0)
  | 0 => by simp [qPowNat]
  | k + 1 => by
      have h2 : 2 * (k + 1) = 2 * k + 2 := by omega
      rw [h2, qPowNat, qPowNat, qPowNat_snd_even r D b k]
      unfold qMul
      simp only [Nat.mul_zero, Nat.zero_mul, Nat.zero_add, Nat.add_zero, Nat.zero_mod]
      refine Prod.ext ?_ rfl
      dsimp only
      have hM : ∀ u v : Nat, ((u % r) * v) % r = (u * v) % r := fun u v => by
        rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
      have hInner : (b ^ (2 * k) * D ^ k % r * b % r * b) % r = (b ^ (2 * k) * D ^ k * b * b) % r := by
        calc (b ^ (2 * k) * D ^ k % r * b % r * b) % r
            = ((b ^ (2 * k) * D ^ k % r * b % r % r) * (b % r)) % r := Nat.mul_mod _ _ _
          _ = ((b ^ (2 * k) * D ^ k % r * b % r) * (b % r)) % r := by rw [Nat.mod_mod]
          _ = ((b ^ (2 * k) * D ^ k * b % r) * (b % r)) % r := by rw [hM (b ^ (2 * k) * D ^ k) b]
          _ = (b ^ (2 * k) * D ^ k * b * b) % r := (Nat.mul_mod _ _ _).symm
      rw [hM, Nat.mul_mod _ D, hInner, ← Nat.mul_mod]
      congr 1
      have hB : b ^ (2 * k + 2) = b ^ (2 * k) * b * b := by
        rw [Nat.pow_succ, Nat.pow_succ]
      have hD : D ^ (k + 1) = D ^ k * D := Nat.pow_succ D k
      rw [hB, hD]; ac_rfl

/-- **Frobenius on `(Z/rZ)[√D]` for any odd prime `r` with `¬(r ∣ D)` and norm-1 unit `u = (a, b)`
(`a² ≡ D·b² + 1 (mod r)`):**
Either `u^(r - 1) = (1, 0)` (when `D^((r-1)/2) ≡ 1 (mod r)`) OR `u^(r + 1) = (1, 0)`
(when `D^((r-1)/2) ≡ r - 1 (mod r)`)! -/
theorem qFrobenius_dichotomy {r D a b : Nat} (hr : IsPrimeNat r) (hOdd : r % 2 = 1)
    (hNdvdD : ¬(r ∣ D)) (hNorm1 : a * a % r = (D * (b * b) + 1) % r) :
    qPowNat r D (a, b) (r - 1) = (1, 0) ∨ qPowNat r D (a, b) (r + 1) = (1, 0) := by
  have hDecomp : qNorm r (a, b) = qAdd r (a, 0) (0, b) := by
    simp [qNorm, qAdd]
  have hFrob : qPowNat r D (a, b) r = (a % r, (b * D ^ ((r - 1) / 2)) % r) := by
    rw [← qPowNat_norm_base, hDecomp, qFreshman_dream hr (a, 0) (0, b)]
    rw [qPowNat_fst_only, fermat_little_pow hr a]
    have hR : r = 2 * ((r - 1) / 2) + 1 := by omega
    have hSndR : qPowNat r D (0, b) r = qPowNat r D (0, b) (2 * ((r - 1) / 2) + 1) := by
      congr 1
    rw [hSndR, qPowNat, qPowNat_snd_even]
    unfold qMul qAdd
    simp only [Nat.mul_zero, Nat.zero_mul, Nat.zero_add, Nat.add_zero, Nat.zero_mod, Nat.mod_mod]
    refine Prod.ext rfl ?_
    dsimp only
    rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
    have hB : b ^ (2 * ((r - 1) / 2)) * D ^ ((r - 1) / 2) * b = b ^ r * D ^ ((r - 1) / 2) := by
      have hPowR : b ^ r = b ^ (2 * ((r - 1) / 2)) * b := by
        have hE : b ^ r = b ^ (2 * ((r - 1) / 2) + 1) := congrArg (b ^ ·) hR
        rw [hE, Nat.pow_succ]
      rw [hPowR]; ac_rfl
    rw [hB, Nat.mul_mod, fermat_little_pow hr b, ← Nat.mul_mod]
  -- Now `s := D^((r-1)/2) % r` satisfies `s^2 ≡ 1 (mod r)`, hence `s = 1` or `s = r - 1`!
  let s := D ^ ((r - 1) / 2) % r
  have hS2 : s * s % r = 1 := by
    calc s * s % r = (D ^ ((r - 1) / 2) * D ^ ((r - 1) / 2)) % r := by
            rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
      _ = D ^ (r - 1) % r := by rw [← Nat.pow_add, show (r - 1) / 2 + (r - 1) / 2 = r - 1 by omega]
      _ = 1 := fermat_little_nat hr hNdvdD
  have hS_dich : s = 1 ∨ s = r - 1 := by
    have hSLt : s < r := Nat.mod_lt _ (by have := hr.1; omega)
    have hDvd : r ∣ (s + 1) * (s - 1) := by
      cases hs : s with
      | zero => rw [hs] at hS2; simp at hS2
      | succ s' =>
          rw [hs] at hS2
          have hEq : (s' + 1 + 1) * (s' + 1 - 1) = (s' + 1) * (s' + 1) - 1 := by
            simp only [Nat.add_sub_cancel, Nat.add_mul, Nat.mul_add, Nat.one_mul, Nat.mul_one]
            omega
          rw [hEq]
          exact dvd_sub_one_of_mod_eq_one hr.1 (Nat.mul_pos (Nat.succ_pos s') (Nat.succ_pos s')) hS2
    rcases euclid_of_isPrimeNat hr (s + 1) (s - 1) hDvd with hPlus | hMinus
    · right
      have hLe : r ≤ s + 1 := Nat.le_of_dvd (Nat.succ_pos s) hPlus
      omega
    · left
      cases hs : s with
      | zero => rw [hs] at hS2; simp at hS2
      | succ s' =>
          cases s' with
          | zero => rfl
          | succ s'' =>
              exfalso
              rw [hs] at hMinus
              have hLe : r ≤ s'' + 1 := Nat.le_of_dvd (Nat.succ_pos s'') hMinus
              omega
  -- Conjugate `uBar := (a % r, (r - b % r) % r)` satisfies `u * uBar = (1, 0)`!
  let uBar : QElem := (a % r, (r - b % r) % r)
  have hInv : qMul r D (a, b) uBar = (1, 0) := by
    unfold qMul uBar
    have hBLt : b % r < r := Nat.mod_lt _ (by have := hr.1; omega)
    refine Prod.ext ?_ ?_ <;> dsimp only
    · have h1 : (a * (a % r) + (b * ((r - b % r) % r) % r) * D) % r = 1 := by
        have hSub : (b * ((r - b % r) % r) * D + D * (b * b)) % r = 0 := by
          have hMod : (b * ((r - b % r) % r)) % r = ((b % r) * (r - b % r)) % r := by
            calc (b * ((r - b % r) % r)) % r
                = ((b % r) * (((r - b % r) % r) % r)) % r := Nat.mul_mod _ _ _
              _ = ((b % r) * ((r - b % r) % r)) % r := by rw [Nat.mod_mod]
              _ = ((b % r % r) * ((r - b % r) % r)) % r := by rw [Nat.mod_mod]
              _ = ((b % r) * (r - b % r)) % r := (Nat.mul_mod _ _ _).symm
          rw [Nat.add_mod, Nat.mul_mod _ D, hMod, ← Nat.mul_mod,
              Nat.mul_mod D (b * b), Nat.mul_mod b b, ← Nat.mul_mod D, ← Nat.add_mod]
          have hFact : b % r * (r - b % r) * D + D * (b % r * (b % r)) = D * (b % r) * r := by
            have hE : (r - b % r) + b % r = r := Nat.sub_add_cancel (Nat.le_of_lt hBLt)
            calc b % r * (r - b % r) * D + D * (b % r * (b % r))
                = D * (b % r) * ((r - b % r) + b % r) := by
                    rw [Nat.mul_add]; congr 1 <;> ac_rfl
              _ = D * (b % r) * r := by rw [hE]
          rw [hFact, Nat.mul_mod_left]
        have hA : (a * (a % r)) % r = (D * (b * b) + 1) % r := by
          rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]; exact hNorm1
        rw [Nat.add_mod, hA, Nat.mul_mod _ D, Nat.mod_mod, ← Nat.mul_mod, ← Nat.add_mod]
        have hRearr : D * (b * b) + 1 + b * ((r - b % r) % r) * D =
            (b * ((r - b % r) % r) * D + D * (b * b)) + 1 := by omega
        rw [hRearr, Nat.add_mod, hSub, Nat.zero_add, Nat.mod_eq_of_lt hr.1, Nat.mod_eq_of_lt hr.1]
      exact h1
    · have h2 : (a * ((r - b % r) % r) + b * (a % r)) % r = 0 := by
        have hP1 : (a * ((r - b % r) % r)) % r = (a * (r - b % r)) % r := by
          rw [Nat.mul_mod, Nat.mod_mod, ← Nat.mul_mod]
        have hP2 : (b * (a % r)) % r = ((b % r) * a) % r := by
          calc (b * (a % r)) % r
              = ((b % r) * (a % r % r)) % r := Nat.mul_mod _ _ _
            _ = ((b % r) * (a % r)) % r := by rw [Nat.mod_mod]
            _ = ((b % r % r) * (a % r)) % r := by rw [Nat.mod_mod]
            _ = ((b % r) * a) % r := (Nat.mul_mod _ _ _).symm
        rw [Nat.add_mod, hP1, hP2, ← Nat.add_mod]
        have hEq : a * (r - b % r) + b % r * a = a * r := by
          have hE : (r - b % r) + b % r = r := Nat.sub_add_cancel (Nat.le_of_lt hBLt)
          calc a * (r - b % r) + b % r * a = a * ((r - b % r) + b % r) := by
                  rw [Nat.mul_add, Nat.mul_comm (b % r) a]
            _ = a * r := by rw [hE]
        rw [hEq, Nat.mul_mod_left]
      exact h2
  rcases hS_dich with hS1 | hSm1
  · left
    have hFr : qPowNat r D (a, b) r = qNorm r (a, b) := by
      rw [hFrob]; unfold qNorm; refine Prod.ext rfl ?_
      dsimp only
      rw [Nat.mul_mod, show D ^ ((r - 1) / 2) % r = 1 from hS1, Nat.mul_one, Nat.mod_mod]
    have hSplit : r = (r - 1) + 1 := by have := hr.1; omega
    have hPowSplit : qPowNat r D (a, b) r = qPowNat r D (a, b) ((r - 1) + 1) := by congr 1
    have hMul : qMul r D (qPowNat r D (a, b) r) uBar = qPowNat r D (a, b) (r - 1) := by
      rw [hPowSplit, qPowNat, qMul_assoc, hInv]
      have hOne : (1, 0) = (1 % r, 0) := by rw [Nat.mod_eq_of_lt hr.1]
      rw [hOne, qMul_one_right, qPowNat_norm]
    rw [← hMul, hFr, qMul_norm_left, hInv]
  · right
    have hFr : qPowNat r D (a, b) r = uBar := by
      rw [hFrob]; unfold uBar; refine Prod.ext rfl ?_
      dsimp only
      have hBLt : b % r < r := Nat.mod_lt _ (by have := hr.1; omega)
      rw [Nat.mul_mod, show D ^ ((r - 1) / 2) % r = r - 1 from hSm1]
      cases hB0 : b % r with
      | zero => simp [Nat.mod_self]
      | succ b' =>
          have hEq : (b' + 1) * (r - 1) = (r - (b' + 1)) + b' * r := by
            have hr1 : 1 ≤ r := by have := hr.1; omega
            rw [Nat.mul_sub, Nat.mul_one]
            have h1 : (b' + 1) * r = r + b' * r := by rw [Nat.add_mul, Nat.one_mul, Nat.add_comm]
            rw [h1]; omega
          rw [hEq, Nat.add_mul_mod_self_right]
    rw [qPowNat, hFr, qMul_comm, hInv]

private theorem qPowNat_gcd_eq_one {r D : Nat} {u : QElem} (hr : 1 < r) :
    ∀ (x y : Nat), qPowNat r D u x = (1, 0) → qPowNat r D u y = (1, 0) →
      qPowNat r D u (Nat.gcd x y) = (1, 0) := by
  intro x
  induction x using Nat.strongRecOn with
  | ind x ih =>
      intro y hx hy
      cases x with
      | zero => simpa [Nat.gcd_zero_left] using hy
      | succ x' =>
          have hMod : qPowNat r D u (y % (x' + 1)) = (1, 0) := by
            have hDiv : y = (x' + 1) * (y / (x' + 1)) + y % (x' + 1) := (Nat.div_add_mod y (x' + 1)).symm
            have hMult : qPowNat r D u ((x' + 1) * (y / (x' + 1))) = (1, 0) := by
              rw [qPowNat_mul, hx]
              induction (y / (x' + 1)) with
              | zero => simp [qPowNat, Nat.mod_eq_of_lt hr]
              | succ k ihk => simp [qPowNat, ihk, qMul, Nat.mod_eq_of_lt hr]
            rw [hDiv, qPowNat_add, hMult] at hy
            have h1 : qMul r D (1, 0) (qPowNat r D u (y % (x' + 1))) = qPowNat r D u (y % (x' + 1)) := by
              have hOne : (1, 0) = (1 % r, 0) := by rw [Nat.mod_eq_of_lt hr]
              rw [hOne, qMul_one_left, qPowNat_norm]
            rw [h1] at hy; exact hy
          rw [Nat.gcd_rec (x' + 1) y]
          exact ih (y % (x' + 1)) (Nat.mod_lt y (Nat.succ_pos x')) (x' + 1) hMod hx

private theorem qPowNat_mul_eq_one {r D d m : Nat} {u : QElem} (hr : 1 < r)
    (hd : qPowNat r D u d = (1, 0)) (hDvd : d ∣ m) : qPowNat r D u m = (1, 0) := by
  obtain ⟨k, rfl⟩ := hDvd
  rw [qPowNat_mul, hd]
  induction k with
  | zero => simp [qPowNat, Nat.mod_eq_of_lt hr]
  | succ k' ih => simp [qPowNat, ih, qMul, Nat.mod_eq_of_lt hr]

/-- Core Morrison prime-power divisibility lemma in `(Z/rZ)[√D]`:
if `r, q` are primes, `u^M = (1, 0)`, `u^E = (1, 0)`, `q^k ∣ M`, and `u^(M/q) ≠ (1, 0)`,
then `q^k ∣ E`! -/
theorem morrison_prime_pow_dvd {r D q k M E : Nat} {u : QElem}
    (hr : IsPrimeNat r) (hq : IsPrimeNat q) (hk : 0 < k) (hDvdM : q ^ k ∣ M)
    (hPowM : qPowNat r D u M = (1, 0)) (hPowE : qPowNat r D u E = (1, 0))
    (hPowNe : qPowNat r D u (M / q) ≠ (1, 0)) :
    q ^ k ∣ E := by
  let d := Nat.gcd M E
  have hPowD : qPowNat r D u d = (1, 0) := qPowNat_gcd_eq_one hr.1 M E hPowM hPowE
  have hDvdDM : d ∣ M := Nat.gcd_dvd_left M E
  have hDvdDE : d ∣ E := Nat.gcd_dvd_right M E
  obtain ⟨M', hM'⟩ := hDvdM
  let g := Nat.gcd d (q ^ k)
  rcases prime_pow_gcd_dichotomy hq k g (Nat.gcd_dvd_right d (q ^ k)) with hEq | ⟨_, hSub⟩
  · exact Nat.dvd_trans (hEq ▸ Nat.gcd_dvd_left d (q ^ k)) hDvdDE
  · exfalso
    have hDvdSub : d ∣ q ^ (k - 1) * M' := by
      have h1 : d ∣ g * M' := dvd_gcd_mul (hM' ▸ hDvdDM)
      exact Nat.dvd_trans h1 (Nat.mul_dvd_mul_right hSub M')
    have hMq : M / q = q ^ (k - 1) * M' := by
      have hQk : q ^ k = q * q ^ (k - 1) := by
        have hk1 : k = (k - 1) + 1 := by omega
        conv => lhs; rw [hk1, Nat.pow_succ, Nat.mul_comm]
      rw [hM', hQk, Nat.mul_assoc, Nat.mul_div_right _ (by have := hq.1; omega)]
    rw [← hMq] at hDvdSub
    exact hPowNe (qPowNat_mul_eq_one hr.1 hPowD hDvdSub)

/-- Helper: extract `qPowNat r D u ((N+1)/q) ≠ (1, 0)` from mod-`N` check
`Nat.gcd (qa + N - 1) N == 1 || Nat.gcd qb N == 1`. -/
private theorem nplus1_witness_ne_one {N r D q : Nat} {u : QElem}
    (hN1 : 1 < N) (hNlt : N + 1 < 2 ^ 260) (hr : IsPrimeNat r) (hrN : r ∣ N)
    (hCheck : let w := qPow N D u ((N + 1) / q)
              (Nat.gcd (w.1 + N - 1) N == 1) || (Nat.gcd w.2 N == 1) = true) :
    qPowNat r D u ((N + 1) / q) ≠ (1, 0) := by
  intro hEq
  let w := qPow N D u ((N + 1) / q)
  have hWSpec : w = qPowNat N D u ((N + 1) / q) :=
    qPow_spec u (by have : (N + 1) / q ≤ N + 1 := Nat.div_le_self _ _; omega)
  have hModR : qNorm r w = (1, 0) := by
    rw [hWSpec, qPowNat_mod_dvd hrN, hEq]
  have hW1R : w.1 % r = 1 := congrArg Prod.fst hModR
  have hW2R : w.2 % r = 0 := congrArg Prod.snd hModR
  simp only [Bool.or_eq_true, beq_iff_eq] at hCheck
  rcases hCheck with hG1 | hG2
  · have hDvdSub : r ∣ w.1 + N - 1 := by
      have hLHS : (w.1 + N) % r = 1 := by
        rw [Nat.add_mod, hW1R, Nat.mod_eq_zero_of_dvd hrN, Nat.add_zero, Nat.mod_eq_of_lt hr.1]
      exact dvd_sub_one_of_mod_eq_one hr.1 (by omega) hLHS
    have hDvdG : r ∣ Nat.gcd (w.1 + N - 1) N := Nat.dvd_gcd hDvdSub hrN
    rw [hG1] at hDvdG
    have := Nat.le_of_dvd (by omega) hDvdG
    have := hr.1; omega
  · have hDvdG : r ∣ Nat.gcd w.2 N := Nat.dvd_gcd (Nat.dvd_of_mod_eq_zero hW2R) hrN
    have hG2' : Nat.gcd w.2 N = 1 := of_decide_eq_true hG2
    rw [hG2'] at hDvdG
    have := Nat.le_of_dvd (by omega) hDvdG
    have := hr.1; omega

/-- Helper: from `N % 2 = 1`, `gcd D N = 1`, norm-1 `u = (a, b)` mod `N`, and `qPow N D u (N+1) = (1, 0)`,
deduce for any prime `r ∣ N` that `qPowNat r D u (N+1) = (1, 0)` and
`qPowNat r D u (r-1) = (1, 0) ∨ qPowNat r D u (r+1) = (1, 0)`. -/
private theorem nplus1_setup {N r D a b : Nat}
    (_hN1 : 1 < N) (hNlt : N + 1 < 2 ^ 260) (hOddN : N % 2 = 1)
    (hCopD : Nat.gcd D N = 1) (hNormN : a * a % N = (D * (b * b) + 1) % N)
    (hPowN : qPow N D (a, b) (N + 1) = (1, 0))
    (hr : IsPrimeNat r) (hrN : r ∣ N) :
    qPowNat r D (a, b) (N + 1) = (1, 0) ∧
    (qPowNat r D (a, b) (r - 1) = (1, 0) ∨ qPowNat r D (a, b) (r + 1) = (1, 0)) := by
  have hOddR : r % 2 = 1 := by
    apply Classical.byContradiction; intro hEven
    have h2R : 2 ∣ r := Nat.dvd_of_mod_eq_zero (by omega)
    have h2N : 2 ∣ N := Nat.dvd_trans h2R hrN
    have := Nat.mod_eq_zero_of_dvd h2N; omega
  have hNdvdD : ¬(r ∣ D) := by
    intro hD
    have hG := Nat.dvd_gcd hD hrN
    rw [hCopD] at hG
    have := Nat.le_of_dvd (by omega) hG; have := hr.1; omega
  have hNormR : a * a % r = (D * (b * b) + 1) % r := by
    rw [← Nat.mod_mod_of_dvd _ hrN, hNormN, Nat.mod_mod_of_dvd _ hrN]
  have hPowR : qPowNat r D (a, b) (N + 1) = (1, 0) := by
    have hSpec := qPow_spec (m := N) (D := D) (a, b) hNlt
    rw [hPowN] at hSpec
    have hM := qPowNat_mod_dvd hrN (D := D) (a, b) (N + 1)
    rw [← hSpec] at hM
    simpa [qNorm, Nat.mod_eq_of_lt hr.1] using hM.symm
  exact ⟨hPowR, qFrobenius_dichotomy hr hOddR hNdvdD hNormR⟩

/-- **Single-Factor Morrison `N + 1` Primality Theorem:**
When `q^k ∣ (N + 1)` and `(q^k - 1)² > N`, BOTH Frobenius branches (`q^k ∣ r - 1` AND
`q^k ∣ r + 1`) force `r ≥ q^k - 1 > √N`, proving `IsPrimeNat N` with ZERO quadratic reciprocity! -/
theorem morrison_one {N D a b q k : Nat}
    (hN1 : 1 < N) (hNlt : N + 1 < 2 ^ 260) (hOddN : N % 2 = 1)
    (hCopD : Nat.gcd D N = 1) (hNormN : a * a % N = (D * (b * b) + 1) % N)
    (hPowN : qPow N D (a, b) (N + 1) = (1, 0))
    (hq : IsPrimeNat q) (hk : 0 < k) (hDvd : (N + 1) % q ^ k = 0)
    (hSq : N < (q ^ k - 1) * (q ^ k - 1))
    (hCheck : let w := qPow N D (a, b) ((N + 1) / q)
              (Nat.gcd (w.1 + N - 1) N == 1) || (Nat.gcd w.2 N == 1) = true) :
    IsPrimeNat N := by
  apply Classical.byContradiction; intro hNot
  obtain ⟨r, hrP, hrN, hrSq⟩ := exists_prime_divisor_le_sqrt hN1 hNot
  obtain ⟨hPowR, hFrob⟩ := nplus1_setup hN1 hNlt hOddN hCopD hNormN hPowN hrP hrN
  have hNe := nplus1_witness_ne_one hN1 hNlt hrP hrN hCheck
  have hDiv : q ^ k ∣ (r - 1) ∨ q ^ k ∣ (r + 1) := by
    rcases hFrob with hM | hP
    · exact Or.inl (morrison_prime_pow_dvd hrP hq hk (Nat.dvd_of_mod_eq_zero hDvd) hPowR hM hNe)
    · exact Or.inr (morrison_prime_pow_dvd hrP hq hk (Nat.dvd_of_mod_eq_zero hDvd) hPowR hP hNe)
  have hRge : q ^ k - 1 ≤ r := by
    rcases hDiv with hM | hP
    · have := Nat.le_of_dvd (by have := hrP.1; omega) hM; omega
    · have := Nat.le_of_dvd (by omega) hP; omega
  have hSqLe := Nat.mul_le_mul hRge hRge
  omega

/-- **Brillhart–Lehmer–Selfridge Combined `N - 1` + `N + 1` CRT Primality Lemma:**
If every prime divisor `r ∣ N` satisfies `F1 ∣ (r - 1)` AND (`F2 ∣ (r - 1)` OR `F2 ∣ (r + 1)`),
and `L := F1 * F2 / gcd F1 F2` satisfies `L² > N` AND the unique CRT residue `r0 < L`
with `r0 % F1 = 1` and `(r0 + 1) % F2 = 0` ALSO satisfies `r0² > N`, then `IsPrimeNat N`! -/
theorem bls_crt_prime {N F1 F2 L r0 : Nat}
    (hN1 : 1 < N) (hF1Pos : 0 < F1) (_hF2Pos : 0 < F2)
    (hL : L = F1 * F2 / Nat.gcd F1 F2)
    (hLSq : N < L * L) (hr0Lt : r0 < L) (hr0Sq : N < r0 * r0)
    (hr0F1 : r0 % F1 = 1 % F1) (hr0F2 : (r0 + 1) % F2 = 0)
    (hProp : ∀ r, IsPrimeNat r → r ∣ N →
      F1 ∣ (r - 1) ∧ (F2 ∣ (r - 1) ∨ F2 ∣ (r + 1))) :
    IsPrimeNat N := by
  have hLcm : ∀ a b : Nat, F1 ∣ a → F2 ∣ a → L ∣ a := by
    intro a _ h1 h2
    let g := Nat.gcd F1 F2
    have hgPos : 0 < g := Nat.gcd_pos_of_pos_left F2 hF1Pos
    obtain ⟨f1', hf1⟩ := Nat.gcd_dvd_left F1 F2
    obtain ⟨f2', hf2⟩ := Nat.gcd_dvd_right F1 F2
    change F1 = g * f1' at hf1
    change F2 = g * f2' at hf2
    have hCop : Nat.gcd f1' f2' = 1 := by
      have hMul := Nat.gcd_mul_left g f1' f2'
      rw [← hf1, ← hf2] at hMul
      have h1' : g * 1 = g * Nat.gcd f1' f2' := by rw [Nat.mul_one]; exact hMul
      exact (Nat.mul_left_cancel hgPos h1').symm
    have hLEq : L = g * f1' * f2' := by
      rw [hL]
      change F1 * F2 / g = g * f1' * f2'
      rw [hf1, hf2]
      have hAssoc : g * f1' * (g * f2') = g * (g * f1' * f2') := by ac_rfl
      rw [hAssoc, Nat.mul_div_right _ hgPos]
    obtain ⟨k1, hk1⟩ := h1
    have hDvd2 : g * f2' ∣ g * (f1' * k1) := by
      rw [← hf2, ← Nat.mul_assoc, ← hf1, ← hk1]; exact h2
    obtain ⟨m2, hm2⟩ := hDvd2
    have hF2Dvd : f2' ∣ f1' * k1 := ⟨m2, Nat.mul_left_cancel hgPos (by rw [hm2, Nat.mul_assoc])⟩
    have hK1 : f2' ∣ k1 := coprime_dvd_of_dvd_mul (by rw [Nat.gcd_comm]; exact hCop) hF2Dvd
    obtain ⟨m, rfl⟩ := hK1
    exact ⟨m, by rw [hLEq, hk1, hf1]; ac_rfl⟩
  apply Classical.byContradiction; intro hNot
  obtain ⟨r, hrP, hrN, hrSq⟩ := exists_prime_divisor_le_sqrt hN1 hNot
  obtain ⟨hD1, hD2⟩ := hProp r hrP hrN
  rcases hD2 with hM | hP
  · have hLD : L ∣ (r - 1) := hLcm (r - 1) 0 hD1 hM
    have hLe : L ≤ r - 1 := Nat.le_of_dvd (by have := hrP.1; omega) hLD
    have hLeR : L ≤ r := by omega
    have := Nat.mul_le_mul hLeR hLeR
    omega
  · -- Both `r` and `r0` satisfy `x % F1 = 1 % F1` and `(x + 1) % F2 = 0`, so `L ∣ |r - r0|`!
    have hrF1 : r % F1 = 1 % F1 := by
      obtain ⟨k, hk⟩ := hD1
      have hR : r = 1 + F1 * k := by have := hrP.1; omega
      rw [hR, Nat.add_mul_mod_self_left]
    have hrF2 : (r + 1) % F2 = 0 := Nat.mod_eq_zero_of_dvd hP
    by_cases hGe : r0 ≤ r
    · have hSqLe := Nat.mul_le_mul hGe hGe; omega
    · -- `r < r0 < L` → `0 < r0 - r < L`, yet `F1 ∣ (r0 - r)` and `F2 ∣ (r0 - r)` → `L ∣ (r0 - r)`, contradiction!
      have hSub1 : F1 ∣ (r0 - r) := by
        have hEq : r0 = (r0 - r) + r := (Nat.sub_add_cancel (by omega)).symm
        have hM : ((r0 - r) % F1 + r % F1) % F1 = r % F1 := by
          rw [← Nat.add_mod, ← hEq, hr0F1, hrF1]
        have hb1 : (r0 - r) % F1 < F1 := Nat.mod_lt _ hF1Pos
        have hb2 : r % F1 < F1 := Nat.mod_lt _ hF1Pos
        have h0 : (r0 - r) % F1 = 0 := by
          by_cases hLt : (r0 - r) % F1 + r % F1 < F1
          · rw [Nat.mod_eq_of_lt hLt] at hM; omega
          · have hSubM : ((r0 - r) % F1 + r % F1) % F1 = (r0 - r) % F1 + r % F1 - F1 := by
              rw [Nat.mod_eq_sub_mod (by omega), Nat.mod_eq_of_lt (by omega)]
            rw [hSubM] at hM; omega
        exact Nat.dvd_of_mod_eq_zero h0
      have hSub2 : F2 ∣ (r0 - r) := by
        have hEq : r0 + 1 = (r0 - r) + (r + 1) := by omega
        have hM : ((r0 - r) % F2 + (r + 1) % F2) % F2 = 0 := by
          rw [← Nat.add_mod, ← hEq, hr0F2]
        rw [hrF2, Nat.add_zero, Nat.mod_mod] at hM
        exact Nat.dvd_of_mod_eq_zero hM
      have hLD : L ∣ (r0 - r) := hLcm (r0 - r) 0 hSub1 hSub2
      have hLe : L ≤ r0 - r := Nat.le_of_dvd (by omega) hLD
      omega

-- Small & medium primes for `q56` (`FIELD_P + 1` factor):
private theorem prime_3 : IsPrimeNat 3 := checkSmallPrime_sound 3 (by decide +kernel)
private theorem prime_5 : IsPrimeNat 5 := checkSmallPrime_sound 5 (by decide +kernel)
private theorem prime_13 : IsPrimeNat 13 := checkSmallPrime_sound 13 (by decide +kernel)
private theorem prime_23 : IsPrimeNat 23 := checkSmallPrime_sound 23 (by decide +kernel)
private theorem prime_101 : IsPrimeNat 101 := checkSmallPrime_sound 101 (by decide +kernel)
private theorem prime_419 : IsPrimeNat 419 := checkSmallPrime_sound 419 (by decide +kernel)
private theorem prime_743 : IsPrimeNat 743 := checkSmallPrime_sound 743 (by decide +kernel)
private theorem prime_1153 : IsPrimeNat 1153 := checkSmallPrime_sound 1153 (by decide +kernel)
private theorem prime_1553 : IsPrimeNat 1553 := checkSmallPrime_sound 1553 (by decide +kernel)
private theorem prime_2909 : IsPrimeNat 2909 := checkSmallPrime_sound 2909 (by decide +kernel)
private theorem prime_5569 : IsPrimeNat 5569 := checkSmallPrime_sound 5569 (by decide +kernel)

private theorem prime_34591 : IsPrimeNat 34591 :=
  pocklington_one (q := 1153) (k := 1) (a := 2)
    (by decide +kernel) (by decide +kernel) prime_1153 (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)

private theorem prime_145451 : IsPrimeNat 145451 :=
  pocklington_one (q := 2909) (k := 1) (a := 2)
    (by decide +kernel) (by decide +kernel) prime_2909 (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)

private theorem prime_207547 : IsPrimeNat 207547 :=
  pocklington_one (q := 34591) (k := 1) (a := 2)
    (by decide +kernel) (by decide +kernel) prime_34591 (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)

private theorem prime_280009321 : IsPrimeNat 280009321 :=
  pocklington_two
    (q1 := 5569) (k1 := 1) (a1 := 2)
    (q2 := 419) (k2 := 1) (a2 := 2)
    (by decide +kernel) (by decide +kernel)
    prime_5569 (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)
    prime_419 (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)
    (by decide +kernel) (by decide +kernel)

private def q56Val : Nat := 21759506893163426790183529804034058295931507131047955271
private def q56A : Nat := 12975852734455254507907609516167098983812366637780890759
private def q56B : Nat := 15371394777739301493982860503767178796208495863217362898

/-- Primality of the 56-digit factor `q56 ∣ (FIELD_P + 1)` via Brillhart–Lehmer–Selfridge
combined `N - 1` + `N + 1` CRT certificate! -/
private theorem prime_q56 : IsPrimeNat q56Val := by
  let F1 : Nat := 2 * 5 * 101 * 743 * 1553 * 207547
  let F2 : Nat := 8 * 3 * 13 * 23 * 145451 * 280009321
  let L  : Nat := 35345956428997039699300835973240
  let r0 : Nat := 1015708173698140975677026967551
  apply bls_crt_prime (N := q56Val) (F1 := F1) (F2 := F2) (L := L) (r0 := r0)
    (by decide +kernel) (by decide +kernel) (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel)
  intro r hrP hrN
  have hN1 : 1 < q56Val := by decide +kernel
  have hNlt : q56Val < 2 ^ 260 := by decide +kernel
  have hNltP : q56Val + 1 < 2 ^ 260 := by decide +kernel
  -- Part A: `F1 ∣ (r - 1)` via 6 Pocklington `N - 1` prime factors
  have d2 := nminus1_witness_to_prime_div (a := 7) (q := 2) (k := 1) hN1 hNlt hrP hrN prime_2
    (by decide +kernel) (Nat.dvd_of_mod_eq_zero (by decide +kernel)) (by decide +kernel) (by decide +kernel)
  have d5 := nminus1_witness_to_prime_div (a := 2) (q := 5) (k := 1) hN1 hNlt hrP hrN prime_5
    (by decide +kernel) (Nat.dvd_of_mod_eq_zero (by decide +kernel)) (by decide +kernel) (by decide +kernel)
  have d101 := nminus1_witness_to_prime_div (a := 2) (q := 101) (k := 1) hN1 hNlt hrP hrN prime_101
    (by decide +kernel) (Nat.dvd_of_mod_eq_zero (by decide +kernel)) (by decide +kernel) (by decide +kernel)
  have d743 := nminus1_witness_to_prime_div (a := 2) (q := 743) (k := 1) hN1 hNlt hrP hrN prime_743
    (by decide +kernel) (Nat.dvd_of_mod_eq_zero (by decide +kernel)) (by decide +kernel) (by decide +kernel)
  have d1553 := nminus1_witness_to_prime_div (a := 2) (q := 1553) (k := 1) hN1 hNlt hrP hrN prime_1553
    (by decide +kernel) (Nat.dvd_of_mod_eq_zero (by decide +kernel)) (by decide +kernel) (by decide +kernel)
  have d207547 := nminus1_witness_to_prime_div (a := 2) (q := 207547) (k := 1) hN1 hNlt hrP hrN prime_207547
    (by decide +kernel) (Nat.dvd_of_mod_eq_zero (by decide +kernel)) (by decide +kernel) (by decide +kernel)
  have hF1 : F1 ∣ (r - 1) := by
    have p1 := coprime_mul_dvd (by decide +kernel) d2 d5
    have p2 := coprime_mul_dvd (by decide +kernel) p1 d101
    have p3 := coprime_mul_dvd (by decide +kernel) p2 d743
    have p4 := coprime_mul_dvd (by decide +kernel) p3 d1553
    have p5 := coprime_mul_dvd (by decide +kernel) p4 d207547
    simpa only [F1, Nat.pow_one] using p5
  -- Part B: `F2 ∣ (r - 1) ∨ F2 ∣ (r + 1)` via 6 Morrison `N + 1` prime-power factors in `(Z/rZ)[√7]`
  obtain ⟨hPowR, hFrob⟩ := nplus1_setup (N := q56Val) (D := 7) (a := q56A) (b := q56B)
    hN1 hNltP (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel) hrP hrN
  have hAllF2 : ∀ E, qPowNat r 7 (q56A, q56B) E = (1, 0) → F2 ∣ E := by
    intro E hE
    have e8 := morrison_prime_pow_dvd hrP prime_2 (k := 3) (by decide +kernel)
      (Nat.dvd_of_mod_eq_zero (by decide +kernel)) hPowR hE
      (nplus1_witness_ne_one (N := q56Val) (D := 7) (q := 2) (u := (q56A, q56B)) hN1 hNltP hrP hrN (by decide +kernel))
    have e3 := morrison_prime_pow_dvd hrP prime_3 (k := 1) (by decide +kernel)
      (Nat.dvd_of_mod_eq_zero (by decide +kernel)) hPowR hE
      (nplus1_witness_ne_one (N := q56Val) (D := 7) (q := 3) (u := (q56A, q56B)) hN1 hNltP hrP hrN (by decide +kernel))
    have e13 := morrison_prime_pow_dvd hrP prime_13 (k := 1) (by decide +kernel)
      (Nat.dvd_of_mod_eq_zero (by decide +kernel)) hPowR hE
      (nplus1_witness_ne_one (N := q56Val) (D := 7) (q := 13) (u := (q56A, q56B)) hN1 hNltP hrP hrN (by decide +kernel))
    have e23 := morrison_prime_pow_dvd hrP prime_23 (k := 1) (by decide +kernel)
      (Nat.dvd_of_mod_eq_zero (by decide +kernel)) hPowR hE
      (nplus1_witness_ne_one (N := q56Val) (D := 7) (q := 23) (u := (q56A, q56B)) hN1 hNltP hrP hrN (by decide +kernel))
    have e145451 := morrison_prime_pow_dvd hrP prime_145451 (k := 1) (by decide +kernel)
      (Nat.dvd_of_mod_eq_zero (by decide +kernel)) hPowR hE
      (nplus1_witness_ne_one (N := q56Val) (D := 7) (q := 145451) (u := (q56A, q56B)) hN1 hNltP hrP hrN (by decide +kernel))
    have e280009321 := morrison_prime_pow_dvd hrP prime_280009321 (k := 1) (by decide +kernel)
      (Nat.dvd_of_mod_eq_zero (by decide +kernel)) hPowR hE
      (nplus1_witness_ne_one (N := q56Val) (D := 7) (q := 280009321) (u := (q56A, q56B)) hN1 hNltP hrP hrN (by decide +kernel))
    have q1 := coprime_mul_dvd (by decide +kernel) e8 e3
    have q2 := coprime_mul_dvd (by decide +kernel) q1 e13
    have q3 := coprime_mul_dvd (by decide +kernel) q2 e23
    have q4 := coprime_mul_dvd (by decide +kernel) q3 e145451
    have q5 := coprime_mul_dvd (by decide +kernel) q4 e280009321
    simpa only [F2, Nat.pow_one] using q5
  refine ⟨hF1, ?_⟩
  rcases hFrob with hM | hP
  · exact Or.inl (hAllF2 (r - 1) hM)
  · exact Or.inr (hAllF2 (r + 1) hP)

/-- **Wave 49a Headline Theorem 2 (`isPrimeNat_fieldP` / `prime_fieldP`):**
Unconditional, zero-axiom, zero-`native_decide` primality proof of secp256k1's field prime
`FIELD_P = 2^256 - 2^32 - 977` via Morrison `N + 1` in `(Z/pZ)[√3]` (unit `2 + √3` of norm `1`)
composed with our Brillhart–Lehmer–Selfridge proof of `prime_q56`! -/
theorem isPrimeNat_fieldP : IsPrimeNat FIELD_P.toNat := by
  have hVal : FIELD_P.toNat =
      115792089237316195423570985008687907853269984665640564039457584007908834671663 := by
    unfold FIELD_P; decide +kernel
  rw [hVal]
  exact morrison_one (D := 3) (a := 2) (b := 1) (q := q56Val) (k := 1)
    (by decide +kernel) (by decide +kernel) (by decide +kernel)
    (by decide +kernel) (by decide +kernel) (by decide +kernel)
    prime_q56 (by decide +kernel) (by decide +kernel) (by decide +kernel) (by decide +kernel)

/-- Unconditional proof of `Secp256k1GroupLaw.FieldPPrime` (zero axioms, zero `native_decide`). -/
theorem prime_fieldP : FieldPPrime := euclid_of_isPrimeNat isPrimeNat_fieldP

/-! ## 6. Zero-Axiom Trust-Boundary Audits (`#audit_axioms`) -/

#audit_axioms isPrimeNat_curveN
#audit_axioms prime_curveN
#audit_axioms isPrimeNat_fieldP
#audit_axioms prime_fieldP

end RunarVerification.Crypto.Secp256k1Primality
