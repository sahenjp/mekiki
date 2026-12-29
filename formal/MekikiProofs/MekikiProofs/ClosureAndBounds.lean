/- Risk clamping, percentage/count closure, and Hamming distance invariants. -/

import MekikiProofs.GrimSoundness

/-- Clamp a risk score into the 0 to 100 range. -/
def clamp100 (x : Nat) : Nat := min x 100

theorem clamp100_le (x : Nat) : clamp100 x ≤ 100 := by
  unfold clamp100
  omega

theorem clamp100_mono {a b : Nat} (h : a ≤ b) : clamp100 a ≤ clamp100 b := by
  unfold clamp100
  omega

/-- Check a parsed percentage at fixed count k, rejecting a zero denominator. -/
def pctRoundsFromK (k n scale pctScaled : Nat) : Bool :=
  let left := (n : Int) * pctScaled * 2
  let right := (k : Int) * scale * 200
  decide (0 < n ∧ k ≤ n ∧ iabs (left - right) ≤ n)

theorem pct_rounds_iff (k n scale pctScaled : Nat) :
    pctRoundsFromK k n scale pctScaled = true ↔
    0 < n ∧ k ≤ n ∧
      (n : Int) * pctScaled * 2 - n ≤ (k : Int) * scale * 200 ∧
      (k : Int) * scale * 200 ≤ (n : Int) * pctScaled * 2 + n := by
  unfold pctRoundsFromK
  dsimp only
  rw [decide_eq_true_eq]
  unfold iabs
  split <;> omega

/-- Signed measurements require symmetric bounds even below zero. -/
def signedInterval (value half : Int) : Int × Int := (value - half, value + half)

theorem clamp_bounds_ordered (value half : Int) (h : 0 ≤ half) :
    (signedInterval value half).1 ≤ (signedInterval value half).2 := by
  simp only [signedInterval]
  omega

private def xorNat : Nat → Nat → Nat → Nat
  | 0, _, _ => 0
  | fuel + 1, x, y => (if x % 2 = y % 2 then 0 else 1) + 2 * xorNat fuel (x / 2) (y / 2)

private def popcountAux : Nat → Nat → Nat
  | 0, _ => 0
  | fuel + 1, x => x % 2 + popcountAux fuel (x / 2)

/-- Hamming distance between two 64-bit words, as a bit count. -/
def hamming64 (a b : UInt64) : Nat :=
  popcountAux 64 (xorNat 64 a.toNat b.toNat)

private theorem xorNat_comm (fuel x y : Nat) : xorNat fuel x y = xorNat fuel y x := by
  induction fuel generalizing x y with
  | zero => rfl
  | succ fuel ih =>
    simp only [xorNat]
    by_cases hxy : x % 2 = y % 2
    · simp only [ite_eq_left hxy, ite_eq_left (show y % 2 = x % 2 from hxy.symm), ih]
    · simp only [ite_eq_right hxy, ite_eq_right (show ¬(y % 2 = x % 2) from by omega), ih]

private theorem xorNat_self (fuel x : Nat) : xorNat fuel x x = 0 := by
  induction fuel generalizing x with
  | zero => rfl
  | succ fuel ih =>
    simp only [xorNat, ih]
    split
    · omega
    · next h => exact absurd trivial h

private theorem popcountAux_zero (fuel : Nat) : popcountAux fuel 0 = 0 := by
  induction fuel with
  | zero => rfl
  | succ fuel ih =>
    simp only [popcountAux, Nat.zero_mod, Nat.zero_div, Nat.zero_add, ih]

theorem hamming64_symm (a b : UInt64) : hamming64 a b = hamming64 b a := by
  simp only [hamming64, xorNat_comm]

theorem hamming64_self (a : UInt64) : hamming64 a a = 0 := by
  simp only [hamming64, xorNat_self]
  exact popcountAux_zero 64

/-- Bitwise XOR over a fixed bit-width is self-inverse modulo 2^fuel. -/
theorem xorNat_involutive (fuel x k : Nat) :
    xorNat fuel (xorNat fuel x k) k = x % 2 ^ fuel := by
  induction fuel generalizing x k with
  | zero =>
    simp [xorNat, Nat.mod_one]
  | succ fuel ih =>
    have hdiv : ((if x % 2 = k % 2 then 0 else 1) + 2 * xorNat fuel (x / 2) (k / 2)) / 2 =
        xorNat fuel (x / 2) (k / 2) := by
      split <;> omega
    have hlow : ((if x % 2 = k % 2 then 0 else 1) + 2 * xorNat fuel (x / 2) (k / 2)) % 2 =
        if x % 2 = k % 2 then 0 else 1 := by
      split <;> omega
    have hbit : (if (if x % 2 = k % 2 then 0 else 1) = k % 2 then 0 else 1) = x % 2 := by
      have hxb : x % 2 = 0 ∨ x % 2 = 1 := by omega
      have hkb : k % 2 = 0 ∨ k % 2 = 1 := by omega
      rcases hxb with hx | hx <;> rcases hkb with hk | hk <;> simp [hx, hk]
    calc
      xorNat (fuel + 1) (xorNat (fuel + 1) x k) k
          = (if ((if x % 2 = k % 2 then 0 else 1) + 2 * xorNat fuel (x / 2) (k / 2)) % 2 = k % 2
              then 0 else 1) +
            2 * xorNat fuel
              (((if x % 2 = k % 2 then 0 else 1) + 2 * xorNat fuel (x / 2) (k / 2)) / 2)
              (k / 2) := rfl
      _ = (if (if x % 2 = k % 2 then 0 else 1) = k % 2 then 0 else 1) +
            2 * xorNat fuel (xorNat fuel (x / 2) (k / 2)) (k / 2) := by
            simp only [hlow, hdiv]
      _ = x % 2 + 2 * ((x / 2) % 2 ^ fuel) := by
            rw [hbit, ih]
      _ = x % 2 ^ (fuel + 1) := by
            have hpow : 2 ^ (fuel + 1) = 2 * 2 ^ fuel := by
              rw [Nat.pow_succ, Nat.mul_comm]
            rw [hpow]
            have h1 := Nat.mod_mul_right_div_self x 2 (2 ^ fuel)
            have h2 := Nat.mod_mod_of_dvd x (Nat.dvd_mul_right 2 (2 ^ fuel))
            omega
