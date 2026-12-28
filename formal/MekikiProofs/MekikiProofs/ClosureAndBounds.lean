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

/-- Percentage feasibility: some integer count in 0..n can round to the value. -/
def pctFeasible (n : Nat) (scale : Nat) (pctScaled : Int) : Prop :=
  ∃ k : Int, 0 ≤ k ∧ k ≤ (n : Int) ∧
    iabs (2 * 100 * (scale : Int) * k - 2 * pctScaled * (n : Int)) ≤ (n : Int)

theorem pct_closure_sound (n : Nat) (scale : Nat) (pctScaled : Int)
    (h : ¬ pctFeasible n scale pctScaled) (k : Int) (hk0 : 0 ≤ k) (hkn : k ≤ (n : Int))
    (hround : iabs (2 * 100 * (scale : Int) * k
      - 2 * pctScaled * (n : Int)) ≤ (n : Int)) :
    False := by
  apply h
  unfold pctFeasible
  exact ⟨k, hk0, hkn, hround⟩

theorem pct_closure_sound_nat (n : Nat) (scale : Nat) (pctScaled : Int)
    (h : ¬ pctFeasible n scale pctScaled) (k : Nat) (hk : k ≤ n)
    (hround : iabs (2 * 100 * (scale : Int) * (k : Int)
      - 2 * pctScaled * (n : Int)) ≤ (n : Int)) :
    False :=
  pct_closure_sound n scale pctScaled h (k : Int) (by omega) (by omega) hround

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
