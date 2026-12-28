/- Soundness of the GRIM consistency test for scaled integer means. -/

/-- Absolute value on Int, defined without Mathlib. -/
def iabs (x : Int) : Int := if 0 ≤ x then x else -x

theorem iabs_nonneg (x : Int) : 0 ≤ iabs x := by
  unfold iabs
  split <;> omega

theorem iabs_eq_of_nonneg {x : Int} (h : 0 ≤ x) : iabs x = x := by
  unfold iabs
  rw [ite_eq_left h]

theorem iabs_eq_of_neg {x : Int} (h : x < 0) : iabs x = -x := by
  unfold iabs
  rw [ite_eq_right (show ¬(0 ≤ x) from by omega)]

theorem iabs_eq_of_nonpos {x : Int} (h : x ≤ 0) : iabs x = -x := by
  unfold iabs
  by_cases hx : x < 0
  · rw [ite_eq_right (show ¬(0 ≤ x) from by omega)]
  · rw [ite_eq_left (show 0 ≤ x from by omega)]
    omega

theorem iabs_neg (x : Int) : iabs (-x) = iabs x := by
  by_cases h0 : x = 0
  · subst h0
    rfl
  · by_cases h : 0 ≤ x
    · rw [iabs_eq_of_nonneg h, iabs_eq_of_neg (by omega : (-x : Int) < 0)]
      omega
    · rw [iabs_eq_of_neg (by omega : x < 0), iabs_eq_of_nonneg (by omega : 0 ≤ (-x : Int))]

private theorem cast_two_scale (scale : Nat) :
    ((2 * scale : Nat) : Int) = (2 : Int) * (scale : Int) := by
  rw [Int.natCast_mul 2 scale]
  rfl

private theorem two_mul_cast (s : Int) (scale : Nat) :
    (2 : Int) * s * (scale : Int) = ((2 * scale : Nat) : Int) * s :=
  calc (2 : Int) * s * (scale : Int)
      = (2 : Int) * ((scale : Int) * s) := by rw [Int.mul_assoc, Int.mul_comm s (scale : Int)]
    _ = ((2 : Int) * (scale : Int)) * s := by rw [← Int.mul_assoc]
    _ = ((2 * scale : Nat) : Int) * s := by rw [cast_two_scale]

private theorem two_mul_cast_pos (t scale : Nat) :
    (2 : Int) * (t : Int) * (scale : Int) = ((2 * scale * t : Nat) : Int) :=
  calc (2 : Int) * (t : Int) * (scale : Int)
      = ((2 * scale : Nat) : Int) * (t : Int) := two_mul_cast _ _
    _ = ((2 * scale * t : Nat) : Int) := (Int.natCast_mul (2 * scale) t).symm

private theorem two_mul_cast_neg (t scale : Nat) :
    (2 : Int) * -((t : Int)) * (scale : Int) = -((2 * scale * t : Nat) : Int) := by
  have h1 : (2 : Int) * -((t : Int)) = -((2 : Int) * (t : Int)) := Int.mul_neg _ _
  rw [h1, Int.neg_mul, two_mul_cast, Int.natCast_mul (2 * scale) t]

private theorem c_eq_toNat_of_nonneg (c : Int) (hc : 0 ≤ c) :
    c = ((iabs c).toNat : Int) := by
  have h1 := iabs_eq_of_nonneg hc
  have h2 := Int.toNat_of_nonneg (iabs_nonneg c)
  omega

private theorem c_eq_neg_toNat_of_neg (c : Int) (hc : c < 0) :
    c = -((iabs c).toNat : Int) := by
  have h1 := iabs_eq_of_neg hc
  have h2 := Int.toNat_of_nonneg (iabs_nonneg c)
  omega

private theorem iabs_sub_eq_r (k q r C : Nat) (hC : C = k * q + r) :
    iabs (((k * q : Nat) : Int) - (C : Int)) = (r : Int) := by
  have hCint : (C : Int) = ((k * q : Nat) : Int) + (r : Int) := by omega
  have hx : ((k * q : Nat) : Int) - (C : Int) = -(r : Int) := by omega
  rw [hx, iabs_neg, iabs_eq_of_nonneg (by omega : 0 ≤ (r : Int))]

private theorem iabs_sub_succ_eq (k q r C : Nat) (hC : C = k * q + r) (hr : r < k) :
    iabs (((k * (q + 1) : Nat) : Int) - (C : Int)) = ((k - r : Nat) : Int) := by
  have hn : k * (q + 1) = k * q + k := by rw [Nat.mul_add, Nat.mul_one]
  have hkq1 : ((k * (q + 1) : Nat) : Int) = ((k * q : Nat) : Int) + (k : Int) := by omega
  have hCint : (C : Int) = ((k * q : Nat) : Int) + (r : Int) := by omega
  have hx : ((k * (q + 1) : Nat) : Int) - (C : Int) = ((k - r : Nat) : Int) := by omega
  rw [hx, iabs_eq_of_nonneg (by omega : 0 ≤ ((k - r : Nat) : Int))]

private theorem iabs_neg_sub_neg_eq (k q r C : Nat) (hC : C = k * q + r) :
    iabs (-((k * q : Nat) : Int) - -(C : Int)) = (r : Int) := by
  have h : -((k * q : Nat) : Int) - -(C : Int)
      = -(((k * q : Nat) : Int) - (C : Int)) := by omega
  rw [h, iabs_neg, iabs_sub_eq_r k q r C hC]

private theorem iabs_neg_sub_neg_succ_eq (k q r C : Nat) (hC : C = k * q + r) (hr : r < k) :
    iabs (-((k * (q + 1) : Nat) : Int) - -(C : Int)) = ((k - r : Nat) : Int) := by
  have h : -((k * (q + 1) : Nat) : Int) - -(C : Int)
      = -(((k * (q + 1) : Nat) : Int) - (C : Int)) := by omega
  rw [h, iabs_neg, iabs_sub_succ_eq k q r C hC hr]

private theorem mindist_sub (k q r C : Nat) (hC : C = k * q + r) (hr : r < k) (t : Nat) :
    (min r (k - r) : Nat) ≤ iabs (((k * t : Nat) : Int) - (C : Int)) := by
  have hCint : (C : Int) = ((k * q : Nat) : Int) + (r : Int) := by omega
  cases Nat.lt_or_ge t (q + 1) with
  | inl hq =>
    have hkt : k * t ≤ k * q := Nat.mul_le_mul (Nat.le_refl k) (by omega)
    have hx : ((k * t : Nat) : Int) - (C : Int) ≤ 0 := by omega
    rw [iabs_eq_of_nonpos hx]
    omega
  | inr hq =>
    have hkt : k * (q + 1) ≤ k * t := Nat.mul_le_mul (Nat.le_refl k) (by omega)
    have hn : k * (q + 1) = k * q + k := by rw [Nat.mul_add, Nat.mul_one]
    have hkq1 : ((k * (q + 1) : Nat) : Int) = ((k * q : Nat) : Int) + (k : Int) := by omega
    have hx : 0 ≤ ((k * t : Nat) : Int) - (C : Int) := by omega
    rw [iabs_eq_of_nonneg hx]
    omega

private theorem mindist_add (k q r C : Nat) (hC : C = k * q + r) (t : Nat) :
    (min r (k - r) : Nat) ≤ iabs (((k * t : Nat) : Int) + (C : Int)) := by
  have hx : 0 ≤ ((k * t : Nat) : Int) + (C : Int) := by omega
  rw [iabs_eq_of_nonneg hx]
  omega

/-- GRIM feasibility: some integer total can round to the reported scaled mean. -/
def GrimFeasiblePred (n : Nat) (scale : Nat) (mScaled : Int) : Prop :=
  ∃ s : Int, iabs (2 * s * (scale : Int) - 2 * mScaled * (n : Int)) ≤ (n : Int)

/-- Exact decision procedure for GRIM feasibility, in scaled Nat arithmetic. -/
def grimFeasible (n : Nat) (scale : Nat) (mScaled : Int) : Bool :=
  if 2 * scale = 0 then
    decide ((iabs (2 * mScaled * (n : Int))).toNat ≤ n)
  else
    decide ((iabs (2 * mScaled * (n : Int))).toNat % (2 * scale) ≤ n
      ∨ 2 * scale - (iabs (2 * mScaled * (n : Int))).toNat % (2 * scale) ≤ n)

theorem grimFeasible_sound (n : Nat) (scale : Nat) (mScaled : Int)
    (hdec : grimFeasible n scale mScaled = true) : GrimFeasiblePred n scale mScaled := by
  unfold GrimFeasiblePred
  by_cases hk0 : 2 * scale = 0
  · simp only [grimFeasible, ite_eq_left hk0, decide_eq_true_eq] at hdec
    refine ⟨0, ?_⟩
    have hz : (2 : Int) * 0 * (scale : Int) = 0 := by rw [Int.mul_zero, Int.zero_mul]
    rw [hz, Int.zero_sub, iabs_neg]
    have hc := Int.toNat_of_nonneg (iabs_nonneg (2 * mScaled * (n : Int)))
    omega
  · have hkpos : 0 < 2 * scale := by omega
    have hdvd := Nat.div_add_mod (iabs (2 * mScaled * (n : Int))).toNat (2 * scale)
    have hmod := Nat.mod_lt (iabs (2 * mScaled * (n : Int))).toNat hkpos
    simp only [grimFeasible, ite_eq_right hk0, decide_eq_true_eq] at hdec
    by_cases hcsign : 0 ≤ 2 * mScaled * (n : Int)
    · rw [c_eq_toNat_of_nonneg _ hcsign]
      cases hdec with
      | inl hd =>
        refine ⟨(((iabs (2 * mScaled * (n : Int))).toNat / (2 * scale) : Nat) : Int), ?_⟩
        rw [two_mul_cast_pos, iabs_sub_eq_r (2 * scale) _ _ _ hdvd.symm]
        omega
      | inr hd =>
        refine ⟨((((iabs (2 * mScaled * (n : Int))).toNat / (2 * scale) : Nat) + 1 : Nat) : Int), ?_⟩
        rw [two_mul_cast_pos, iabs_sub_succ_eq (2 * scale) _ _ _ hdvd.symm hmod]
        omega
    · rw [c_eq_neg_toNat_of_neg _ (by omega : (2 * mScaled * (n : Int)) < 0)]
      cases hdec with
      | inl hd =>
        refine ⟨-(((iabs (2 * mScaled * (n : Int))).toNat / (2 * scale) : Nat) : Int), ?_⟩
        rw [two_mul_cast_neg, iabs_neg_sub_neg_eq (2 * scale) _ _ _ hdvd.symm]
        omega
      | inr hd =>
        refine ⟨-((((iabs (2 * mScaled * (n : Int))).toNat / (2 * scale) : Nat) + 1 : Nat) : Int), ?_⟩
        rw [two_mul_cast_neg, iabs_neg_sub_neg_succ_eq (2 * scale) _ _ _ hdvd.symm hmod]
        omega

theorem grimFeasible_complete (n : Nat) (scale : Nat) (mScaled : Int)
    (hex : GrimFeasiblePred n scale mScaled) : grimFeasible n scale mScaled = true := by
  unfold GrimFeasiblePred at hex
  cases hex with
  | intro s hs =>
    unfold grimFeasible
    by_cases hk0 : 2 * scale = 0
    · rw [ite_eq_left hk0]
      apply decide_eq_true
      have hs0 : (scale : Int) = 0 := by omega
      rw [hs0] at hs
      have hz : (2 : Int) * s * (0 : Int) = 0 := by rw [Int.mul_zero]
      rw [hz, Int.zero_sub, iabs_neg] at hs
      have hc := Int.toNat_of_nonneg (iabs_nonneg (2 * mScaled * (n : Int)))
      omega
    · have hkpos : 0 < 2 * scale := by omega
      have hdvd := Nat.div_add_mod (iabs (2 * mScaled * (n : Int))).toNat (2 * scale)
      have hmod := Nat.mod_lt (iabs (2 * mScaled * (n : Int))).toNat hkpos
      rw [ite_eq_right hk0]
      apply decide_eq_true
      by_cases hspos : 0 ≤ s
      · have hst : s = ((s.toNat : Nat) : Int) := (Int.toNat_of_nonneg hspos).symm
        rw [hst, two_mul_cast_pos] at hs
        by_cases hcsign : 0 ≤ 2 * mScaled * (n : Int)
        · have hcC := c_eq_toNat_of_nonneg _ hcsign
          rw [hcC] at hs
          have hmd := mindist_sub (2 * scale) _ _ _ hdvd.symm hmod s.toNat
          omega
        · have hcC := c_eq_neg_toNat_of_neg _ (by omega : (2 * mScaled * (n : Int)) < 0)
          rw [hcC] at hs
          have hbr : (((2 * scale * s.toNat : Nat) : Int)
              - -((iabs (2 * mScaled * (n : Int))).toNat : Int))
              = (((2 * scale * s.toNat : Nat) : Int)
              + ((iabs (2 * mScaled * (n : Int))).toNat : Int)) := by omega
          rw [hbr] at hs
          have hmd := mindist_add (2 * scale) _ _ _ hdvd.symm s.toNat
          omega
      · have hst : s = -((((-s).toNat : Nat) : Int)) := by
          have h := Int.toNat_of_nonneg (by omega : 0 ≤ -s)
          omega
        rw [hst, two_mul_cast_neg] at hs
        by_cases hcsign : 0 ≤ 2 * mScaled * (n : Int)
        · have hcC := c_eq_toNat_of_nonneg _ hcsign
          rw [hcC] at hs
          have hbr : (-((2 * scale * (-s).toNat : Nat) : Int)
              - ((iabs (2 * mScaled * (n : Int))).toNat : Int))
              = -(((2 * scale * (-s).toNat : Nat) : Int)
              + ((iabs (2 * mScaled * (n : Int))).toNat : Int)) := by omega
          rw [hbr, iabs_neg] at hs
          have hmd := mindist_add (2 * scale) _ _ _ hdvd.symm (-s).toNat
          omega
        · have hcC := c_eq_neg_toNat_of_neg _ (by omega : (2 * mScaled * (n : Int)) < 0)
          rw [hcC] at hs
          have hbr : (-((2 * scale * (-s).toNat : Nat) : Int)
              - -((iabs (2 * mScaled * (n : Int))).toNat : Int))
              = -(((2 * scale * (-s).toNat : Nat) : Int)
              - ((iabs (2 * mScaled * (n : Int))).toNat : Int)) := by omega
          rw [hbr, iabs_neg] at hs
          have hmd := mindist_sub (2 * scale) _ _ _ hdvd.symm hmod (-s).toNat
          omega

theorem grimFeasible_iff (n : Nat) (scale : Nat) (mScaled : Int) :
    grimFeasible n scale mScaled = true ↔ GrimFeasiblePred n scale mScaled :=
  ⟨grimFeasible_sound n scale mScaled, grimFeasible_complete n scale mScaled⟩

/-- Honest rounded data always satisfies the GRIM existential witness condition. -/
theorem grim_pred_of_honest (xs : List Int) (scale : Nat) (mScaled : Int)
    (hround : iabs (2 * (xs.sum : Int) * (scale : Int)
      - 2 * mScaled * (xs.length : Int)) ≤ (xs.length : Int)) :
    GrimFeasiblePred xs.length scale mScaled := by
  unfold GrimFeasiblePred
  exact ⟨xs.sum, hround⟩

/-- If the GRIM existential fails, no integer list can round to the reported mean. -/
theorem grim_infeasible_no_rounded_data (xs : List Int) (scale : Nat) (mScaled : Int)
    (hinf : ¬ GrimFeasiblePred xs.length scale mScaled)
    (hround : iabs (2 * (xs.sum : Int) * (scale : Int)
      - 2 * mScaled * (xs.length : Int)) ≤ (xs.length : Int)) :
    False :=
  hinf (grim_pred_of_honest xs scale mScaled hround)

/-- Zero false positives: an infeasible decision refutes honest rounded data. -/
theorem grim_zero_false_positives (xs : List Int) (scale : Nat) (mScaled : Int)
    (hdecision : grimFeasible xs.length scale mScaled = false)
    (hround : iabs (2 * (xs.sum : Int) * (scale : Int)
      - 2 * mScaled * (xs.length : Int)) ≤ (xs.length : Int)) :
    False := by
  have h1 := grim_pred_of_honest xs scale mScaled hround
  have h2 := grimFeasible_complete xs.length scale mScaled h1
  rw [hdecision] at h2
  exact Bool.noConfusion h2
