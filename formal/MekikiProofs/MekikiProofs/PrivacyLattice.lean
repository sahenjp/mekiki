/- Privacy profile strictness order and safe override policy. -/

/-- Privacy profile, ordered from least to most strict. -/
inductive PrivacyProfile where
  | Standard : PrivacyProfile
  | SelfHosted : PrivacyProfile
  | Strict : PrivacyProfile
  | Offline : PrivacyProfile
  deriving Repr

/-- Strictness rank: a higher number is a more private profile. -/
def rank : PrivacyProfile → Nat
  | .Standard => 0
  | .SelfHosted => 1
  | .Strict => 2
  | .Offline => 3

/-- An override is allowed only toward an at least as strict profile. -/
def canOverride (configured requested : PrivacyProfile) : Bool :=
  decide (rank requested >= rank configured)

theorem rank_inj {a b : PrivacyProfile} (h : rank a = rank b) : a = b := by
  cases a <;> cases b <;> simp_all [rank]

theorem canOverride_refl (p : PrivacyProfile) : canOverride p p = true := by
  simp only [canOverride, decide_eq_true_eq]
  omega

theorem canOverride_trans (a b c : PrivacyProfile) (hab : canOverride a b = true)
    (hbc : canOverride b c = true) : canOverride a c = true := by
  simp only [canOverride, decide_eq_true_eq] at hab hbc ⊢
  omega

theorem canOverride_antisymm (a b : PrivacyProfile) (hab : canOverride a b = true)
    (hba : canOverride b a = true) : a = b := by
  simp only [canOverride, decide_eq_true_eq] at hab hba
  apply rank_inj
  omega

theorem rank_le_offline (p : PrivacyProfile) : rank p ≤ 3 := by
  cases p <;> decide

theorem canOverride_offline_iff (p : PrivacyProfile) :
    canOverride .Offline p = true ↔ p = .Offline := by
  constructor
  · intro h
    simp only [canOverride, decide_eq_true_eq] at h
    have hoff : (3 : Nat) = rank PrivacyProfile.Offline := rfl
    have h3 : rank p ≤ 3 := rank_le_offline p
    apply rank_inj
    omega
  · intro h
    rw [h]
    exact canOverride_refl _

theorem offline_not_relaxable {p : PrivacyProfile} (h : p ≠ .Offline) :
    canOverride .Offline p = false := by
  by_cases hh : canOverride .Offline p = true
  · exact absurd ((canOverride_offline_iff p).mp hh) h
  · cases hb : canOverride .Offline p with
    | false => rfl
    | true => exact absurd hb hh

/-- The profile in force after a requested override attempt. -/
def effectiveProfile (configured requested : PrivacyProfile) : PrivacyProfile :=
  if canOverride configured requested then requested else configured

theorem effectiveProfile_no_lower (configured requested : PrivacyProfile) :
    rank configured ≤ rank (effectiveProfile configured requested) := by
  unfold effectiveProfile
  split
  · next h =>
    simp only [canOverride, decide_eq_true_eq] at h
    omega
  · omega

namespace PrivacyProfile

/-- Stricter profiles permit fewer disclosures. -/
def le (a b : PrivacyProfile) : Prop := rank b ≤ rank a

theorem le_refl (a : PrivacyProfile) : le a a := Nat.le_refl _

theorem le_total (a b : PrivacyProfile) : le a b ∨ le b a := Nat.le_total _ _

theorem le_antisymm {a b : PrivacyProfile} (hab : le a b) (hba : le b a) : a = b :=
  rank_inj (Nat.le_antisymm hba hab)

theorem le_trans {a b c : PrivacyProfile} (hab : le a b) (hbc : le b c) : le a c :=
  Nat.le_trans hbc hab

def tighten := effectiveProfile

theorem tighten_idem (a : PrivacyProfile) : tighten a a = a := by
  simp [tighten, effectiveProfile]

theorem tighten_comm (a b : PrivacyProfile) : tighten a b = tighten b a := by
  cases a <;> cases b <;> rfl

theorem tighten_le_left (a b : PrivacyProfile) : le (tighten a b) a :=
  effectiveProfile_no_lower a b

theorem tighten_le_right (a b : PrivacyProfile) : le (tighten a b) b := by
  rw [tighten_comm]
  exact tighten_le_left b a

end PrivacyProfile
