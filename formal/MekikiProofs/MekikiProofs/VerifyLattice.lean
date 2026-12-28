/- Lattice laws for the worst-of verification status merge. -/

/-- Verification outcome of a single OSS package check. -/
inductive VerifyStatus where
  | Pass : VerifyStatus
  | Warn : VerifyStatus
  | Fail : VerifyStatus
  deriving Repr

/-- Worst-of merge: Fail dominates, Warn dominates Pass, Pass is neutral. -/
def worst : VerifyStatus → VerifyStatus → VerifyStatus
  | .Pass, other => other
  | .Warn, .Pass => .Warn
  | .Warn, .Warn => .Warn
  | .Warn, .Fail => .Fail
  | .Fail, _ => .Fail

theorem worst_assoc (a b c : VerifyStatus) :
    worst (worst a b) c = worst a (worst b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem worst_comm (a b : VerifyStatus) : worst a b = worst b a := by
  cases a <;> cases b <;> rfl

theorem worst_idem (a : VerifyStatus) : worst a a = a := by
  cases a <;> rfl

theorem worst_pass_left (s : VerifyStatus) : worst .Pass s = s := rfl

theorem worst_pass_right (s : VerifyStatus) : worst s .Pass = s := by
  cases s <;> rfl

theorem worst_fail_left (s : VerifyStatus) : worst .Fail s = .Fail := rfl

theorem worst_fail_right (s : VerifyStatus) : worst s .Fail = .Fail := by
  cases s <;> rfl

theorem worst_eq_pass (a b : VerifyStatus) (h : worst a b = .Pass) :
    a = .Pass ∧ b = .Pass := by
  cases a with
  | Pass =>
    cases b with
    | Pass => exact ⟨rfl, rfl⟩
    | Warn => simp [worst] at h
    | Fail => simp [worst] at h
  | Warn => cases b <;> simp [worst] at h
  | Fail => cases b <;> simp [worst] at h

/-- Fold a list of check results into their worst status. -/
def foldWorst : List VerifyStatus → VerifyStatus
  | [] => .Pass
  | s :: rest => worst s (foldWorst rest)

theorem foldWorst_fail_of_mem (checks : List VerifyStatus) :
    VerifyStatus.Fail ∈ checks → foldWorst checks = .Fail := by
  induction checks with
  | nil => intro h; simp at h
  | cons s rest ih =>
    intro h
    simp only [List.mem_cons] at h
    cases h with
    | inl heq =>
      subst heq
      rfl
    | inr hmem =>
      show worst s (foldWorst rest) = VerifyStatus.Fail
      rw [ih hmem, worst_fail_right]

theorem foldWorst_pass_forall (checks : List VerifyStatus) :
    foldWorst checks = .Pass → ∀ s ∈ checks, s = .Pass := by
  induction checks with
  | nil => intro _ s hs; simp at hs
  | cons x rest ih =>
    intro h s hs
    have hxb := worst_eq_pass x (foldWorst rest) h
    simp only [List.mem_cons] at hs
    cases hs with
    | inl heq => exact heq.trans hxb.1
    | inr hmem => exact ih hxb.2 s hmem

/-- Recommended follow-up action for a verification outcome. -/
inductive Recommendation where
  | Reject : Recommendation
  | ReviewWarnings : Recommendation
  | Install : Recommendation
  deriving Repr

/-- Map a verification status to the recommended action. -/
def recommendedAction : VerifyStatus → Recommendation
  | .Fail => .Reject
  | .Warn => .ReviewWarnings
  | .Pass => .Install

theorem recommendedAction_fail : recommendedAction .Fail = .Reject := rfl

theorem recommendedAction_warn : recommendedAction .Warn = .ReviewWarnings := rfl

theorem recommendedAction_pass : recommendedAction .Pass = .Install := rfl

theorem recommendedAction_of_foldWorst_fail (checks : List VerifyStatus)
    (h : foldWorst checks = .Fail) : recommendedAction (foldWorst checks) = .Reject := by
  rw [h]
  rfl

namespace Status

def severity : VerifyStatus → Nat
  | .Pass => 0
  | .Warn => 1
  | .Fail => 2

def le (a b : VerifyStatus) : Prop := severity a ≤ severity b

theorem le_refl (a : VerifyStatus) : le a a := Nat.le_refl _

theorem le_total (a b : VerifyStatus) : le a b ∨ le b a := Nat.le_total _ _

theorem le_trans {a b c : VerifyStatus} (hab : le a b) (hbc : le b c) : le a c :=
  Nat.le_trans hab hbc

theorem le_antisymm {a b : VerifyStatus} (hab : le a b) (hba : le b a) : a = b := by
  cases a <;> cases b <;> simp_all [le, severity]

theorem worst_join (a b c : VerifyStatus) : le (worst a b) c ↔ le a c ∧ le b c := by
  cases a <;> cases b <;> cases c <;> simp [le, severity, worst]

theorem worst_upper (a b : VerifyStatus) : le a (worst a b) ∧ le b (worst a b) :=
  (worst_join a b _).mp (le_refl _)

end Status

/-- Apply the warning floor after filtering high or critical findings. -/
def applyProfileFloor (kept : VerifyStatus) (suppressedHigh : Bool) : VerifyStatus :=
  if suppressedHigh then worst kept .Warn else kept

theorem suppressed_high_floor (kept : VerifyStatus) :
    Status.le .Warn (applyProfileFloor kept true) :=
  (Status.worst_upper kept .Warn).2

theorem profile_preserves_fail (suppressedHigh : Bool) :
    applyProfileFloor .Fail suppressedHigh = .Fail := by
  cases suppressedHigh <;> rfl
