/-!
# Local Collision Notebook Model (SPEC §6.2, `src/notebook.rs`)

Machine-checked Lean 4 proofs of the append-only security invariants of
`git-bolt`'s local SHA-1/SHA-256 → BLAKE3 collision Notebook (`src/notebook.rs`),
differential-tested against shipped Rust (`Notebook::parse` and
`Notebook::merge_observations`) via L3 conformance vectors
(`TestVectors.lean` / `tests/lean_conformance.rs`):

1. **Monotonicity / Never-Overwrite (`checkAndRecord_preserves_existing`,
   `mergeObservations_preserves_existing`):** once `oid ↦ (kind, digest)` is
   recorded in a Notebook, no subsequent `checkAndRecord` or `mergeObservations`
   call can ever erase or alter that commitment.
2. **Same-Kind & Cross-Type Collision Rejection
   (`checkAndRecord_rejects_digest_collision`,
   `checkAndRecord_rejects_cross_type`):** re-observing any recorded Git OID
   with a different BLAKE3 digest OR a different `ObjKind` (`blob`/`tree`/
   `commit` sharing one OID — even with equal digests!) always fails closed.
3. **Atomic Batch-Merge Fail-Closed
   (`mergeObservations_rejects_existing_conflict`,
   `mergeObservations_rejects_intra_batch_conflict`):** any conflict against
   existing Notebook state OR between two observations within the same batch
   fails closed atomically without mutating the Notebook.
4. **Strict TSV Parser Fail-Closed (`parseNotebook_rejects_empty`,
   `parseNotebook_rejects_bad_header`, `parseEntryLine_rejects_tag_kind`,
   `parseEntryLine_rejects_extra_column`):** truncated 0-byte files,
   missing/wrong `# git-bolt-notebook-v1` headers, unsupported `tag` entries,
   and extra tab columns all fail closed.
-/

namespace GitBolt.Notebook

def notebookHeader : String := "# git-bolt-notebook-v1"

/-- Maximum permitted Notebook size in UTF-8 bytes (`256 MiB`, matching
    `MAX_NOTEBOOK_BYTES` in `src/notebook.rs`). -/
def maxNotebookBytes : Nat := 256 * 1024 * 1024

inductive ObjKind where
  | blob
  | tree
  | commit
  | tag
deriving DecidableEq, Repr

inductive RecordOutcome where
  | added
  | matched
deriving DecidableEq, Repr

/-- Keyed by `gitOid` alone so cross-type OID reuse is unrepresentable by construction
    (matching `BTreeMap<GitOid, (ObjKind, B3Digest)>` in `src/notebook.rs`). -/
abbrev Entries := List (String × (ObjKind × String))

def lookup (entries : Entries) (oid : String) : Option (ObjKind × String) :=
  match entries with
  | [] => none
  | (k, v) :: rest => if k == oid then some v else lookup rest oid

theorem lookup_cons_same (oid : String) (v : ObjKind × String) (rest : Entries) :
    lookup ((oid, v) :: rest) oid = some v := by
  simp [lookup]

theorem lookup_cons_ne (k oid : String) (v : ObjKind × String) (rest : Entries) (hne : k ≠ oid) :
    lookup ((k, v) :: rest) oid = lookup rest oid := by
  have hb : (k == oid) = false := beq_false_of_ne hne
  simp [lookup, hb]

/-- Matches `Notebook::check_and_record` (`src/notebook.rs`). -/
def checkAndRecord (nb : Entries) (kind : ObjKind) (oid b3 : String) :
    Except String (Entries × RecordOutcome) :=
  match lookup nb oid with
  | some (k, recorded) =>
    if k == kind && recorded == b3 then .ok (nb, .matched)
    else .error "COLLISION DETECTED"
  | none => .ok ((oid, (kind, b3)) :: nb, .added)

/-- **Idempotence:** re-observing an already-recorded `(kind, oid, b3)` matches
    without altering `nb`. -/
theorem checkAndRecord_idempotent (nb : Entries) (kind : ObjKind) (oid b3 : String)
    (h : lookup nb oid = some (kind, b3)) :
    checkAndRecord nb kind oid b3 = .ok (nb, .matched) := by
  simp [checkAndRecord, h]

/-- **Same-Kind Digest Collision Rejection:** observing a recorded `oid` with a
    different BLAKE3 digest fails closed. -/
theorem checkAndRecord_rejects_digest_collision
    (nb : Entries) (kind : ObjKind) (oid recB3 obsB3 : String)
    (h : lookup nb oid = some (kind, recB3)) (hne : recB3 ≠ obsB3) :
    checkAndRecord nb kind oid obsB3 = .error "COLLISION DETECTED" := by
  have hb : (recB3 == obsB3) = false := beq_false_of_ne hne
  simp [checkAndRecord, h, hb]

/-- **Cross-Type OID Reuse Rejection:** observing a recorded `oid` with a
    different `ObjKind` fails closed even if the BLAKE3 digest happens to match. -/
theorem checkAndRecord_rejects_cross_type
    (nb : Entries) (recKind obsKind : ObjKind) (oid recB3 obsB3 : String)
    (h : lookup nb oid = some (recKind, recB3)) (hne : recKind ≠ obsKind) :
    checkAndRecord nb obsKind oid obsB3 = .error "COLLISION DETECTED" := by
  have hb : (recKind == obsKind) = false := beq_false_of_ne hne
  simp [checkAndRecord, h, hb]

/-- **Monotonicity / Never-Overwrite Theorem:** any successful `checkAndRecord`
    preserves every previously recorded `oid0 ↦ v0` verbatim. -/
theorem checkAndRecord_preserves_existing
    (nb nb' : Entries) (kind : ObjKind) (oid b3 oid0 : String)
    (v0 : ObjKind × String) (out : RecordOutcome)
    (hex : lookup nb oid0 = some v0)
    (hok : checkAndRecord nb kind oid b3 = .ok (nb', out)) :
    lookup nb' oid0 = some v0 := by
  unfold checkAndRecord at hok
  cases hlu : lookup nb oid with
  | some pair =>
    rw [hlu] at hok
    cases hc : (pair.1 == kind && pair.2 == b3) with
    | false => simp [hc] at hok
    | true =>
      simp only [hc, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at hok
      rw [← hok.1]; exact hex
  | none =>
    rw [hlu] at hok
    simp only [Except.ok.injEq, Prod.mk.injEq] at hok
    rw [← hok.1]
    have hne : oid ≠ oid0 := by
      intro heq; subst heq; rw [hlu] at hex; cases hex
    rw [lookup_cons_ne oid oid0 _ nb hne]
    exact hex

/-- Two-table lookup matching `self.entries.get(&oid).or_else(|| staged.get(&oid))`
    in `Notebook::merge_iter`. -/
def lookupOr (nb staged : Entries) (oid : String) : Option (ObjKind × String) :=
  match lookup nb oid with
  | some v => some v
  | none => lookup staged oid

theorem lookup_append (a b : Entries) (oid : String) :
    lookup (a ++ b) oid = match lookup a oid with | some v => some v | none => lookup b oid := by
  induction a with
  | nil => rfl
  | cons hd tl ih =>
    rcases hd with ⟨k, v⟩
    rw [List.cons_append]
    simp only [lookup]
    cases h : (k == oid) with
    | true => rfl
    | false => exact ih

/-- Batch staging loop matching `Notebook::merge_iter` (`src/notebook.rs`).
    Accumulates `hasCollision : Bool` and returns `(staged, matched, hasCollision)`. -/
def mergeLoop (nb : Entries) : List (ObjKind × String × String) → Entries → Nat → Bool →
    (Entries × Nat × Bool)
  | [], staged, matched, hasCol => (staged, matched, hasCol)
  | (kind, oid, dig) :: rest, staged, matched, hasCol =>
    if kind == .tag then
      mergeLoop nb rest staged matched hasCol
    else
      match lookupOr nb staged oid with
      | some (pk, pd) =>
        if pk == kind && pd == dig then
          mergeLoop nb rest staged (matched + 1) hasCol
        else
          mergeLoop nb rest staged matched true
      | none =>
        mergeLoop nb rest ((oid, (kind, dig)) :: staged) matched hasCol

/-- Atomic batch merge matching `Notebook::merge_observations` (`src/notebook.rs`):
    if any collision occurred (against `nb` or intra-batch), fails closed without
    mutating `nb`; otherwise commits `staged` onto `nb` and returns `(added, matched)`. -/
def mergeObservations (nb : Entries) (obs : List (ObjKind × String × String)) :
    Except String (Entries × Nat × Nat) :=
  let (staged, matched, hasCol) := mergeLoop nb obs [] 0 false
  if hasCol then .error "COLLISION DETECTED"
  else .ok (staged ++ nb, staged.length, matched)

private theorem mergeLoop_hasCol_monotone (nb : Entries)
    (obs : List (ObjKind × String × String)) (staged : Entries) (matched : Nat) :
    (mergeLoop nb obs staged matched true).2.2 = true := by
  induction obs generalizing staged matched with
  | nil => rfl
  | cons hd tl ih =>
    rcases hd with ⟨kind, oid, dig⟩
    unfold mergeLoop
    cases (kind == .tag) with
    | true => simp only [↓reduceIte]; exact ih staged matched
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases lookupOr nb staged oid with
      | none => exact ih ((oid, (kind, dig)) :: staged) matched
      | some pair =>
        rcases pair with ⟨pk, pd⟩
        cases hc : (pk == kind && pd == dig) with
        | true => simp only [hc, ↓reduceIte]; exact ih staged (matched + 1)
        | false => simp only [hc, Bool.false_eq_true, ↓reduceIte]; exact ih staged matched

private theorem mergeLoop_staged_disjoint_from_nb (nb : Entries)
    (obs : List (ObjKind × String × String)) (staged : Entries) (matched : Nat) (hasCol : Bool)
    (hdisj : ∀ oid, lookup nb oid ≠ none → lookup staged oid = none) :
    ∀ oid, lookup nb oid ≠ none → lookup (mergeLoop nb obs staged matched hasCol).1 oid = none := by
  induction obs generalizing staged matched hasCol with
  | nil => exact hdisj
  | cons hd tl ih =>
    rcases hd with ⟨kind, oid', dig⟩
    unfold mergeLoop
    cases (kind == .tag) with
    | true => simp only [↓reduceIte]; exact ih staged matched hasCol hdisj
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hlu : lookupOr nb staged oid' with
      | some pair =>
        rcases pair with ⟨pk, pd⟩
        cases hc : (pk == kind && pd == dig) with
        | true => simp only [hc, ↓reduceIte]; exact ih staged (matched + 1) hasCol hdisj
        | false => simp only [hc, Bool.false_eq_true, ↓reduceIte]; exact ih staged matched true hdisj
      | none =>
        apply ih ((oid', (kind, dig)) :: staged) matched hasCol
        intro oid hnb
        have hnb_oid' : lookup nb oid' = none := by
          unfold lookupOr at hlu
          cases h0 : lookup nb oid' with
          | none => rfl
          | some _ => rw [h0] at hlu; cases hlu
        have hne : oid' ≠ oid := by
          intro heq; subst heq; exact hnb hnb_oid'
        rw [lookup_cons_ne oid' oid _ staged hne]
        exact hdisj oid hnb

/-- **Atomic Batch-Merge Monotonicity:** every successful `mergeObservations`
    preserves every previously recorded `oid0 ↦ v0` in `nb` verbatim. -/
theorem mergeObservations_preserves_existing
    (nb nb' : Entries) (obs : List (ObjKind × String × String))
    (added matched : Nat) (oid0 : String) (v0 : ObjKind × String)
    (hex : lookup nb oid0 = some v0)
    (hok : mergeObservations nb obs = .ok (nb', added, matched)) :
    lookup nb' oid0 = some v0 := by
  unfold mergeObservations at hok
  dsimp only at hok
  cases hcol : (mergeLoop nb obs [] 0 false).2.2 with
  | true => simp [hcol] at hok
  | false =>
    simp only [hcol, Bool.false_eq_true, ↓reduceIte, Except.ok.injEq, Prod.mk.injEq] at hok
    rw [← hok.1, lookup_append]
    have hnone : lookup (mergeLoop nb obs [] 0 false).1 oid0 = none :=
      mergeLoop_staged_disjoint_from_nb nb obs [] 0 false (fun _ _ => rfl) oid0
        (by rw [hex]; simp)
    rw [hnone]
    exact hex

private theorem mergeLoop_append (nb : Entries)
    (a b : List (ObjKind × String × String)) (staged : Entries) (matched : Nat) (hasCol : Bool) :
    mergeLoop nb (a ++ b) staged matched hasCol =
      let r := mergeLoop nb a staged matched hasCol
      mergeLoop nb b r.1 r.2.1 r.2.2 := by
  induction a generalizing staged matched hasCol with
  | nil => rfl
  | cons hd tl ih =>
    rcases hd with ⟨kind, oid, dig⟩
    rw [List.cons_append]
    simp only [mergeLoop]
    cases (kind == .tag) with
    | true => simp only [↓reduceIte]; exact ih staged matched hasCol
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases lookupOr nb staged oid with
      | none => exact ih ((oid, (kind, dig)) :: staged) matched hasCol
      | some pair =>
        rcases pair with ⟨pk, pd⟩
        cases hc : (pk == kind && pd == dig) with
        | true => simp only [hc, ↓reduceIte]; exact ih staged (matched + 1) hasCol
        | false => simp only [hc, Bool.false_eq_true, ↓reduceIte]; exact ih staged matched true

/-- **Batch-Merge Conflict Against Existing Entry Fails Closed:**
    If `nb` records `oid ↦ (rk, rd)` and any non-`tag` observation in `obs`
    reports `oid` with `(ok, od) ≠ (rk, rd)`, `mergeObservations` fails closed. -/
theorem mergeObservations_rejects_existing_conflict
    (nb : Entries) (pre post : List (ObjKind × String × String))
    (rk ok : ObjKind) (oid rd od : String)
    (hrec : lookup nb oid = some (rk, rd))
    (hnotag : ok ≠ .tag)
    (hconf : rk ≠ ok ∨ rd ≠ od) :
    mergeObservations nb (pre ++ (ok, oid, od) :: post) = .error "COLLISION DETECTED" := by
  unfold mergeObservations
  dsimp only
  rw [mergeLoop_append]
  dsimp only
  let r := mergeLoop nb pre [] 0 false
  have htagb : (ok == .tag) = false := beq_false_of_ne hnotag
  have hlu : lookupOr nb r.1 oid = some (rk, rd) := by simp [lookupOr, hrec]
  have hneq : (rk == ok && rd == od) = false := by
    rcases hconf with hk | hd
    · simp [beq_false_of_ne hk]
    · simp [beq_false_of_ne hd]
  have hcol : (mergeLoop nb ((ok, oid, od) :: post) r.1 r.2.1 r.2.2).2.2 = true := by
    unfold mergeLoop
    simp only [htagb, Bool.false_eq_true, ↓reduceIte, hlu, hneq]
    exact mergeLoop_hasCol_monotone nb post r.1 r.2.1
  change (if (mergeLoop nb ((ok, oid, od) :: post) r.1 r.2.1 r.2.2).2.2 = true then _ else _) = _
  simp [hcol]

private theorem mergeLoop_preserves_lookupOr (nb : Entries)
    (obs : List (ObjKind × String × String)) (staged : Entries) (matched : Nat) (hasCol : Bool)
    (oid : String) (v : ObjKind × String)
    (h : lookupOr nb staged oid = some v) :
    lookupOr nb (mergeLoop nb obs staged matched hasCol).1 oid = some v := by
  induction obs generalizing staged matched hasCol with
  | nil => exact h
  | cons hd tl ih =>
    rcases hd with ⟨kind, oid', dig⟩
    unfold mergeLoop
    cases (kind == .tag) with
    | true => simp only [↓reduceIte]; exact ih staged matched hasCol h
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hlu : lookupOr nb staged oid' with
      | some pair =>
        rcases pair with ⟨pk, pd⟩
        cases hc : (pk == kind && pd == dig) with
        | true => simp only [hc, ↓reduceIte]; exact ih staged (matched + 1) hasCol h
        | false => simp only [hc, Bool.false_eq_true, ↓reduceIte]; exact ih staged matched true h
      | none =>
        apply ih ((oid', (kind, dig)) :: staged) matched hasCol
        have hne : oid' ≠ oid := by intro heq; subst heq; rw [hlu] at h; cases h
        unfold lookupOr at h ⊢
        cases hnb : lookup nb oid with
        | some v' => rw [hnb] at h; exact h
        | none =>
          rw [hnb] at h
          rw [lookup_cons_ne oid' oid _ staged hne]
          exact h

/-- **Intra-Batch Collision Rejection (Audit P2):**
    If two non-`tag` observations within the SAME batch share `oid` with
    distinct `(kind, digest)` pairs, `mergeObservations` ALWAYS fails closed
    (even when `oid` was previously unseen in `nb`). -/
theorem mergeObservations_rejects_intra_batch_conflict
    (nb : Entries) (pre mid post : List (ObjKind × String × String))
    (k1 k2 : ObjKind) (oid d1 d2 : String)
    (hnt1 : k1 ≠ .tag) (hnt2 : k2 ≠ .tag)
    (hconf : k1 ≠ k2 ∨ d1 ≠ d2) :
    mergeObservations nb (pre ++ (k1, oid, d1) :: mid ++ (k2, oid, d2) :: post) =
      .error "COLLISION DETECTED" := by
  have hassoc : pre ++ (k1, oid, d1) :: mid ++ (k2, oid, d2) :: post =
      pre ++ ((k1, oid, d1) :: (mid ++ ((k2, oid, d2) :: post))) := by
    simp [List.append_assoc]
  unfold mergeObservations
  dsimp only
  rw [hassoc, mergeLoop_append]
  dsimp only
  let r0 := mergeLoop nb pre [] 0 false
  have hcol : (mergeLoop nb ((k1, oid, d1) :: (mid ++ ((k2, oid, d2) :: post))) r0.1 r0.2.1 r0.2.2).2.2 = true := by
    have ht1 : (k1 == .tag) = false := beq_false_of_ne hnt1
    have ht2 : (k2 == .tag) = false := beq_false_of_ne hnt2
    unfold mergeLoop
    simp only [ht1, Bool.false_eq_true, ↓reduceIte]
    cases hlu1 : lookupOr nb r0.1 oid with
    | none =>
      have hstaged : lookupOr nb ((oid, (k1, d1)) :: r0.1) oid = some (k1, d1) := by
        unfold lookupOr at hlu1 ⊢
        cases hnb : lookup nb oid with
        | some _ => rw [hnb] at hlu1; cases hlu1
        | none => simp [lookup_cons_same]
      have hstep : mergeLoop nb (mid ++ (k2, oid, d2) :: post) ((oid, (k1, d1)) :: r0.1) r0.2.1 r0.2.2 =
          let r1 := mergeLoop nb mid ((oid, (k1, d1)) :: r0.1) r0.2.1 r0.2.2
          mergeLoop nb ((k2, oid, d2) :: post) r1.1 r1.2.1 r1.2.2 :=
        mergeLoop_append nb mid ((k2, oid, d2) :: post) _ _ _
      rw [hstep]; dsimp only
      let r1 := mergeLoop nb mid ((oid, (k1, d1)) :: r0.1) r0.2.1 r0.2.2
      have hlu2 : lookupOr nb r1.1 oid = some (k1, d1) :=
        mergeLoop_preserves_lookupOr nb mid _ _ _ oid (k1, d1) hstaged
      have hneq : (k1 == k2 && d1 == d2) = false := by
        rcases hconf with hk | hd
        · simp [beq_false_of_ne hk]
        · simp [beq_false_of_ne hd]
      change (mergeLoop nb ((k2, oid, d2) :: post) r1.1 r1.2.1 r1.2.2).2.2 = true
      unfold mergeLoop
      simp only [ht2, Bool.false_eq_true, ↓reduceIte, hlu2, hneq]
      exact mergeLoop_hasCol_monotone nb post r1.1 r1.2.1
    | some pair =>
      rcases pair with ⟨pk, pd⟩
      cases hc1 : (pk == k1 && pd == d1) with
      | false =>
        simp only [hc1, Bool.false_eq_true, ↓reduceIte]
        exact mergeLoop_hasCol_monotone nb _ r0.1 r0.2.1
      | true =>
        simp only [hc1, ↓reduceIte]
        simp only [Bool.and_eq_true, beq_iff_eq] at hc1
        rcases hc1 with ⟨hpk, hpd⟩
        subst hpk; subst hpd
        have hstep : mergeLoop nb (mid ++ (k2, oid, d2) :: post) r0.1 (r0.2.1 + 1) r0.2.2 =
            let r1 := mergeLoop nb mid r0.1 (r0.2.1 + 1) r0.2.2
            mergeLoop nb ((k2, oid, d2) :: post) r1.1 r1.2.1 r1.2.2 :=
          mergeLoop_append nb mid ((k2, oid, d2) :: post) _ _ _
        rw [hstep]; dsimp only
        let r1 := mergeLoop nb mid r0.1 (r0.2.1 + 1) r0.2.2
        have hlu2 : lookupOr nb r1.1 oid = some (pk, pd) :=
          mergeLoop_preserves_lookupOr nb mid _ _ _ oid (pk, pd) hlu1
        have hneq : (pk == k2 && pd == d2) = false := by
          rcases hconf with hk | hd
          · simp [beq_false_of_ne hk]
          · simp [beq_false_of_ne hd]
        change (mergeLoop nb ((k2, oid, d2) :: post) r1.1 r1.2.1 r1.2.2).2.2 = true
        unfold mergeLoop
        simp only [ht2, Bool.false_eq_true, ↓reduceIte, hlu2, hneq]
        exact mergeLoop_hasCol_monotone nb post r1.1 r1.2.1
  change (if (mergeLoop nb ((k1, oid, d1) :: (mid ++ ((k2, oid, d2) :: post))) r0.1 r0.2.1 r0.2.2).2.2 = true then _ else _) = _
  simp [hcol]

-- Strict `# git-bolt-notebook-v1` TSV parser model (`Notebook::parse`)

def isLowerHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

def isValidGitOid (s : String) : Bool :=
  let cs := s.toList
  (cs.length == 40 || cs.length == 64) && cs.all isLowerHexChar

def isValidB3Digest (s : String) : Bool :=
  let cs := s.toList
  cs.length == 64 && cs.all isLowerHexChar

/-- Strip at most one trailing `'\r'` (matching `trimmed.strip_suffix('\r')`). -/
def stripOneCR (s : String) : String :=
  match s.toList.reverse with
  | '\r' :: rest => String.ofList rest.reverse
  | _ => s

def splitTabGo : List Char → List Char → List String
  | [], cur => [String.ofList cur.reverse]
  | c :: cs, cur =>
    if c == '\t' then String.ofList cur.reverse :: splitTabGo cs []
    else splitTabGo cs (c :: cur)

def splitTabs (s : String) : List String :=
  splitTabGo s.toList []

/-- Matches `BufRead::read_line` line splitting on `'\n'` (empty string -> `[]`). -/
def splitBufLinesGo : List Char → List Char → List String
  | [], [] => []
  | [], cur => [String.ofList cur.reverse]
  | '\n' :: cs, cur => String.ofList cur.reverse :: splitBufLinesGo cs []
  | c :: cs, cur => splitBufLinesGo cs (c :: cur)

def splitBufLines (s : String) : List String :=
  splitBufLinesGo s.toList []

/-- Parse one TSV body line into `nb` (matching `Notebook::parse_entry_line`). -/
def parseEntryLine (nb : Entries) (rawLine : String) : Except String Entries :=
  let line := stripOneCR rawLine
  if line.isEmpty || line.toList.head? == some '#' then
    .ok nb
  else
    match splitTabs line with
    | [kindS, oidS, b3S] =>
      let kindOpt : Option ObjKind :=
        if kindS == "blob" then some .blob
        else if kindS == "tree" then some .tree
        else if kindS == "commit" then some .commit
        else none
      match kindOpt with
      | none => .error "unsupported object kind"
      | some kind =>
        if !isValidGitOid oidS then .error "invalid git oid"
        else if !isValidB3Digest b3S then .error "invalid blake3 digest"
        else
          match checkAndRecord nb kind oidS b3S with
          | .error e => .error e
          | .ok (nb', _) => .ok nb'
    | _ => .error "invalid column count"

def parseBodyLines : Entries → List String → Except String Entries
  | nb, [] => .ok nb
  | nb, l :: rest =>
    match parseEntryLine nb l with
    | .error e => .error e
    | .ok nb' => parseBodyLines nb' rest

/-- Full TSV parser matching `Notebook::parse` (`src/notebook.rs`), including
    the `MAX_NOTEBOOK_BYTES` (256 MiB) UTF-8 byte cap. -/
def parseNotebook (raw : String) : Except String Entries :=
  if raw.utf8ByteSize > maxNotebookBytes then
    .error "exceeds safety limit"
  else
    match splitBufLines raw with
    | [] => .error "empty notebook file"
    | first :: rest =>
      if stripOneCR first != notebookHeader then
        .error "expected header"
      else
        parseBodyLines [] rest

/-- **Oversized Notebook Rejection (256 MiB DoS cap):** any input whose UTF-8
    byte length exceeds `maxNotebookBytes` fails closed. -/
theorem parseNotebook_rejects_oversized (raw : String)
    (h : raw.utf8ByteSize > maxNotebookBytes) :
    parseNotebook raw = .error "exceeds safety limit" := by
  simp [parseNotebook, h]

/-- **Truncated 0-Byte Notebook Rejection (Audit P2).** -/
theorem parseNotebook_rejects_empty :
    parseNotebook "" = .error "empty notebook file" := rfl

/-- **Bad/Missing Header Rejection:** any input whose first line (after
    stripping at most one CR) differs from `# git-bolt-notebook-v1` fails closed. -/
theorem parseNotebook_rejects_bad_header (raw first : String) (rest : List String)
    (hsplit : splitBufLines raw = first :: rest)
    (h : stripOneCR first ≠ notebookHeader) :
    ∃ e, parseNotebook raw = .error e := by
  unfold parseNotebook
  by_cases hov : raw.utf8ByteSize > maxNotebookBytes
  · exact ⟨"exceeds safety limit", by simp [hov]⟩
  · have hb : (stripOneCR first != notebookHeader) = true := bne_iff_ne.mpr h
    exact ⟨"expected header", by simp [hov, hsplit, hb]⟩

private theorem splitTabGo_append (a b cur : List Char)
    (hno : '\t' ∉ a) :
    splitTabGo (a ++ '\t' :: b) cur =
      String.ofList (cur.reverse ++ a) :: splitTabGo b [] := by
  induction a generalizing cur with
  | nil => simp [splitTabGo]
  | cons hd tl ih =>
    have hne : (hd == '\t') = false := beq_false_of_ne (fun heq => hno (by simp [heq]))
    have htl : '\t' ∉ tl := fun hm => hno (by simp [hm])
    simp only [List.cons_append, splitTabGo, hne, Bool.false_eq_true, ↓reduceIte]
    rw [ih (hd :: cur) htl]
    simp [List.reverse_cons, List.append_assoc]

private theorem splitTabGo_no_tab (a cur : List Char) (hno : '\t' ∉ a) :
    splitTabGo a cur = [String.ofList (cur.reverse ++ a)] := by
  induction a generalizing cur with
  | nil => simp [splitTabGo]
  | cons hd tl ih =>
    have hne : (hd == '\t') = false := beq_false_of_ne (fun heq => hno (by simp [heq]))
    have htl : '\t' ∉ tl := fun hm => hno (by simp [hm])
    simp only [splitTabGo, hne, Bool.false_eq_true, ↓reduceIte]
    rw [ih (hd :: cur) htl]
    simp [List.reverse_cons, List.append_assoc]

/-- **`tag` Kind Entry Rejection:** notebook v1 rejects `tag` rows cleanly. -/
theorem parseEntryLine_rejects_tag_kind (nb : Entries) (oid b3 : String)
    (hnoOid : '\t' ∉ oid.toList) (hnoB3 : '\t' ∉ b3.toList)
    (hnoCR : ∀ rest, b3.toList.reverse ≠ '\r' :: rest) :
    parseEntryLine nb ("tag\t" ++ oid ++ "\t" ++ b3) = .error "unsupported object kind" := by
  have hs : stripOneCR ("tag\t" ++ oid ++ "\t" ++ b3) = "tag\t" ++ oid ++ "\t" ++ b3 := by
    unfold stripOneCR
    cases hrev : ("tag\t" ++ oid ++ "\t" ++ b3).toList.reverse with
    | nil => rfl
    | cons c rest =>
      by_cases hcr : c = '\r'
      · subst hcr
        cases hb3 : b3.toList.reverse with
        | nil =>
          have hb3e : b3.toList = [] := List.reverse_eq_nil_iff.mp hb3
          have h1 : ("tag\t" ++ oid ++ "\t" ++ b3).toList = "tag\t".toList ++ oid.toList ++ ['\t'] := by
            simp [String.toList_append, hb3e]
          rw [h1, List.reverse_append] at hrev
          simp at hrev
        | cons bc br =>
          have h1 : ("tag\t" ++ oid ++ "\t" ++ b3).toList =
              ("tag\t".toList ++ oid.toList ++ ['\t']) ++ b3.toList := by
            simp [String.toList_append, List.append_assoc]
          rw [h1, List.reverse_append, hb3] at hrev
          simp only [List.cons_append] at hrev
          have hbc : bc = '\r' := by injection hrev
          subst hbc
          exact absurd hb3 (hnoCR br)
      · cases c <;> simp_all
  have htabs : splitTabs ("tag\t" ++ oid ++ "\t" ++ b3) = ["tag", oid, b3] := by
    unfold splitTabs
    have hl : ("tag\t" ++ oid ++ "\t" ++ b3).toList =
        "tag".toList ++ '\t' :: (oid.toList ++ '\t' :: b3.toList) := by
      simp [String.toList_append, List.append_assoc]
    rw [hl, splitTabGo_append "tag".toList _ [] (by decide),
        splitTabGo_append oid.toList b3.toList [] hnoOid,
        splitTabGo_no_tab b3.toList [] hnoB3]
    simp [String.ofList_toList]
  have hneEmpty : ("tag\t" ++ oid ++ "\t" ++ b3).isEmpty = false := by
    simp [String.isEmpty]
  have hhead : ("tag\t" ++ oid ++ "\t" ++ b3).toList.head? = some 't' := by
    simp [String.toList_append]
  unfold parseEntryLine
  dsimp only
  rw [hs, hneEmpty, hhead, htabs]
  rfl

/-- **Extra Tab Column Rejection:** any non-comment line with 4+ tab-separated
    columns fails closed. -/
theorem parseEntryLine_rejects_extra_column (nb : Entries) (line : String)
    (hne : (stripOneCR line).isEmpty = false)
    (hnc : (stripOneCR line).toList.head? ≠ some '#')
    (hlen : (splitTabs (stripOneCR line)).length ≥ 4) :
    parseEntryLine nb line = .error "invalid column count" := by
  unfold parseEntryLine
  dsimp only
  have hncb : ((stripOneCR line).toList.head? == some '#') = false := beq_false_of_ne hnc
  simp only [hne, hncb, Bool.or_false, Bool.false_eq_true, ↓reduceIte]
  cases hsp : splitTabs (stripOneCR line) with
  | nil => simp [hsp] at hlen
  | cons a r1 =>
    cases r1 with
    | nil => simp [hsp] at hlen
    | cons b r2 =>
      cases r2 with
      | nil => simp [hsp] at hlen
      | cons c r3 =>
        cases r3 with
        | nil => simp [hsp] at hlen
        | cons d r4 => rfl

end GitBolt.Notebook
