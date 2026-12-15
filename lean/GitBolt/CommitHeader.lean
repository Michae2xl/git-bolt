/-!
# Pre-Canonicalization Commit Header Validation (SPEC §2.3, #148)

Machine-checked Lean 4 proofs of the structural commit header checks enforced
by `git-bolt` (`src/git.rs::parse_commit_tree_and_parents_oid`) BEFORE commit
canonicalization:

1. **Non-empty & `tree ` first (`validate_rejects_empty`,
   `validate_rejects_leading_continuation`, `validate_rejects_non_tree_first`):**
   the first header line MUST begin with `"tree "` followed by a valid
   lowercase hex Git OID — rejecting empty headers, leading ASCII-space
   continuation lines, and any commit starting with another header.
2. **No duplicate `tree ` (`validate_rejects_dup_tree`):** any second `"tree "`
   header line anywhere in `header_bytes` fails closed.
3. **Contiguous `parent ` headers (`validate_rejects_non_contiguous_parent`):**
   all `"parent "` lines MUST immediately follow the opening `"tree "` line;
   any `"parent "` appearing after a non-`"parent "` line (such as `"author "`
   or `"committer "`) fails closed, preventing parent-graph divergence against
   Git (which ignores late `parent` headers).
4. **Completeness (`validate_valid_headers_ok`):** every well-formed commit
   header list with a valid opening `tree `, zero or more contiguous valid
   `parent ` lines, and arbitrary non-`tree`/non-`parent` tail headers
   succeeds and extracts the exact `(tree, parents)` pair in order.
-/

namespace GitBolt.CommitHeader

def hasPrefix (pfx s : String) : Bool :=
  pfx.toList.isPrefixOf s.toList

def stripPrefix (pfx s : String) : Option String :=
  if hasPrefix pfx s then
    some (String.ofList (s.toList.drop pfx.toList.length))
  else
    none

def isLowerHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

/-- Valid lowercase Git OID for SHA-1 (40 hex) or SHA-256 (64 hex) repos. -/
def isValidOid (oidLen : Nat) (s : String) : Bool :=
  s.toList.length == oidLen && s.toList.all isLowerHexChar

/-- Remainder-line loop matching `parse_commit_tree_and_parents_oid`
    (`src/git.rs` lines 861–874): `parentsDone` flips to `true` on the first
    non-`"parent "` line, after which any `"parent "` line fails closed. -/
def scanRest (oidLen : Nat) : List String → Bool → List String → Except String (List String)
  | [], _, parentsRev => .ok parentsRev.reverse
  | line :: rest, parentsDone, parentsRev =>
    if hasPrefix "tree " line then
      .error "commit has duplicate tree headers"
    else
      match stripPrefix "parent " line with
      | some oid =>
        if parentsDone then
          .error "commit has non-contiguous parent header"
        else if isValidOid oidLen oid then
          scanRest oidLen rest false (oid :: parentsRev)
        else
          .error "invalid parent oid"
      | none =>
        scanRest oidLen rest true parentsRev

/-- Pre-canonicalization commit header validator (`SPEC.md` §2.3). -/
def validateCommitHeaders (oidLen : Nat) (lines : List String) :
    Except String (String × List String) :=
  match lines with
  | [] => .error "empty commit header"
  | first :: rest =>
    match stripPrefix "tree " first with
    | some treeOid =>
      if isValidOid oidLen treeOid then
        match scanRest oidLen rest false [] with
        | .error e => .error e
        | .ok parents => .ok (treeOid, parents)
      else
        .error "invalid tree oid"
    | none => .error "commit must begin with tree header"

theorem validate_rejects_empty (oidLen : Nat) :
    validateCommitHeaders oidLen [] = .error "empty commit header" := rfl

theorem validate_rejects_non_tree_first (oidLen : Nat) (first : String) (rest : List String)
    (h : hasPrefix "tree " first = false) :
    validateCommitHeaders oidLen (first :: rest) = .error "commit must begin with tree header" := by
  simp [validateCommitHeaders, stripPrefix, h]

/-- **Leading Continuation Line Rejection (#148):**
    A line starting with ASCII space `' '` cannot start with `"tree "` and is
    always rejected before canonicalization. -/
theorem validate_rejects_leading_continuation (oidLen : Nat) (first : String) (rest : List String)
    (h : hasPrefix " " first = true) :
    validateCommitHeaders oidLen (first :: rest) = .error "commit must begin with tree header" := by
  apply validate_rejects_non_tree_first
  unfold hasPrefix at *
  rcases List.isPrefixOf_iff_prefix.mp h with ⟨tail, htail⟩
  rw [← htail]
  rfl

private theorem scanRest_rejects_dup_tree (oidLen : Nat) (lines : List String)
    (done : Bool) (acc : List String)
    (hmem : ∃ l ∈ lines, hasPrefix "tree " l = true) :
    ∃ e, scanRest oidLen lines done acc = .error e := by
  induction lines generalizing done acc with
  | nil => obtain ⟨l, hl, _⟩ := hmem; cases hl
  | cons hd tl ih =>
    unfold scanRest stripPrefix
    cases ht : hasPrefix "tree " hd with
    | true => exact ⟨"commit has duplicate tree headers", by simp⟩
    | false =>
      have htl : ∃ l ∈ tl, hasPrefix "tree " l = true := by
        obtain ⟨l, hl, hst⟩ := hmem
        rcases List.mem_cons.mp hl with rfl | hm
        · rw [ht] at hst; cases hst
        · exact ⟨l, hm, hst⟩
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hp : hasPrefix "parent " hd with
      | true =>
        simp only [↓reduceIte]
        cases done with
        | true => exact ⟨"commit has non-contiguous parent header", rfl⟩
        | false =>
          cases hv : isValidOid oidLen (String.ofList (hd.toList.drop "parent ".toList.length)) with
          | true => simpa using ih false (_ :: acc) htl
          | false => exact ⟨"invalid parent oid", by simp⟩
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        exact ih true acc htl

/-- **Duplicate `tree ` Rejection (#148):** any second `"tree "` line fails closed. -/
theorem validate_rejects_dup_tree (oidLen : Nat) (first : String) (rest : List String)
    (hdup : ∃ l ∈ rest, hasPrefix "tree " l = true) :
    ∃ e, validateCommitHeaders oidLen (first :: rest) = .error e := by
  unfold validateCommitHeaders
  cases h1 : stripPrefix "tree " first with
  | none => exact ⟨"commit must begin with tree header", by simp [h1]⟩
  | some treeOid =>
    cases hv : isValidOid oidLen treeOid with
    | false => exact ⟨"invalid tree oid", by simp [h1, hv]⟩
    | true =>
      obtain ⟨e, he⟩ := scanRest_rejects_dup_tree oidLen rest false [] hdup
      exact ⟨e, by simp [h1, hv, he]⟩

private theorem scanRest_done_rejects_parent (oidLen : Nat) (lines : List String)
    (acc : List String) (hmem : ∃ l ∈ lines, hasPrefix "parent " l = true) :
    ∃ e, scanRest oidLen lines true acc = .error e := by
  induction lines with
  | nil => obtain ⟨l, hl, _⟩ := hmem; cases hl
  | cons hd tl ih =>
    unfold scanRest stripPrefix
    cases ht : hasPrefix "tree " hd with
    | true => exact ⟨"commit has duplicate tree headers", by simp⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hp : hasPrefix "parent " hd with
      | true => exact ⟨"commit has non-contiguous parent header", by simp⟩
      | false =>
        have htl : ∃ l ∈ tl, hasPrefix "parent " l = true := by
          obtain ⟨l, hl, hsp⟩ := hmem
          rcases List.mem_cons.mp hl with rfl | hm
          · rw [hp] at hsp; cases hsp
          · exact ⟨l, hm, hsp⟩
        simp only [Bool.false_eq_true, ↓reduceIte]
        exact ih htl

private theorem scanRest_append_err (oidLen : Nat) (a b : List String)
    (done : Bool) (acc : List String)
    (hfail : ∀ done' acc', ∃ e, scanRest oidLen b done' acc' = .error e) :
    ∃ e, scanRest oidLen (a ++ b) done acc = .error e := by
  induction a generalizing done acc with
  | nil => exact hfail done acc
  | cons hd tl ih =>
    rw [List.cons_append]
    unfold scanRest stripPrefix
    cases ht : hasPrefix "tree " hd with
    | true => exact ⟨"commit has duplicate tree headers", by simp⟩
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hp : hasPrefix "parent " hd with
      | true =>
        simp only [↓reduceIte]
        cases done with
        | true => exact ⟨"commit has non-contiguous parent header", rfl⟩
        | false =>
          cases hv : isValidOid oidLen (String.ofList (hd.toList.drop "parent ".toList.length)) with
          | true => simpa using ih false (_ :: acc)
          | false => exact ⟨"invalid parent oid", by simp⟩
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        exact ih true acc

/-- **Non-Contiguous `parent ` Rejection (#148):**
    If any non-`"parent "` header (such as `"author "` or `"committer "`)
    appears before a `"parent "` line, `validateCommitHeaders` fails closed —
    preventing a canonicalizer from binding a parent that Git ignores. -/
theorem validate_rejects_non_contiguous_parent (oidLen : Nat)
    (first nonParent lateParent : String) (mid1 mid2 post : List String)
    (hnp : hasPrefix "parent " nonParent = false)
    (hlp : hasPrefix "parent " lateParent = true) :
    ∃ e, validateCommitHeaders oidLen (first :: (mid1 ++ nonParent :: mid2 ++ lateParent :: post)) = .error e := by
  unfold validateCommitHeaders
  cases h1 : stripPrefix "tree " first with
  | none => exact ⟨"commit must begin with tree header", by simp [h1]⟩
  | some treeOid =>
    cases hv : isValidOid oidLen treeOid with
    | false => exact ⟨"invalid tree oid", by simp [h1, hv]⟩
    | true =>
      have htail : ∀ done' acc',
          ∃ e, scanRest oidLen (nonParent :: (mid2 ++ lateParent :: post)) done' acc' = .error e := by
        intro done' acc'
        unfold scanRest stripPrefix
        cases ht : hasPrefix "tree " nonParent with
        | true => exact ⟨"commit has duplicate tree headers", by simp⟩
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, hnp]
          exact scanRest_done_rejects_parent oidLen (mid2 ++ lateParent :: post) acc'
            ⟨lateParent, by simp, hlp⟩
      have hassoc : mid1 ++ nonParent :: mid2 ++ lateParent :: post =
          mid1 ++ (nonParent :: (mid2 ++ lateParent :: post)) := by simp [List.append_assoc]
      rw [hassoc]
      obtain ⟨e, he⟩ := scanRest_append_err oidLen mid1 _ false [] htail
      exact ⟨e, by simp [h1, hv, he]⟩

private theorem scanRest_tail_ok (oidLen : Nat) (tail : List String)
    (done : Bool) (acc : List String)
    (htail : ∀ l ∈ tail, hasPrefix "tree " l = false ∧ hasPrefix "parent " l = false) :
    scanRest oidLen tail done acc = .ok acc.reverse := by
  induction tail generalizing done with
  | nil => rfl
  | cons hd tl ih =>
    obtain ⟨hnt, hnp⟩ := htail hd (by simp)
    simp [scanRest, stripPrefix, hnt, hnp, ih true (fun l hl => htail l (by simp [hl]))]

private theorem hasPrefix_append_self (pfx s : String) :
    hasPrefix pfx (pfx ++ s) = true := by
  unfold hasPrefix
  rw [String.toList_append]
  exact List.isPrefixOf_iff_prefix.mpr ⟨s.toList, rfl⟩

private theorem stripPrefix_append_self (pfx s : String) :
    stripPrefix pfx (pfx ++ s) = some s := by
  unfold stripPrefix
  rw [hasPrefix_append_self, String.toList_append, List.drop_left, String.ofList_toList]
  rfl

private theorem parent_not_tree (s : String) :
    hasPrefix "tree " ("parent " ++ s) = false := by
  unfold hasPrefix
  rw [String.toList_append]
  rfl

private theorem scanRest_parents_ok (oidLen : Nat) (parents tail : List String) (acc : List String)
    (hp : ∀ p ∈ parents, isValidOid oidLen p = true)
    (htail : ∀ l ∈ tail, hasPrefix "tree " l = false ∧ hasPrefix "parent " l = false) :
    scanRest oidLen (parents.map ("parent " ++ ·) ++ tail) false acc =
      .ok (acc.reverse ++ parents) := by
  induction parents generalizing acc with
  | nil => simpa using scanRest_tail_ok oidLen tail false acc htail
  | cons hd tl ih =>
    have hvalid : isValidOid oidLen hd = true := hp hd (by simp)
    simp only [List.map_cons, List.cons_append, scanRest, parent_not_tree,
      Bool.false_eq_true, ↓reduceIte, stripPrefix_append_self, hvalid]
    rw [ih (hd :: acc) (fun p hpm => hp p (by simp [hpm]))]
    simp [List.reverse_cons, List.append_assoc]

/-- **Completeness:** any well-formed `tree ` + contiguous `parent `s + tail
    headers (containing no `tree ` or `parent ` lines) validates cleanly and
    recovers the exact `(treeOid, parents)` in original order. -/
theorem validate_valid_headers_ok (oidLen : Nat) (treeOid : String)
    (parents tail : List String)
    (ht : isValidOid oidLen treeOid = true)
    (hp : ∀ p ∈ parents, isValidOid oidLen p = true)
    (htail : ∀ l ∈ tail, hasPrefix "tree " l = false ∧ hasPrefix "parent " l = false) :
    validateCommitHeaders oidLen (("tree " ++ treeOid) :: (parents.map ("parent " ++ ·) ++ tail)) =
      .ok (treeOid, parents) := by
  simp [validateCommitHeaders, stripPrefix_append_self, ht,
    scanRest_parents_ok oidLen parents tail [] hp htail]

end GitBolt.CommitHeader
