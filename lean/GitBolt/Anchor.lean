/-!
# Signed BLAKE3 Anchor Tag Security Model (SPEC §6.1)

Machine-checked Lean 4 proofs of the security-critical parsing boundaries for
annotated/signed Git anchor tags (`SPEC.md` §6.1), independent of the Rust
implementation in `src/anchor.rs` and differential-tested against it via L3
conformance vectors (`TestVectors.lean` / `tests/lean_conformance.rs`):

1. **Signature-armor truncation (`signedTagBody_ignores_after_begin`,
   `parseAnchorTag_armor_spoof_immune`):** any bytes at or after the first
   body line beginning with `"-----BEGIN "` are ignored, so unsigned text
   appended after PGP / SSH / X.509 armor can never spoof or inject
   `Bolt-Tree:` or `Bolt-Commit:` trailers.
2. **Duplicate trailer rejection (`parseAnchorTag_rejects_dup_tree`,
   `parseAnchorTag_rejects_dup_commit`):** duplicate `Bolt-Tree:` or
   `Bolt-Commit:` lines anywhere in the signed body fail closed (even when
   their values agree).
3. **Strict `tag ` header uniqueness & header/body isolation
   (`parseAnchorTag_rejects_missing_tag`, `parseAnchorTag_rejects_dup_tag`,
   `parseAnchorTag_body_tag_line_immune`):** missing or duplicate `tag `
   headers fail closed, and `"tag "` lines inside the tag message body never
   alter or conflict with the signed `tag ` header name.
-/

namespace GitBolt.Anchor

def beginPrefix : String := "-----BEGIN "
def boltTreeKey : String := "Bolt-Tree:"
def boltCommitKey : String := "Bolt-Commit:"
def boltTreePrefix : String := "Bolt-Tree: blake3:"
def boltCommitPrefix : String := "Bolt-Commit: blake3:"

def hasPrefix (pfx s : String) : Bool :=
  pfx.toList.isPrefixOf s.toList

def stripPrefix (pfx s : String) : Option String :=
  if hasPrefix pfx s then
    some (String.ofList (s.toList.drop pfx.toList.length))
  else
    none

/-- Strip all trailing CR (`'\r'`) characters from a body line (matching
    `line.trim_end_matches('\r')` in `src/anchor.rs`). -/
def stripTrailingCRChars : List Char → List Char
  | [] => []
  | c :: cs =>
    match stripTrailingCRChars cs with
    | [] => if c == '\r' then [] else [c]
    | rest => c :: rest

def stripTrailingCR (s : String) : String :=
  String.ofList (stripTrailingCRChars s.toList)

def isLowerHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

def isValidDigestHex (s : String) : Bool :=
  s.toList.length == 64 && s.toList.all isLowerHexChar

theorem boltTree_boltCommit_disjoint (s : String)
    (ht : hasPrefix boltTreeKey s = true) :
    hasPrefix boltCommitKey s = false := by
  unfold hasPrefix boltTreeKey boltCommitKey at *
  rcases List.isPrefixOf_iff_prefix.mp ht with ⟨tail, htail⟩
  rw [← htail]; rfl

theorem boltCommit_boltTree_disjoint (s : String)
    (hc : hasPrefix boltCommitKey s = true) :
    hasPrefix boltTreeKey s = false := by
  unfold hasPrefix boltTreeKey boltCommitKey at *
  rcases List.isPrefixOf_iff_prefix.mp hc with ⟨tail, htail⟩
  rw [← htail]; rfl

/-- Truncate body lines strictly before the first line starting with `"-----BEGIN "`
    (SPEC §6.1 rule 1). -/
def signedTagBody : List String → List String
  | [] => []
  | l :: rest =>
    if hasPrefix beginPrefix l then []
    else l :: signedTagBody rest

/-- **Armor-Truncation Theorem (SPEC §6.1 rule 1):**
    Appending any arbitrary `unsignedSuffix` after an armor line beginning with
    `"-----BEGIN "` never changes `signedTagBody`. -/
theorem signedTagBody_ignores_after_begin
    (pre unsignedSuffix : List String) (armorLine : String)
    (hpre : ∀ l ∈ pre, hasPrefix beginPrefix l = false)
    (harmor : hasPrefix beginPrefix armorLine = true) :
    signedTagBody (pre ++ armorLine :: unsignedSuffix) = pre := by
  induction pre with
  | nil => simp [signedTagBody, harmor]
  | cons hd tl ih =>
    simp [signedTagBody, hpre hd (by simp), ih (fun l hl => hpre l (by simp [hl]))]

/-- **Idempotence:** truncating an already-truncated signed body is a no-op. -/
theorem signedTagBody_idempotent (lines : List String) :
    signedTagBody (signedTagBody lines) = signedTagBody lines := by
  induction lines with
  | nil => rfl
  | cons hd tl ih =>
    unfold signedTagBody
    cases h : hasPrefix beginPrefix hd with
    | false => simp [signedTagBody, h, ih]
    | true => simp [signedTagBody, h]

/-- Every line kept by `signedTagBody` does not start with `"-----BEGIN "`. -/
theorem signedTagBody_no_begin (lines : List String) :
    ∀ l ∈ signedTagBody lines, hasPrefix beginPrefix l = false := by
  induction lines with
  | nil => intro l hl; cases hl
  | cons hd tl ih =>
    intro l hl
    unfold signedTagBody at hl
    cases h : hasPrefix beginPrefix hd
    · simp only [h, Bool.false_eq_true, ↓reduceIte, List.mem_cons] at hl
      rcases hl with rfl | hmem
      · exact h
      · exact ih l hmem
    · simp [h] at hl

structure ParsedAnchor where
  innerName : String
  treeDigest : Option String
  commitDigest : Option String
deriving DecidableEq, Repr

def parseTagHeaderGo : List String → Option String → Except String String
  | [], some name => .ok name
  | [], none => .error "missing tag header"
  | l :: rest, acc =>
    match stripPrefix "tag " l with
    | some name =>
      match acc with
      | some _ => .error "duplicate tag header"
      | none =>
        if name.isEmpty then .error "empty tag header"
        else parseTagHeaderGo rest (some name)
    | none => parseTagHeaderGo rest acc

def parseTagHeader (headerLines : List String) : Except String String :=
  parseTagHeaderGo headerLines none

def parseTrailerSlot (slot : Option String) (line pfx label : String) :
    Except String (Option String) :=
  match slot with
  | some _ => .error ("duplicate " ++ label)
  | none =>
    match stripPrefix pfx line with
    | some hex =>
      if isValidDigestHex hex then .ok (some hex)
      else .error ("invalid hex in " ++ label)
    | none => .error ("malformed " ++ label)

def scanTrailers : List String → Option String → Option String →
    Except String (Option String × Option String)
  | [], td, cd => .ok (td, cd)
  | rawLine :: rest, td, cd =>
    let line := stripTrailingCR rawLine
    if hasPrefix boltTreeKey line then
      match parseTrailerSlot td line boltTreePrefix "Bolt-Tree:" with
      | .error e => .error e
      | .ok td' => scanTrailers rest td' cd
    else if hasPrefix boltCommitKey line then
      match parseTrailerSlot cd line boltCommitPrefix "Bolt-Commit:" with
      | .error e => .error e
      | .ok cd' => scanTrailers rest td cd'
    else
      scanTrailers rest td cd

def parseAnchorTag (headerLines : List String) (bodyLines : Option (List String)) :
    Except String ParsedAnchor :=
  match parseTagHeader headerLines with
  | .error e => .error e
  | .ok name =>
    match bodyLines with
    | none => .ok ⟨name, none, none⟩
    | some bl =>
      match scanTrailers (signedTagBody bl) none none with
      | .error e => .error e
      | .ok (td, cd) => .ok ⟨name, td, cd⟩

/-- **Armor-Spoof Immunity Theorem (SPEC §6.1 rule 1):**
    Appending any unsigned lines (including forged `Bolt-Tree:` or `Bolt-Commit:`
    trailers) after a `"-----BEGIN "` armor line never changes `parseAnchorTag`. -/
theorem parseAnchorTag_armor_spoof_immune
    (headerLines pre suffix1 suffix2 : List String) (armorLine : String)
    (hpre : ∀ l ∈ pre, hasPrefix beginPrefix l = false)
    (harmor : hasPrefix beginPrefix armorLine = true) :
    parseAnchorTag headerLines (some (pre ++ armorLine :: suffix1)) =
      parseAnchorTag headerLines (some (pre ++ armorLine :: suffix2)) := by
  unfold parseAnchorTag
  cases parseTagHeader headerLines with
  | error e => rfl
  | ok name =>
    dsimp only
    rw [signedTagBody_ignores_after_begin pre suffix1 armorLine hpre harmor,
        signedTagBody_ignores_after_begin pre suffix2 armorLine hpre harmor]

private theorem parseTrailerSlot_ne_none (slot : Option String) (line pfx label : String) :
    parseTrailerSlot slot line pfx label ≠ .ok none := by
  unfold parseTrailerSlot
  cases slot with
  | some _ => simp
  | none =>
    cases stripPrefix pfx line with
    | none => simp
    | some hex => cases h : isValidDigestHex hex <;> simp [h]

private theorem scanTrailers_rejects_second_tree
    (lines : List String) (d : String) (cd : Option String)
    (hmem : ∃ l ∈ lines, hasPrefix boltTreeKey (stripTrailingCR l) = true) :
    ∃ e, scanTrailers lines (some d) cd = .error e := by
  induction lines generalizing cd with
  | nil => obtain ⟨l, hl, _⟩ := hmem; cases hl
  | cons hd tl ih =>
    unfold scanTrailers; dsimp only
    cases ht : hasPrefix boltTreeKey (stripTrailingCR hd) with
    | true => exact ⟨"duplicate Bolt-Tree:", by simp [parseTrailerSlot]⟩
    | false =>
      have htl : ∃ l ∈ tl, hasPrefix boltTreeKey (stripTrailingCR l) = true := by
        obtain ⟨l, hl, hst⟩ := hmem
        rcases List.mem_cons.mp hl with rfl | hm
        · rw [ht] at hst; cases hst
        · exact ⟨l, hm, hst⟩
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hc : hasPrefix boltCommitKey (stripTrailingCR hd) with
      | true =>
        simp only [↓reduceIte]
        cases parseTrailerSlot cd (stripTrailingCR hd) boltCommitPrefix "Bolt-Commit:" with
        | error e => exact ⟨e, rfl⟩
        | ok cd' => exact ih cd' htl
      | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact ih cd htl

private theorem scanTrailers_rejects_second_commit
    (lines : List String) (td : Option String) (d : String)
    (hmem : ∃ l ∈ lines, hasPrefix boltCommitKey (stripTrailingCR l) = true) :
    ∃ e, scanTrailers lines td (some d) = .error e := by
  induction lines generalizing td with
  | nil => obtain ⟨l, hl, _⟩ := hmem; cases hl
  | cons hd tl ih =>
    unfold scanTrailers; dsimp only
    cases ht : hasPrefix boltTreeKey (stripTrailingCR hd) with
    | true =>
      simp only [↓reduceIte]
      cases parseTrailerSlot td (stripTrailingCR hd) boltTreePrefix "Bolt-Tree:" with
      | error e => exact ⟨e, rfl⟩
      | ok td' =>
        have htl : ∃ l ∈ tl, hasPrefix boltCommitKey (stripTrailingCR l) = true := by
          obtain ⟨l, hl, hsc⟩ := hmem
          rcases List.mem_cons.mp hl with rfl | hm
          · rw [boltTree_boltCommit_disjoint _ ht] at hsc; cases hsc
          · exact ⟨l, hm, hsc⟩
        exact ih td' htl
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hc : hasPrefix boltCommitKey (stripTrailingCR hd) with
      | true => exact ⟨"duplicate Bolt-Commit:", by simp [parseTrailerSlot]⟩
      | false =>
        have htl : ∃ l ∈ tl, hasPrefix boltCommitKey (stripTrailingCR l) = true := by
          obtain ⟨l, hl, hsc⟩ := hmem
          rcases List.mem_cons.mp hl with rfl | hm
          · rw [hc] at hsc; cases hsc
          · exact ⟨l, hm, hsc⟩
        simp only [Bool.false_eq_true, ↓reduceIte]; exact ih td htl

private theorem scanTrailers_append_err_of_tail
    (a b : List String) (td cd : Option String)
    (hfail : ∀ td' cd', ∃ e, scanTrailers b td' cd' = .error e) :
    ∃ e, scanTrailers (a ++ b) td cd = .error e := by
  induction a generalizing td cd with
  | nil => exact hfail td cd
  | cons hd tl ih =>
    rw [List.cons_append]
    unfold scanTrailers; dsimp only
    cases ht : hasPrefix boltTreeKey (stripTrailingCR hd) with
    | true =>
      simp only [↓reduceIte]
      cases parseTrailerSlot td (stripTrailingCR hd) boltTreePrefix "Bolt-Tree:" with
      | error e => exact ⟨e, rfl⟩
      | ok td' => exact ih td' cd
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      cases hc : hasPrefix boltCommitKey (stripTrailingCR hd) with
      | true =>
        simp only [↓reduceIte]
        cases parseTrailerSlot cd (stripTrailingCR hd) boltCommitPrefix "Bolt-Commit:" with
        | error e => exact ⟨e, rfl⟩
        | ok cd' => exact ih td cd'
      | false => simp only [Bool.false_eq_true, ↓reduceIte]; exact ih td cd

private theorem signedTagBody_id_of_no_begin (xs : List String)
    (h : ∀ l ∈ xs, hasPrefix beginPrefix l = false) :
    signedTagBody xs = xs := by
  induction xs with
  | nil => rfl
  | cons hd tl ih =>
    simp [signedTagBody, h hd (by simp), ih (fun l hl => h l (by simp [hl]))]

/-- **Duplicate `Bolt-Tree:` Rejection Theorem (SPEC §6.1 rule 2).** -/
theorem parseAnchorTag_rejects_dup_tree
    (headerLines pre mid post : List String) (t1 t2 : String)
    (hnoBegin : ∀ l ∈ (pre ++ t1 :: mid ++ t2 :: post), hasPrefix beginPrefix l = false)
    (ht1 : hasPrefix boltTreeKey (stripTrailingCR t1) = true)
    (ht2 : hasPrefix boltTreeKey (stripTrailingCR t2) = true) :
    ∃ e, parseAnchorTag headerLines (some (pre ++ t1 :: mid ++ t2 :: post)) = .error e := by
  unfold parseAnchorTag
  cases parseTagHeader headerLines with
  | error e => exact ⟨e, rfl⟩
  | ok name =>
    dsimp only
    rw [signedTagBody_id_of_no_begin _ hnoBegin]
    have hassoc : pre ++ t1 :: mid ++ t2 :: post = pre ++ (t1 :: (mid ++ t2 :: post)) := by
      simp [List.append_assoc]
    rw [hassoc]
    have htail : ∀ td' cd', ∃ e, scanTrailers (t1 :: (mid ++ t2 :: post)) td' cd' = .error e := by
      intro td' cd'
      unfold scanTrailers; simp only [ht1, ↓reduceIte]
      cases hslot : parseTrailerSlot td' (stripTrailingCR t1) boltTreePrefix "Bolt-Tree:" with
      | error e => exact ⟨e, rfl⟩
      | ok td'' =>
        cases td'' with
        | none => exact absurd hslot (parseTrailerSlot_ne_none _ _ _ _)
        | some d => exact scanTrailers_rejects_second_tree _ d cd' ⟨t2, by simp, ht2⟩
    obtain ⟨e, he⟩ := scanTrailers_append_err_of_tail pre _ none none htail
    exact ⟨e, by simp [he]⟩

/-- **Duplicate `Bolt-Commit:` Rejection Theorem (SPEC §6.1 rule 2).** -/
theorem parseAnchorTag_rejects_dup_commit
    (headerLines pre mid post : List String) (c1 c2 : String)
    (hnoBegin : ∀ l ∈ (pre ++ c1 :: mid ++ c2 :: post), hasPrefix beginPrefix l = false)
    (hc1 : hasPrefix boltCommitKey (stripTrailingCR c1) = true)
    (hc2 : hasPrefix boltCommitKey (stripTrailingCR c2) = true) :
    ∃ e, parseAnchorTag headerLines (some (pre ++ c1 :: mid ++ c2 :: post)) = .error e := by
  unfold parseAnchorTag
  cases parseTagHeader headerLines with
  | error e => exact ⟨e, rfl⟩
  | ok name =>
    dsimp only
    rw [signedTagBody_id_of_no_begin _ hnoBegin]
    have hassoc : pre ++ c1 :: mid ++ c2 :: post = pre ++ (c1 :: (mid ++ c2 :: post)) := by
      simp [List.append_assoc]
    rw [hassoc]
    have hc1_not_tree : hasPrefix boltTreeKey (stripTrailingCR c1) = false :=
      boltCommit_boltTree_disjoint _ hc1
    have htail : ∀ td' cd', ∃ e, scanTrailers (c1 :: (mid ++ c2 :: post)) td' cd' = .error e := by
      intro td' cd'
      unfold scanTrailers; simp only [hc1_not_tree, Bool.false_eq_true, ↓reduceIte, hc1]
      cases hslot : parseTrailerSlot cd' (stripTrailingCR c1) boltCommitPrefix "Bolt-Commit:" with
      | error e => exact ⟨e, rfl⟩
      | ok cd'' =>
        cases cd'' with
        | none => exact absurd hslot (parseTrailerSlot_ne_none _ _ _ _)
        | some d => exact scanTrailers_rejects_second_commit _ td' d ⟨c2, by simp, hc2⟩
    obtain ⟨e, he⟩ := scanTrailers_append_err_of_tail pre _ none none htail
    exact ⟨e, by simp [he]⟩

/-- **Missing `tag ` Header Rejection Theorem (SPEC §6.1 rule 3).** -/
theorem parseAnchorTag_rejects_missing_tag
    (headerLines : List String) (bodyLines : Option (List String))
    (hnone : ∀ l ∈ headerLines, hasPrefix "tag " l = false) :
    parseAnchorTag headerLines bodyLines = .error "missing tag header" := by
  have hgo : ∀ hs, (∀ l ∈ hs, hasPrefix "tag " l = false) →
      parseTagHeaderGo hs none = .error "missing tag header" := by
    intro hs h
    induction hs with
    | nil => rfl
    | cons hd tl ih =>
      simp [parseTagHeaderGo, stripPrefix, h hd (by simp), ih (fun l hl => h l (by simp [hl]))]
  simp [parseAnchorTag, parseTagHeader, hgo headerLines hnone]

/-- **Duplicate `tag ` Header Rejection Theorem (SPEC §6.1 rule 3).** -/
theorem parseAnchorTag_rejects_dup_tag
    (pre mid post : List String) (t1 t2 : String) (bodyLines : Option (List String))
    (ht1 : hasPrefix "tag " t1 = true) (ht2 : hasPrefix "tag " t2 = true) :
    ∃ e, parseAnchorTag (pre ++ t1 :: mid ++ t2 :: post) bodyLines = .error e := by
  have hsecond : ∀ (xs : List String) (acc : String),
      (∃ l ∈ xs, hasPrefix "tag " l = true) →
      ∃ e, parseTagHeaderGo xs (some acc) = .error e := by
    intro xs
    induction xs with
    | nil => intro _ ⟨l, hl, _⟩; cases hl
    | cons hd tl ih =>
      intro acc hmem
      unfold parseTagHeaderGo stripPrefix
      cases h : hasPrefix "tag " hd with
      | true => exact ⟨"duplicate tag header", by simp⟩
      | false =>
        have htl : ∃ l ∈ tl, hasPrefix "tag " l = true := by
          obtain ⟨l, hl, hst⟩ := hmem
          rcases List.mem_cons.mp hl with rfl | hm
          · rw [h] at hst; cases hst
          · exact ⟨l, hm, hst⟩
        simpa using ih acc htl
  have hfrom : ∀ (acc : Option String),
      ∃ e, parseTagHeaderGo (t1 :: (mid ++ t2 :: post)) acc = .error e := by
    intro acc
    unfold parseTagHeaderGo stripPrefix; simp only [ht1, ↓reduceIte]
    cases acc with
    | some _ => exact ⟨"duplicate tag header", rfl⟩
    | none =>
      cases hemp : (String.ofList (t1.toList.drop "tag ".toList.length)).isEmpty with
      | true => exact ⟨"empty tag header", by simp⟩
      | false => simpa using hsecond (mid ++ t2 :: post) _ ⟨t2, by simp, ht2⟩
  have hpre_go : ∀ (a b : List String) (acc : Option String),
      (∀ acc', ∃ e, parseTagHeaderGo b acc' = .error e) →
      ∃ e, parseTagHeaderGo (a ++ b) acc = .error e := by
    intro a b
    induction a with
    | nil => intro acc hf; exact hf acc
    | cons hd tl ih =>
      intro acc hf
      rw [List.cons_append]
      unfold parseTagHeaderGo stripPrefix
      cases h : hasPrefix "tag " hd with
      | true =>
        simp only [↓reduceIte]
        cases acc with
        | some _ => exact ⟨"duplicate tag header", rfl⟩
        | none =>
          cases hemp : (String.ofList (hd.toList.drop "tag ".toList.length)).isEmpty with
          | true => exact ⟨"empty tag header", by simp⟩
          | false => simpa using ih (some _) hf
      | false => simpa using ih acc hf
  obtain ⟨e, he⟩ := hpre_go pre (t1 :: (mid ++ t2 :: post)) none hfrom
  refine ⟨e, ?_⟩
  unfold parseAnchorTag parseTagHeader
  rw [show pre ++ t1 :: mid ++ t2 :: post = pre ++ (t1 :: (mid ++ t2 :: post)) by simp [List.append_assoc], he]

/-- **Header/Body Isolation Theorem:** a `"tag "` line appearing in the message
    body never alters the parsed `innerName`. -/
theorem parseAnchorTag_body_tag_line_immune
    (headerLines bodyLines : List String) (expectedName : String) (res : ParsedAnchor)
    (hok : parseAnchorTag headerLines (some bodyLines) = .ok res)
    (hname : parseTagHeader headerLines = .ok expectedName) :
    res.innerName = expectedName := by
  unfold parseAnchorTag at hok
  rw [hname] at hok
  dsimp only at hok
  cases hsc : scanTrailers (signedTagBody bodyLines) none none with
  | error e => rw [hsc] at hok; cases hok
  | ok pair =>
    rw [hsc] at hok
    injection hok with hEq
    rw [← hEq]

end GitBolt.Anchor
