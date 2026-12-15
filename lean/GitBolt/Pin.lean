/-!
# Digest-Bound Refname Pin Parser Model (SPEC §4, `src/hex.rs`)

Machine-checked Lean 4 proofs of the fail-closed security invariants of
`git-bolt`'s `+blake3-<64-hex>` digest-pin parser (`src/hex.rs::extract_blake3_pin_from_refname`),
differential-tested against shipped Rust via L3 conformance vectors
(`TestVectors.lean` / `tests/lean_conformance.rs`):

1. **Expectation agreement (`agree_same`, `agree_conflict`, `agree_comm`):**
   equal pins agree, distinct pins always fail closed, and agreement is
   order-independent.
2. **Case-aliasing immunity (`scanToken_rejects_uppercase_prefix`,
   `scanTokens_rejects_uppercase_token`):** any delimiter-bounded token with a
   non-lowercase ASCII variant of `"blake3-"` (`+BLAKE3-...`, `/Blake3-...`)
   fails closed so case-insensitive filesystems (APFS/NTFS) cannot alias a
   pinned ref to an unpinned one.
3. **Strict 64-byte hex & anti-truncation (`scanToken_rejects_bad_64byte_payload`,
   `scanToken_rejects_truncated_hex_pin`):** any 64-UTF-8-byte `blake3-` token
   with non-lowercase-hex chars (including multi-byte UTF-8), or any `blake3-`
   hex token of length `>= 8` and `≠ 64`, fails closed instead of silently
   falling back to unpinned.
4. **Conflict rejection (`scanTokens_rejects_conflicting_pins`):** any refname
   carrying two distinct valid 64-hex pins always fails closed.
5. **Revspec walk-operator immunity (`extractPin_rejects_walk_op`):** a pinned
   refname containing `^`, `~`, `:`, `..`, or `@{` never returns `.ok (some d)`.
6. **Completeness (`scanToken_valid_pin`):** every clean `"blake3-" ++ h` token
   with a 64-char lowercase hex digest `h` extracts `some h` with `misplaced = false`.
-/

namespace GitBolt.Pin

def asciiToLower (c : Char) : Char :=
  if 'A' ≤ c && c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c

def isLowerHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

def isAsciiHexChar (c : Char) : Bool :=
  isLowerHexChar c || ('A' ≤ c && c ≤ 'F')

def utf8ByteLen : List Char → Nat
  | [] => 0
  | c :: cs => Char.utf8Size c + utf8ByteLen cs

def isValidDigestChars (cs : List Char) : Bool :=
  utf8ByteLen cs == 64 && cs.all isLowerHexChar

def blake3PrefixChars : List Char := "blake3-".toList

def hasLowerPrefix (cs : List Char) : Bool :=
  blake3PrefixChars.isPrefixOf cs

def hasCIPrefix (cs : List Char) : Bool :=
  blake3PrefixChars.isPrefixOf (cs.map asciiToLower)

def isPinStopChar (c : Char) : Bool :=
  c == '~' || c == '^' || c == '@' || c == ':' || c == '-'

/-- Leading segment before `['~', '^', '@', ':', '-']`. -/
def firstSeg : List Char → List Char
  | [] => []
  | c :: cs => if isPinStopChar c then [] else c :: firstSeg cs

/-- Matches `looks_like_hex_pin` in `src/hex.rs`. -/
def looksLikeHexPin (payload : List Char) : Bool :=
  let seg := firstSeg payload
  seg.length ≥ 8 && seg.all isAsciiHexChar

/-- Matches `hex::agree` in `src/hex.rs`. -/
def agree (a b : Option String) : Except String (Option String) :=
  match a, b with
  | some x, some y =>
    if x != y then .error "conflicting blake3 digest pins"
    else .ok (some x)
  | some x, none => .ok (some x)
  | none, y => .ok y

theorem agree_same (x : String) :
    agree (some x) (some x) = .ok (some x) := by
  simp [agree]

theorem agree_conflict (x y : String) (h : x ≠ y) :
    agree (some x) (some y) = .error "conflicting blake3 digest pins" := by
  have hb : (x != y) = true := bne_iff_ne.mpr h
  simp [agree, hb]

theorem agree_comm (a b : Option String) : agree a b = agree b a := by
  cases a with
  | none => cases b <;> rfl
  | some x =>
    cases b with
    | none => rfl
    | some y =>
      by_cases h : x = y
      · subst h; simp [agree]
      · have h1 : (x != y) = true := bne_iff_ne.mpr h
        have h2 : (y != x) = true := bne_iff_ne.mpr (Ne.symm h)
        simp [agree, h1, h2]

theorem agree_ok_preserves_some (x : String) (b : Option String) (res : Option String)
    (hok : agree (some x) b = .ok res) : res = some x := by
  cases b with
  | none => simp [agree] at hok; exact hok.symm
  | some y =>
    by_cases h : x = y
    · subst h; simp [agree] at hok; exact hok.symm
    · have hb : (x != y) = true := bne_iff_ne.mpr h
      simp [agree, hb] at hok

/-- Matches `refname.split(['/', '.', '+'])` in Rust (always emits at least one token). -/
def isDelim (c : Char) : Bool :=
  c == '/' || c == '.' || c == '+'

def splitDelimsGo : List Char → List Char → List (List Char)
  | [], cur => [cur.reverse]
  | c :: cs, cur =>
    if isDelim c then cur.reverse :: splitDelimsGo cs []
    else splitDelimsGo cs (c :: cur)

def splitDelims (cs : List Char) : List (List Char) :=
  splitDelimsGo cs []

/-- Matches the inner `token.match_indices(['b', 'B'])` loop in `src/hex.rs`. -/
def scanTokenChars : List Char → Bool → Option String → Bool →
    Except String (Option String × Bool)
  | [], _, found, misplaced => .ok (found, misplaced)
  | c :: cs, atStart, found, misplaced =>
    let tail := c :: cs
    if (c == 'b' || c == 'B') && hasCIPrefix tail then
      let payload := tail.drop 7
      if !atStart then
        scanTokenChars cs false found (misplaced || looksLikeHexPin payload)
      else if !hasLowerPrefix tail then
        .error "non-lowercase blake3 digest pin prefix"
      else if utf8ByteLen payload == 64 then
        if payload.all isLowerHexChar then
          match agree found (some (String.ofList payload)) with
          | .error e => .error e
          | .ok found' => scanTokenChars cs false found' misplaced
        else
          .error "invalid lowercase hex in blake3 digest pin"
      else if looksLikeHexPin payload || (utf8ByteLen payload ≥ 40 && !('-' ∈ payload)) then
        .error "malformed blake3 digest pin token"
      else
        scanTokenChars cs false found misplaced
    else
      scanTokenChars cs false found misplaced

def scanToken (tok : List Char) (found : Option String) (misplaced : Bool) :
    Except String (Option String × Bool) :=
  scanTokenChars tok true found misplaced

def scanTokens : List (List Char) → Option String → Bool →
    Except String (Option String × Bool)
  | [], found, misplaced => .ok (found, misplaced)
  | tok :: rest, found, misplaced =>
    match scanToken tok found misplaced with
    | .error e => .error e
    | .ok (found', misplaced') => scanTokens rest found' misplaced'

def containsTwo (a b : Char) : List Char → Bool
  | [] => false
  | [_] => false
  | x :: y :: rest => (x == a && y == b) || containsTwo a b (y :: rest)

def hasWalkOp (cs : List Char) : Bool :=
  ('^' ∈ cs) || ('~' ∈ cs) || (':' ∈ cs) || containsTwo '.' '.' cs || containsTwo '@' '{' cs

/-- Full digest-pin extractor matching `src/hex.rs::extract_blake3_pin_from_refname`. -/
def extractPin (refname : String) : Except String (Option String) :=
  let cs := refname.toList
  match scanTokens (splitDelims cs) none false with
  | .error e => .error e
  | .ok (found, misplaced) =>
    if misplaced then
      .error "malformed blake3 digest pin not at boundary"
    else if found.isSome && hasWalkOp cs then
      .error "ambiguous revision walk operator on digest-bound ref"
    else
      .ok found

private theorem char_asciiToLower_eq_b (c : Char) (h : asciiToLower c = 'b') :
    (c == 'b' || c == 'B') = true := by
  unfold asciiToLower at h
  cases hup : ('A' ≤ c && c ≤ 'Z') with
  | true =>
    simp only [hup, ↓reduceIte] at h
    simp only [Bool.and_eq_true, decide_eq_true_eq, Char.le_def, UInt32.le_iff_toNat_le] at hup
    have hle : c.val.toNat ≤ 90 := hup.2
    have hvalid : Nat.isValidChar (c.toNat + 32) := Or.inl (by change c.val.toNat + 32 < 0xd800; omega)
    have hof : (Char.ofNat (c.toNat + 32)).val.toNat = c.val.toNat + 32 := by
      rw [Char.ofNat, dite_eq_left_of_eq_true (eq_true hvalid)]; rfl
    have hc : (Char.ofNat (c.toNat + 32)).val.toNat = ('b' : Char).val.toNat := by
      rw [h]
    rw [hof] at hc
    have h66 : c.val.toNat = ('B' : Char).val.toNat := by
      have : ('b' : Char).val.toNat = 98 := rfl
      have : ('B' : Char).val.toNat = 66 := rfl
      omega
    have hB : c = 'B' := Char.ext (UInt32.toNat_inj.mp h66)
    simp [hB]
  | false =>
    simp only [hup, Bool.false_eq_true, ↓reduceIte] at h
    simp [h]

private theorem ci_prefix_head_is_b (c : Char) (cs : List Char)
    (h : hasCIPrefix (c :: cs) = true) : (c == 'b' || c == 'B') = true := by
  unfold hasCIPrefix blake3PrefixChars at h
  rcases List.isPrefixOf_iff_prefix.mp h with ⟨tail, htail⟩
  simp only [List.map_cons] at htail
  have hhead : 'b' = asciiToLower c := by injection htail
  exact char_asciiToLower_eq_b c hhead.symm

/-- **APFS/NTFS Case-Aliasing Immunity:** any token beginning with a
    non-lowercase ASCII variant of `"blake3-"` (`BLAKE3-...`, `Blake3-...`)
    fails closed in `scanToken`. -/
theorem scanToken_rejects_uppercase_prefix (c : Char) (cs : List Char)
    (found : Option String) (misplaced : Bool)
    (hci : hasCIPrefix (c :: cs) = true)
    (hnotlow : hasLowerPrefix (c :: cs) = false) :
    scanToken (c :: cs) found misplaced = .error "non-lowercase blake3 digest pin prefix" := by
  have hb := ci_prefix_head_is_b c cs hci
  simp [scanToken, scanTokenChars, hb, hci, hnotlow]

private theorem scanTokens_append_err_of_tail
    (a b : List (List Char)) (found : Option String) (misplaced : Bool)
    (hfail : ∀ f m, ∃ e, scanTokens b f m = .error e) :
    ∃ e, scanTokens (a ++ b) found misplaced = .error e := by
  induction a generalizing found misplaced with
  | nil => exact hfail found misplaced
  | cons hd tl ih =>
    rw [List.cons_append]
    unfold scanTokens
    cases scanToken hd found misplaced with
    | error e => exact ⟨e, rfl⟩
    | ok pair => exact ih pair.1 pair.2

/-- Any token list containing a non-lowercase `"blake3-"` token fails closed. -/
theorem scanTokens_rejects_uppercase_token
    (pre post : List (List Char)) (c : Char) (cs : List Char)
    (found : Option String) (misplaced : Bool)
    (hci : hasCIPrefix (c :: cs) = true)
    (hnotlow : hasLowerPrefix (c :: cs) = false) :
    ∃ e, scanTokens (pre ++ (c :: cs) :: post) found misplaced = .error e := by
  apply scanTokens_append_err_of_tail pre ((c :: cs) :: post) found misplaced
  intro f m
  unfold scanTokens
  rw [scanToken_rejects_uppercase_prefix c cs f m hci hnotlow]
  exact ⟨"non-lowercase blake3 digest pin prefix", rfl⟩

private theorem lower_prefix_implies_ci (cs : List Char) (h : hasLowerPrefix cs = true) :
    hasCIPrefix cs = true := by
  unfold hasLowerPrefix hasCIPrefix blake3PrefixChars at *
  rcases List.isPrefixOf_iff_prefix.mp h with ⟨tail, htail⟩
  rw [← htail, List.map_append]
  rfl

private theorem ascii_hex_utf8Size (c : Char) (h : isAsciiHexChar c = true) :
    Char.utf8Size c = 1 := by
  unfold isAsciiHexChar isLowerHexChar at h
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, Char.le_def,
    UInt32.le_iff_toNat_le] at h
  unfold Char.utf8Size
  have hle : c.val ≤ 0x7f := by
    rw [UInt32.le_iff_toNat_le]
    have : ('9' : Char).val.toNat = 57 := rfl
    have : ('f' : Char).val.toNat = 102 := rfl
    have : ('F' : Char).val.toNat = 70 := rfl
    have : (0x7f : UInt32).toNat = 127 := rfl
    omega
  simp [hle]

private theorem utf8ByteLen_of_all_ascii_hex (cs : List Char)
    (h : cs.all isAsciiHexChar = true) : utf8ByteLen cs = cs.length := by
  induction cs with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.all_cons, Bool.and_eq_true] at h
    simp [utf8ByteLen, ascii_hex_utf8Size x h.1, ih h.2, Nat.add_comm]

private theorem utf8ByteLen_of_all_lower_hex (cs : List Char)
    (h : cs.all isLowerHexChar = true) : utf8ByteLen cs = cs.length := by
  apply utf8ByteLen_of_all_ascii_hex
  induction cs with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.all_cons, Bool.and_eq_true] at h ⊢
    exact ⟨by simp [isAsciiHexChar, h.1], ih h.2⟩

/-- **Audit A1 — Invalid 64-UTF-8-byte `blake3-` token fails closed:**
    Any `"blake3-" ++ payload` token with `utf8ByteLen payload = 64` containing
    a non-lowercase-hex character (including multi-byte UTF-8) fails closed. -/
theorem scanToken_rejects_bad_64byte_payload (payload : List Char)
    (found : Option String) (misplaced : Bool)
    (hlen : utf8ByteLen payload = 64)
    (hbad : payload.all isLowerHexChar = false) :
    scanToken (blake3PrefixChars ++ payload) found misplaced =
      .error "invalid lowercase hex in blake3 digest pin" := by
  have hlow : hasLowerPrefix (blake3PrefixChars ++ payload) = true := by
    unfold hasLowerPrefix; exact List.isPrefixOf_iff_prefix.mpr ⟨payload, rfl⟩
  have hci : hasCIPrefix (blake3PrefixChars ++ payload) = true := lower_prefix_implies_ci _ hlow
  change scanTokenChars ('b' :: ("lake3-".toList ++ payload)) true found misplaced = _
  unfold scanTokenChars
  dsimp only
  have htail : 'b' :: ("lake3-".toList ++ payload) = blake3PrefixChars ++ payload := rfl
  rw [htail, hci, hlow]
  have hdrop : (blake3PrefixChars ++ payload).drop 7 = payload := by rfl
  simp [hdrop, hlen, hbad]

private theorem firstSeg_of_all_hex (payload : List Char)
    (hhex : payload.all isAsciiHexChar = true) : firstSeg payload = payload := by
  induction payload with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.all_cons, Bool.and_eq_true] at hhex
    have hx := hhex.1
    have hnotstop : isPinStopChar x = false := by
      unfold isPinStopChar
      cases h0 : (x == '~' || x == '^' || x == '@' || x == ':' || x == '-') with
      | false => rfl
      | true =>
        simp only [Bool.or_eq_true, beq_iff_eq] at h0
        rcases h0 with (((rfl | rfl) | rfl) | rfl) | rfl <;>
          simp [isAsciiHexChar, isLowerHexChar] at hx
    simp [firstSeg, hnotstop, ih hhex.2]

/-- **Audit R3-A1 — Truncated/wrong-length hex pin fails closed:**
    Any `"blake3-" ++ payload` token whose payload is all ASCII hex digits with
    `8 ≤ payload.length` and `payload.length ≠ 64` fails closed. -/
theorem scanToken_rejects_truncated_hex_pin (payload : List Char)
    (found : Option String) (misplaced : Bool)
    (hne64 : payload.length ≠ 64)
    (hge8 : payload.length ≥ 8)
    (hhex : payload.all isAsciiHexChar = true) :
    scanToken (blake3PrefixChars ++ payload) found misplaced =
      .error "malformed blake3 digest pin token" := by
  have hlow : hasLowerPrefix (blake3PrefixChars ++ payload) = true := by
    unfold hasLowerPrefix; exact List.isPrefixOf_iff_prefix.mpr ⟨payload, rfl⟩
  have hci : hasCIPrefix (blake3PrefixChars ++ payload) = true := lower_prefix_implies_ci _ hlow
  have hlooks : looksLikeHexPin payload = true := by
    unfold looksLikeHexPin
    rw [firstSeg_of_all_hex payload hhex]
    simp [hge8, hhex]
  have hbytes : utf8ByteLen payload = payload.length := utf8ByteLen_of_all_ascii_hex payload hhex
  change scanTokenChars ('b' :: ("lake3-".toList ++ payload)) true found misplaced = _
  unfold scanTokenChars
  dsimp only
  have htail : 'b' :: ("lake3-".toList ++ payload) = blake3PrefixChars ++ payload := rfl
  rw [htail, hci, hlow]
  have hdrop : (blake3PrefixChars ++ payload).drop 7 = payload := by rfl
  have hlenb : (utf8ByteLen payload == 64) = false := by rw [hbytes]; exact beq_false_of_ne hne64
  simp [hdrop, hlenb, hlooks]

/-- A pure lowercase-hex list never contains `"blake3-"` (second char is never `'l'`). -/
private theorem hex_no_ci_prefix (cs : List Char) (hhex : cs.all isLowerHexChar = true) :
    hasCIPrefix cs = false := by
  cases cs with
  | nil => rfl
  | cons c1 r1 =>
    cases r1 with
    | nil =>
      unfold hasCIPrefix blake3PrefixChars
      change ('b' == asciiToLower c1 && false) = false
      simp
    | cons c2 r2 =>
      simp only [List.all_cons, Bool.and_eq_true] at hhex
      have hc2 : isLowerHexChar c2 = true := hhex.2.1
      unfold hasCIPrefix blake3PrefixChars
      have hne : ('l' == asciiToLower c2) = false := by
        cases h0 : ('l' == asciiToLower c2) with
        | false => rfl
        | true =>
          have hl : asciiToLower c2 = 'l' := (beq_iff_eq.mp h0).symm
          unfold isLowerHexChar at hc2
          simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, Char.le_def,
            UInt32.le_iff_toNat_le] at hc2
          have hnotup : ('A' ≤ c2 && c2 ≤ 'Z') = false := by
            simp only [Bool.and_eq_false_iff, decide_eq_false_iff_not, Char.le_def,
              UInt32.le_iff_toNat_le]
            have : ('0' : Char).val.toNat = 48 := rfl
            have : ('9' : Char).val.toNat = 57 := rfl
            have : ('a' : Char).val.toNat = 97 := rfl
            have : ('f' : Char).val.toNat = 102 := rfl
            have : ('A' : Char).val.toNat = 65 := rfl
            have : ('Z' : Char).val.toNat = 90 := rfl
            omega
          unfold asciiToLower at hl
          simp only [hnotup, Bool.false_eq_true, ↓reduceIte] at hl
          subst hl
          have : ('l' : Char).val.toNat = 108 := rfl
          have : ('0' : Char).val.toNat = 48 := rfl
          have : ('9' : Char).val.toNat = 57 := rfl
          have : ('a' : Char).val.toNat = 97 := rfl
          have : ('f' : Char).val.toNat = 102 := rfl
          omega
      simp only [List.map_cons]
      change ('b' == asciiToLower c1 && ('l' == asciiToLower c2 && _)) = false
      simp [hne]

private theorem scanTokenChars_hex_noop (cs : List Char) (found : Option String) (misplaced : Bool)
    (hhex : cs.all isLowerHexChar = true) :
    scanTokenChars cs false found misplaced = .ok (found, misplaced) := by
  induction cs with
  | nil => rfl
  | cons hd tl ih =>
    have hci : hasCIPrefix (hd :: tl) = false := hex_no_ci_prefix (hd :: tl) hhex
    simp only [List.all_cons, Bool.and_eq_true] at hhex
    unfold scanTokenChars
    dsimp only
    simp only [hci, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
    exact ih hhex.2

/-- **Completeness for valid pins:** scanning `"blake3-" ++ h` (with valid 64-char
    lowercase hex `h`) leaves `misplaced` untouched and combines `some h` via `agree`. -/
theorem scanToken_valid_pin (h : List Char) (found : Option String) (misplaced : Bool)
    (hlen : h.length = 64) (hhex : h.all isLowerHexChar = true) :
    scanToken (blake3PrefixChars ++ h) found misplaced =
      match agree found (some (String.ofList h)) with
      | .error e => .error e
      | .ok found' => .ok (found', misplaced) := by
  have hlow : hasLowerPrefix (blake3PrefixChars ++ h) = true := by
    unfold hasLowerPrefix; exact List.isPrefixOf_iff_prefix.mpr ⟨h, rfl⟩
  have hci : hasCIPrefix (blake3PrefixChars ++ h) = true := lower_prefix_implies_ci _ hlow
  change scanTokenChars ('b' :: ("lake3-".toList ++ h)) true found misplaced = _
  unfold scanTokenChars
  dsimp only
  have htail : 'b' :: ("lake3-".toList ++ h) = blake3PrefixChars ++ h := rfl
  rw [htail, hci, hlow]
  have hdrop : (blake3PrefixChars ++ h).drop 7 = h := by rfl
  have hbytes : utf8ByteLen h = 64 := by rw [utf8ByteLen_of_all_lower_hex h hhex, hlen]
  simp only [beq_self_eq_true, Bool.true_or, Bool.true_and, ↓reduceIte, Bool.not_true,
    Bool.false_eq_true, hdrop, hbytes, hhex]
  cases hag : agree found (some (String.ofList h)) with
  | error e => rfl
  | ok found' =>
    have hstep : ∀ (f' : Option String),
        scanTokenChars ("lake3-".toList ++ h) false f' misplaced = .ok (f', misplaced) := by
      intro f'
      change scanTokenChars ('l' :: 'a' :: 'k' :: 'e' :: '3' :: '-' :: h) false f' misplaced = _
      simp only [scanTokenChars]
      exact scanTokenChars_hex_noop h f' misplaced hhex
    exact hstep found'

private theorem scanTokenChars_preserves_found_some
    (cs : List Char) (atStart : Bool) (x : String) (misplaced : Bool)
    (res : Option String × Bool)
    (hok : scanTokenChars cs atStart (some x) misplaced = .ok res) :
    res.1 = some x := by
  induction cs generalizing atStart misplaced with
  | nil => simp [scanTokenChars] at hok; rw [← hok]
  | cons hd tl ih =>
    unfold scanTokenChars at hok
    dsimp only at hok
    split at hok
    · split at hok
      · exact ih false _ hok
      · split at hok
        · cases hok
        · split at hok
          · split at hok
            · cases hag : agree (some x) (some (String.ofList ((hd :: tl).drop 7))) with
              | error e => rw [hag] at hok; cases hok
              | ok found' =>
                rw [hag] at hok
                have hfx : found' = some x := agree_ok_preserves_some x _ found' hag
                subst hfx
                exact ih false misplaced hok
            · cases hok
          · split at hok
            · cases hok
            · exact ih false misplaced hok
    · exact ih false misplaced hok

private theorem scanTokens_preserves_found_some
    (toks : List (List Char)) (x : String) (misplaced : Bool)
    (res : Option String × Bool)
    (hok : scanTokens toks (some x) misplaced = .ok res) :
    res.1 = some x := by
  induction toks generalizing misplaced with
  | nil => simp [scanTokens] at hok; rw [← hok]
  | cons hd tl ih =>
    unfold scanTokens at hok
    cases hst : scanToken hd (some x) misplaced with
    | error e => rw [hst] at hok; cases hok
    | ok pair =>
      rw [hst] at hok
      dsimp only at hok
      have hp1 : pair.1 = some x := scanTokenChars_preserves_found_some hd true x misplaced pair hst
      rcases pair with ⟨p1, p2⟩
      dsimp only at hp1
      rw [hp1] at hok
      exact ih p2 hok

/-- **Conflicting Pins Rejection:** any token list containing two valid 64-char
    lowercase-hex pins with distinct digests `h1 ≠ h2` fails closed. -/
theorem scanTokens_rejects_conflicting_pins
    (pre mid post : List (List Char)) (h1 h2 : List Char)
    (hlen1 : h1.length = 64) (hhex1 : h1.all isLowerHexChar = true)
    (hlen2 : h2.length = 64) (hhex2 : h2.all isLowerHexChar = true)
    (hne : String.ofList h1 ≠ String.ofList h2) :
    ∃ e, scanTokens (pre ++ (blake3PrefixChars ++ h1) :: mid ++ (blake3PrefixChars ++ h2) :: post)
      none false = .error e := by
  have hassoc : pre ++ (blake3PrefixChars ++ h1) :: mid ++ (blake3PrefixChars ++ h2) :: post =
      pre ++ ((blake3PrefixChars ++ h1) :: (mid ++ ((blake3PrefixChars ++ h2) :: post))) := by
    simp [List.append_assoc]
  rw [hassoc]
  apply scanTokens_append_err_of_tail pre _ none false
  intro f m
  unfold scanTokens
  rw [scanToken_valid_pin h1 f m hlen1 hhex1]
  cases hag : agree f (some (String.ofList h1)) with
  | error e => exact ⟨e, rfl⟩
  | ok f1 =>
    have hf1 : f1 = some (String.ofList h1) := by
      rw [agree_comm] at hag
      exact agree_ok_preserves_some _ f f1 hag
    subst hf1
    dsimp only
    have hmid : ∀ (ms : List (List Char)) (m' : Bool),
        ∃ e, scanTokens (ms ++ (blake3PrefixChars ++ h2) :: post) (some (String.ofList h1)) m' = .error e := by
      intro ms
      induction ms with
      | nil =>
        intro m'
        rw [List.nil_append]
        unfold scanTokens
        rw [scanToken_valid_pin h2 (some (String.ofList h1)) m' hlen2 hhex2,
            agree_conflict _ _ hne]
        exact ⟨"conflicting blake3 digest pins", rfl⟩
      | cons hd tl ih =>
        intro m'
        rw [List.cons_append]
        unfold scanTokens
        cases hst : scanToken hd (some (String.ofList h1)) m' with
        | error e => exact ⟨e, rfl⟩
        | ok pair =>
          dsimp only
          have hp1 : pair.1 = some (String.ofList h1) :=
            scanTokenChars_preserves_found_some hd true _ m' pair hst
          rcases pair with ⟨p1, p2⟩
          dsimp only at hp1
          rw [hp1]
          exact ih p2
    exact hmid mid m

/-- **Revspec Walk-Operator Immunity:** when `refname` contains any walk
    operator (`^`, `~`, `:`, `..`, or `@{`), `extractPin refname` NEVER
    returns `.ok (some d)`. -/
theorem extractPin_rejects_walk_op (refname : String) (d : String)
    (hwalk : hasWalkOp refname.toList = true) :
    extractPin refname ≠ .ok (some d) := by
  unfold extractPin
  dsimp only
  cases hscan : scanTokens (splitDelims refname.toList) none false with
  | error e => simp
  | ok pair =>
    rcases pair with ⟨found, misplaced⟩
    cases misplaced with
    | true => simp
    | false =>
      cases found with
      | none => simp [hwalk]
      | some x => simp [hwalk]

/-- **Misplaced Hex-Pin Fail-Closed:** if `scanTokens` flags a misplaced
    non-boundary hex pin (e.g. `v2.0.0-blake3-<64hex>`), `extractPin` fails closed. -/
theorem extractPin_rejects_misplaced (refname : String) (found : Option String)
    (hscan : scanTokens (splitDelims refname.toList) none false = .ok (found, true)) :
    extractPin refname = .error "malformed blake3 digest pin not at boundary" := by
  unfold extractPin
  dsimp only
  rw [hscan]
  rfl

end GitBolt.Pin
