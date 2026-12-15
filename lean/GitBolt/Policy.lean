/-!
# Workflow-Pin Policy & Remote Specifier Security Model (SPEC §6.3, `src/pins/`)

Machine-checked Lean 4 proofs of two core security boundaries of `git-bolt`'s
workflow-pin verification (`src/pins/policy.rs` and `src/pins/mod.rs`),
differential-tested against shipped Rust (`validate_remote_spec`) via L3
conformance vectors (`TestVectors.lean` / `tests/lean_conformance.rs`):

1. **Remote specifier SSRF, CLI-injection & traversal gate (`validateRemoteSpec`):**
   - `validateRemoteSpec_rejects_empty` — empty spec fails closed.
   - `validateRemoteSpec_rejects_leading_dash` — leading `'-'` (Git option
     injection such as `--upload-pack=...`) fails closed even when
     `allowCustom = true`.
   - `validateRemoteSpec_rejects_control_or_ws` — any ASCII control or
     whitespace byte fails closed even when `allowCustom = true`.
   - `validateRemoteSpec_blocks_urls_by_default` — `https://`, `http://`,
     `file://`, and `ssh://` URLs fail closed when `allowCustom = false`.
   - `validateRemoteSpec_rejects_dot_owner` / `validateRemoteSpec_rejects_dot_repo` —
     `.` and `..` path traversal segments fail closed.
   - `validateRemoteSpec_rejects_extra_slash` — `a/b/c` multi-slash non-URLs
     fail closed.
   - `validateRemoteSpec_valid_slug_ok` — valid `owner/repo` slugs always succeed.

2. **Additive personal policy overlay monotonicity (`effectiveUnlisted`,
   `RepoPolicy.resolve`):**
   - `effectiveUnlisted_empty_is_error` — empty layers fail closed (`error`).
   - `effectiveUnlisted_additive_never_weakens` — for nonempty base layers
     (without a CLI override), appending any personal overlay layer never
     weakens `unlisted = error` to `ignore`.
   - `resolve_additive_preserves_signed_tag` — appending any personal overlay
     layer preserves every existing `signed-tag` requirement.
   - `resolve_additive_preserves_required_pin` — appending any personal overlay
     layer preserves `hasRequiredPin = true`.
   - `resolve_additive_scope_monotone` — appending any personal overlay layer
     can only upgrade `PinScope` (`tree ≤ commit`), never downgrade it.
-/

namespace GitBolt.Policy

-- Part 1: Remote repository specifier security gate (`src/pins/policy.rs`)

def hasPrefix (pfx s : String) : Bool :=
  pfx.toList.isPrefixOf s.toList

/-- Matches Rust `u8::is_ascii_control() || u8::is_ascii_whitespace()` on UTF-8
    scalars (multi-byte UTF-8 scalars only emit bytes in `0x80..=0xF4`). -/
def isAsciiControlOrWs (c : Char) : Bool :=
  c.val ≤ 0x1f || c.val == 0x7f || c == ' '

/-- Matches Rust `b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')`. -/
def isRepoSegChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('A' ≤ c && c ≤ 'Z') || ('a' ≤ c && c ≤ 'z') ||
  c == '_' || c == '-' || c == '.'

/-- Matches `is_valid_repo_segment` in `src/pins/policy.rs`. -/
def isValidRepoSegment (seg : String) : Bool :=
  !seg.isEmpty && seg != "." && seg != ".." &&
  !hasPrefix "-" seg && seg.toList.all isRepoSegChar

def isCustomUrl (spec : String) : Bool :=
  hasPrefix "https://" spec || hasPrefix "http://" spec ||
  hasPrefix "file://" spec || hasPrefix "ssh://" spec

/-- Split `cs` at the first `'/'` (matching `str::split_once('/')`). -/
def splitOnceSlashGo : List Char → List Char → Option (String × String)
  | [], _ => none
  | c :: cs, acc =>
    if c == '/' then some (String.ofList acc.reverse, String.ofList cs)
    else splitOnceSlashGo cs (c :: acc)

def splitOnceSlash (s : String) : Option (String × String) :=
  splitOnceSlashGo s.toList []

/-- Matches `validate_remote_spec` in `src/pins/policy.rs`. -/
def validateRemoteSpec (spec : String) (allowCustom : Bool) : Except String Unit :=
  if spec.isEmpty || hasPrefix "-" spec || spec.toList.any isAsciiControlOrWs then
    .error "invalid remote repository specifier"
  else if isCustomUrl spec then
    if allowCustom then .ok ()
    else .error "refusing custom URL remote specifier"
  else
    match splitOnceSlash spec with
    | some (owner, repo) =>
      if !('/' ∈ repo.toList) && isValidRepoSegment owner && isValidRepoSegment repo then
        .ok ()
      else
        .error "unsupported remote repository specifier"
    | none => .error "unsupported remote repository specifier"

theorem validateRemoteSpec_rejects_empty (allowCustom : Bool) :
    validateRemoteSpec "" allowCustom = .error "invalid remote repository specifier" := rfl

/-- **Git CLI Option-Injection Immunity:** any specifier beginning with `'-'`
    (e.g. `--upload-pack=...`) fails closed even when `allowCustom = true`. -/
theorem validateRemoteSpec_rejects_leading_dash (spec : String) (allowCustom : Bool)
    (h : hasPrefix "-" spec = true) :
    validateRemoteSpec spec allowCustom = .error "invalid remote repository specifier" := by
  simp [validateRemoteSpec, h]

/-- **Control & Whitespace Injection Immunity:** any specifier containing an
    ASCII control or whitespace character fails closed even when `allowCustom = true`. -/
theorem validateRemoteSpec_rejects_control_or_ws (spec : String) (allowCustom : Bool)
    (h : spec.toList.any isAsciiControlOrWs = true) :
    validateRemoteSpec spec allowCustom = .error "invalid remote repository specifier" := by
  simp [validateRemoteSpec, h]

/-- **SSRF / Local-File URL Gate:** when `allowCustom = false`, any `https://`,
    `http://`, `file://`, or `ssh://` URL fails closed. -/
theorem validateRemoteSpec_blocks_urls_by_default (spec : String)
    (hurl : isCustomUrl spec = true) :
    ∃ e, validateRemoteSpec spec false = .error e := by
  unfold validateRemoteSpec
  cases hbad : (spec.isEmpty || hasPrefix "-" spec || spec.toList.any isAsciiControlOrWs) with
  | true => exact ⟨"invalid remote repository specifier", by simp⟩
  | false => exact ⟨"refusing custom URL remote specifier", by simp [hurl]⟩

private theorem splitOnceSlashGo_append (a b acc : List Char) (hno : '/' ∉ a) :
    splitOnceSlashGo (a ++ '/' :: b) acc =
      some (String.ofList (acc.reverse ++ a), String.ofList b) := by
  induction a generalizing acc with
  | nil => simp [splitOnceSlashGo]
  | cons hd tl ih =>
    have hne : (hd == '/') = false := beq_false_of_ne (fun heq => hno (by simp [heq]))
    have htl : '/' ∉ tl := fun hm => hno (by simp [hm])
    simp only [List.cons_append, splitOnceSlashGo, hne, Bool.false_eq_true, ↓reduceIte]
    rw [ih (hd :: acc) htl]
    simp [List.reverse_cons, List.append_assoc]

private theorem splitOnceSlash_join (owner repo : String) (hno : '/' ∉ owner.toList) :
    splitOnceSlash (owner ++ "/" ++ repo) = some (owner, repo) := by
  unfold splitOnceSlash
  have hl : (owner ++ "/" ++ repo).toList = owner.toList ++ '/' :: repo.toList := by
    simp [String.toList_append, List.append_assoc]
  rw [hl, splitOnceSlashGo_append owner.toList repo.toList [] hno]
  simp [String.ofList_toList]

/-- **Path Traversal Rejection (owner):** `"./..."` and `"../..."` fail closed. -/
theorem validateRemoteSpec_rejects_dot_owner (owner repo : String) (allowCustom : Bool)
    (hdot : owner = "." ∨ owner = "..") :
    ∃ e, validateRemoteSpec (owner ++ "/" ++ repo) allowCustom = .error e := by
  have hno : '/' ∉ owner.toList := by rcases hdot with rfl | rfl <;> decide
  have hnoturl : isCustomUrl (owner ++ "/" ++ repo) = false := by
    rcases hdot with rfl | rfl <;>
    · unfold isCustomUrl hasPrefix
      simp only [String.toList_append]; rfl
  have hinv : isValidRepoSegment owner = false := by
    rcases hdot with rfl | rfl <;> decide
  unfold validateRemoteSpec
  cases hbad : ((owner ++ "/" ++ repo).isEmpty || hasPrefix "-" (owner ++ "/" ++ repo) ||
      (owner ++ "/" ++ repo).toList.any isAsciiControlOrWs) with
  | true => exact ⟨"invalid remote repository specifier", by simp⟩
  | false =>
    rw [splitOnceSlash_join owner repo hno]
    exact ⟨"unsupported remote repository specifier", by simp [hnoturl, hinv]⟩

/-- **Path Traversal Rejection (repo):** `"owner/."` and `"owner/.."` fail closed
    for any slash-free non-URL `owner`. -/
theorem validateRemoteSpec_rejects_dot_repo (owner repo : String) (allowCustom : Bool)
    (hno : '/' ∉ owner.toList)
    (hnoturl : isCustomUrl (owner ++ "/" ++ repo) = false)
    (hdot : repo = "." ∨ repo = "..") :
    ∃ e, validateRemoteSpec (owner ++ "/" ++ repo) allowCustom = .error e := by
  have hinv : isValidRepoSegment repo = false := by
    rcases hdot with rfl | rfl <;> decide
  unfold validateRemoteSpec
  cases hbad : ((owner ++ "/" ++ repo).isEmpty || hasPrefix "-" (owner ++ "/" ++ repo) ||
      (owner ++ "/" ++ repo).toList.any isAsciiControlOrWs) with
  | true => exact ⟨"invalid remote repository specifier", by simp⟩
  | false =>
    rw [splitOnceSlash_join owner repo hno]
    exact ⟨"unsupported remote repository specifier", by simp [hnoturl, hinv]⟩

/-- **Extra-Slash Rejection:** any non-URL `owner/repo/extra` fails closed. -/
theorem validateRemoteSpec_rejects_extra_slash (owner repo extra : String) (allowCustom : Bool)
    (hno : '/' ∉ owner.toList)
    (hnoturl : isCustomUrl (owner ++ "/" ++ (repo ++ "/" ++ extra)) = false) :
    ∃ e, validateRemoteSpec (owner ++ "/" ++ (repo ++ "/" ++ extra)) allowCustom = .error e := by
  unfold validateRemoteSpec
  cases hbad : ((owner ++ "/" ++ (repo ++ "/" ++ extra)).isEmpty ||
      hasPrefix "-" (owner ++ "/" ++ (repo ++ "/" ++ extra)) ||
      (owner ++ "/" ++ (repo ++ "/" ++ extra)).toList.any isAsciiControlOrWs) with
  | true => exact ⟨"invalid remote repository specifier", by simp⟩
  | false =>
    rw [splitOnceSlash_join owner (repo ++ "/" ++ extra) hno]
    exact ⟨"unsupported remote repository specifier", by simp [hnoturl]⟩

private theorem repoSegChar_ne_slash (c : Char) (h : isRepoSegChar c = true) : c ≠ '/' := by
  intro heq; subst heq; simp [isRepoSegChar] at h

private theorem repoSegChar_not_ctrl_ws (c : Char) (h : isRepoSegChar c = true) :
    isAsciiControlOrWs c = false := by
  unfold isRepoSegChar at h
  unfold isAsciiControlOrWs
  simp only [Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq,
    Char.le_def, UInt32.le_iff_toNat_le] at h
  simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not, beq_eq_false_iff_ne,
    UInt32.le_iff_toNat_le]
  have h0 : ('0' : Char).val.toNat = 48 := rfl
  have h9 : ('9' : Char).val.toNat = 57 := rfl
  have hA : ('A' : Char).val.toNat = 65 := rfl
  have hZ : ('Z' : Char).val.toNat = 90 := rfl
  have ha : ('a' : Char).val.toNat = 97 := rfl
  have hz : ('z' : Char).val.toNat = 122 := rfl
  have hu : ('_' : Char).val.toNat = 95 := rfl
  have hd : ('-' : Char).val.toNat = 45 := rfl
  have hp : ('.' : Char).val.toNat = 46 := rfl
  have hs : (' ' : Char).val.toNat = 32 := rfl
  have h1f : (0x1f : UInt32).toNat = 31 := rfl
  have h7f : (0x7f : UInt32).toNat = 127 := rfl
  have hne7f : c.val ≠ 0x7f := by
    intro heq
    have h127 : c.val.toNat = 127 := by rw [heq]; rfl
    rcases h with (((((h | h) | h) | rfl) | rfl) | rfl) <;> omega
  have hnesp : c ≠ ' ' := by
    intro heq; subst heq
    rcases h with (((((h | h) | h) | h) | h) | h) <;> simp at h <;> omega
  have hgt31 : ¬c.val.toNat ≤ 31 := by
    rcases h with (((((h | h) | h) | rfl) | rfl) | rfl) <;> omega
  exact ⟨⟨by rw [h1f]; exact hgt31, hne7f⟩, hnesp⟩

private theorem repoSegChar_ne_colon (c : Char) (h : isRepoSegChar c = true) : c ≠ ':' := by
  intro heq; subst heq; simp [isRepoSegChar] at h

/-- **Completeness:** every valid `owner/repo` slug passes `validateRemoteSpec`
    regardless of `allowCustom`. -/
theorem validateRemoteSpec_valid_slug_ok (owner repo : String) (allowCustom : Bool)
    (ho : isValidRepoSegment owner = true) (hr : isValidRepoSegment repo = true) :
    validateRemoteSpec (owner ++ "/" ++ repo) allowCustom = .ok () := by
  have ho_parts : owner.isEmpty = false ∧ hasPrefix "-" owner = false ∧ owner.toList.all isRepoSegChar = true := by
    unfold isValidRepoSegment at ho
    simp only [Bool.and_eq_true, Bool.not_eq_true'] at ho
    exact ⟨ho.1.1.1.1, ho.1.2, ho.2⟩
  have hr_all : repo.toList.all isRepoSegChar = true := by
    unfold isValidRepoSegment at hr
    simp only [Bool.and_eq_true] at hr
    exact hr.2
  have hno_owner : '/' ∉ owner.toList := by
    intro hm
    have hc : isRepoSegChar '/' = true := List.all_eq_true.mp ho_parts.2.2 '/' hm
    exact repoSegChar_ne_slash '/' hc rfl
  have hno_repo : '/' ∉ repo.toList := by
    intro hm
    have hc : isRepoSegChar '/' = true := List.all_eq_true.mp hr_all '/' hm
    exact repoSegChar_ne_slash '/' hc rfl
  have hne_empty : (owner ++ "/" ++ repo).isEmpty = false := by
    simp [String.isEmpty]
  have hne_dash : hasPrefix "-" (owner ++ "/" ++ repo) = false := by
    unfold hasPrefix at *
    cases hown : owner.toList with
    | nil =>
      have : owner.isEmpty = true := by
        simp [String.isEmpty, String.utf8ByteSize_eq_zero_iff]
        exact String.ext_iff.mpr (by rw [hown]; rfl)
      rw [this] at ho_parts; cases ho_parts.1
    | cons c cs =>
      have hnd := ho_parts.2.1
      rw [hown] at hnd
      have hl : (owner ++ "/" ++ repo).toList = c :: (cs ++ '/' :: repo.toList) := by
        simp [String.toList_append, hown, List.append_assoc]
      rw [hl]
      change ('-' == c && true) = false
      exact hnd
  have hno_ctrl : (owner ++ "/" ++ repo).toList.any isAsciiControlOrWs = false := by
    rw [List.any_eq_false]
    intro c hc
    rw [show (owner ++ "/" ++ repo).toList = owner.toList ++ '/' :: repo.toList by
      simp [String.toList_append, List.append_assoc]] at hc
    rcases List.mem_append.mp hc with h1 | h2
    · rw [repoSegChar_not_ctrl_ws c (List.all_eq_true.mp ho_parts.2.2 c h1)]; simp
    · rcases List.mem_cons.mp h2 with rfl | h3
      · decide
      · rw [repoSegChar_not_ctrl_ws c (List.all_eq_true.mp hr_all c h3)]; simp
  have hno_colon : ':' ∉ (owner ++ "/" ++ repo).toList := by
    intro hm
    rw [show (owner ++ "/" ++ repo).toList = owner.toList ++ '/' :: repo.toList by
      simp [String.toList_append, List.append_assoc]] at hm
    rcases List.mem_append.mp hm with h1 | h2
    · exact repoSegChar_ne_colon ':' (List.all_eq_true.mp ho_parts.2.2 ':' h1) rfl
    · rcases List.mem_cons.mp h2 with hslash | h3
      · cases hslash
      · exact repoSegChar_ne_colon ':' (List.all_eq_true.mp hr_all ':' h3) rfl
  have hnoturl : isCustomUrl (owner ++ "/" ++ repo) = false := by
    have hpfx : ∀ p : String, ':' ∈ p.toList → hasPrefix p (owner ++ "/" ++ repo) = false := by
      intro p hp
      cases h0 : hasPrefix p (owner ++ "/" ++ repo) with
      | false => rfl
      | true =>
        rcases List.isPrefixOf_iff_prefix.mp h0 with ⟨tail, htail⟩
        exact absurd (htail ▸ List.mem_append_left tail hp) hno_colon
    unfold isCustomUrl
    rw [hpfx "https://" (by decide), hpfx "http://" (by decide),
        hpfx "file://" (by decide), hpfx "ssh://" (by decide)]
    rfl
  unfold validateRemoteSpec
  simp only [hne_empty, hne_dash, hno_ctrl, Bool.or_false, Bool.false_eq_true, ↓reduceIte,
    hnoturl, splitOnceSlash_join owner repo hno_owner, hno_repo, decide_false, Bool.not_false,
    ho, hr, Bool.and_self]

-- Part 2: Additive policy overlay monotonicity (`src/pins/mod.rs`)

inductive PinScope where
  | tree
  | commit
deriving DecidableEq, Repr

def PinScope.le : PinScope → PinScope → Bool
  | .tree, _ => true
  | .commit, .commit => true
  | .commit, .tree => false

def PinScope.max : PinScope → PinScope → PinScope
  | .commit, _ => .commit
  | _, .commit => .commit
  | .tree, .tree => .tree

theorem PinScope.le_max_left (a b : PinScope) : PinScope.le a (PinScope.max a b) = true := by
  cases a <;> cases b <;> rfl

theorem PinScope.le_trans (a b c : PinScope)
    (h1 : PinScope.le a b = true) (h2 : PinScope.le b c = true) :
    PinScope.le a c = true := by
  cases a <;> cases b <;> cases c <;> simp_all [PinScope.le]

inductive UnlistedPolicy where
  | error
  | ignore
deriving DecidableEq, Repr

structure PolicyLayer where
  label : String
  unlisted : UnlistedPolicy
  signedTags : List (String × PinScope)
  requiredPins : List (String × PinScope)
deriving DecidableEq, Repr

def mapLookup (m : List (String × PinScope)) (k : String) : Option PinScope :=
  match m with
  | [] => none
  | (k0, v) :: rest => if k0 == k then some v else mapLookup rest k

/-- Matches `PinOptions::effective_unlisted` without CLI override (`src/pins/mod.rs`). -/
def effectiveUnlisted (layers : List PolicyLayer) : UnlistedPolicy :=
  if layers.isEmpty || layers.any (fun l => l.unlisted == .error) then .error else .ignore

theorem effectiveUnlisted_empty_is_error :
    effectiveUnlisted [] = .error := rfl

/-- **Additive Overlay Strengthening (`unlisted`):** appending any personal
    policy overlay `extra` NEVER weakens `effectiveUnlisted` from `error` to `ignore`. -/
theorem effectiveUnlisted_additive_never_weakens
    (layers extra : List PolicyLayer)
    (hne : layers ≠ [])
    (herr : effectiveUnlisted layers = .error) :
    effectiveUnlisted (layers ++ extra) = .error := by
  unfold effectiveUnlisted at herr ⊢
  have hne_b : layers.isEmpty = false := by cases layers <;> simp_all
  simp only [hne_b, Bool.false_or] at herr
  have hany : layers.any (fun l => l.unlisted == .error) = true := by
    cases h0 : layers.any (fun l => l.unlisted == .error) with
    | true => rfl
    | false => simp [h0] at herr
  have hany2 : (layers ++ extra).any (fun l => l.unlisted == .error) = true := by
    rw [List.any_append, hany]; rfl
  simp [hany2]

structure RepoPolicy where
  signedLayers : List String
  hasRequiredPin : Bool
  scope : PinScope
deriving DecidableEq, Repr

def resolveStep (repo : String) (acc : RepoPolicy) (layer : PolicyLayer) : RepoPolicy :=
  let acc1 :=
    match mapLookup layer.signedTags repo with
    | some sc => { acc with signedLayers := acc.signedLayers ++ [layer.label], scope := PinScope.max acc.scope sc }
    | none => acc
  match mapLookup layer.requiredPins repo with
  | some sc => { acc1 with hasRequiredPin := true, scope := PinScope.max acc1.scope sc }
  | none => acc1

/-- Matches `RepoPolicy::resolve` (`src/pins/mod.rs`). -/
def resolveLayers (repo : String) (layers : List PolicyLayer) (fullHistory : Bool) : RepoPolicy :=
  let init : RepoPolicy := ⟨[], false, if fullHistory then .commit else .tree⟩
  layers.foldl (resolveStep repo) init

private theorem resolveStep_monotone (repo : String) (acc : RepoPolicy) (layer : PolicyLayer) :
    (∀ lbl ∈ acc.signedLayers, lbl ∈ (resolveStep repo acc layer).signedLayers) ∧
    (acc.hasRequiredPin = true → (resolveStep repo acc layer).hasRequiredPin = true) ∧
    PinScope.le acc.scope (resolveStep repo acc layer).scope = true := by
  unfold resolveStep
  dsimp only
  cases mapLookup layer.signedTags repo with
  | none =>
    cases mapLookup layer.requiredPins repo with
    | none => exact ⟨fun _ h => h, fun h => h, by cases acc.scope <;> rfl⟩
    | some sc => exact ⟨fun _ h => h, fun _ => rfl, PinScope.le_max_left acc.scope sc⟩
  | some sc1 =>
    cases mapLookup layer.requiredPins repo with
    | none => exact ⟨fun _ h => List.mem_append_left _ h, fun h => h, PinScope.le_max_left acc.scope sc1⟩
    | some sc2 =>
      exact ⟨fun _ h => List.mem_append_left _ h, fun _ => rfl,
        PinScope.le_trans _ _ _ (PinScope.le_max_left acc.scope sc1) (PinScope.le_max_left _ sc2)⟩

private theorem foldl_resolveStep_monotone (repo : String) (extra : List PolicyLayer) (acc : RepoPolicy) :
    (∀ lbl ∈ acc.signedLayers, lbl ∈ (extra.foldl (resolveStep repo) acc).signedLayers) ∧
    (acc.hasRequiredPin = true → (extra.foldl (resolveStep repo) acc).hasRequiredPin = true) ∧
    PinScope.le acc.scope (extra.foldl (resolveStep repo) acc).scope = true := by
  induction extra generalizing acc with
  | nil => simp only [List.foldl_nil]; exact ⟨fun _ h => h, fun h => h, by cases acc.scope <;> rfl⟩
  | cons hd tl ih =>
    simp only [List.foldl_cons]
    obtain ⟨h1, h2, h3⟩ := resolveStep_monotone repo acc hd
    obtain ⟨g1, g2, g3⟩ := ih (resolveStep repo acc hd)
    exact ⟨fun lbl hm => g1 lbl (h1 lbl hm), fun hr => g2 (h2 hr), PinScope.le_trans _ _ _ h3 g3⟩

/-- **Additive Overlay Preserves `signed-tag`:** appending personal policy
    overlays never drops any `signed-tag` requirement from `layers`. -/
theorem resolve_additive_preserves_signed_tag (repo : String)
    (layers extra : List PolicyLayer) (fullHistory : Bool) (lbl : String)
    (hm : lbl ∈ (resolveLayers repo layers fullHistory).signedLayers) :
    lbl ∈ (resolveLayers repo (layers ++ extra) fullHistory).signedLayers := by
  unfold resolveLayers at hm ⊢
  rw [List.foldl_append]
  exact (foldl_resolveStep_monotone repo extra _).1 lbl hm

/-- **Additive Overlay Preserves `pin`:** appending personal policy overlays
    never removes a repo's lockfile requirement (`hasRequiredPin = true`). -/
theorem resolve_additive_preserves_required_pin (repo : String)
    (layers extra : List PolicyLayer) (fullHistory : Bool)
    (hr : (resolveLayers repo layers fullHistory).hasRequiredPin = true) :
    (resolveLayers repo (layers ++ extra) fullHistory).hasRequiredPin = true := by
  unfold resolveLayers at hr ⊢
  rw [List.foldl_append]
  exact (foldl_resolveStep_monotone repo extra _).2.1 hr

/-- **Additive Overlay Scope Monotonicity:** appending personal policy overlays
    can only upgrade `PinScope` (`tree ≤ commit`), never downgrade `commit` to `tree`. -/
theorem resolve_additive_scope_monotone (repo : String)
    (layers extra : List PolicyLayer) (fullHistory : Bool) :
    PinScope.le (resolveLayers repo layers fullHistory).scope
      (resolveLayers repo (layers ++ extra) fullHistory).scope = true := by
  unfold resolveLayers
  rw [List.foldl_append]
  exact (foldl_resolveStep_monotone repo extra _).2.2

end GitBolt.Policy
