/-!
# Canonical tree model for `git-bolt-blake3-v1` (SPEC §2.2, Layer 1)

Models tree entries and their canonical byte encoding at the level the spec
states it: an entry is a mode, a name, and a target; a gitlink target is
encoded with tag `0x01` (legacy SHA-1 assertion), `0x02` (BLAKE3 assertion
from a matching `bolt-gitlink` header), or `0x03` (legacy SHA-256 assertion
in SHA-256 repositories). The key proved property is the one SPEC §5.1 relies
on: adding a `bolt-gitlink` assertion for an entry *changes* that entry's
canonical bytes (unlike overlay headers on commits), because the tag byte
differs, and unmigrated SHA-1 / SHA-256 gitlinks are domain-separated.
-/

namespace GitBolt

/-- Bytes, for canonical encodings. -/
abbrev Bytes := List Nat

/-- What a tree entry points at. Digests/IDs are abstract byte strings. -/
inductive Target where
  | blob (digest : Bytes)
  | tree (digest : Bytes)
  | gitlinkLegacy (sha1 : Bytes)
  | gitlinkB3 (digest : Bytes)
  | gitlinkLegacySha256 (sha256 : Bytes)
deriving DecidableEq, Repr

/-- A tree entry: mode as canonical ASCII bytes (e.g. `"40000"`), raw name
bytes, and its target. -/
structure Entry where
  mode : Bytes
  name : Bytes
  target : Target
deriving DecidableEq, Repr

/-- Canonical encoding of one entry (SPEC §2.2):
`mode || 0x20 || name || 0x00 || tagged-target`. -/
def encodeEntry (e : Entry) : Bytes :=
  e.mode ++ [0x20] ++ e.name ++ [0x00] ++
    match e.target with
    | .blob d => d
    | .tree d => d
    | .gitlinkLegacy sha1 => 0x01 :: sha1
    | .gitlinkB3 d => 0x02 :: d
    | .gitlinkLegacySha256 sha256 => 0x03 :: sha256

/-- Canonical tree bytes: entries concatenated in their (spec-sorted) order. -/
def canonicalTree (entries : List Entry) : Bytes :=
  (entries.map encodeEntry).flatten

/-- A SHA-1 gitlink entry *without* a `bolt-gitlink` assertion (legacy encoding `0x01`). -/
def gitlinkEntry (mode name sha1 : Bytes) : Entry :=
  ⟨mode, name, .gitlinkLegacy sha1⟩

/-- A SHA-256 gitlink entry *without* a `bolt-gitlink` assertion (legacy encoding `0x03`). -/
def gitlinkEntrySha256 (mode name sha256 : Bytes) : Entry :=
  ⟨mode, name, .gitlinkLegacySha256 sha256⟩

/-- The same gitlink entry *with* a `bolt-gitlink` assertion (SPEC §2.2, tag `0x02`). -/
def gitlinkEntryAsserted (mode name _oid digest : Bytes) : Entry :=
  ⟨mode, name, .gitlinkB3 digest⟩

/-- **Gitlink assertions bind (SPEC §5.1, SHA-1):** asserting a `bolt-gitlink`
digest for an entry changes its canonical bytes — the `0x01`/`0x02` tag
byte differs — so `b3_tree` changes unless the hash collides on those two
distinct encodings. (Contrast `canonical_invariant_under_stripped`: commit
overlay headers do *not* change canonical bytes.) -/
theorem gitlink_assertion_changes_encoding (mode name sha1 digest : Bytes) :
    encodeEntry (gitlinkEntryAsserted mode name sha1 digest)
      ≠ encodeEntry (gitlinkEntry mode name sha1) := by
  intro hEq
  unfold encodeEntry gitlinkEntry gitlinkEntryAsserted at hEq
  have h := congrArg (fun l => List.drop (((mode ++ [0x20]) ++ name) ++ [0x00]).length l) hEq
  simp only [List.drop_append_length] at h
  simp at h

/-- **Gitlink assertions bind (SPEC §5.1, SHA-256):** asserting a `bolt-gitlink`
digest for a SHA-256 submodule changes its canonical bytes (`0x02 ≠ 0x03`). -/
theorem gitlink_assertion_changes_encoding_sha256 (mode name sha256 digest : Bytes) :
    encodeEntry (gitlinkEntryAsserted mode name sha256 digest)
      ≠ encodeEntry (gitlinkEntrySha256 mode name sha256) := by
  intro hEq
  unfold encodeEntry gitlinkEntrySha256 gitlinkEntryAsserted at hEq
  have h := congrArg (fun l => List.drop (((mode ++ [0x20]) ++ name) ++ [0x00]).length l) hEq
  simp only [List.drop_append_length] at h
  simp at h

/-- **Domain separation between unmigrated SHA-1 and SHA-256 gitlinks (`0x01 ≠ 0x03`).** -/
theorem gitlink_legacy_sha1_ne_sha256 (mode name sha1 sha256 : Bytes) :
    encodeEntry (gitlinkEntry mode name sha1)
      ≠ encodeEntry (gitlinkEntrySha256 mode name sha256) := by
  intro hEq
  unfold encodeEntry gitlinkEntry gitlinkEntrySha256 at hEq
  have h := congrArg (fun l => List.drop (((mode ++ [0x20]) ++ name) ++ [0x00]).length l) hEq
  simp only [List.drop_append_length] at h
  simp at h

-- Canonical mode byte constants matching `validate_canonical_tree_mode` (`src/canonical.rs`).
def dirModeBytes : Bytes := "40000".toList.map Char.toNat
def gitlinkModeBytes : Bytes := "160000".toList.map Char.toNat

/-- Structural validity of a canonical tree entry (SPEC §2.2 / `src/canonical.rs`):
    mode contains no ASCII space `0x20`, name contains no NUL `0x00`, mode
    agrees with target kind (`40000` iff `tree`, `160000` iff gitlink), and
    every digest/OID has its fixed byte length (20 for SHA-1, 32 for BLAKE3/SHA-256). -/
def ValidEntry (e : Entry) : Prop :=
  (0x20 ∉ e.mode) ∧ (0x00 ∉ e.name) ∧
  match e.target with
  | .blob d => e.mode ≠ dirModeBytes ∧ e.mode ≠ gitlinkModeBytes ∧ d.length = 32
  | .tree d => e.mode = dirModeBytes ∧ d.length = 32
  | .gitlinkLegacy sha1 => e.mode = gitlinkModeBytes ∧ sha1.length = 20
  | .gitlinkB3 d => e.mode = gitlinkModeBytes ∧ d.length = 32
  | .gitlinkLegacySha256 sha256 => e.mode = gitlinkModeBytes ∧ sha256.length = 32

private theorem delim_append_eq {α : Type} (sep : α) (a1 b1 a2 b2 : List α)
    (h1 : sep ∉ a1) (h2 : sep ∉ a2)
    (heq : a1 ++ sep :: b1 = a2 ++ sep :: b2) :
    a1 = a2 ∧ b1 = b2 := by
  induction a1 generalizing a2 with
  | nil =>
    cases a2 with
    | nil => simp at heq; exact ⟨rfl, heq⟩
    | cons y ys =>
      simp only [List.nil_append, List.cons_append] at heq
      have hsy : sep = y := by injection heq
      exact absurd (hsy ▸ List.mem_cons_self) h2
  | cons x xs ih =>
    cases a2 with
    | nil =>
      simp only [List.cons_append, List.nil_append] at heq
      have hxs : x = sep := by injection heq
      exact absurd (hxs ▸ List.mem_cons_self) h1
    | cons y ys =>
      simp only [List.cons_append] at heq
      injection heq with hxy htl
      subst hxy
      have ⟨ha, hb⟩ := ih ys (fun hm => h1 (List.mem_cons_of_mem _ hm))
        (fun hm => h2 (List.mem_cons_of_mem _ hm)) htl
      exact ⟨congrArg (x :: ·) ha, hb⟩

private theorem fixed_prefix_eq {α : Type} (a1 b1 a2 b2 : List α)
    (hlen : a1.length = a2.length) (heq : a1 ++ b1 = a2 ++ b2) :
    a1 = a2 ∧ b1 = b2 := by
  have ha : a1 = a2 := by
    have h := congrArg (List.take a1.length) heq
    rw [List.take_left, hlen, List.take_left] at h
    exact h
  subst ha
  exact ⟨rfl, List.append_cancel_left heq⟩

/-- **Prefix-Free Entry Encoding (SPEC §2.2):** if two valid entries' encodings
    followed by arbitrary suffixes coincide, then both the entries AND their
    remaining suffixes are identical. -/
theorem encodeEntry_prefix_free (e1 e2 : Entry) (s1 s2 : Bytes)
    (hv1 : ValidEntry e1) (hv2 : ValidEntry e2)
    (heq : encodeEntry e1 ++ s1 = encodeEntry e2 ++ s2) :
    e1 = e2 ∧ s1 = s2 := by
  rcases e1 with ⟨m1, n1, t1⟩
  rcases e2 with ⟨m2, n2, t2⟩
  rcases hv1 with ⟨hm1, hn1, ht1⟩
  rcases hv2 with ⟨hm2, hn2, ht2⟩
  unfold encodeEntry at heq
  simp only [List.append_assoc, List.cons_append, List.nil_append] at heq
  obtain ⟨hmEq, hrest1⟩ := delim_append_eq 0x20 m1 _ m2 _ hm1 hm2 heq
  subst hmEq
  obtain ⟨hnEq, hrest2⟩ := delim_append_eq 0x00 n1 _ n2 _ hn1 hn2 hrest1
  subst hnEq
  cases t1 with
  | blob d1 =>
    rcases ht1 with ⟨hnd, hng, hl1⟩
    cases t2 with
    | blob d2 =>
      rcases ht2 with ⟨_, _, hl2⟩
      obtain ⟨hd, hs⟩ := fixed_prefix_eq d1 s1 d2 s2 (hl1.trans hl2.symm) hrest2
      subst hd; exact ⟨rfl, hs⟩
    | tree _ => exact absurd ht2.1 hnd
    | gitlinkLegacy _ => exact absurd ht2.1 hng
    | gitlinkB3 _ => exact absurd ht2.1 hng
    | gitlinkLegacySha256 _ => exact absurd ht2.1 hng
  | tree d1 =>
    rcases ht1 with ⟨hmd, hl1⟩
    cases t2 with
    | blob _ => exact absurd hmd ht2.1
    | tree d2 =>
      rcases ht2 with ⟨_, hl2⟩
      obtain ⟨hd, hs⟩ := fixed_prefix_eq d1 s1 d2 s2 (hl1.trans hl2.symm) hrest2
      subst hd; exact ⟨rfl, hs⟩
    | gitlinkLegacy _ => rw [hmd] at ht2; cases ht2.1
    | gitlinkB3 _ => rw [hmd] at ht2; cases ht2.1
    | gitlinkLegacySha256 _ => rw [hmd] at ht2; cases ht2.1
  | gitlinkLegacy g1 =>
    rcases ht1 with ⟨hmg, hl1⟩
    cases t2 with
    | blob _ => exact absurd hmg ht2.2.1
    | tree _ => rw [hmg] at ht2; cases ht2.1
    | gitlinkLegacy g2 =>
      rcases ht2 with ⟨_, hl2⟩
      simp only [List.cons_append] at hrest2
      injection hrest2 with _ htl
      obtain ⟨hd, hs⟩ := fixed_prefix_eq g1 s1 g2 s2 (hl1.trans hl2.symm) htl
      subst hd; exact ⟨rfl, hs⟩
    | gitlinkB3 _ => simp only [List.cons_append] at hrest2; cases hrest2
    | gitlinkLegacySha256 _ => simp only [List.cons_append] at hrest2; cases hrest2
  | gitlinkB3 g1 =>
    rcases ht1 with ⟨hmg, hl1⟩
    cases t2 with
    | blob _ => exact absurd hmg ht2.2.1
    | tree _ => rw [hmg] at ht2; cases ht2.1
    | gitlinkLegacy _ => simp only [List.cons_append] at hrest2; cases hrest2
    | gitlinkB3 g2 =>
      rcases ht2 with ⟨_, hl2⟩
      simp only [List.cons_append] at hrest2
      injection hrest2 with _ htl
      obtain ⟨hd, hs⟩ := fixed_prefix_eq g1 s1 g2 s2 (hl1.trans hl2.symm) htl
      subst hd; exact ⟨rfl, hs⟩
    | gitlinkLegacySha256 _ => simp only [List.cons_append] at hrest2; cases hrest2
  | gitlinkLegacySha256 g1 =>
    rcases ht1 with ⟨hmg, hl1⟩
    cases t2 with
    | blob _ => exact absurd hmg ht2.2.1
    | tree _ => rw [hmg] at ht2; cases ht2.1
    | gitlinkLegacy _ => simp only [List.cons_append] at hrest2; cases hrest2
    | gitlinkB3 _ => simp only [List.cons_append] at hrest2; cases hrest2
    | gitlinkLegacySha256 g2 =>
      rcases ht2 with ⟨_, hl2⟩
      simp only [List.cons_append] at hrest2
      injection hrest2 with _ htl
      obtain ⟨hd, hs⟩ := fixed_prefix_eq g1 s1 g2 s2 (hl1.trans hl2.symm) htl
      subst hd; exact ⟨rfl, hs⟩

/-- **Single-Entry Injectivity:** distinct valid entries never share canonical bytes. -/
theorem encodeEntry_injective (e1 e2 : Entry)
    (hv1 : ValidEntry e1) (hv2 : ValidEntry e2)
    (heq : encodeEntry e1 = encodeEntry e2) : e1 = e2 :=
  (encodeEntry_prefix_free e1 e2 [] [] hv1 hv2 (by simpa using heq)).1

/-- **Full-Tree Canonical Injectivity (SPEC §2.2 / §5.1):**
    Two valid canonical trees produce equal `canonicalTree` bytes if and only if
    they have the exact same ordered list of entries (modes, names, and targets).
    Under BLAKE3 collision resistance, no substitution of any mode, filename,
    order, blob/subtree digest, or gitlink tag (`0x01`/`0x02`/`0x03`) can leave
    `b3_tree` unchanged. -/
theorem canonicalTree_injective (es1 es2 : List Entry)
    (hv1 : ∀ e ∈ es1, ValidEntry e) (hv2 : ∀ e ∈ es2, ValidEntry e)
    (heq : canonicalTree es1 = canonicalTree es2) : es1 = es2 := by
  induction es1 generalizing es2 with
  | nil =>
    cases es2 with
    | nil => rfl
    | cons e2 rest2 =>
      unfold canonicalTree at heq
      simp only [List.map_nil, List.flatten_nil, List.map_cons, List.flatten_cons] at heq
      have hne : encodeEntry e2 ≠ [] := by
        unfold encodeEntry; simp
      have hlen := congrArg List.length heq
      simp only [List.length_nil, List.length_append] at hlen
      have : (encodeEntry e2).length = 0 := by omega
      exact absurd (List.eq_nil_of_length_eq_zero this) hne
  | cons e1 rest1 ih =>
    cases es2 with
    | nil =>
      unfold canonicalTree at heq
      simp only [List.map_nil, List.flatten_nil, List.map_cons, List.flatten_cons] at heq
      have hne : encodeEntry e1 ≠ [] := by
        unfold encodeEntry; simp
      have hlen := congrArg List.length heq
      simp only [List.length_nil, List.length_append] at hlen
      have : (encodeEntry e1).length = 0 := by omega
      exact absurd (List.eq_nil_of_length_eq_zero this) hne
    | cons e2 rest2 =>
      unfold canonicalTree at heq
      simp only [List.map_cons, List.flatten_cons] at heq
      obtain ⟨he, hrest⟩ := encodeEntry_prefix_free e1 e2
        (canonicalTree rest1) (canonicalTree rest2)
        (hv1 e1 List.mem_cons_self) (hv2 e2 List.mem_cons_self) heq
      subst he
      have htl := ih rest2
        (fun e hm => hv1 e (List.mem_cons_of_mem _ hm))
        (fun e hm => hv2 e (List.mem_cons_of_mem _ hm)) hrest
      rw [htl]

end GitBolt
