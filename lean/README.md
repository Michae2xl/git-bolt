# git-bolt Lean formal verification (`git-bolt#30`)

Lean 4 proofs linking `git-bolt`'s shipped behavior to `SPEC.md`, following
the Servil Software Factory Manual's spec-first discipline: the spec stands
alone, assumptions are explicit, and the commit canonicalization, commit header
validation, signed anchor tag, and digest-pin parser models are kept from
drifting by L3 differential conformance tests regenerated and diffed in CI.

## L1 — canonical object model (`GitBolt/Canonical.lean`)

Models grouped commit headers and `SPEC.md` §2.3 canonicalization. Proved
(checked with `lake build`; only the standard `propext`/`Classical.choice`/
`Quot.sound` axioms):

- `keepHeaders_idempotent` — stripping is idempotent.
- `canonical_invariant_under_stripped` — **core invariance (SPEC §5.1):**
  inserting an overlay (`bolt-*`/`signet-*`) or signature (`gpgsig`) header
  anywhere never changes the canonical bytes, hence never changes
  `b3_commit` for any hash applied to them.
- `canonical_invariant_under_gpgsig` — the signature special case.
- `body_present_empty_ne_absent` — present-but-empty body ≠ absent body.

## Tree model (`GitBolt/Tree.lean`, §2.2)

Models tree entries and canonical entry/tree byte encoding. Proved:
`gitlink_assertion_changes_encoding` — asserting a `bolt-gitlink` digest
changes an entry's canonical bytes (the `0x01`/`0x02` tag byte), hence
changes `b3_tree`/`b3_commit` (SPEC §5.1; contrast commit overlay headers,
which provably do not).

## L2 — commitment binding & chain soundness (`GitBolt/Chain.lean`)

Token-level model of commit digests and chain verification (byte rendering
assumed injective; L1 covers how the kept remainder is produced). BLAKE3 is
an abstract `hash`; all results are conditional on the explicit
collision-resistance assumption `Function.Injective hash` (SPEC §0.2).
Proved (`lake build`; axioms: `propext`/`Quot.sound` only):

- `canonTokens_injective` — the canonical token encoding is injective.
- `digest_eq_iff_components` — under collision resistance, equal
  `b3_commit` digests hold *iff* tree digest, ordered parent digests, and
  kept remainder are all equal: nothing in a commit can be substituted
  without changing its digest (SPEC §5.1).
- `verifyChain_sound` / `verifyChain_complete` — accepted chains are
  genuinely digest-linked; honestly linked chains are accepted.

## Pre-canonicalization commit header validation (`GitBolt/CommitHeader.lean`, §2.3)

Models the structural commit header checks enforced before canonicalization
(`src/git.rs::parse_commit_tree_and_parents_oid`). Proved (`lake build`;
standard axioms only):

- `validate_rejects_empty` — empty commit header fails closed.
- `validate_rejects_non_tree_first` / `validate_rejects_leading_continuation` —
  leading continuation lines (starting with `' '`) and any header before
  `tree ` fail closed.
- `validate_rejects_dup_tree` — duplicate `tree ` headers anywhere fail closed.
- `validate_rejects_non_contiguous_parent` — any `parent ` header appearing
  after a non-`parent ` header (such as `author ` or `committer `) fails
  closed, preventing parent-graph divergence against Git.
- `validate_valid_headers_ok` — well-formed `tree ` + contiguous `parent `s +
  tail headers validate and recover the exact ordered `(tree, parents)` pair.

## Signed BLAKE3 anchor tags (`GitBolt/Anchor.lean`, §6.1)

Models annotated/signed Git anchor tag parsing (`src/anchor.rs::parse_anchor_tag_object`).
Proved (`lake build`; standard axioms only):

- `signedTagBody_ignores_after_begin` / `signedTagBody_idempotent` /
  `parseAnchorTag_armor_spoof_immune` — **signature-armor truncation (SPEC
  §6.1 rule 1):** any unsigned bytes appended at or after the first
  `"-----BEGIN "` line (including forged `Bolt-Tree:` or `Bolt-Commit:`
  trailers) never change the parsed anchor result.
- `parseAnchorTag_rejects_dup_tree` / `parseAnchorTag_rejects_dup_commit` —
  duplicate `Bolt-Tree:` or `Bolt-Commit:` lines in the signed body fail
  closed even when their digests agree.
- `parseAnchorTag_rejects_missing_tag` / `parseAnchorTag_rejects_dup_tag` /
  `parseAnchorTag_body_tag_line_immune` — missing or duplicate `tag ` headers
  fail closed, and `"tag "` lines inside the message body never alter or
  conflict with the signed `tag ` header name.

## Digest-bound refname pin parser (`GitBolt/Pin.lean`, §4)

Models `+blake3-<64-hex>` digest-pin extraction (`src/hex.rs::extract_blake3_pin_from_refname`).
Proved (`lake build`; standard axioms only):

- `agree_same` / `agree_conflict` / `agree_comm` / `agree_ok_preserves_some` —
  equal pins agree, distinct pins fail closed, and agreement is commutative.
- `scanToken_rejects_uppercase_prefix` / `scanTokens_rejects_uppercase_token` —
  non-lowercase ASCII variants (`+BLAKE3-...`, `/Blake3-...`) fail closed so
  case-insensitive filesystems (APFS/NTFS) cannot alias pinned refs.
- `scanToken_rejects_bad_64byte_payload` / `scanToken_rejects_truncated_hex_pin` —
  non-lowercase-hex 64-UTF-8-byte pins (including multi-byte UTF-8) and
  truncated/wrong-length hex pins (`len >= 8, != 64`) fail closed rather than
  silently falling back to unpinned.
- `scanToken_valid_pin` / `scanTokens_rejects_conflicting_pins` — valid 64-hex
  pins extract cleanly; distinct valid pins in the same refname fail closed.
- `extractPin_rejects_walk_op` / `extractPin_rejects_misplaced` — revspec walk
  operators (`^`, `~`, `:`, `..`, `@{`) on pinned refs and misplaced hyphen-glued
  hex pins (`v2.0.0-blake3-...`) always fail closed.

## L3 — Rust↔Lean differential conformance (`TestVectors.lean`)

`lean/TestVectors.lean` emits `lean/test-vectors.txt`: 46 differential
conformance cases (11 canonical commit shapes, 9 signed anchor tag shapes,
8 pre-canonicalization commit header shapes, and 18 digest-pin refname shapes
including multi-byte UTF-8 byte-length boundary cases).
The Rust test `tests/lean_conformance.rs` runs shipped `build_canonical_commit`,
`parse_anchor_tag_object`, `parse_commit_tree_and_parents_oid`, and
`extract_blake3_pin_from_refname` on each case and requires exact parity with
the Lean models; CI regenerates the golden file and diffs it. This already caught
one real model error: the body-absent rule for newline-terminated header blocks
nets to the unmodified base (the copied blank line and the stripped newline
cancel), which the model now states directly. The unterminated-header-block
shape (only constructible via `hash-object --literally`) is outside the grouped
model and is covered on the Rust side by `vectors/v1.json` instead.

## Honest boundary

The Lean models cover grouped commit canonicalization (§2.3), pre-canonicalization
header structure (§2.3), tree entry/gitlink encoding (§2.2), token-level chain
soundness (§3.2, under `Function.Injective hash`), signed anchor tag parsing
(§6.1), and `+blake3-<64-hex>` digest-pin extraction (§4). Standalone tree
encoding and chain verification are checked against Rust via `vectors/v1.json`
and integration tests rather than `TestVectors.lean`. Low-level UTF-8/byte
decoding, Git subprocess I/O, signature cryptography (delegated to stock
`git verify-tag`), and BLAKE3 compression itself (proved separately in `BLAKE3`)
remain outside these models.

## Build (pinned toolchain in `lean/lean-toolchain`)

```sh
cd lean && lake build && lake env lean --run TestVectors.lean > /tmp/test-vectors.txt && diff -u test-vectors.txt /tmp/test-vectors.txt
```
