# Audit: `git-bolt` v2.0.0-r2, partition `p3-core-chain-canonical`

**Verdict: not a clean PASS.** I found no Critical or High defects in this partition: I could not construct a pin bypass, tree/parent mismatch bypass, or state-corrupting path in the verification walk itself. I found 3 Medium and 9 Low defects, listed below. This is a read-through only (nothing was compiled or run), and I did not have `SPEC.md`, `git.rs`, `cache.rs` (disk) or `sign.rs`, so the conformance and cross-module points are marked where they depend on those.

---

## Medium

### P3-01 — Medium — Pin-shaped token not at a `/ . +` boundary is silently treated as "no pin"

**Location:** `src/hex.rs`, `extract_blake3_pin_from_refname`
```rust
for token in refname.split(['/', '.', '+']) {
    if token.as_bytes().get(..BLAKE3_PREFIX.len()).is_some_and(|p| p.eq_ignore_ascii_case(...)) {
```
**Failure mode:**
1. A user or automation names a tag `v2.0.0-blake3-<64hex>`, `v2_blake3-<64hex>` or `rel-blake3-<64hex>`.
2. The last token is `0-blake3-<64hex>`, which does not start with `blake3-`, so it is skipped.
3. The function returns `Ok(None)`. The ref is treated as unpinned and no digest comparison happens.

Every other malformed pin shape (63 or 65 hex chars, uppercase, `^`/`~` suffix) fails closed. This one fails open.

Related gap: the final walk-operator check covers only `^`, `~` and `..`. `:` and `@{` are caught only when they directly follow the hex, so `HEAD:dir/x+blake3-<64hex>` returns `Ok(Some(pin))`.

**Fix:** After the loop, scan the whole `refname` case-insensitively for every `blake3-` occurrence. If an occurrence is not at a token start and is followed by at least 8 hex chars (the existing `looks_like_hex_pin` heuristic), return `Err("blake3 digest pin not at a '+', '/', '.' boundary")`. Add `refname.contains(':') || refname.contains("@{")` to the `found.is_some()` operator check.

---

### P3-02 — Medium — `compute_commit_digest[_oid]` returns a header-claimed digest for carrying commits with no verification

**Location:** `src/chain/hash.rs`, `compute_commit_digest_with_deps` (public via `compute_commit_digest_oid` and the 1.x `compute_commit_digest`)
```rust
if let CommitClassOid::Carrying { ref expected_tree, ref expected_parents, .. } = p.class {
    active.remove(&oid);
    let canon = build_canonical_commit(expected_tree, expected_parents, &p.raw);
    ...
    staged.insert(oid, (ctx.hash_commit(&canon), cdeps));
    continue;
}
```
**Failure mode:**
1. An attacker takes pinned commit C (tree T, tree digest D).
2. They create C′ with `tree T'` (malicious), `bolt-tree blake3 T' D`, and the same `bolt-parent`, author, committer and message.
3. `compute_commit_digest_oid(C')` returns exactly C's pinned digest, because T′ is never hashed.

Inside this partition every use is followed or preceded by the verifying walk, so `verify_*`/`inspect_*` are sound. The hazard is any caller that compares this function's output to a pin, notebook entry or `+blake3-` tag. The doc comment ("Compute the canonical … BLAKE3 commit ID") gives no warning, and the function also `absorb_staged`s the unverified value into the caller's cache.

**Fix:** Grep all partitions for `compute_commit_digest` and confirm none feeds a comparison. Then either document it as "UNVERIFIED for carrying commits; use `verify_commit_chain*`", or have the public wrappers call `verify_commit_chain_oid(.., need_tip_digest = true)` and return `rep.digest`, keeping the header-trusting variant `pub(super)`.

---

### P3-03 — Medium — A checked-out submodule that lacks the asserted commit turns a verified superproject commit into a hard error

**Location:** `src/chain/verify.rs`, `verify_submodules_for_commit`
```rust
let _ = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, Some(&expected_sub_b3), allow_shallow, true)?;
```
**Failure mode:**
1. Superproject commit X carries `bolt-gitlink blake3 S1 …`.
2. The local submodule clone does not contain S1 (older tag being verified, unfetched branch, `--depth 1` submodule), or S1 is a plain commit behind a shallow graft.
3. The call returns `Incomplete` and `verify_checked_out_submodules*` fails for X.

If the submodule directory is simply uninitialised, the same assertion is reported as `asserted_blake3_gitlinks` with no error. `resolve_local_gitlinks_cached` already treats this case as "skip" (`Incomplete | ShallowBoundary => {}`). The same information state therefore gives different outcomes, and probably a different exit code, depending on an unrelated checkout. The exit-code mapping is outside this partition.

**Fix:** In the closure, map `Err(e) if e.kind == ChainErrorKind::Incomplete` to "not locally verifiable": do not increment `verified_now`, return `Ok(())`. Keep Mismatch, Malformed and StoreFailure fatal. If fail-closed is the intended behaviour, document it and make the uninitialised case consistent.

---

## Low

### P3-04 — Low — `ChainErrorKind::ShallowBoundary` can never come out of the `verify_*` APIs

**Location:** `src/chain/verify.rs`, `chain_err_to_status` and `verify_commit_chain_in_session_oid`
```rust
ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary => Err(StoreError::missing_msg(e.message)),
...
inspect_commit_chain_in_session_oid(...).map_err(ChainError::store)?   // Missing -> Incomplete
```
**Failure mode:** Every shallow-boundary failure (non-`allow_shallow` walk, or pin on a plain shallow tip) round-trips through `StoreError::Missing` and comes back as `Incomplete`. Library and CLI callers matching on `ShallowBoundary` (for example to print an unshallow hint) never see it. The `ShallowBoundary` arm in `resolve_local_gitlinks_cached` is dead code. Only `stamp` constructs the kind directly.

**Fix:** Carry the original kind through, for example a `StoreErrorKind::ShallowBoundary` or a `ChainError` field on the fail path, and map it back in `ChainError::store`.

---

### P3-05 — Low — `verified_carrying_commits()` counts every disk-seeded entry, not what this session verified

**Location:** `src/chain/cache.rs`, `seed_verified_from_disk` and `verified_count`
```rust
for (oid, dig, legacy_gl, deps) in disk.verified_commits() {
    self.put_commit_digest(oid, dig, Some(deps.clone()));
    self.put_verified(oid, VerifiedCommitInfo::from_disk(legacy_gl, deps));
}
...
self.commits.values().filter(|m| m.verified...status == Verified).count()
```
**Failure mode:** A hook session built with `new_with_disk_cache` verifies one new commit but reports the size of the whole persisted cache, including commits unreachable from the refs under test. `iter_session_digests` / `iter_computed_digests` ("computed in memory during this operation") have the same problem and emit all seeded commits. If these feed status lines or notebook entries, the output is misleading.

**Fix:** Add a `seeded: bool` to `CommitMemo`, or keep a separate `HashSet<GitOid>` of commits committed through `commit_verified` this session. Count and iterate only those.

---

### P3-06 — Low — Canonical commit encoding is not injective for body-less commits with no kept headers and no parents

**Location:** `src/canonical.rs`, `build_canonical_commit`
```rust
} else if (kept_any || !parent_b3s.is_empty()) && out.ends_with(b"\n") {
    out.pop();
}
```
**Failure mode:** Raw `tree T` and raw `tree T\n` both encode to `tree <b3>\n`:
- `tree T`: nothing kept, no pop.
- `tree T\n`: `HeaderBlocks` yields a trailing empty block, which is "kept", so `…\n\n` is popped to `…\n`.

The same holds for `tree T\ngpgsig x` with and without a trailing LF. Every other shape I traced (with author, with parents, empty body) stays distinct. Such commits fail `git fsck` but are readable and pushable when `transfer.fsckObjects` is off.

**Fix:** Depends on `SPEC.md §2.3`, which I could not see. Either pop the trailing LF unconditionally when `body_opt.is_none()` (this changes digests only for these degenerate objects), or reject commits without `author`/`committer` in `parse_commit_detailed`.

---

### P3-07 — Low — `tree `/`parent ` (and continuation lines under them) are stripped anywhere in the header

**Location:** `src/canonical.rs`, `STRIPPED_HEADER_PREFIXES` / `is_stripped_commit_header`, applied per block in `build_canonical_commit`.

**Failure mode:** A `parent <oid>` line after `committer`, or ` junk` continuation lines under the `tree` line, are dropped from the canonical bytes. Git ignores a late `parent` line; some other implementations may not. Two raw commits can then share one `b3_commit` while differing in bytes other tools may interpret. Whether this is reachable depends on how strict `git::parse_commit_tree_and_parents_oid` is, which is outside this partition.

**Fix:** Strip `tree`/`parent` only in their leading contiguous position, or make the parser reject misplaced or continued `tree`/`parent` lines as `Malformed`.

---

### P3-08 — Low — Stamping records `bolt-gitlink` digests without checking shallow coverage

**Location:** `src/chain/hash.rs`, `resolve_local_gitlinks_cached`
```rust
match verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, None, true, true) {
    Ok(rep) => { if let Some(sub_b3) = rep.digest { out.insert(gitlink_oid, sub_b3); } }
```
**Failure mode:** With a shallow submodule (the usual CI setup) whose tip is a carrying graft, `rep.digest` is derived from that commit's unverified `bolt-parent` claims. `rep.ancestry` and `rep.shallow_boundary_hit` are ignored. The digest is still written into the superproject as a `0x02` entry. This contradicts the doc comment that forged submodule headers are never copied into `bolt-gitlink`. A later full-history verification does catch a forged claim, so this is a guarantee mismatch rather than a bypass.

**Fix:** Insert only when `!rep.shallow_boundary_hit` and leave the entry legacy otherwise, or correct the documented guarantee.

---

### P3-09 — Low — Public stamp API silently returns the unchanged OID for signed commits

**Location:** `src/chain/stamp.rs`, `add_blake3_headers_to_commit_oid_typed`
```rust
StampOutcome::Unchanged | StampOutcome::SkippedSigned | StampOutcome::ResignFailed(_) => Ok(*oid),
```
**Failure mode:** For a signed plain or stale commit the caller gets `Ok(oid)`, identical to the "already carrying" result. A library caller cannot tell that no headers were added.

Related: in `stamp_parsed_commit_in_cache`, `parse_commit_oid(signed_carrying, fmt)?` propagates a hard `Err`, although the doc says any re-signing error returns `ResignFailed`. The unsigned path has no self-check at all before `hash_object_write_oid`.

**Fix:** Return a typed error or an outcome enum for `SkippedSigned`. Map the self-check parse error to `ResignFailed`. Run one shared self-check on both paths: parses as `Carrying`, and `hash_commit(build_canonical_commit(.., &final_bytes)) == b3_commit`.

---

### P3-10 — Low — `_oid` commit entry points skip `ensure_oid_matches_repo`

**Location:** `inspect_commit_chain_in_session_oid` / `walk_unverified_chain` (`verify.rs`), `peel_to_commit_oid`, `compute_commit_tree_digest_oid` (`hash.rs`), `stamp_commit_in_cache` (`stamp.rs`). The blob, tree and commit-digest paths do call it.

**Failure mode:**
- A `GitOid::Sha256` tip in a SHA-1 repo surfaces as `Incomplete` ("missing object") instead of a format error.
- A `GitOid::Sha1` in a SHA-256 repo is a 40-hex string, which Git may resolve as an abbreviation of a different 64-hex object, unless `read_object_oid` guards against this (outside this partition).

**Fix:** Call `ensure_oid_matches_repo(repo, tip)?` at the top of each of these functions, mapped to `Malformed`.

---

### P3-11 — Low — Unbounded memory on deep plain histories

**Location:** `src/chain/hash.rs`, `compute_commit_digest_with_deps`
```rust
stack.push((oid, Some(ReadyCommit { parsed: p, tree_dig, tree_deps })));
```
**Failure mode:** For a never-stamped history, every ancestor on the DFS path is parked on the stack together with its full raw commit bytes (`parsed.raw`). Memory grows with path length times commit size; I estimate about a gigabyte for a kernel-sized repo. A hostile remote can inflate this with large commit messages.

**Fix:** Park only `(oid, tree_dig, tree_deps, parents)` and re-read the raw commit when the frame is popped. Alternatively drop `raw` and keep a canonical "tail" hash state.

---

### P3-12 — Low — Platform gaps in checked-out submodule discovery (fail-safe, but inconsistent)

**Location:** `src/chain/hash.rs`, `walk_checked_out_gitlinks` and `open_contained_submodule`.

**Failure modes:**
- **Windows, non-UTF-8 path:**
  ```rust
  Err(_) if e.is_gitlink || (...) => return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform")),
  ```
  Any repo with a non-UTF-8 gitlink path becomes un-stampable, and submodule verification returns `Malformed`. Names containing `\` or `:` are silently skipped instead. The same "cannot exist on this platform" situation gets two different outcomes.
- **Linked worktrees:** `canon_modules` is `common_dir/modules`, but submodules of a linked worktree live under `<common>/worktrees/<name>/modules/`. They always fail containment, so they are never verified, and commits stamped from a linked worktree get legacy gitlink entries where the main worktree would produce `0x02` entries.

**Fix:** Treat non-UTF-8 names like the `\`/`:` case (skip, leave as legacy or asserted). Also allow `canonicalize(repo.git_dir.join("modules"))` as a containment root.

---

## Checked and found sound

- **Header parsing:** `HeaderBlocks` boundaries (empty input, trailing LF, orphan continuations) and `split_bolt_header` / `parse_bolt_header_line` strictness (double spaces, bare `blake3`, continuation on blake3 headers, duplicate tree, conflicting gitlink, parent-count check).
- **Tree hashing:** the encoding is unambiguous; the duplicate, sort and mode-vs-target checks hold; cycle and depth guards work; the plain-tree cache is never used when `bolt-gitlink` assertions are present; the unmatched-gitlink check fires.
- **Verification walk:** DFS cycle and duplicate-parent handling is correct; verified state and staged digests are committed only on non-failure reports; pin comparison is correct for carrying, stale, unsupported and plain tips; shallow handling fails closed when `allow_shallow` is false.
- **Stamping:** `insert_bolt_headers_oid` handles body-less and trailing-LF shapes correctly, and the canonical digest is unchanged by stamping.
- **Submodule containment:** symlink rejection plus pre- and post-open containment checks hold, including the "invalid `.git` dir makes Git discover the superproject" case.

## Dependencies to confirm in other partitions

- **`git.rs`:** `git cat-file` must run with replace objects and lazy promisor fetch disabled.
- **`cache.rs` (disk):** `merge_pack_deps(_, None)` must be absorbing (result `None`); the disk-cache eligibility logic in `walk_unverified_chain` relies on it.
- **`cache.rs` (disk):** `DiskCache::verified_commits()` must re-validate pack dependencies before seeding.
- **`git.rs` on Windows:** `GitRepo::open` must tolerate the `\\?\` verbatim paths that `canonicalize` produces.