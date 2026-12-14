**Result: no Critical or High defects found; 4 Medium and 11 Low findings.** This is from reading the partition source only; nothing was compiled or run. Where a finding depends on code outside this partition (`crate::git`, `crate::sign`, `crate::cache`, CLI callers), I say so.

---

## Medium

### P3-01 — Medium (Windows): tree entry names are joined into filesystem paths without validation
**Location:** `src/chain/hash.rs`, `walk_checked_out_gitlinks`; `src/canonical.rs`, `validate_tree_entry_name`
```rust
#[cfg(not(unix))]
let child_path = match std::str::from_utf8(&e.name) {
    Ok(name_str) => dir_path.join(name_str),
...
} else if e.is_gitlink && std::fs::symlink_metadata(child_path.join(".git")).is_ok() {
```
**Failure mode:**
1. `validate_tree_entry_name` rejects only empty, `.`, `..`, `/` and NUL. It does not reject `\`, `:`, or UNC/device prefixes.
2. `walk_checked_out_gitlinks` does not call it at all; the `tree_has_gitlink` → `walk_tree(ctx: None)` path skips `validate_sorted_unique`.
3. An attacker publishes a correctly stamped commit whose tree has `160000 \\evil.example\s\x` plus a matching `bolt-gitlink` header. The tree digest verifies, because the name passes validation.
4. A Windows user runs verification with the submodule check. `PathBuf::join` with an absolute or UNC component replaces the base, so `symlink_metadata("\\\\evil.example\\s\\x\\.git")` triggers an outbound SMB connection and NTLM authentication attempt.
5. The same primitive allows existence probes outside the work tree (`C:\...`, `\\.\...`).

`open_contained_submodule` re-checks containment, but only after the stat calls. On the stamp path (`resolve_local_gitlinks_cached`) the walk runs before any name validation on every OS, so a Unix name containing `/` also replaces the base.

**Fix:** In `walk_checked_out_gitlinks`, call `validate_tree_entry_name(&e.name)` first. Then require `Path::new(name).components()` to yield exactly one `Component::Normal`; on Windows also reject `\`, `:`, and trailing dot/space. Fail with `ChainError::malformed`, or skip the entry.

---

### P3-02 — Medium: stamping silently discards a detected submodule forgery
**Location:** `src/chain/hash.rs`, `resolve_local_gitlinks_cached`
```rust
&& let Ok(Some(mut sub_repo)) = open_contained_submodule(...)
&& sub_repo.object_format == gitlink_oid.format()
&& let Ok(rep) = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, None, true, true)
&& let Some(sub_b3) = rep.digest
```
**Failure mode:**
1. A checked-out submodule's chain fails verification with `Mismatch` or `Malformed` (forged `bolt-tree`, collision payload).
2. The `let Ok(rep)` pattern drops the error.
3. The superproject commit is stamped with the legacy `0x01 || sha1` gitlink and returns `Stamped`, with no warning.

The one moment the tool has positive evidence of tampering is converted into ordinary partial coverage.

**Fix:** Match on the error kind. Tolerate only `Incomplete`, `ShallowBoundary`, and open/containment failures. Propagate `Mismatch`/`Malformed` as `Err`, or at minimum return them to the caller for a stderr warning and non-zero hook status.

---

### P3-03 — Medium: unbounded memory in the plain-ancestor digest walk
**Location:** `src/chain/hash.rs`, `compute_commit_digest_with_deps`
```rust
struct ReadyCommit { parsed: ParsedCommitOid, tree_dig: B3Digest, tree_deps: Option<PackDeps> }
...
stack.push((oid, Some(ReadyCommit { parsed: p, tree_dig, tree_deps })));
```
**Failure mode:** Every plain commit waiting on its parents stays on the stack with its full raw bytes (`parsed.raw`). A linear plain history of N commits holds all N raw commits at once.
- Benign case: the first stamp or verify on a large unstamped history holds every commit's raw bytes at once, plausibly over a gigabyte for kernel-scale histories.
- Adversarial case: 10,000 plain commits with 10 MB highly compressible messages make a small pack but pin about 100 GB, causing OOM.

The DFS in `verify.rs` does not have this problem; it drops `raw` each iteration.

**Fix:** Keep only `(oid, parents, tree_dig, tree_deps)` on the stack. Re-read the commit with `read_object_oid` at post-order pop and build the canonical bytes then.

---

### P3-04 — Medium: stamping deletes unknown-algorithm `bolt-*` companion headers
**Location:** `src/chain/stamp.rs`, `insert_bolt_headers_oid`
```rust
if let Some(first) = block.first
    && (first.starts_with(HEADER_TREE_PREFIX) || first.starts_with(HEADER_PARENT_PREFIX) || first.starts_with(HEADER_GITLINK_PREFIX))
{ continue; }
```
**Failure mode:**
1. A commit carries `bolt-tree <future-algo> …` and classifies as `Unsupported`, or as `Stale` with companions.
2. `stamp_parsed_commit_in_cache` proceeds because the class is not `Carrying`.
3. The filter drops every `bolt-*` line regardless of algorithm token, so the other algorithm's commitment is erased without diagnostics.

The parser and report model (`unknown_companion_algorithms`) explicitly expect coexistence, so a v2.0.0 hook strips commitments written by a newer tool. I could not check this against `SPEC.md`.

**Fix:** Drop only blocks where `strip_blake3_token(rest).is_some()` or `rest == b"blake3"`. Preserve unknown-token blocks verbatim. If Stale-with-companions should drop them, make that an explicit, logged decision.

---

## Low

### P3-05 — Low: quadratic work and memory in shallow mode
**Location:** `src/chain/hash.rs`, `compute_commit_digest_with_deps` (`let mut shallow_blocked: HashSet<GitOid> = HashSet::new();`); `src/chain/verify.rs` (`pending.info.reachable_grafts.extend(...)`)

**Failure mode:** `shallow_blocked` is local to each call and is never memoized, unlike `staged`. With `allow_shallow`, every carrying commit whose plain parent leads to a graft re-reads and re-parses the whole blocked plain run. An attacker graph of K carrying commits over one N-long plain run above a graft costs O(K·N) object reads; a CI `fetch-depth` clone is the natural victim. Separately, `reachable_grafts` is copied into every commit's `VerifiedCommitInfo`, giving O(commits × grafts) memory.

**Fix:** Keep the blocked set in the session, next to `StagedDigests`, and short-circuit to `ShallowBoundary` on a hit. Share graft sets via `Rc<BTreeSet<_>>` or interning.

---

### P3-06 — Low: verified memos are not bound to the `allow_shallow` mode across `from_cache`/`into_cache`
**Location:** `src/chain/verify.rs`, `VerifySession::from_cache` / `into_cache`; `src/chain/stamp.rs` (`VerifySession::from_cache(repo, std::mem::replace(cache, …), true)`)

**Failure mode:** The stamp path verifies parents with `allow_shallow = true` and hands the `DigestCache`, including `memo.commits[*].verified`, back to the hook. If that cache is later wrapped with `from_cache(repo, cache, false)`, a strict session hits `get_verified(tip)` and returns `Ok(Verified)` with `ShallowBoundary` ancestry. A fresh strict session would return `StoreError::Missing`. This contradicts the documented "bound to a single `allow_shallow` mode". It is latent: no caller in this partition does this, and I could not see the hook code.

**Fix:** Record the mode in `DigestCache`. In `from_cache`, clear `verified` memos when the mode differs, or at least drop entries with non-empty `reachable_grafts` when `!allow_shallow`.

---

### P3-07 — Low: uncovered, unparsed bytes can ride on stripped headers
**Location:** `src/chain/parse.rs`, `parse_commit_detailed` (`if let Some(line) = b.first`); `src/canonical.rs`, `STRIPPED_HEADER_PREFIXES` / `build_canonical_commit`

**Failure mode:** Audit C4 rejects unmatched `bolt-gitlink` to prevent malleable no-ops, but these remain accepted with unchanged `b3_commit` and `Verified` status:
- continuation lines on `bolt-tree`/`bolt-parent`/`bolt-gitlink` (`bolt-tree blake3 T D\n <arbitrary>`), because only `first` is parsed and the whole block is stripped;
- repeated identical `bolt-gitlink` lines (`prev != sub_b3` only);
- arbitrary `signet-tree `/`signet-parent ` lines, which are stripped but never parsed.

Related, and dependent on `parse_commit_tree_and_parents_oid` (not in this partition): any `tree `/`parent ` block anywhere in the header is stripped, including continuations and late `parent` lines after `committer`. Git ignores late parents, but a parser that collects parents by header key anywhere would see a different graph under the same `b3_commit`.

**Fix:** In `parse_bolt_header_line`'s caller, return `Malformed` when a `bolt-*` block has `raw.len() != first.len()`. Reject exact-duplicate `bolt-gitlink`. Either parse/reject `signet-*` or stop stripping it. Confirm the git-module parser rejects non-leading `tree`/`parent` lines and continuations on them.

---

### P3-08 — Low: canonical commit encoding is not injective for header-only root commits
**Location:** `src/canonical.rs`, `build_canonical_commit`
```rust
} else if (kept_any || !parent_b3s.is_empty()) && out.ends_with(b"\n") { out.pop(); }
```
**Failure mode:** With no parents and no body:
- raw `tree X` → nothing kept → no pop → `tree <b3>\n`
- raw `tree X\n` → trailing empty block kept → pop → `tree <b3>\n`

Two different raw commits get the same `b3_commit`. With parents, the two forms are distinct. This is reachable only if the git-module parser accepts commits without `author`/`committer`.

**Fix:** Pop unconditionally when `body_opt.is_none()`. This changes the digest for that degenerate shape, so gate it on the `SPEC.md §2.3` wording. Alternatively reject such commits as malformed.

---

### P3-09 — Low: `carrying_commits`/`plain_commits`/`verified_carrying_commits()` are cache- and order-dependent
**Location:** `src/chain/verify.rs` (`let counts = if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) };`); `src/chain/cache.rs`, `verified_count`

**Failure mode:** On a session hit the report says `(1,0)` or `(0,1)`. On a miss it counts only newly walked commits. The same tip therefore reports different counts depending on ref order. `verified_count()` also includes every commit seeded from the disk cache, reachable or not, contradicting "in this session".

**Fix:** Document the fields as "newly inspected in this call", or store per-commit cumulative counts. Exclude disk-seeded entries from `verified_count`, for example with a `seeded` flag.

---

### P3-10 — Low: pin extraction false-rejects and case fail-open
**Location:** `src/hex.rs`, `extract_blake3_pin_from_refname`
```rust
let looks_like_hex_pin = first_seg.len() >= 8 && first_seg.bytes().all(|b| b.is_ascii_hexdigit());
```
**Failure mode:**
- Ordinary refs such as `fix/blake3-20261128`, `blake3-12345678-ticket` or `blake3-deadbeef` are rejected as malformed pins. If hooks run this on every updated ref, those pushes fail.
- `v1+BLAKE3-<64hex>` and `v1+Blake3-<64hex>` return `Ok(None)`. On case-insensitive ref stores (macOS/Windows loose refs) they resolve to the pinned tag's file, so the pin is silently not enforced.

**Fix:** Apply fail-closed heuristics only to the `+blake3-` form, where the token is preceded by `+`. Compare the prefix ASCII-case-insensitively and return `Err` for any non-lowercase variant.

---

### P3-11 — Low: public digest APIs return header-asserted IDs for unverified `Carrying` commits
**Location:** `src/chain/hash.rs`, `compute_commit_digest_with_deps` (`if let CommitClassOid::Carrying { ref expected_tree, ref expected_parents, .. } = p.class { … staged.insert(oid, (ctx.hash_commit(&canon), cdeps)); continue; }`), reached via `compute_commit_digest[_oid]`

**Failure mode:** For a commit with forged `bolt-tree`/`bolt-parent`, the public "compute" function returns the claimed digest without touching the tree, and absorbs it into the caller's cache. Any caller that prints or pins it without first running `verify_*` emits an attacker-chosen ID. I could not see whether a CLI path does this.

**Fix:** Document this prominently and rename the internal function (e.g. `claimed_or_computed`). Better, have the public API verify first or return `(digest, verified: bool)`.

---

### P3-12 — Low: submodule verification discards the sub-report and aborts on merely missing objects
**Location:** `src/chain/verify.rs`, `verify_submodules_for_commit`
```rust
let _ = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, Some(&expected_sub_b3), allow_shallow, true)?;
```
**Failure mode:**
- A shallow submodule increments `verified_submodules` while its `ShallowBoundary` ancestry is thrown away. The 1.x wrapper `verify_checked_out_submodules` hard-codes `allow_shallow = true`, even after a strict superproject verify.
- Verifying a non-checked-out superproject commit (e.g. `origin/main` after fetch, before `submodule update`) fails with `Incomplete`, because the checkout lacks the new gitlink commit. It should stay "asserted".

**Fix:** Keep the sub-report. If `shallow_boundary_hit`, either do not count it as verified or surface it. Map sub-repo `Missing` for the gitlink commit itself to "leave asserted"; keep `Mismatch`/`Malformed` fatal.

---

### P3-13 — Low: a signed commit can be rewritten without re-signing
**Location:** `src/chain/stamp.rs`, `stamp_parsed_commit_in_cache` (`Ok(None) => None,`)

**Failure mode:** `has_gpgsig_header` is true for either `gpgsig ` or `gpgsig-sha256 `. If `extract_and_strip_gpgsig` returns `Ok(None)`, the code takes the unsigned path: it inserts headers into the still-signed bytes and returns `Stamped { resigned: false }` with an invalidated signature. I assume this happens when only the other format's header is present (e.g. `gpgsig-sha256` in a SHA-1 repo); that depends on `crate::sign`, which I could not see.

**Fix:** Treat `Ok(None)` as `ResignFailed("signature header present but not extractable")`. Add the Carrying self-check to the unsigned path as well.

---

### P3-14 — Low: terminal sanitizing is incomplete and attacker path bytes reach error text raw
**Location:** `src/canonical.rs`, `sanitize_for_tty`; `src/chain/verify.rs` (`child_path.display()`)

**Failure mode:** U+061C, U+2028/2029, U+200B–200D and U+FEFF pass through. The object-format mismatch message embeds a tree-derived path, which may contain ESC or newline, with no escaping, unless every caller sanitizes.

**Fix:** Extend the match with those code points. Format the path with `{:?}` or pass it through `sanitize_for_tty`.

---

### P3-15 — Low (Windows): inconsistent non-UTF-8 handling
**Location:** `src/chain/hash.rs`, `walk_checked_out_gitlinks`
```rust
Err(_) if e.is_gitlink => return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform")),
Err(_) => continue,
```
**Failure mode:** A gitlink with a non-UTF-8 name aborts stamping or verification of the whole commit, even though it cannot be checked out. A gitlink under a non-UTF-8 directory is silently skipped.

**Fix:** Skip in both cases, leaving it as asserted/legacy coverage. Hard-fail in neither.

---

## Not flagged

- I found no path in this partition where a mismatched tree, parent, pin or duplicate/unsorted tree entry yields `Verified`.
- A pin match on a shallow carrying tip is sound: the pin transitively binds the `bolt-parent` values.
- Cycle detection in both DFS walkers has no false positive on diamonds or duplicate parents.
- The verify DFS absorbs nothing into the session on failure.