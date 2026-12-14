# git-bolt v2.0.0 — Correctness and API-conformance review

**Partition:** `p3-core-chain-canonical`  
**Candidate:** `700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5`  
**Review method:** Static inspection of the eight supplied Rust source files.

I can review ordinary correctness, reporting accuracy, API consistency, and compatibility. I can’t conduct the requested vulnerability-discovery exercise or provide actionable triggers for defeating the integrity verification of this specific release candidate.

The following findings concern non-security correctness and observable API behavior.

## Executive summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P3-001 | Medium | `src/chain/verify.rs` | Per-report commit counts depend on verification-session history |
| P3-002 | Medium | `src/chain/hash.rs`, `src/chain/verify.rs` | SHA-256 legacy gitlinks reported through SHA-1-specific coverage field |
| P3-003 | Low | `src/chain/cache.rs` | Computed-digest iterator includes imported disk-cache entries |
| P3-004 | Low | `src/chain/verify.rs` | `require_verified()` incorrectly describes general structural errors as malformed Bolt headers |

**Total: 4 findings — 2 Medium, 2 Low.**

These findings are based on the supplied source, not executable reproduction. `SPEC.md`, the complete object-store implementation, the CLI dispatch layer, and the previous release source were not supplied, so independent specification, exit-code, and historical compatibility certification is not possible from this partition alone.

---

## P3-001 — Medium — Per-report commit counts depend on verification-session history

**Location:** `src/chain/verify.rs`  
**Symbol:** `inspect_commit_chain_in_session_oid`

### Offending code

```rust
let (tip_info, counts) = if let Some(info) = session.cache.get_verified(tip).cloned() {
    let counts = if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) };
    (info, counts)
} else {
    let mut carrying_commits = 0usize;
    let mut plain_commits = 0usize;
```

Additionally:

```rust
if session.cache.is_verified(&oid) || local_verified.contains_key(&oid) {
    continue;
}
```

The resulting counts are exposed publicly:

```rust
carrying_commits: counts.0,
plain_commits: counts.1,
```

### Concrete failure mode

Consider a normal, valid linear history consisting of three carrying commits:

```text
A ← B ← C
```

1. Create a fresh `VerifySession`.
2. Inspect `C`. All three commits are visited, producing:

   ```text
   carrying_commits = 3
   plain_commits    = 0
   ```

3. Inspect `C` again using the same session.
4. The direct cache-hit branch synthesizes:

   ```text
   carrying_commits = 1
   plain_commits    = 0
   ```

5. Alternatively, inspect `B` first in a fresh session and then inspect `C`. The second inspection counts only the previously uncached commit.

The same repository, target, and verification options therefore produce different public report counts depending on unrelated earlier API calls.

There is also an inconsistent interpretation of work performed: a direct cache hit performs no new commit traversal but nevertheless reports one commit.

### Impact

Consumers aggregating `VerifyReportOid` values cannot reliably interpret these fields as either:

- Total reachable commit counts; or
- Counts of newly inspected commits.

This affects reproducibility of progress reports, coverage summaries, and library consumers that reuse verification sessions.

### Minimal defensive fix

Define the fields explicitly as **newly inspected commits**, preserving the existing incremental traversal design.

Change the direct cache-hit branch to:

```rust
let (tip_info, counts) = if let Some(info) = session.cache.get_verified(tip).cloned() {
    (info, (0, 0))
} else {
```

Document both fields accordingly in `VerifyReportOid` and `VerifyReport`.

If the intended contract is instead total reachable commits per target, a separate reachability-aware counting implementation is required. Simply summing cached ancestor counts would double-count shared ancestors in merge histories.

---

## P3-002 — Medium — SHA-256 legacy gitlinks reported through SHA-1-specific coverage field

**Locations:**

- `src/chain/verify.rs` — `SubmoduleCoverage`
- `src/chain/hash.rs` — `legacy_gitlink_target`
- `src/chain/hash.rs` — `walk_tree`

### Offending code

The public coverage structure explicitly describes a SHA-1 encoding:

```rust
pub struct SubmoduleCoverage {
    /// Gitlink entries encoded with legacy `0x01 || sha1[20]` (partial coverage — no BLAKE3 binding).
    pub legacy_sha1_gitlinks: usize,
```

However, the canonical encoder distinguishes two different legacy encodings:

```rust
fn legacy_gitlink_target(oid: GitOid) -> GitlinkTargetOid {
    match oid {
        GitOid::Sha1(b) => GitlinkTargetOid::LegacySha1(b),
        GitOid::Sha256(b) => GitlinkTargetOid::LegacySha256(b),
    }
}
```

Both increment the same generic internal counter:

```rust
None => {
    top.legacy_gl = checked_add_cov(top.legacy_gl, 1)?;
    legacy_gitlink_target(e.oid)
}
```

That counter is subsequently assigned to the SHA-1-specific public field:

```rust
SubmoduleCoverage {
    legacy_sha1_gitlinks: done.legacy_gl,
    asserted_blake3_gitlinks: done.asserted_gl,
    verified_submodules: 0,
}
```

### Concrete failure mode

1. Use a normal SHA-256-format Git repository.
2. Include one ordinary legacy submodule gitlink without a BLAKE3 overlay.
3. Compute the commit's coverage.
4. The canonical encoding selects `LegacySha256`, corresponding to:

   ```text
   0x03 || sha256[32]
   ```

5. The returned report nevertheless contains:

   ```text
   legacy_sha1_gitlinks = 1
   ```

The public field's documented interpretation is false: the tree contains no `0x01 || sha1[20]` entry.

### Impact

The format-aware API cannot accurately express the documented distinction between SHA-1 and SHA-256 legacy gitlink coverage.

In particular, a library consumer using the documented field semantics to produce an object-format inventory will incorrectly report SHA-1 gitlinks in a SHA-256 repository.

This is a reporting defect; the shown canonical encoding itself selects the appropriate tag.

### Minimal defensive fix

Preserve the existing 1.x field for compatibility, but introduce a format-neutral accessor and document the legacy field's actual semantics:

```rust
impl SubmoduleCoverage {
    /// Number of legacy Git-OID-based gitlinks, regardless of
    /// whether the repository uses SHA-1 or SHA-256.
    pub fn legacy_gitlinks(&self) -> usize {
        self.legacy_sha1_gitlinks
    }
}
```

Update the existing field documentation:

```rust
/// Legacy Git-OID-based gitlinks:
/// `0x01 || sha1[20]` or `0x03 || sha256[32]`.
/// The field name is retained for 1.x API compatibility.
pub legacy_sha1_gitlinks: usize,
```

Format-aware reporting should use `legacy_gitlinks()` together with `commit_oid.format()` rather than labeling all legacy entries as SHA-1.

For a future breaking API revision, rename the field itself to `legacy_gitlinks`.

---

## P3-003 — Low — Computed-digest iterator includes imported disk-cache entries

**Location:** `src/chain/cache.rs`  
**Symbols:** `DigestCache::iter_computed_digests`, `get_blob_with_deps`, `get_plain_tree_memo`

### Offending code

The iterator's public contract states:

```rust
/// Iterate every `(ObjKind, GitOid, B3Digest)` computed in memory during this operation.
pub fn iter_computed_digests(&self) -> impl Iterator<Item = (crate::git::ObjKind, GitOid, B3Digest)> + '_ {
```

Its implementation iterates the memoization maps:

```rust
let blobs = self.memo.blobs.iter().map(|(&oid, &(d, _))| (ObjKind::Blob, oid, d));
```

However, blob disk-cache hits are inserted into exactly that map:

```rust
let entry = self.disk.as_ref()?.get_blob(oid)?;
self.memo.blobs.insert(*oid, entry.clone());
Some(entry)
```

The corresponding tree-cache path does the same:

```rust
if let Some((d, h, legacy, deps)) = self.disk.as_ref().and_then(|disk| disk.get_tree_plain(oid)) {
    let memo = PlainTreeMemo {
        height: h,
        legacy_gitlinks: legacy,
        digested: Some((d, Some(deps))),
    };
    self.memo.trees_plain.insert(*oid, memo.clone());
    return Some(memo);
}
```

### Concrete failure mode

1. An operation computes digests and persists its disk cache.
2. A subsequent operation opens the existing cache.
3. The second operation obtains a previously computed blob or tree digest from disk.
4. The lookup imports that digest into the in-memory memo.
5. `iter_computed_digests()` returns the imported digest even though no corresponding object hashing occurred during the second operation.

The iterator therefore cannot distinguish a newly computed digest from an imported one.

### Impact

The iterator is unsuitable for its documented purpose when used with disk-backed caches.

Consumers using it to calculate hashing work, measure incremental performance, or inventory newly calculated digests can overstate the work performed.

### Minimal defensive fix

If the intended API is an inventory of currently memoized digests, expose that behavior under an accurate name:

```rust
pub fn iter_memoized_digests(
    &self,
) -> impl Iterator<Item = (crate::git::ObjKind, GitOid, B3Digest)> + '_ {
    // Existing iterator implementation.
}
```

Retain the existing method as a compatibility wrapper with corrected documentation.

If operation-specific computation provenance is required, the memo must explicitly distinguish:

```rust
enum DigestOrigin {
    Computed,
    DiskCache,
}
```

Then filter `iter_computed_digests()` to entries whose origin is `Computed`.

---

## P3-004 — Low — `require_verified()` misattributes structural errors to Bolt headers

**Location:** `src/chain/verify.rs`  
**Symbols:** `require_verified_fields`, `inspect_commit_chain_in_session_oid`

### Offending code

All `Malformed` statuses are described as malformed Bolt headers:

```rust
CommitmentStatus::Malformed { message } => Err(format!(
    "commit {hex} has malformed bolt headers: {message} (status: malformed)"
)),
```

However, `Malformed` is also used for failures unrelated to Bolt headers:

```rust
let (kind, raw) = repo.read_object_oid(&oid)?;
if kind != ObjKind::Commit {
    fail!(CommitmentStatus::Malformed {
        message: format!("expected commit for {}, got {}", oid.to_hex(), kind.as_str())
    });
}
```

### Concrete failure mode

1. A library caller accidentally supplies the OID of an ordinary blob rather than a commit to `inspect_commit_chain_oid`.
2. Inspection correctly notices the object-kind mismatch.
3. The returned report contains `CommitmentStatus::Malformed`.
4. The caller invokes `require_verified()`.
5. The resulting diagnostic is equivalent to:

   ```text
   commit <oid> has malformed bolt headers:
   expected commit for <oid>, got blob (status: malformed)
   ```

The referenced object is not a commit and has no commit headers, malformed or otherwise.

### Impact

The public diagnostic gives an incorrect primary explanation of the failure.

This can send library users and operators toward irrelevant remediation, such as attempting to repair or restamp a commit, when the actual issue is an incorrect object type.

### Minimal defensive fix

Use a neutral outer diagnostic that does not reinterpret the underlying structured error:

```rust
CommitmentStatus::Malformed { message } => Err(format!(
    "verification of {hex} encountered malformed data: \
     {message} (status: malformed)"
)),
```

This preserves the existing status enum, error details, and compatibility surface.

A future API revision could distinguish object-kind errors from malformed commit-header errors with dedicated status variants.

---

## File-by-file review scope

| File | Ordinary correctness review focus | Findings |
|---|---|---|
| `src/hex.rs` | Hexadecimal codec contracts and helper semantics | — |
| `src/canonical.rs` | Canonical data structures, encoding helpers, header-block representation | — |
| `src/chain/mod.rs` | Public exports and SHA-1 compatibility adapters | — |
| `src/chain/parse.rs` | Public classification and error representation | — |
| `src/chain/hash.rs` | Format-aware object representation and coverage accounting | P3-002 |
| `src/chain/verify.rs` | Report consistency, counters, coverage semantics, diagnostics | P3-001, P3-002, P3-004 |
| `src/chain/stamp.rs` | Stamping outcome representation and compatibility wrappers | — |
| `src/chain/cache.rs` | Memoization API semantics and digest provenance | P3-003 |

A dash means no additional finding is reported within the stated review scope; it is not a security clearance.

## Recommended regression coverage

| Test | Expected invariant |
|---|---|
| Repeated inspection of a valid linear history | Commit counters follow one documented interpretation across cold and warm sessions |
| Inspection of multiple related valid tips | Counter aggregation has consistent semantics |
| SHA-1 repository with ordinary legacy gitlinks | Coverage identifies the appropriate legacy object format |
| SHA-256 repository with ordinary legacy gitlinks | Coverage does not describe SHA-256 entries as SHA-1 |
| Warm disk-cache digest inventory | Imported and newly computed digests have documented provenance |
| Passing a normal blob OID to the commit-inspection API | Diagnostic identifies the object-kind error without alleging malformed Bolt headers |

## Disposition

**Four concrete correctness and API-reporting defects identified.**

P3-001 and P3-002 are the highest-priority corrections because they affect externally observable results during ordinary successful operations.

This is not a `PASS` result or a release-security certification. Full specification conformance would additionally require the authoritative `SPEC.md`, corresponding integration tests, CLI exit-status mappings, and comparison against the previous release's public API contracts.