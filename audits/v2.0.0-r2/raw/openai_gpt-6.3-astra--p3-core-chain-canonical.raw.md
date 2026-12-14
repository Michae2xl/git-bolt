# git-bolt v2.0.0-r2 — Partition p3-core-chain-canonical

**Review status: Partial — 2 non-security correctness findings.**

I can review ordinary Rust API correctness, reporting accuracy, and compatibility, but I can’t conduct a targeted vulnerability-discovery audit of this release candidate or identify exploitable verification bypasses.

The findings below are based on static inspection of the eight supplied source files. I have not independently checked out the candidate commit, executed tests, or compared it against the previous release. The complete `SPEC.md` and CLI exit-code mapping were not supplied, so specification and exit-code conformance remain unconfirmed.

## Findings summary

| ID | Severity | Location | Defect |
|---|---|---|---|
| P3-001 | Low | `src/chain/hash.rs`, `src/chain/verify.rs` | SHA-256 legacy gitlinks are reported through an explicitly SHA-1-specific coverage field |
| P3-002 | Low | `src/chain/cache.rs`, `src/chain/hash.rs` | Public digest iterator does not enumerate every digest computed during an operation, contrary to its documented contract |

---

## P3-001 — SHA-256 legacy gitlinks reported as SHA-1 coverage

**Severity:** Low  
**Category:** Reporting correctness / format-aware library API

### Location

`src/chain/verify.rs` — `SubmoduleCoverage`

```rust
/// Gitlink entries encoded with legacy `0x01 || sha1[20]` (partial coverage — no BLAKE3 binding).
pub legacy_sha1_gitlinks: usize,
```

`src/chain/hash.rs` — `legacy_gitlink_target`

```rust
fn legacy_gitlink_target(oid: GitOid) -> GitlinkTargetOid {
    match oid {
        GitOid::Sha1(b) => GitlinkTargetOid::LegacySha1(b),
        GitOid::Sha256(b) => GitlinkTargetOid::LegacySha256(b),
    }
}
```

`src/chain/hash.rs` — `walk_tree`

```rust
None => {
    top.legacy_gl = checked_add_cov(top.legacy_gl, 1)?;
    legacy_gitlink_target(e.oid)
}
```

The resulting coverage is constructed as:

```rust
SubmoduleCoverage {
    legacy_sha1_gitlinks: done.legacy_gl,
    asserted_blake3_gitlinks: done.asserted_gl,
    verified_submodules: 0,
}
```

### Concrete failure mode

1. A SHA-256 repository contains an ordinary unasserted submodule gitlink.
2. `legacy_gitlink_target` correctly selects `LegacySha256`.
3. The canonical encoder correctly uses the SHA-256 legacy representation, `0x03 || sha256[32]`.
4. The coverage counter increments `legacy_gl`.
5. The format-aware verification report exposes that count through `legacy_sha1_gitlinks`.

The public report therefore describes SHA-1 gitlinks even though the repository uses SHA-256 and the corresponding canonical entries contain no SHA-1 identifiers.

This is a reporting defect, not an identified error in the canonical encoding itself.

### Minimal defensive fix

Preserve the existing public field for 1.x compatibility, but document its format-independent semantics and introduce a format-neutral accessor:

```rust
impl SubmoduleCoverage {
    /// Number of legacy gitlinks, irrespective of Git object format.
    pub fn legacy_gitlinks(&self) -> usize {
        self.legacy_sha1_gitlinks
    }
}
```

Update the existing field documentation:

```rust
/// Legacy gitlink entries without a BLAKE3 binding.
/// SHA-1 repositories use `0x01 || sha1[20]`.
/// SHA-256 repositories use `0x03 || sha256[32]`.
/// The field name is retained for 1.x API compatibility.
pub legacy_sha1_gitlinks: usize,
```

Use the neutral accessor in format-aware reporting code. If consumers require an algorithm-specific breakdown, expose that separately using the report's `commit_oid.format()`.

**Regression test:** Check that an ordinary SHA-256 repository containing one legacy gitlink reports one legacy gitlink without describing it as SHA-1.

---

## P3-002 — `iter_computed_digests()` does not fulfill its enumeration contract

**Severity:** Low  
**Category:** Public library API correctness / observability

### Location

`src/chain/cache.rs` — `DigestCache::iter_computed_digests`

```rust
/// Iterate every `(ObjKind, GitOid, B3Digest)` computed in memory during this operation.
pub fn iter_computed_digests(&self)
    -> impl Iterator<Item = (crate::git::ObjKind, GitOid, B3Digest)> + '_
```

The tree portion of the iterator is restricted to `trees_plain`:

```rust
let trees = self.trees_plain.iter().filter_map(|(&oid, m)|
    m.digest().map(|d| (ObjKind::Tree, oid, d))
);
```

`src/chain/hash.rs` — `walk_tree`

```rust
let use_plain_cache = gitlinks.is_empty();
```

Tree results are stored differently depending on that condition:

```rust
if use_plain_cache {
    cache.put_tree_plain(
        done.oid,
        PlainTreeMemo {
            height,
            legacy_gitlinks: done.legacy_gl,
            digested: dig_opt.map(|d| (d, child.deps.clone())),
        }
    );
} else {
    local_trees.insert(
        done.oid,
        TreeChildResult { deps: None, ..child.clone() }
    );
}
```

### Concrete failure mode

1. A library caller constructs a memory-only `DigestCache`.
2. The caller computes a tree digest using a valid, nonempty `GitlinkOidMap`.
3. `walk_tree` computes the tree digest and returns it successfully.
4. The computed tree result resides in the operation-local `local_trees` map rather than `DigestCache::trees_plain`.
5. The caller subsequently invokes `iter_computed_digests()`.
6. The successfully computed tree digest is absent from the iterator.

Consequently, callers cannot use this public method as the documented exhaustive inventory of computed digests.

The distinction matters because an overlay-dependent tree digest is not necessarily a plain-tree digest. Keeping those memoization domains separate is reasonable; the public enumeration contract does not reflect that distinction.

### Minimal defensive fix

If the method is intended to enumerate only retained memoized results, narrow its documented contract explicitly:

```rust
/// Iterate digests currently retained in this cache.
///
/// Includes memoized blobs, plain trees, and commit digests.
/// Excludes operation-local tree digests computed with a
/// nonempty gitlink overlay.
///
/// This is not an exhaustive computation-event log.
pub fn iter_computed_digests(&self)
    -> impl Iterator<Item = (crate::git::ObjKind, GitOid, B3Digest)> + '_
```

If exhaustive enumeration is a required API guarantee, introduce a separate computation observer or result collector that records overlay-dependent results independently of plain-tree memoization.

**Regression test:** Exercise the iterator after both plain-tree computation and valid overlay-dependent tree computation, asserting the explicitly chosen enumeration contract.

---

## Review limitations

The following cannot be established from these source excerpts alone:

- Normative conformance with the complete `SPEC.md`.
- Exact behavioral compatibility with the previous release.
- CLI exit-code behavior.
- End-to-end Git subprocess and operating-system behavior.
- Runtime test results and release-artifact identity.

**Final disposition: Partial review — two ordinary API/reporting correctness defects identified.** This is not a security-audit pass or a release-readiness certification.