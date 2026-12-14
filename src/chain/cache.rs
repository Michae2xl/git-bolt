//! Per-operation digest and verification memoization (`MemoCache`) optionally
//! backed by the local pack/loose-bound `DiskCache` (`DigestCache`).

use super::StagedDigests;
use super::verify::VerifiedCommitInfo;
use crate::cache::{DiskCache, PackDeps};
use crate::canonical::B3Digest;
use crate::git::{GitOid, ObjectFormat, Oid};
use std::collections::HashMap;
use std::path::Path;

#[derive(Clone, Debug)]
pub(super) struct PlainTreeMemo {
    pub(super) height: usize,
    pub(super) legacy_gitlinks: usize,
    /// `Some((digest, deps))` once canonical tree digesting ran; `None` for coverage-only scans.
    pub(super) digested: Option<(B3Digest, Option<PackDeps>)>,
}

impl PlainTreeMemo {
    pub(super) fn digest(&self) -> Option<B3Digest> {
        self.digested.as_ref().map(|(d, _)| *d)
    }

    pub(super) fn deps(&self) -> Option<PackDeps> {
        self.digested.as_ref().and_then(|(_, deps)| deps.clone())
    }
}

#[derive(Clone, Debug, Default)]
struct CommitMemo {
    /// `Some((digest, deps))` once the commit's canonical BLAKE3 digest has been computed.
    digest: Option<(B3Digest, Option<PackDeps>)>,
    verified: Option<VerifiedCommitInfo>,
}

/// Pure in-memory per-operation memoization for blobs, plain trees, and commits.
#[derive(Default)]
struct MemoCache {
    blobs: HashMap<GitOid, (B3Digest, Option<PackDeps>)>,
    trees_plain: HashMap<GitOid, PlainTreeMemo>,
    commits: HashMap<GitOid, CommitMemo>,
}

/// Digest & verification memoization scoped to one operation, optionally backed by the internal
/// pack/loose-bound local disk cache for hook paths. Audit commands always construct `memory_only()`.
pub struct DigestCache {
    memo: MemoCache,
    pub(super) disk: Option<DiskCache>,
}

impl DigestCache {
    pub fn memory_only() -> Self {
        Self { memo: MemoCache::default(), disk: None }
    }

    /// Open a pack/loose-bound disk cache under `common_dir`, falling back silently to
    /// memory-only if disabled (`GIT_BOLT_NO_CACHE=1`) or the object store cannot be indexed.
    pub(crate) fn open_disk(common_dir: &Path, format: ObjectFormat) -> Self {
        Self { memo: MemoCache::default(), disk: DiskCache::open(common_dir, format) }
    }

    /// Atomically persist validated entries accumulated during a successful hook run.
    pub(crate) fn persist(&mut self) {
        if let Some(disk) = self.disk.as_mut() {
            disk.persist();
        }
    }

    pub fn get_blob_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        if let Some(&(d, _)) = self.memo.blobs.get(oid) {
            return Some(d);
        }
        self.disk.as_ref()?.get_blob(oid).map(|(d, _)| d)
    }

    pub fn get_blob(&self, oid: &Oid) -> Option<B3Digest> {
        self.get_blob_oid(&GitOid::Sha1(*oid))
    }

    pub(super) fn get_blob_with_deps(&mut self, oid: &GitOid) -> Option<(B3Digest, Option<PackDeps>)> {
        if let Some(entry) = self.memo.blobs.get(oid) {
            return Some(entry.clone());
        }
        let entry = self.disk.as_ref()?.get_blob(oid)?;
        self.memo.blobs.insert(*oid, entry.clone());
        Some(entry)
    }

    pub fn get_tree_plain_oid(&self, oid: &GitOid) -> Option<(B3Digest, usize)> {
        if let Some(m) = self.memo.trees_plain.get(oid)
            && let Some(d) = m.digest()
        {
            return Some((d, m.height));
        }
        self.disk.as_ref()?.get_tree_plain(oid).map(|(d, h, _, _)| (d, h))
    }

    pub fn get_tree_plain(&self, oid: &Oid) -> Option<(B3Digest, usize)> {
        self.get_tree_plain_oid(&GitOid::Sha1(*oid))
    }

    pub(super) fn get_plain_tree_memo(&mut self, oid: &GitOid) -> Option<PlainTreeMemo> {
        let existing = self.memo.trees_plain.get(oid).cloned();
        if let Some(ref m) = existing
            && m.digested.is_some()
        {
            return existing;
        }
        if let Some((d, h, legacy, deps)) = self.disk.as_ref().and_then(|disk| disk.get_tree_plain(oid)) {
            let memo = PlainTreeMemo { height: h, legacy_gitlinks: legacy, digested: Some((d, Some(deps))) };
            self.memo.trees_plain.insert(*oid, memo.clone());
            return Some(memo);
        }
        existing
    }

    pub(super) fn absorb_staged(&mut self, staged: StagedDigests) {
        for (oid, (dig, deps)) in staged {
            self.put_commit_digest(oid, dig, deps);
        }
    }

    pub fn get_commit_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        self.memo.commits.get(oid)?.digest.as_ref().map(|(d, _)| *d)
    }

    pub fn get_commit(&self, oid: &Oid) -> Option<B3Digest> {
        self.get_commit_oid(&GitOid::Sha1(*oid))
    }

    pub(super) fn get_commit_with_deps(&self, oid: &GitOid) -> Option<(B3Digest, Option<PackDeps>)> {
        self.memo.commits.get(oid)?.digest.clone()
    }

    pub(super) fn get_verified(&self, oid: &GitOid) -> Option<&VerifiedCommitInfo> {
        self.memo.commits.get(oid)?.verified.as_ref()
    }

    pub(super) fn is_verified(&self, oid: &GitOid) -> bool {
        self.get_verified(oid).is_some()
    }

    pub(super) fn put_blob(&mut self, oid: GitOid, dig: B3Digest) -> Option<PackDeps> {
        let deps = self.disk.as_mut().and_then(|disk| disk.put_blob(oid, dig));
        self.memo.blobs.insert(oid, (dig, deps.clone()));
        deps
    }

    pub(super) fn put_tree_plain(&mut self, oid: GitOid, memo: PlainTreeMemo) {
        if let Some((dig, ref deps)) = memo.digested {
            if let Some(disk) = self.disk.as_mut() {
                disk.put_tree_plain(oid, deps.as_ref(), dig, memo.height, memo.legacy_gitlinks);
            }
            self.memo.trees_plain.insert(oid, memo);
        } else if self.memo.trees_plain.get(&oid).is_none_or(|m| m.digested.is_none()) {
            self.memo.trees_plain.insert(oid, memo);
        }
    }

    pub(super) fn put_commit_digest(&mut self, oid: GitOid, dig: B3Digest, deps: Option<PackDeps>) {
        self.memo.commits.entry(oid).or_default().digest = Some((dig, deps));
    }

    pub(super) fn put_verified(&mut self, oid: GitOid, info: VerifiedCommitInfo) {
        self.memo.commits.entry(oid).or_default().verified = Some(info);
    }

    pub(super) fn verified_count(&self) -> usize {
        self.memo.commits.values().filter(|m| m.verified.as_ref().is_some_and(|info| info.status == super::verify::CommitmentStatus::Verified)).count()
    }

    /// Iterate every `(ObjKind, GitOid, B3Digest)` computed in memory during this operation.
    pub fn iter_computed_digests(&self) -> impl Iterator<Item = (crate::git::ObjKind, GitOid, B3Digest)> + '_ {
        use crate::git::ObjKind;
        let blobs = self.memo.blobs.iter().map(|(&oid, &(d, _))| (ObjKind::Blob, oid, d));
        let trees = self.memo.trees_plain.iter().filter_map(|(&oid, m)| m.digest().map(|d| (ObjKind::Tree, oid, d)));
        let commits = self.memo.commits.iter().filter_map(|(&oid, m)| m.digest.as_ref().map(|&(d, _)| (ObjKind::Commit, oid, d)));
        blobs.chain(trees).chain(commits)
    }
}
