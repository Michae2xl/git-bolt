//! Per-operation digest and verification memoization (`MemoCache`) optionally
//! backed by the local pack/loose-bound `DiskCache` (`DigestCache`).

use super::StagedDigests;
use super::verify::VerifiedCommitInfo;
use crate::cache::{DiskCache, PackDeps, pack_deps_for_object};
use crate::canonical::B3Digest;
use crate::git::{GitOid, GitRepo, ObjectFormat, Oid};
use std::collections::HashMap;
use std::path::Path;

pub(super) type DigestWithDeps = (B3Digest, Option<PackDeps>);

#[derive(Clone, Debug)]
pub(super) struct PlainTreeMemo {
    pub(super) height: usize,
    pub(super) legacy_gitlinks: usize,
    /// `Some((digest, deps))` once canonical tree digesting ran; `None` for coverage-only scans.
    pub(super) digested: Option<DigestWithDeps>,
}

impl PlainTreeMemo {
    pub(super) fn digest(&self) -> Option<B3Digest> {
        self.digested.as_ref().map(|(d, _)| *d)
    }
}

#[derive(Clone, Debug, Default)]
struct CommitMemo {
    /// `Some((digest, deps))` once the commit's canonical BLAKE3 digest has been computed.
    digest: Option<DigestWithDeps>,
    verified: Option<VerifiedCommitInfo>,
}

struct AttachedDisk {
    inner: DiskCache,
    verified_seeded: bool,
}

/// Digest & verification memoization scoped to one operation, optionally backed by the internal
/// pack/loose-bound local disk cache for hook paths. Audit commands always construct `memory_only()`.
pub struct DigestCache {
    blobs: HashMap<GitOid, DigestWithDeps>,
    trees_plain: HashMap<GitOid, PlainTreeMemo>,
    commits: HashMap<GitOid, CommitMemo>,
    disk: Option<AttachedDisk>,
}

impl DigestCache {
    pub fn memory_only() -> Self {
        Self { blobs: HashMap::new(), trees_plain: HashMap::new(), commits: HashMap::new(), disk: None }
    }

    fn disk(&self) -> Option<&DiskCache> {
        self.disk.as_ref().map(|d| &d.inner)
    }

    fn disk_mut(&mut self) -> Option<&mut DiskCache> {
        self.disk.as_mut().map(|d| &mut d.inner)
    }

    /// Open a pack/loose-bound disk cache under `common_dir`, falling back silently to
    /// memory-only if disabled (`GIT_BOLT_NO_CACHE=1`) or the object store cannot be indexed.
    pub(crate) fn open_disk(common_dir: &Path, format: ObjectFormat) -> Self {
        let mut c = Self::memory_only();
        c.attach_disk(common_dir, format);
        c
    }

    pub(super) fn attach_disk(&mut self, common_dir: &Path, format: ObjectFormat) {
        self.disk = DiskCache::open(common_dir, format).map(|inner| AttachedDisk { inner, verified_seeded: false });
    }

    pub(super) fn object_pack_deps(&self, oid: &GitOid) -> Option<PackDeps> {
        pack_deps_for_object(self.disk(), oid)
    }

    pub(super) fn seed_verified_from_disk(&mut self, repo: &GitRepo) {
        if repo.has_shallow_grafts() {
            return;
        }
        let Some(attached) = self.disk.as_mut() else {
            return;
        };
        if attached.verified_seeded {
            return;
        }
        let seeded = attached.inner.verified_commits();
        attached.verified_seeded = true;
        for (oid, dig, legacy_gl, deps) in seeded {
            self.commits.insert(oid, CommitMemo { digest: Some((dig, Some(deps.clone()))), verified: Some(VerifiedCommitInfo::from_disk(legacy_gl, deps)) });
        }
    }

    /// Atomically commit staged commit digests and verified-commit memos from a clean walk.
    /// Digests are absorbed first so disk persistence can look up each verified commit's digest.
    pub(super) fn commit_walk(&mut self, staged: StagedDigests, verified: HashMap<GitOid, VerifiedCommitInfo>) {
        self.absorb_staged(staged);
        for (oid, info) in verified {
            if info.can_cache_verified
                && let Some(ref deps) = info.pack_deps
                && let Some(dig) = self.get_commit_oid(&oid)
                && let Some(disk) = self.disk_mut()
            {
                disk.put_verified_commit(oid, Some(deps), dig, info.tip_submodules.legacy_sha1_gitlinks);
            }
            self.commits.entry(oid).or_default().verified = Some(info);
        }
    }

    /// Atomically persist validated entries accumulated during a successful hook run.
    pub(crate) fn persist(&mut self) {
        if let Some(disk) = self.disk_mut() {
            disk.persist();
        }
    }

    pub fn get_blob_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        if let Some(&(d, _)) = self.blobs.get(oid) {
            return Some(d);
        }
        self.disk()?.get_blob(oid).map(|(d, _)| d)
    }

    pub fn get_blob(&self, oid: &Oid) -> Option<B3Digest> {
        self.get_blob_oid(&GitOid::Sha1(*oid))
    }

    pub(super) fn get_blob_with_deps(&mut self, oid: &GitOid) -> Option<DigestWithDeps> {
        if let Some(entry) = self.blobs.get(oid) {
            return Some(entry.clone());
        }
        let entry = self.disk()?.get_blob(oid)?;
        self.blobs.insert(*oid, entry.clone());
        Some(entry)
    }

    pub fn get_tree_plain_oid(&self, oid: &GitOid) -> Option<(B3Digest, usize)> {
        if let Some(m) = self.trees_plain.get(oid)
            && let Some(d) = m.digest()
        {
            return Some((d, m.height));
        }
        self.disk()?.get_tree_plain(oid).map(|(d, h, _, _)| (d, h))
    }

    pub fn get_tree_plain(&self, oid: &Oid) -> Option<(B3Digest, usize)> {
        self.get_tree_plain_oid(&GitOid::Sha1(*oid))
    }

    pub(super) fn get_plain_tree_memo(&mut self, oid: &GitOid) -> Option<PlainTreeMemo> {
        let existing = self.trees_plain.get(oid).cloned();
        if let Some(ref m) = existing
            && m.digested.is_some()
        {
            return existing;
        }
        if let Some((d, h, legacy, deps)) = self.disk().and_then(|disk| disk.get_tree_plain(oid)) {
            let memo = PlainTreeMemo { height: h, legacy_gitlinks: legacy, digested: Some((d, Some(deps))) };
            self.trees_plain.insert(*oid, memo.clone());
            return Some(memo);
        }
        existing
    }

    pub(super) fn absorb_staged(&mut self, staged: StagedDigests) {
        for (oid, entry) in staged {
            self.commits.entry(oid).or_default().digest = Some(entry);
        }
    }

    pub fn get_commit_oid(&self, oid: &GitOid) -> Option<B3Digest> {
        self.commits.get(oid)?.digest.as_ref().map(|(d, _)| *d)
    }

    pub fn get_commit(&self, oid: &Oid) -> Option<B3Digest> {
        self.get_commit_oid(&GitOid::Sha1(*oid))
    }

    pub(super) fn get_commit_with_deps(&self, oid: &GitOid) -> Option<DigestWithDeps> {
        self.commits.get(oid)?.digest.clone()
    }

    pub(super) fn get_verified(&self, oid: &GitOid) -> Option<&VerifiedCommitInfo> {
        self.commits.get(oid)?.verified.as_ref()
    }

    pub(super) fn is_verified(&self, oid: &GitOid) -> bool {
        self.get_verified(oid).is_some()
    }

    pub(super) fn put_blob(&mut self, oid: GitOid, dig: B3Digest) -> Option<PackDeps> {
        let deps = self.disk_mut().and_then(|disk| disk.put_blob(oid, dig));
        self.blobs.insert(oid, (dig, deps.clone()));
        deps
    }

    pub(super) fn put_tree_plain(&mut self, oid: GitOid, memo: PlainTreeMemo) {
        if let Some((dig, ref deps)) = memo.digested {
            if let Some(disk) = self.disk_mut() {
                disk.put_tree_plain(oid, deps.as_ref(), dig, memo.height, memo.legacy_gitlinks);
            }
            self.trees_plain.insert(oid, memo);
        } else if self.trees_plain.get(&oid).is_none_or(|m| m.digested.is_none()) {
            self.trees_plain.insert(oid, memo);
        }
    }

    pub(super) fn verified_count(&self) -> usize {
        self.commits.values().filter(|m| m.verified.as_ref().is_some_and(|info| info.status == super::verify::CommitmentStatus::Verified)).count()
    }

    /// Iterate digests currently retained in this cache (memoized blobs, plain trees, and commit digests;
    /// excludes operation-local tree digests computed with a nonempty `bolt-gitlink` overlay).
    pub fn iter_computed_digests(&self) -> impl Iterator<Item = (crate::git::ObjKind, GitOid, B3Digest)> + '_ {
        use crate::git::ObjKind;
        let blobs = self.blobs.iter().map(|(&oid, &(d, _))| (ObjKind::Blob, oid, d));
        let trees = self.trees_plain.iter().filter_map(|(&oid, m)| m.digest().map(|d| (ObjKind::Tree, oid, d)));
        let commits = self.commits.iter().filter_map(|(&oid, m)| m.digest.as_ref().map(|&(d, _)| (ObjKind::Commit, oid, d)));
        blobs.chain(trees).chain(commits)
    }
}
