//! Commit-chain inspection, session caching, and submodule verification.

use super::cache::DigestCache;
use super::hash::{
    checked_add_cov, compute_commit_digest_with_deps, compute_tree_digest_with_coverage, open_contained_submodule, staged_lookup, walk_checked_out_gitlinks,
    walk_tree,
};
use super::parse::{ChainError, ChainErrorKind, CommitClassOid, parse_commit_detailed, parse_commit_oid};
use super::{GitlinkOidMap, StagedDigests};
use crate::cache::{DiskCache, PackDeps, merge_pack_deps, pack_deps_for_object};
use crate::canonical::{B3Digest, ContextKeys, build_canonical_commit};
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat, Oid, StoreError};
use crate::hex::to_hex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;

/// Structured commitment outcome for the target commit (`SPEC.md §3.1`, `#12`).
/// Object-read / I/O failures are returned separately via [`StoreError`] so callers
/// always know when verification was incomplete due to missing or unreadable objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitmentStatus {
    /// Target commit carries valid `git-bolt-blake3-v1` (`blake3`) headers verified cleanly.
    Verified,
    /// Target commit carries no `bolt-*` headers of any algorithm (plain commit).
    Absent,
    /// Target commit carries `bolt-tree blake3 <tree_sha1> ...` whose `<tree_sha1>`
    /// differs from the commit's `tree` (for example, amended while hooks were inactive).
    Stale,
    /// Target commit carries only unrecognized `bolt-*` algorithm token(s) and no
    /// supported `blake3` commitment.
    Unsupported { algorithms: Vec<String> },
    /// Target commit or a reachable commit carries malformed/incomplete `bolt-*` headers.
    Malformed { message: String },
    /// Recomputed tree, parent, or expected commit BLAKE3 digest failed to match.
    DigestMismatch { message: String },
}

impl CommitmentStatus {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Absent => "absent",
            Self::Stale => "stale",
            Self::Unsupported { .. } => "unsupported",
            Self::Malformed { .. } => "malformed",
            Self::DigestMismatch { .. } => "digest_mismatch",
        }
    }

    /// Return the error message for hard verification failures (`Malformed` or `DigestMismatch`),
    /// or `None` for non-failure statuses (`Verified`, `Absent`, `Stale`, `Unsupported`).
    pub fn failure_message(&self) -> Option<&str> {
        match self {
            Self::Malformed { message } | Self::DigestMismatch { message } => Some(message),
            Self::Verified | Self::Absent | Self::Stale | Self::Unsupported { .. } => None,
        }
    }

    /// Return `true` iff this status represents a hard failure (`Malformed` or `DigestMismatch`).
    pub fn is_failure(&self) -> bool {
        self.failure_message().is_some()
    }
}

/// Ancestry verification boundary reached from the target commit (`SPEC.md §3.2`, `#13`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AncestryCoverage {
    /// Every reachable ancestor path terminated at a root commit (zero parents).
    CompleteToRoots,
    /// Verification stopped at one or more `.git/shallow` graft commits (sorted unique OIDs).
    ShallowBoundary { grafts: Vec<Oid> },
}

/// Submodule gitlink (`mode 160000`) coverage for the target commit's tree (`SPEC.md §3.2`, `#13`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SubmoduleCoverage {
    /// Gitlink entries encoded with legacy `0x01 || sha1[20]` (partial coverage — no BLAKE3 binding).
    pub legacy_sha1_gitlinks: usize,
    /// Gitlink entries encoded with `0x02 || sub_b3` via superproject `bolt-gitlink` header
    /// without independently verifying the submodule's own raw objects.
    pub asserted_blake3_gitlinks: usize,
    /// Submodules whose own raw objects were independently verified locally against `sub_b3`.
    pub verified_submodules: usize,
}

/// Format-aware ancestry verification boundary (`Sha1` or `Sha256`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AncestryCoverageOid {
    CompleteToRoots,
    ShallowBoundary { grafts: Vec<GitOid> },
}

/// Format-aware verification report (`Sha1` or `Sha256`) — no bogus placeholder OIDs.
#[derive(Clone, Debug)]
pub struct VerifyReportOid {
    pub commit_oid: GitOid,
    pub digest: Option<B3Digest>,
    pub status: CommitmentStatus,
    pub unknown_companion_algorithms: Vec<String>,
    pub ancestry: AncestryCoverageOid,
    pub submodules: SubmoduleCoverage,
    pub carrying_commits: usize,
    pub plain_commits: usize,
    pub tip_carries_lines: bool,
    pub shallow_boundary_hit: bool,
}

fn require_verified_fields(commit_oid: GitOid, status: &CommitmentStatus, digest: Option<B3Digest>) -> Result<B3Digest, String> {
    let hex = commit_oid.to_hex();
    match status {
        CommitmentStatus::Verified => digest.ok_or_else(|| "commit verified without computed digest (call with need_tip_digest = true)".to_string()),
        CommitmentStatus::Absent => Err(format!("commit {hex} has no BLAKE3 commitment (status: absent)")),
        CommitmentStatus::Stale => Err(format!("commit {hex} has stale BLAKE3 headers (status: stale)")),
        CommitmentStatus::Unsupported { algorithms } => {
            Err(format!("commit {hex} carries only unsupported bolt algorithm(s): {} (status: unsupported)", algorithms.join(", ")))
        }
        CommitmentStatus::Malformed { message } => Err(format!("verification of {hex} encountered malformed data: {message} (status: malformed)")),
        CommitmentStatus::DigestMismatch { message } => Err(format!("commit {hex} failed BLAKE3 digest verification: {message} (status: digest_mismatch)")),
    }
}

impl VerifyReportOid {
    pub fn require_verified(&self) -> Result<B3Digest, String> {
        require_verified_fields(self.commit_oid, &self.status, self.digest)
    }
}

#[derive(Clone, Debug)]
pub struct VerifyReport {
    pub commit_oid: Oid,
    pub digest: Option<B3Digest>,
    pub status: CommitmentStatus,
    /// Sorted unique unrecognized `bolt-*` algorithm tokens present alongside the target commit's
    /// headers (reported separately from `status`, `#12`).
    pub unknown_companion_algorithms: Vec<String>,
    pub ancestry: AncestryCoverage,
    pub submodules: SubmoduleCoverage,
    pub carrying_commits: usize,
    pub plain_commits: usize,
    pub tip_carries_lines: bool,
    pub shallow_boundary_hit: bool,
}

impl TryFrom<VerifyReportOid> for VerifyReport {
    type Error = String;

    fn try_from(r: VerifyReportOid) -> Result<Self, Self::Error> {
        let commit_oid = r.commit_oid.as_sha1()?;
        let ancestry = match r.ancestry {
            AncestryCoverageOid::CompleteToRoots => AncestryCoverage::CompleteToRoots,
            AncestryCoverageOid::ShallowBoundary { grafts } => {
                let sha1_grafts = grafts.into_iter().map(GitOid::as_sha1).collect::<Result<Vec<_>, _>>()?;
                AncestryCoverage::ShallowBoundary { grafts: sha1_grafts }
            }
        };
        Ok(Self {
            commit_oid,
            digest: r.digest,
            status: r.status,
            unknown_companion_algorithms: r.unknown_companion_algorithms,
            ancestry,
            submodules: r.submodules,
            carrying_commits: r.carrying_commits,
            plain_commits: r.plain_commits,
            tip_carries_lines: r.tip_carries_lines,
            shallow_boundary_hit: r.shallow_boundary_hit,
        })
    }
}

impl From<&VerifyReport> for VerifyReportOid {
    fn from(r: &VerifyReport) -> Self {
        let ancestry = match &r.ancestry {
            AncestryCoverage::CompleteToRoots => AncestryCoverageOid::CompleteToRoots,
            AncestryCoverage::ShallowBoundary { grafts } => AncestryCoverageOid::ShallowBoundary { grafts: grafts.iter().copied().map(GitOid::Sha1).collect() },
        };
        Self {
            commit_oid: GitOid::Sha1(r.commit_oid),
            digest: r.digest,
            status: r.status.clone(),
            unknown_companion_algorithms: r.unknown_companion_algorithms.clone(),
            ancestry,
            submodules: r.submodules,
            carrying_commits: r.carrying_commits,
            plain_commits: r.plain_commits,
            tip_carries_lines: r.tip_carries_lines,
            shallow_boundary_hit: r.shallow_boundary_hit,
        }
    }
}

impl VerifyReport {
    /// Require that the target commit has a cleanly verified `git-bolt-blake3-v1` commitment,
    /// returning its verified 32-byte `b3_commit` digest or a descriptive rejection explaining
    /// the exact [`CommitmentStatus`] without re-running verification (`#12`).
    pub fn require_verified(&self) -> Result<B3Digest, String> {
        require_verified_fields(GitOid::Sha1(self.commit_oid), &self.status, self.digest)
    }
}

#[derive(Clone, Debug)]
pub(super) struct VerifiedCommitInfo {
    pub(super) status: CommitmentStatus,
    unknown_companion_algorithms: Vec<String>,
    reachable_grafts: BTreeSet<GitOid>,
    tip_submodules: SubmoduleCoverage,
    pack_deps: Option<PackDeps>,
    can_cache_verified: bool,
}

/// Reusable multi-ref verification state bound to a single `allow_shallow` mode.
/// Sharing one `VerifySession` across refs (e.g., `fsck`, `coverage`, `verify_ref_batch`)
/// turns `O(refs * commits)` verification into `O(refs + unique_commits)` while preserving
/// exact per-tip ancestry and submodule coverage on cache hits and regardless of tip order (`#13`).
pub struct VerifySession {
    cache: DigestCache,
    allow_shallow: bool,
    disk_open_pending: bool,
    bound_repo: Option<(PathBuf, ObjectFormat, HashSet<GitOid>)>,
}

impl VerifySession {
    pub fn new(allow_shallow: bool) -> Self {
        Self { cache: DigestCache::memory_only(), allow_shallow, disk_open_pending: false, bound_repo: None }
    }

    /// Create a verification session lazily backed by the pack/loose-bound local disk cache
    /// (`<common_dir>/bolt-cache`). Used strictly by hook paths (`verify_ref_batch`), never
    /// by `fsck` or `check`. The disk cache is opened only if a ref update actually requires
    /// chain inspection (skipping all cache/index I/O on deletes, symbolic updates, and
    /// fast-skipped plain local commits).
    pub(crate) fn new_with_disk_cache(allow_shallow: bool) -> Self {
        Self { cache: DigestCache::memory_only(), allow_shallow, disk_open_pending: true, bound_repo: None }
    }

    /// Build a verification session reusing an already-opened [`DigestCache`] for `repo`,
    /// seeding any persisted `verified_commits` when the repo has no shallow grafts.
    pub(crate) fn from_cache(repo: &GitRepo, mut cache: DigestCache, allow_shallow: bool) -> Self {
        if !repo.has_shallow_grafts()
            && let Some(disk) = cache.disk.as_ref()
        {
            let entries = disk.verified_commits();
            for (oid, dig, legacy_gl, deps) in entries {
                cache.put_commit_digest(oid, dig, Some(deps.clone()));
                cache.put_verified(
                    oid,
                    VerifiedCommitInfo {
                        status: CommitmentStatus::Verified,
                        unknown_companion_algorithms: Vec::new(),
                        reachable_grafts: BTreeSet::new(),
                        tip_submodules: SubmoduleCoverage { legacy_sha1_gitlinks: legacy_gl, asserted_blake3_gitlinks: 0, verified_submodules: 0 },
                        pack_deps: Some(deps),
                        can_cache_verified: false,
                    },
                );
            }
        }
        let effective = repo.effective_shallow_oids();
        Self { cache, allow_shallow, disk_open_pending: false, bound_repo: Some((repo.common_dir.clone(), repo.object_format, effective)) }
    }

    pub(crate) fn into_cache(self) -> DigestCache {
        self.cache
    }

    pub(crate) fn iter_session_digests(&self) -> impl Iterator<Item = (ObjKind, GitOid, B3Digest)> + '_ {
        self.cache.iter_computed_digests()
    }

    /// Bind the session to `repo`'s `(common_dir, object_format, effective_shallow_oids)` snapshot;
    /// if a caller reuses the same `VerifySession` across a different repository or after mutating
    /// `repo.shallow`, invalidate cached state so memos from one object store can never answer for another.
    fn ensure_repo_binding(&mut self, repo: &GitRepo) {
        let effective = repo.effective_shallow_oids();
        let same = self.bound_repo.as_ref().is_some_and(|(dir, fmt, sh)| dir == &repo.common_dir && *fmt == repo.object_format && sh == &effective);
        if !same {
            if self.bound_repo.is_some() {
                self.cache = DigestCache::memory_only();
                self.disk_open_pending = false;
            }
            self.bound_repo = Some((repo.common_dir.clone(), repo.object_format, effective));
        }
    }

    fn ensure_disk_cache_loaded(&mut self, repo: &GitRepo) {
        if !std::mem::take(&mut self.disk_open_pending) {
            return;
        }
        let Some(disk) = DiskCache::open(&repo.common_dir, repo.object_format) else {
            return;
        };
        if !repo.has_shallow_grafts() {
            for (oid, dig, legacy_gl, deps) in disk.verified_commits() {
                self.cache.put_commit_digest(oid, dig, Some(deps.clone()));
                self.cache.put_verified(
                    oid,
                    VerifiedCommitInfo {
                        status: CommitmentStatus::Verified,
                        unknown_companion_algorithms: Vec::new(),
                        reachable_grafts: BTreeSet::new(),
                        tip_submodules: SubmoduleCoverage { legacy_sha1_gitlinks: legacy_gl, asserted_blake3_gitlinks: 0, verified_submodules: 0 },
                        pack_deps: Some(deps),
                        can_cache_verified: false,
                    },
                );
            }
        }
        self.cache.disk = Some(disk);
    }

    /// Atomically persist validated entries accumulated during a successful verification run.
    pub(crate) fn persist_cache(&mut self) {
        self.cache.persist();
    }

    /// Count distinct carrying commits whose BLAKE3 headers passed verification in this session.
    pub fn verified_carrying_commits(&self) -> usize {
        self.cache.verified_count()
    }
}

fn ancestry_from_grafts(grafts: &BTreeSet<GitOid>) -> AncestryCoverageOid {
    if grafts.is_empty() { AncestryCoverageOid::CompleteToRoots } else { AncestryCoverageOid::ShallowBoundary { grafts: grafts.iter().copied().collect() } }
}

fn chain_err_to_status(e: ChainError) -> Result<CommitmentStatus, StoreError> {
    match e.kind {
        ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary => Err(StoreError::missing_msg(e.message)),
        ChainErrorKind::StoreFailure => Err(StoreError::failed(e.message)),
        ChainErrorKind::Malformed => Ok(CommitmentStatus::Malformed { message: e.message }),
        _ => Ok(CommitmentStatus::DigestMismatch { message: e.message }),
    }
}

fn make_fail_report(tip: GitOid, status: CommitmentStatus, unknown: Vec<String>, counts: (usize, usize)) -> VerifyReportOid {
    VerifyReportOid {
        commit_oid: tip,
        digest: None,
        status,
        unknown_companion_algorithms: unknown,
        ancestry: AncestryCoverageOid::CompleteToRoots,
        submodules: SubmoduleCoverage::default(),
        carrying_commits: counts.0,
        plain_commits: counts.1,
        tip_carries_lines: false,
        shallow_boundary_hit: false,
    }
}

impl VerifySession {
    fn finalize_tip_report(
        &mut self,
        repo: &mut GitRepo,
        ctx: &ContextKeys,
        tip: &GitOid,
        info: VerifiedCommitInfo,
        expected_digest: Option<&B3Digest>,
        need_tip_digest: bool,
        counts: (usize, usize),
        staged_digests: &mut StagedDigests,
    ) -> Result<VerifyReportOid, StoreError> {
        let tip_digest = if let Some((d, _)) = staged_lookup(staged_digests, &self.cache, tip) {
            Some(d)
        } else if need_tip_digest || expected_digest.is_some() {
            match compute_commit_digest_with_deps(repo, ctx, tip, &mut self.cache, staged_digests) {
                Ok((d, _)) => Some(d),
                Err(e) => {
                    if self.allow_shallow && expected_digest.is_none() && e.kind == ChainErrorKind::ShallowBoundary {
                        None
                    } else {
                        return Ok(make_fail_report(*tip, chain_err_to_status(e)?, info.unknown_companion_algorithms, counts));
                    }
                }
            }
        } else {
            None
        };

        let ancestry = ancestry_from_grafts(&info.reachable_grafts);
        let shallow_boundary_hit = !info.reachable_grafts.is_empty();
        let (status, tip_carries_lines) = match (expected_digest, tip_digest.as_ref()) {
            (Some(exp), Some(actual)) if actual != exp => (
                CommitmentStatus::DigestMismatch {
                    message: format!("commit {} BLAKE3 digest mismatch: expected {}, got {}", tip.to_hex(), to_hex(exp), to_hex(actual)),
                },
                false,
            ),
            _ => {
                let carries = info.status == CommitmentStatus::Verified;
                (info.status, carries)
            }
        };

        Ok(VerifyReportOid {
            commit_oid: *tip,
            digest: tip_digest,
            status,
            unknown_companion_algorithms: info.unknown_companion_algorithms,
            ancestry,
            submodules: info.tip_submodules,
            carrying_commits: counts.0,
            plain_commits: counts.1,
            tip_carries_lines,
            shallow_boundary_hit,
        })
    }
}

/// Format-aware inspection of `tip` and its reachable carrying chain (`Sha1` or `Sha256`).
pub fn inspect_commit_chain_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReportOid, StoreError> {
    let mut session = VerifySession::new(allow_shallow);
    inspect_commit_chain_in_session_oid(repo, ctx, tip, expected_digest, need_tip_digest, &mut session)
}

/// Inspect `tip` (SHA-1 1.x compatibility API; fails closed on SHA-256 repositories).
pub fn inspect_commit_chain(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReport, StoreError> {
    repo.require_sha1("inspect_commit_chain").map_err(StoreError::failed)?;
    let rep = inspect_commit_chain_oid(repo, ctx, &GitOid::Sha1(*tip), expected_digest, allow_shallow, need_tip_digest)?;
    VerifyReport::try_from(rep).map_err(StoreError::failed)
}

/// Format-aware inspection of `tip` using a shared [`VerifySession`] (`Sha1` or `Sha256`).
pub fn inspect_commit_chain_in_session_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReportOid, StoreError> {
    session.ensure_repo_binding(repo);
    session.ensure_disk_cache_loaded(repo);
    let allow_shallow = session.allow_shallow;
    let repo_has_shallow = repo.has_shallow_grafts();
    let mut local_verified: HashMap<GitOid, VerifiedCommitInfo> = HashMap::new();
    let mut local_commit_digests: StagedDigests = HashMap::new();

    let (tip_info, counts) = if let Some(info) = session.cache.get_verified(tip).cloned() {
        let counts = if info.status == CommitmentStatus::Verified { (1, 0) } else { (0, 1) };
        (info, counts)
    } else {
        let mut carrying_commits = 0usize;
        let mut plain_commits = 0usize;

        // Iterative post-order DFS over unverified commits so every commit records its exact
        // own `reachable_grafts` and `tip_submodules`, while merging into `session.cache`
        // ONLY if the entire walk passes cleanly.
        struct Pending {
            info: VerifiedCommitInfo,
            parents: Vec<GitOid>,
            is_graft: bool,
        }

        let mut stack: Vec<(GitOid, Option<Pending>)> = vec![(*tip, None)];
        let mut active: HashSet<GitOid> = HashSet::new();
        let mut tip_unknown_cache: Vec<String> = Vec::new();

        macro_rules! fail {
            ($status:expr) => {
                return Ok(make_fail_report(*tip, $status, tip_unknown_cache, (carrying_commits, plain_commits)))
            };
        }

        while let Some((oid, pending_opt)) = stack.pop() {
            if let Some(mut pending) = pending_opt {
                active.remove(&oid);
                let mut pack_deps = if pending.is_graft || repo_has_shallow { None } else { pending.info.pack_deps.take() };
                if pending.is_graft {
                    pending.info.reachable_grafts.insert(oid);
                } else {
                    for p in &pending.parents {
                        if let Some(pinfo) = session.cache.get_verified(p).or_else(|| local_verified.get(p)) {
                            pending.info.reachable_grafts.extend(pinfo.reachable_grafts.iter().copied());
                            pack_deps = merge_pack_deps(pack_deps, pinfo.pack_deps.as_ref());
                        } else {
                            pack_deps = None;
                        }
                    }
                }
                if !pending.info.reachable_grafts.is_empty() {
                    pack_deps = None;
                }
                pending.info.pack_deps = pack_deps;
                local_verified.insert(oid, pending.info);
                continue;
            }

            if session.cache.is_verified(&oid) || local_verified.contains_key(&oid) {
                continue;
            }
            if !active.insert(oid) {
                fail!(CommitmentStatus::DigestMismatch { message: format!("commit graph cycle at {}", oid.to_hex()) });
            }

            let (kind, raw) = repo.read_object_oid(&oid)?;
            if kind != ObjKind::Commit {
                fail!(CommitmentStatus::Malformed { message: format!("expected commit for {}, got {}", oid.to_hex(), kind.as_str()) });
            }

            let parsed = match parse_commit_detailed(raw, repo.object_format) {
                Ok(p) => {
                    if oid == *tip {
                        tip_unknown_cache = p.unknown_algorithms.clone();
                    }
                    p
                }
                Err((e, unknowns)) => {
                    if oid == *tip {
                        tip_unknown_cache = unknowns;
                    }
                    fail!(chain_err_to_status(e)?);
                }
            };
            let is_graft = allow_shallow && repo.is_shallow_graft(&oid);

            let info = match &parsed.class {
                CommitClassOid::Carrying { expected_tree, expected_parents, gitlinks } => {
                    carrying_commits += 1;
                    let (actual_tree, tip_submodules, tree_deps) =
                        match compute_tree_digest_with_coverage(repo, ctx, &parsed.tree, gitlinks, &mut session.cache) {
                            Ok(v) => v,
                            Err(e) => fail!(chain_err_to_status(e)?),
                        };
                    if actual_tree != *expected_tree {
                        let msg = format!(
                            "bolt-tree mismatch at commit {}: header {}, computed {} (headers disagree with content: forged header, tool/rebase bug, or collision)",
                            oid.to_hex(),
                            to_hex(expected_tree),
                            to_hex(&actual_tree)
                        );
                        fail!(CommitmentStatus::DigestMismatch { message: msg });
                    }
                    let canon = build_canonical_commit(expected_tree, expected_parents, &parsed.raw);
                    let commit_own_deps = pack_deps_for_object(session.cache.disk.as_ref(), &oid);
                    local_commit_digests.insert(oid, (ctx.hash_commit(&canon), commit_own_deps.clone()));
                    let mut agg_deps = merge_pack_deps(commit_own_deps, tree_deps.as_ref());
                    if !is_graft {
                        for (idx, (p_oid, exp_p)) in parsed.parents.iter().zip(expected_parents.iter()).enumerate() {
                            let (actual_p, p_digest_deps) =
                                match compute_commit_digest_with_deps(repo, ctx, p_oid, &mut session.cache, &mut local_commit_digests) {
                                    Ok(d) => d,
                                    Err(e) => {
                                        // Audit I1: Only skip `bolt-parent` comparison when `compute_commit_digest`
                                        // hit an explicit `.git/shallow` graft boundary (after verifying all trees
                                        // and blobs above it). The enclosing DFS still walks `p_oid` and collects
                                        // its exact `reachable_grafts`. Never swallow `ChainErrorKind::Incomplete`.
                                        if allow_shallow && e.kind == ChainErrorKind::ShallowBoundary {
                                            agg_deps = None;
                                            continue;
                                        }
                                        fail!(chain_err_to_status(e)?);
                                    }
                                };
                            if actual_p != *exp_p {
                                let msg = format!(
                                    "bolt-parent #{idx} mismatch at commit {}: header {}, computed {} (headers disagree with content: forged header, tool/rebase bug, or collision)",
                                    oid.to_hex(),
                                    to_hex(exp_p),
                                    to_hex(&actual_p)
                                );
                                fail!(CommitmentStatus::DigestMismatch { message: msg });
                            }
                            agg_deps = merge_pack_deps(agg_deps, p_digest_deps.as_ref());
                        }
                    } else {
                        agg_deps = None;
                    }
                    let can_cache_verified = !repo_has_shallow && gitlinks.is_empty() && parsed.unknown_algorithms.is_empty() && !is_graft;
                    VerifiedCommitInfo {
                        status: CommitmentStatus::Verified,
                        unknown_companion_algorithms: parsed.unknown_algorithms,
                        reachable_grafts: BTreeSet::new(),
                        tip_submodules,
                        pack_deps: agg_deps,
                        can_cache_verified,
                    }
                }
                CommitClassOid::Plain | CommitClassOid::Stale | CommitClassOid::Unsupported => {
                    plain_commits += 1;
                    let empty_gl = GitlinkOidMap::new();
                    let (_, tip_submodules, _) = match walk_tree(repo, None, &parsed.tree, &empty_gl, &mut session.cache) {
                        Ok(v) => v,
                        Err(e) => fail!(chain_err_to_status(e)?),
                    };
                    let (status, unknown_companion_algorithms, pack_deps) = match parsed.class {
                        CommitClassOid::Plain => {
                            let pdeps = if repo_has_shallow { None } else { pack_deps_for_object(session.cache.disk.as_ref(), &oid) };
                            (CommitmentStatus::Absent, Vec::new(), pdeps)
                        }
                        CommitClassOid::Stale => (CommitmentStatus::Stale, parsed.unknown_algorithms, None),
                        CommitClassOid::Unsupported => (CommitmentStatus::Unsupported { algorithms: parsed.unknown_algorithms }, Vec::new(), None),
                        CommitClassOid::Carrying { .. } => unreachable!(),
                    };
                    VerifiedCommitInfo {
                        status,
                        unknown_companion_algorithms,
                        reachable_grafts: BTreeSet::new(),
                        tip_submodules,
                        pack_deps,
                        can_cache_verified: false,
                    }
                }
            };

            let pending_idx = stack.len();
            stack.push((oid, None));
            if !is_graft {
                for &p_oid in parsed.parents.iter().rev() {
                    if !session.cache.is_verified(&p_oid) && !local_verified.contains_key(&p_oid) {
                        stack.push((p_oid, None));
                    }
                }
            }
            stack[pending_idx].1 = Some(Pending { info, parents: parsed.parents, is_graft });
        }

        let tip_info = local_verified.get(tip).cloned().expect("tip must be verified after clean post-order DFS");
        (tip_info, (carrying_commits, plain_commits))
    };

    let report = session.finalize_tip_report(repo, ctx, tip, tip_info, expected_digest, need_tip_digest, counts, &mut local_commit_digests)?;

    // Commit verified state into `session.cache` (and pack-only carrying commits into the disk
    // cache buffer) ONLY if the final report passed header and pin verification cleanly.
    if !report.status.is_failure() {
        session.cache.absorb_staged(local_commit_digests);
        for (oid, info) in local_verified {
            if !repo_has_shallow
                && info.can_cache_verified
                && info.status == CommitmentStatus::Verified
                && let Some(ref deps) = info.pack_deps
                && let Some(dig) = session.cache.get_commit_oid(&oid)
                && let Some(disk) = session.cache.disk.as_mut()
            {
                disk.put_verified_commit(oid, Some(deps), dig, info.tip_submodules.legacy_sha1_gitlinks);
            }
            session.cache.put_verified(oid, info);
        }
    }

    Ok(report)
}

/// Inspect `tip` using a shared [`VerifySession`] (SHA-1 1.x compatibility API; fails closed on SHA-256).
pub fn inspect_commit_chain_in_session(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReport, StoreError> {
    repo.require_sha1("inspect_commit_chain_in_session").map_err(StoreError::failed)?;
    let rep = inspect_commit_chain_in_session_oid(repo, ctx, &GitOid::Sha1(*tip), expected_digest, need_tip_digest, session)?;
    VerifyReport::try_from(rep).map_err(StoreError::failed)
}

fn verify_submodules_for_commit(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    commit_oid: &GitOid,
    mut cov: SubmoduleCoverage,
    allow_shallow: bool,
) -> Result<SubmoduleCoverage, ChainError> {
    let total_asserted = checked_add_cov(cov.asserted_blake3_gitlinks, cov.verified_submodules)?;
    if total_asserted == 0 {
        return Ok(cov);
    }
    let (kind, raw) = repo.read_object_oid(commit_oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Err(ChainError::malformed("expected commit for submodule verification"));
    }
    let parsed = parse_commit_oid(raw, repo.object_format)?;
    let CommitClassOid::Carrying { gitlinks, .. } = parsed.class else {
        return Ok(cov);
    };
    if gitlinks.is_empty() {
        return Ok(cov);
    }

    let mut verified_now = 0usize;
    let mut scan_cache = DigestCache::memory_only();
    walk_checked_out_gitlinks(repo, &parsed.tree, &mut scan_cache, |gitlink_oid, canon_wt, canon_modules, child_path| {
        if let Some(&expected_sub_b3) = gitlinks.get(&gitlink_oid)
            && let Some(mut sub_repo) = open_contained_submodule(canon_wt, canon_modules, child_path).map_err(|m| ChainError::store(StoreError::failed(m)))?
        {
            if sub_repo.object_format != gitlink_oid.format() {
                return Err(ChainError::mismatch(format!(
                    "checked-out submodule at {} uses object format {}, expected {} for asserted gitlink {}",
                    child_path.display(),
                    sub_repo.object_format.as_str(),
                    gitlink_oid.format().as_str(),
                    gitlink_oid.to_hex()
                )));
            }
            let _ = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, Some(&expected_sub_b3), allow_shallow, true)?;
            verified_now = checked_add_cov(verified_now, 1)?;
        }
        Ok(())
    })?;
    let capped = verified_now.min(total_asserted);
    cov.verified_submodules = capped;
    cov.asserted_blake3_gitlinks = total_asserted - capped;
    Ok(cov)
}

/// Independently verify locally checked-out submodule repositories referenced by `bolt-gitlink`
/// headers on `report.commit_oid` (`Sha1` or `Sha256`).
pub fn verify_checked_out_submodules_oid_with_options(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    report: &mut VerifyReportOid,
    allow_shallow: bool,
) -> Result<(), ChainError> {
    report.submodules = verify_submodules_for_commit(repo, ctx, &report.commit_oid, report.submodules, allow_shallow)?;
    Ok(())
}

/// Independently verify locally checked-out submodule repositories (SHA-1 1.x compatibility API).
pub fn verify_checked_out_submodules(repo: &mut GitRepo, ctx: &ContextKeys, report: &mut VerifyReport) -> Result<(), ChainError> {
    verify_checked_out_submodules_with_options(repo, ctx, report, true)
}

/// Independently verify locally checked-out submodule repositories with explicit `allow_shallow` (SHA-1 1.x compatibility API).
pub fn verify_checked_out_submodules_with_options(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    report: &mut VerifyReport,
    allow_shallow: bool,
) -> Result<(), ChainError> {
    repo.require_sha1_with("verify_checked_out_submodules", "verify_checked_out_submodules_oid_with_options").map_err(ChainError::malformed)?;
    report.submodules = verify_submodules_for_commit(repo, ctx, &GitOid::Sha1(report.commit_oid), report.submodules, allow_shallow)?;
    Ok(())
}

/// Format-aware verification of every reachable carrying commit's BLAKE3 chain (`Sha1` or `Sha256`).
pub fn verify_commit_chain_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReportOid, ChainError> {
    let mut session = VerifySession::new(allow_shallow);
    verify_commit_chain_in_session_oid(repo, ctx, tip, expected_digest, need_tip_digest, &mut session)
}

/// Verify every reachable carrying commit's BLAKE3 tree and parent chain (SHA-1 1.x compatibility API; fails closed on SHA-256).
pub fn verify_commit_chain(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    allow_shallow: bool,
    need_tip_digest: bool,
) -> Result<VerifyReport, ChainError> {
    repo.require_sha1("verify_commit_chain").map_err(ChainError::malformed)?;
    let rep = verify_commit_chain_oid(repo, ctx, &GitOid::Sha1(*tip), expected_digest, allow_shallow, need_tip_digest)?;
    VerifyReport::try_from(rep).map_err(ChainError::malformed)
}

/// Format-aware verification of `tip` using a shared [`VerifySession`] (`Sha1` or `Sha256`).
pub fn verify_commit_chain_in_session_oid(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &GitOid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReportOid, ChainError> {
    let rep = inspect_commit_chain_in_session_oid(repo, ctx, tip, expected_digest, need_tip_digest, session).map_err(ChainError::store)?;
    match &rep.status {
        CommitmentStatus::Malformed { message } => Err(ChainError::malformed(message.clone())),
        CommitmentStatus::DigestMismatch { message } => Err(ChainError::mismatch(message.clone())),
        CommitmentStatus::Verified | CommitmentStatus::Absent | CommitmentStatus::Stale | CommitmentStatus::Unsupported { .. } => Ok(rep),
    }
}

/// Verify `tip` using a shared [`VerifySession`] (SHA-1 1.x compatibility API; fails closed on SHA-256).
pub fn verify_commit_chain_in_session(
    repo: &mut GitRepo,
    ctx: &ContextKeys,
    tip: &Oid,
    expected_digest: Option<&B3Digest>,
    need_tip_digest: bool,
    session: &mut VerifySession,
) -> Result<VerifyReport, ChainError> {
    repo.require_sha1("verify_commit_chain_in_session").map_err(ChainError::malformed)?;
    let rep = verify_commit_chain_in_session_oid(repo, ctx, &GitOid::Sha1(*tip), expected_digest, need_tip_digest, session)?;
    VerifyReport::try_from(rep).map_err(ChainError::malformed)
}
