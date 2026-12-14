//! Stamping `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers onto commits.

use super::cache::DigestCache;
use super::hash::{compute_tree_digest_oid, resolve_local_gitlinks_cached};
use super::parse::{ChainError, ChainErrorKind, CommitClassOid, ParsedCommitOid, parse_commit_oid};
use super::verify::{VerifySession, verify_commit_chain_in_session_oid};
use super::{GitlinkMap, GitlinkOidMap, HEADER_GITLINK_PREFIX, HEADER_PARENT_PREFIX, HEADER_TREE_PREFIX, gitlinks_to_oid_map};
use crate::canonical::{
    B3Digest, ContextKeys, HEADER_ALGO_TOKEN, HeaderBlocks, build_canonical_commit, has_gpgsig_header, join_header_body, split_header_body,
};
use crate::git::{GitOid, GitRepo, ObjKind, Oid};
use crate::hex::to_hex;

fn is_blake3_bolt_header(line: &[u8]) -> bool {
    let Some(rest) =
        line.strip_prefix(HEADER_TREE_PREFIX).or_else(|| line.strip_prefix(HEADER_PARENT_PREFIX)).or_else(|| line.strip_prefix(HEADER_GITLINK_PREFIX))
    else {
        return false;
    };
    let tok = HEADER_ALGO_TOKEN.as_bytes();
    rest == tok || rest.strip_prefix(tok).is_some_and(|r| r.starts_with(b" "))
}

/// Insert `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers immediately after the
/// `committer` header block (including any space-prefixed continuation lines), preserving
/// any unrelated headers and non-`blake3` companion `bolt-*` headers intact (`Sha1` or `Sha256`).
pub fn insert_bolt_headers_oid(raw_commit: &[u8], tree_oid: &GitOid, tree_dig: &B3Digest, parent_digs: &[B3Digest], gitlinks: &GitlinkOidMap) -> Vec<u8> {
    let (header_bytes, body_opt) = split_header_body(raw_commit);
    let mut new_chunks: Vec<Vec<u8>> = Vec::with_capacity(8 + parent_digs.len() + gitlinks.len());
    let mut inserted = false;

    for block in HeaderBlocks::new(header_bytes) {
        if block.first.is_some_and(is_blake3_bolt_header) {
            continue;
        }
        new_chunks.push(block.raw.to_vec());
        if !inserted && block.first.is_some_and(|l| l.starts_with(b"committer ")) {
            append_bolt_header_lines(&mut new_chunks, tree_oid, tree_dig, parent_digs, gitlinks);
            inserted = true;
        }
    }
    if !inserted {
        // When a body-less header block ends with a single trailing LF (and lacks `committer`),
        // `HeaderBlocks` yields a trailing empty element; insert headers BEFORE it so we do not
        // emit `\n\n` and push the `bolt-*` lines into the commit body.
        let trailing_empty = body_opt.is_none() && new_chunks.last().is_some_and(|l| l.is_empty());
        if trailing_empty {
            new_chunks.pop();
        }
        append_bolt_header_lines(&mut new_chunks, tree_oid, tree_dig, parent_digs, gitlinks);
        if trailing_empty {
            new_chunks.push(Vec::new());
        }
    }

    join_header_body(&new_chunks, body_opt)
}

/// Insert `bolt-*` headers for a SHA-1 commit (1.x compatibility API).
pub fn insert_bolt_headers(raw_commit: &[u8], tree_oid: &Oid, tree_dig: &B3Digest, parent_digs: &[B3Digest], gitlinks: &GitlinkMap) -> Vec<u8> {
    let gl = gitlinks_to_oid_map(gitlinks);
    insert_bolt_headers_oid(raw_commit, &GitOid::Sha1(*tree_oid), tree_dig, parent_digs, &gl)
}

fn append_bolt_header_lines(dst: &mut Vec<Vec<u8>>, tree_oid: &GitOid, tree_dig: &B3Digest, parent_digs: &[B3Digest], gitlinks: &GitlinkOidMap) {
    dst.push(format!("bolt-tree {HEADER_ALGO_TOKEN} {} {}", tree_oid.to_hex(), to_hex(tree_dig)).into_bytes());
    for pd in parent_digs {
        dst.push(format!("bolt-parent {HEADER_ALGO_TOKEN} {}", to_hex(pd)).into_bytes());
    }
    for (sub_oid, sub_b3) in gitlinks {
        dst.push(format!("bolt-gitlink {HEADER_ALGO_TOKEN} {} {}", sub_oid.to_hex(), to_hex(sub_b3)).into_bytes());
    }
}

/// Outcome of stamping a commit during hook execution.
pub(crate) enum StampOutcome {
    /// Already carrying or non-commit object; left untouched silently.
    Unchanged,
    /// Signed commit skipped because `bolt.resign = false`.
    SkippedSigned,
    /// Signed commit left untouched because re-signing failed (caller warns on stderr).
    ResignFailed(String),
    /// Rewritten carrying commit written to the object store (caller runs `update-ref`).
    Stamped { new_oid: GitOid, b3_commit: B3Digest, resigned: bool },
}

/// Add `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers to commit `oid` if missing or stale
/// (`Sha1` or `Sha256`), preserving structured [`ChainError`] diagnostics (such as
/// [`ChainErrorKind::ShallowBoundary`]).
pub fn add_blake3_headers_to_commit_oid_typed(repo: &mut GitRepo, oid: &GitOid) -> Result<GitOid, ChainError> {
    let mut cache = DigestCache::open_disk(&repo.common_dir, repo.object_format);
    let outcome = stamp_commit_in_cache(repo, oid, &mut cache, false)?;
    match outcome {
        StampOutcome::Stamped { new_oid, .. } => {
            cache.persist();
            Ok(new_oid)
        }
        StampOutcome::Unchanged | StampOutcome::SkippedSigned | StampOutcome::ResignFailed(_) => Ok(*oid),
    }
}

/// Add `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers to commit `oid` if missing or stale (`Sha1` or `Sha256`).
pub fn add_blake3_headers_to_commit_oid(repo: &mut GitRepo, oid: &GitOid) -> Result<GitOid, String> {
    add_blake3_headers_to_commit_oid_typed(repo, oid).map_err(|e| e.message)
}

/// Add `bolt-*` headers to a SHA-1 commit (1.x compatibility API).
pub fn add_blake3_headers_to_commit(repo: &mut GitRepo, oid: &Oid) -> Result<Oid, String> {
    repo.require_sha1("add_blake3_headers_to_commit")?;
    add_blake3_headers_to_commit_oid(repo, &GitOid::Sha1(*oid))?.as_sha1()
}

/// Stamp commit `oid` with `bolt-*` headers using `cache` (without persisting it yet so hook
/// callers can commit the cache to disk strictly after `git update-ref` succeeds).
pub(crate) fn stamp_commit_in_cache(repo: &mut GitRepo, oid: &GitOid, cache: &mut DigestCache, resign_signed: bool) -> Result<StampOutcome, ChainError> {
    let (kind, raw) = repo.read_object_oid(oid).map_err(ChainError::store)?;
    if kind != ObjKind::Commit {
        return Ok(StampOutcome::Unchanged);
    }
    let parsed = parse_commit_oid(raw, repo.object_format)?;
    stamp_parsed_commit_in_cache(repo, &parsed, cache, resign_signed)
}

/// Stamp an already-parsed commit with `bolt-*` headers using `cache`.
/// When `resign_signed` is `true` and the commit carries a signature (`gpgsig` for SHA-1,
/// `gpgsig-sha256` for SHA-256), strips it, inserts `bolt-*` headers, and re-signs using Git's
/// configured signing backend so the signature covers the BLAKE3 headers too; on any re-signing
/// error, returns `ResignFailed` without touching the original commit.
pub(crate) fn stamp_parsed_commit_in_cache(
    repo: &mut GitRepo,
    parsed: &ParsedCommitOid,
    cache: &mut DigestCache,
    resign_signed: bool,
) -> Result<StampOutcome, ChainError> {
    let fmt = repo.object_format;
    if matches!(parsed.class, CommitClassOid::Carrying { .. }) {
        return Ok(StampOutcome::Unchanged);
    }

    let stripped_sig = if has_gpgsig_header(&parsed.raw) {
        if !resign_signed {
            return Ok(StampOutcome::SkippedSigned);
        }
        match crate::sign::extract_and_strip_gpgsig(&parsed.raw, fmt) {
            Ok(Some(s)) => Some(s),
            Ok(None) => {
                return Ok(StampOutcome::ResignFailed("commit carries a signature header that could not be extracted for this object format".to_owned()));
            }
            Err(reason) => return Ok(StampOutcome::ResignFailed(reason)),
        }
    } else {
        None
    };

    let ctx = ContextKeys::new();
    let gitlinks = resolve_local_gitlinks_cached(repo, &ctx, &parsed.tree, cache)?;
    let tree_dig = compute_tree_digest_oid(repo, &ctx, &parsed.tree, &gitlinks, cache)?;
    // Verify every parent commit chain before deriving `bolt-parent` digests so
    // a forged syntactically-`Carrying` parent can never propagate bogus digests
    // into new child commits. Reuses `cache` so already-verified ancestors stay O(1).
    let mut session = VerifySession::from_cache(repo, std::mem::replace(cache, DigestCache::memory_only()), true);
    let mut parent_digs = Vec::with_capacity(parsed.parents.len());
    let parent_res: Result<(), ChainError> = (|| {
        for p in &parsed.parents {
            let rep = verify_commit_chain_in_session_oid(repo, &ctx, p, None, true, &mut session)?;
            let Some(dig) = rep.digest else {
                return Err(ChainError::shallow_boundary(format!("cannot compute BLAKE3 digest for parent {}", p.to_hex())));
            };
            parent_digs.push(dig);
        }
        Ok(())
    })();
    *cache = session.into_cache();
    parent_res?;

    let canon = build_canonical_commit(&tree_dig, &parent_digs, &parsed.raw);
    let b3_commit = ctx.hash_commit(&canon);

    let unsigned_base = stripped_sig.as_ref().map_or(parsed.raw.as_slice(), |s| s.unsigned_raw.as_slice());
    let carrying_unsigned = insert_bolt_headers_oid(unsigned_base, &parsed.tree, &tree_dig, &parent_digs, &gitlinks);
    let (final_bytes, resigned) = match stripped_sig {
        Some(stripped) => {
            let armor = match crate::sign::resign_payload(repo, &stripped, &carrying_unsigned) {
                Ok(a) => a,
                Err(reason) => return Ok(StampOutcome::ResignFailed(reason)),
            };
            let signed_carrying = match crate::sign::attach_gpgsig_header(&carrying_unsigned, &armor, fmt) {
                Ok(b) => b,
                Err(reason) => return Ok(StampOutcome::ResignFailed(reason)),
            };
            // Self-check before writing to object store: must parse as Carrying + signed!
            let check = parse_commit_oid(signed_carrying, fmt)?;
            if !matches!(check.class, CommitClassOid::Carrying { .. }) || !has_gpgsig_header(&check.raw) {
                return Ok(StampOutcome::ResignFailed("re-signed commit failed self-check".into()));
            }
            (check.raw, true)
        }
        None => (carrying_unsigned, false),
    };

    let new_oid = repo.hash_object_write_oid(ObjKind::Commit, &final_bytes).map_err(|msg| ChainError { kind: ChainErrorKind::StoreFailure, message: msg })?;
    Ok(StampOutcome::Stamped { new_oid, b3_commit, resigned })
}
