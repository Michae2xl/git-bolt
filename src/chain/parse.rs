//! Commit header parsing, `bolt-*` classification, and typed `ChainError`.

use super::{GitlinkMap, GitlinkOidMap, HEADER_GITLINK_PREFIX, HEADER_PARENT_PREFIX, HEADER_TREE_PREFIX, gitlinks_to_sha1_map};
use crate::canonical::{B3Digest, HEADER_ALGO_TOKEN, HeaderBlocks, split_header_body};
use crate::git::{GitOid, ObjectFormat, Oid, StoreError, StoreErrorKind, parse_commit_tree_and_parents_oid};
use crate::hex::decode_lower_hex;
use std::collections::BTreeSet;

/// Format-aware commit classification (`Sha1` or `Sha256`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitClassOid {
    Carrying { expected_tree: B3Digest, expected_parents: Vec<B3Digest>, gitlinks: GitlinkOidMap },
    Plain,
    Stale,
    Unsupported,
}

/// Format-aware parsed Git commit (`Sha1` or `Sha256`).
#[derive(Clone, Debug)]
pub struct ParsedCommitOid {
    pub raw: Vec<u8>,
    pub tree: GitOid,
    pub parents: Vec<GitOid>,
    pub class: CommitClassOid,
    pub unknown_algorithms: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitClass {
    Carrying {
        expected_tree: B3Digest,
        expected_parents: Vec<B3Digest>,
        gitlinks: GitlinkMap,
    },
    Plain,
    Stale,
    /// Commit carries only unrecognized `bolt-*` algorithm token(s) and no supported `blake3` headers.
    Unsupported,
}

#[derive(Clone, Debug)]
pub struct ParsedCommit {
    pub raw: Vec<u8>,
    pub tree: Oid,
    pub parents: Vec<Oid>,
    pub class: CommitClass,
    /// Sorted unique unrecognized `bolt-*` algorithm tokens found in this commit's headers.
    pub unknown_algorithms: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainErrorKind {
    Mismatch,
    Malformed,
    Incomplete,
    ShallowBoundary,
    NotACommit,
    StoreFailure,
}

#[derive(Clone, Debug)]
pub struct ChainError {
    pub kind: ChainErrorKind,
    pub message: String,
}

impl ChainError {
    pub fn mismatch(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::Mismatch, message: msg.into() }
    }
    pub fn malformed(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::Malformed, message: msg.into() }
    }
    pub fn incomplete(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::Incomplete, message: msg.into() }
    }
    pub fn shallow_boundary(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::ShallowBoundary, message: msg.into() }
    }
    pub fn not_a_commit(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::NotACommit, message: msg.into() }
    }
    pub(crate) fn store_failure(msg: impl Into<String>) -> Self {
        Self { kind: ChainErrorKind::StoreFailure, message: msg.into() }
    }
    pub fn store(e: StoreError) -> Self {
        match e.kind {
            StoreErrorKind::Missing => Self::incomplete(e.message),
            StoreErrorKind::Failed => Self::store_failure(e.message),
        }
    }
}

impl From<ChainError> for String {
    fn from(e: ChainError) -> Self {
        e.message
    }
}

fn validate_unknown_algo_token(rest: &[u8], header_name: &str, unknown: &mut BTreeSet<String>) -> Result<(), ChainError> {
    let token = rest.split(|&b| b == b' ').next().unwrap_or(b"");
    if token.is_empty() || !token.iter().all(|&b| b.is_ascii_graphic()) {
        return Err(ChainError::malformed(format!("malformed {header_name} algorithm token")));
    }
    let tok_str = std::str::from_utf8(token).expect("ASCII graphic bytes are valid UTF-8");
    unknown.insert(tok_str.to_owned());
    Ok(())
}

#[derive(Default)]
struct BoltHeaderState {
    tree_claim: Option<(GitOid, B3Digest)>,
    parent_claims: Vec<B3Digest>,
    gitlinks: GitlinkOidMap,
    unknown_algos: BTreeSet<String>,
    saw_any_tree: bool,
    saw_any_non_tree: bool,
}

#[derive(Clone, Copy)]
pub(super) enum BoltHeaderKind {
    Tree,
    Parent,
    Gitlink,
}

impl BoltHeaderKind {
    const ALL: [Self; 3] = [Self::Tree, Self::Parent, Self::Gitlink];

    const fn prefix(self) -> &'static [u8] {
        match self {
            Self::Tree => HEADER_TREE_PREFIX,
            Self::Parent => HEADER_PARENT_PREFIX,
            Self::Gitlink => HEADER_GITLINK_PREFIX,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Tree => "bolt-tree",
            Self::Parent => "bolt-parent",
            Self::Gitlink => "bolt-gitlink",
        }
    }
}

pub(super) enum BoltHeaderAlgo<'a> {
    /// `None` = bare `blake3` missing args; `Some(args)` = `blake3 <args>`.
    Blake3(Option<&'a [u8]>),
    Other(&'a [u8]),
}

pub(super) fn split_bolt_header(line: &[u8]) -> Option<(BoltHeaderKind, BoltHeaderAlgo<'_>)> {
    let (kind, rest) = BoltHeaderKind::ALL.into_iter().find_map(|k| Some((k, line.strip_prefix(k.prefix())?)))?;
    let tok = HEADER_ALGO_TOKEN.as_bytes();
    let algo = match rest.strip_prefix(tok) {
        Some(b"") => BoltHeaderAlgo::Blake3(None),
        Some(after) if after.starts_with(b" ") => BoltHeaderAlgo::Blake3(Some(&after[1..])),
        _ => BoltHeaderAlgo::Other(rest),
    };
    Some((kind, algo))
}

fn split_two_fields<'a>(s: &'a str, header_name: &str) -> Result<(&'a str, &'a str), ChainError> {
    let mut it = s.split(' ');
    match (it.next(), it.next(), it.next()) {
        (Some(a), Some(b), None) => Ok((a, b)),
        _ => Err(ChainError::malformed(format!("malformed {header_name} blake3 header: {s:?}"))),
    }
}

fn parse_bolt_header_line(line: &[u8], has_continuation: bool, fmt: ObjectFormat, st: &mut BoltHeaderState) -> Result<(), ChainError> {
    let Some((kind, algo)) = split_bolt_header(line) else {
        return Ok(());
    };
    let header_name = kind.name();
    let missing_msg = match kind {
        BoltHeaderKind::Tree => {
            st.saw_any_tree = true;
            "missing arguments"
        }
        BoltHeaderKind::Parent => {
            st.saw_any_non_tree = true;
            "missing digest"
        }
        BoltHeaderKind::Gitlink => {
            st.saw_any_non_tree = true;
            "missing arguments"
        }
    };

    let args = match algo {
        BoltHeaderAlgo::Blake3(Some(a)) => a,
        BoltHeaderAlgo::Blake3(None) => return Err(ChainError::malformed(format!("malformed {header_name} blake3 header: {missing_msg}"))),
        BoltHeaderAlgo::Other(rest) => return validate_unknown_algo_token(rest, header_name, &mut st.unknown_algos),
    };
    if has_continuation {
        return Err(ChainError::malformed(format!("malformed multi-line {header_name} blake3 header")));
    }

    let s = std::str::from_utf8(args).map_err(|_| ChainError::malformed(format!("non-UTF-8 {header_name} header")))?;
    match kind {
        BoltHeaderKind::Tree => {
            let (tree_hex, dig_hex) = split_two_fields(s, header_name)?;
            if st.tree_claim.is_some() {
                return Err(ChainError::malformed("duplicate bolt-tree blake3 headers"));
            }
            let claim_tree = GitOid::from_hex(tree_hex, fmt).map_err(|e| ChainError::malformed(format!("bad bolt-tree id: {e}")))?;
            let claim_dig = decode_lower_hex::<32>(dig_hex).map_err(|e| ChainError::malformed(format!("bad bolt-tree digest: {e}")))?;
            st.tree_claim = Some((claim_tree, claim_dig));
        }
        BoltHeaderKind::Parent => {
            if s.contains(' ') {
                return Err(ChainError::malformed(format!("malformed bolt-parent blake3 header: {s:?}")));
            }
            st.parent_claims.push(decode_lower_hex::<32>(s).map_err(|e| ChainError::malformed(format!("bad bolt-parent digest: {e}")))?);
        }
        BoltHeaderKind::Gitlink => {
            let (sub_hex, b3_hex) = split_two_fields(s, header_name)?;
            let sub_oid = GitOid::from_hex(sub_hex, fmt).map_err(|e| ChainError::malformed(format!("bad bolt-gitlink oid: {e}")))?;
            let sub_b3 = decode_lower_hex::<32>(b3_hex).map_err(|e| ChainError::malformed(format!("bad bolt-gitlink digest: {e}")))?;
            if let Some(prev) = st.gitlinks.insert(sub_oid, sub_b3)
                && prev != sub_b3
            {
                return Err(ChainError::malformed("conflicting duplicate bolt-gitlink headers"));
            }
        }
    }
    Ok(())
}

fn classify_parsed_commit(
    tree_parents: Result<(GitOid, Vec<GitOid>), String>,
    first_bolt_err: Option<ChainError>,
    st: BoltHeaderState,
    has_unknown_algos: bool,
) -> Result<(GitOid, Vec<GitOid>, CommitClassOid), ChainError> {
    let (tree, parents) = tree_parents.map_err(ChainError::malformed)?;
    if let Some(err) = first_bolt_err {
        return Err(err);
    }
    if st.saw_any_non_tree && !st.saw_any_tree {
        return Err(ChainError::malformed("bolt-parent/bolt-gitlink header(s) without bolt-tree header"));
    }
    let class = match st.tree_claim {
        None if st.parent_claims.is_empty() && st.gitlinks.is_empty() => {
            if has_unknown_algos {
                CommitClassOid::Unsupported
            } else {
                CommitClassOid::Plain
            }
        }
        None => return Err(ChainError::malformed("bolt-parent/bolt-gitlink blake3 header(s) without bolt-tree header")),
        Some((claim_tree, claim_dig)) => {
            if st.parent_claims.len() != parents.len() {
                return Err(ChainError::malformed(format!(
                    "bolt-parent count ({}) does not match commit parent count ({})",
                    st.parent_claims.len(),
                    parents.len()
                )));
            }
            if claim_tree != tree {
                CommitClassOid::Stale
            } else {
                CommitClassOid::Carrying { expected_tree: claim_dig, expected_parents: st.parent_claims, gitlinks: st.gitlinks }
            }
        }
    };
    Ok((tree, parents, class))
}

/// Parse a raw commit's `tree`, `parent`, and `bolt-*` headers for `fmt`; on failure, still
/// finishes collecting any valid unknown companion algorithm tokens alongside the first [`ChainError`].
pub(super) fn parse_commit_detailed(raw: Vec<u8>, fmt: ObjectFormat) -> Result<ParsedCommitOid, (ChainError, Vec<String>)> {
    let tree_parents = parse_commit_tree_and_parents_oid(&raw, fmt);
    let (header_bytes, _) = split_header_body(&raw);
    let mut st = BoltHeaderState::default();
    let mut first_bolt_err: Option<ChainError> = None;

    for b in HeaderBlocks::new(header_bytes) {
        if let Some(line) = b.first
            && let Err(e) = parse_bolt_header_line(line, b.raw.len() != line.len(), fmt, &mut st)
        {
            first_bolt_err.get_or_insert(e);
        }
    }

    let unknown_algorithms: Vec<String> = std::mem::take(&mut st.unknown_algos).into_iter().collect();
    match classify_parsed_commit(tree_parents, first_bolt_err, st, !unknown_algorithms.is_empty()) {
        Ok((tree, parents, class)) => Ok(ParsedCommitOid { raw, tree, parents, class, unknown_algorithms }),
        Err(e) => Err((e, unknown_algorithms)),
    }
}

/// Format-aware commit header parser (`ObjectFormat::Sha1` or `ObjectFormat::Sha256`).
pub fn parse_commit_oid(raw: Vec<u8>, fmt: ObjectFormat) -> Result<ParsedCommitOid, ChainError> {
    parse_commit_detailed(raw, fmt).map_err(|(e, _)| e)
}

/// Parse a raw SHA-1 commit object's `tree`, `parent`, `bolt-tree`, `bolt-parent`, and `bolt-gitlink` headers (1.x compatibility API).
pub fn parse_commit(raw: Vec<u8>) -> Result<ParsedCommit, ChainError> {
    let p = parse_commit_oid(raw, ObjectFormat::Sha1)?;
    let tree = p.tree.as_sha1().map_err(ChainError::malformed)?;
    let parents = p.parents.into_iter().map(|o| o.as_sha1().map_err(ChainError::malformed)).collect::<Result<Vec<_>, _>>()?;
    let class = match p.class {
        CommitClassOid::Carrying { expected_tree, expected_parents, gitlinks } => {
            let gl = gitlinks_to_sha1_map(&gitlinks).map_err(ChainError::malformed)?;
            CommitClass::Carrying { expected_tree, expected_parents, gitlinks: gl }
        }
        CommitClassOid::Plain => CommitClass::Plain,
        CommitClassOid::Stale => CommitClass::Stale,
        CommitClassOid::Unsupported => CommitClass::Unsupported,
    };
    Ok(ParsedCommit { raw: p.raw, tree, parents, class, unknown_algorithms: p.unknown_algorithms })
}
