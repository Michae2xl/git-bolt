//! Read-only local SHA-1/SHA-256 -> BLAKE3 collision notebook (`git bolt scan`).
//!
//! Purely read-only toward Git: never modifies `.git/objects`, `.git/config`,
//! commits, or signing keys. Records `(kind, git_oid) -> b3_digest` in an
//! append-only local TSV file (`# git-bolt-notebook-v1`) and fails closed with
//! an explicit collision report if any already-recorded Git object ID ever
//! appears with a different canonical 256-bit BLAKE3 digest.

use crate::canonical::{B3Digest, ContextKeys};
use crate::chain::{VerifySession, peel_to_commit_oid, verify_commit_chain_in_session_oid};
use crate::git::{GitOid, GitRepo, ObjKind, ObjectFormat};
use crate::hex::{decode_lower_hex, to_hex};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

const HEADER: &str = "# git-bolt-notebook-v1";

/// Outcome of recording a single `(ObjKind, GitOid) -> B3Digest` observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordOutcome {
    Added,
    Matched,
}

/// Cryptographic collision alarm: the same Git object ID produced two distinct
/// canonical 256-bit BLAKE3 digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Collision {
    pub kind: ObjKind,
    pub oid: GitOid,
    pub recorded: B3Digest,
    pub observed: B3Digest,
}

impl std::fmt::Display for Collision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "COLLISION DETECTED on {} {} ({}): notebook recorded blake3:{}, observed blake3:{}",
            self.kind.as_str(),
            self.oid.to_hex(),
            self.oid.format().as_str(),
            to_hex(&self.recorded),
            to_hex(&self.observed),
        )
    }
}

/// Summary of a clean `scan_repo` pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScanReport {
    pub refs_checked: usize,
    pub commits_checked: usize,
    pub trees_checked: usize,
    pub blobs_checked: usize,
    pub added: usize,
    pub matched: usize,
    pub total_entries: usize,
}

/// Append-only local `(ObjKind, GitOid) -> B3Digest` collision notebook.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notebook {
    entries: BTreeMap<(ObjKind, GitOid), B3Digest>,
}

impl Notebook {
    /// Resolve the default notebook path:
    /// `$GIT_BOLT_NOTEBOOK`, else `$XDG_DATA_HOME/git-bolt/notebook.tsv`,
    /// else `$HOME/.local/share/git-bolt/notebook.tsv` (on Windows:
    /// `%LOCALAPPDATA%\git-bolt\notebook.tsv` or `%USERPROFILE%\.local\share\git-bolt\notebook.tsv`).
    pub fn default_path() -> Result<PathBuf, String> {
        if let Some(p) = env::var_os("GIT_BOLT_NOTEBOOK").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(p));
        }
        if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("git-bolt").join("notebook.tsv"));
        }
        #[cfg(windows)]
        if let Some(local) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local).join("git-bolt").join("notebook.tsv"));
        }
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
            .ok_or_else(|| "cannot determine home directory (set GIT_BOLT_NOTEBOOK or --notebook)".to_string())?;
        Ok(PathBuf::from(home).join(".local").join("share").join("git-bolt").join("notebook.tsv"))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, kind: ObjKind, oid: &GitOid) -> Option<B3Digest> {
        self.entries.get(&(kind, *oid)).copied()
    }

    /// Load a notebook from disk. A non-existent file yields an empty notebook;
    /// any malformed line or conflicting duplicate entry fails closed.
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("read notebook {}: {e}", path.display())),
        };
        Self::parse(&raw).map_err(|e| format!("notebook {}: {e}", path.display()))
    }

    /// Parse strict `# git-bolt-notebook-v1` TSV text.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut lines = raw.lines().enumerate();
        let Some((_, first)) = lines.next() else {
            return Ok(Self::default());
        };
        if first != HEADER {
            return Err(format!("line 1: expected header {HEADER:?}, got {first:?}"));
        }
        let mut nb = Self::default();
        for (idx, line) in lines {
            let lineno = idx + 1;
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split('\t');
            let kind_s = parts.next().ok_or_else(|| format!("line {lineno}: missing object kind"))?;
            let oid_s = parts.next().ok_or_else(|| format!("line {lineno}: missing git oid"))?;
            let b3_s = parts.next().ok_or_else(|| format!("line {lineno}: missing blake3 digest"))?;
            if parts.next().is_some() {
                return Err(format!("line {lineno}: unexpected extra tab-separated column"));
            }
            let kind = match kind_s {
                "blob" => ObjKind::Blob,
                "tree" => ObjKind::Tree,
                "commit" => ObjKind::Commit,
                other => return Err(format!("line {lineno}: unsupported object kind {other:?}")),
            };
            let oid = match oid_s.len() {
                40 => GitOid::from_hex(oid_s, ObjectFormat::Sha1).map_err(|e| format!("line {lineno}: invalid sha1 oid: {e}"))?,
                64 => GitOid::from_hex(oid_s, ObjectFormat::Sha256).map_err(|e| format!("line {lineno}: invalid sha256 oid: {e}"))?,
                n => return Err(format!("line {lineno}: invalid git oid length {n} (expected 40 or 64)")),
            };
            let b3 = decode_lower_hex::<32>(b3_s).map_err(|e| format!("line {lineno}: invalid blake3 digest: {e}"))?;
            if let Err(col) = nb.check_and_record(kind, oid, b3) {
                return Err(format!("line {lineno}: internal notebook conflict: {col}"));
            }
        }
        Ok(nb)
    }

    /// Check an observation against the notebook and record it if unseen.
    /// Never overwrites an existing entry; returns `Err(Collision)` on mismatch.
    pub fn check_and_record(&mut self, kind: ObjKind, oid: GitOid, observed: B3Digest) -> Result<RecordOutcome, Collision> {
        if let Some(&recorded) = self.entries.get(&(kind, oid)) {
            if recorded == observed { Ok(RecordOutcome::Matched) } else { Err(Collision { kind, oid, recorded, observed }) }
        } else {
            self.entries.insert((kind, oid), observed);
            Ok(RecordOutcome::Added)
        }
    }

    /// Atomically persist the notebook to `path` (`0600` on Unix).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| format!("create notebook dir {}: {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }

        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("notebook.tsv");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp_path).map_err(|e| format!("open temp notebook {}: {e}", tmp_path.display()))?;
        let mut w = BufWriter::new(file);
        writeln!(w, "{HEADER}").map_err(|e| format!("write notebook header: {e}"))?;
        for (&(kind, oid), b3) in &self.entries {
            writeln!(w, "{}\t{}\t{}", kind.as_str(), oid.to_hex(), to_hex(b3)).map_err(|e| format!("write notebook entry: {e}"))?;
        }
        let file = w.into_inner().map_err(|e| format!("flush notebook buffer: {}", e.error()))?;
        file.sync_all().map_err(|e| format!("sync notebook {}: {e}", tmp_path.display()))?;
        drop(file);
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("rename notebook {} -> {}: {e}", tmp_path.display(), path.display())
        })?;
        Ok(())
    }
}

/// Scan every reachable commit, tree, and blob in `repo` (100% read-only toward Git)
/// and verify every computed canonical BLAKE3 digest against `notebook`.
///
/// On any collision, returns `Err` listing all colliding objects and leaves
/// `notebook` untouched (no conflicting or partial entries are added).
pub fn scan_repo(repo: &mut GitRepo, notebook: &mut Notebook, allow_shallow: bool) -> Result<ScanReport, String> {
    if !allow_shallow && repo.git_dir.join("shallow").exists() {
        return Err("repository is a shallow clone (pass without --no-shallow or unshallow first)".into());
    }

    let mut refs = repo.for_each_ref_oid(None)?;
    let sym = repo.run_output(["symbolic-ref", "-q", "HEAD"])?;
    match sym.status.code() {
        Some(0) => {}
        Some(1) => {
            if let Ok(head_oid) = repo.rev_parse_oid("HEAD") {
                refs.push(("HEAD".to_owned(), head_oid));
            }
        }
        _ => return Err(format!("git symbolic-ref HEAD failed: {}", String::from_utf8_lossy(&sym.stderr).trim())),
    }

    let ctx = ContextKeys::new();
    let mut session = VerifySession::new(allow_shallow);
    let mut refs_checked = 0usize;
    for (refname, oid) in &refs {
        let Some(commit_oid) = (match peel_to_commit_oid(repo, oid) {
            Ok(c) => Some(c),
            Err(_) => {
                // Non-commit ref (e.g. a tag pointing directly to a blob/tree): skip cleanly.
                None
            }
        }) else {
            continue;
        };
        let report =
            verify_commit_chain_in_session_oid(repo, &ctx, &commit_oid, None, true, &mut session).map_err(|e| format!("scan ref {refname}: {}", e.message))?;
        if let Some(msg) = report.status.failure_message() {
            return Err(format!("ref {refname}: {msg}"));
        }
        refs_checked += 1;
    }

    // First verify every observed object against the existing notebook BEFORE mutating it,
    // so any collision fails atomically without adding partial entries.
    let mut collisions = Vec::new();
    let mut staged_new = Vec::new();
    let (mut commits_checked, mut trees_checked, mut blobs_checked, mut matched) = (0usize, 0usize, 0usize, 0usize);

    let cache = session.into_cache();
    for (kind, oid, observed) in cache.iter_computed_digests() {
        match kind {
            ObjKind::Commit => commits_checked += 1,
            ObjKind::Tree => trees_checked += 1,
            ObjKind::Blob => blobs_checked += 1,
            ObjKind::Tag => continue,
        }
        if let Some(recorded) = notebook.get(kind, &oid) {
            if recorded == observed {
                matched += 1;
            } else {
                collisions.push(Collision { kind, oid, recorded, observed });
            }
        } else {
            staged_new.push((kind, oid, observed));
        }
    }

    if !collisions.is_empty() {
        collisions.sort_by_key(|c| (c.kind, c.oid));
        let detail = collisions.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n");
        return Err(detail);
    }

    let added = staged_new.len();
    for (kind, oid, dig) in staged_new {
        let _ = notebook.check_and_record(kind, oid, dig);
    }

    Ok(ScanReport { refs_checked, commits_checked, trees_checked, blobs_checked, added, matched, total_entries: notebook.len() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rejects_malformed_and_conflicting_lines() {
        assert!(Notebook::parse("bad header\n").is_err());
        let sha1 = "1".repeat(40);
        let b1 = "a".repeat(64);
        let b2 = "b".repeat(64);
        let valid = format!("{HEADER}\ncommit\t{sha1}\t{b1}\n");
        let nb = Notebook::parse(&valid).expect("valid notebook");
        assert_eq!(nb.len(), 1);

        let conflict = format!("{HEADER}\ncommit\t{sha1}\t{b1}\ncommit\t{sha1}\t{b2}\n");
        let err = Notebook::parse(&conflict).unwrap_err();
        assert!(err.contains("COLLISION DETECTED"), "err={err}");

        let bad_kind = format!("{HEADER}\ntag\t{sha1}\t{b1}\n");
        assert!(Notebook::parse(&bad_kind).is_err());

        let bad_len = format!("{HEADER}\nblob\tabcd\t{b1}\n");
        assert!(Notebook::parse(&bad_len).is_err());
    }
}
