//! Read-only local SHA-1/SHA-256 -> BLAKE3 collision notebook (`git bolt scan`).
//!
//! Purely read-only toward Git: never modifies `.git/objects`, `.git/config`,
//! commits, or signing keys. Records `(kind, git_oid) -> b3_digest` in an
//! append-only local TSV file (`# git-bolt-notebook-v1`) and fails closed with
//! an explicit collision report if any already-recorded Git object ID ever
//! appears with a different canonical 256-bit BLAKE3 digest.

use crate::canonical::{B3Digest, ContextKeys, sanitize_for_tty};
use crate::chain::{DigestCache, VerifySession};
use crate::git::{GitOid, GitRepo, MAX_METADATA_OBJECT_BYTES, ObjKind, StoreErrorKind, parse_tag_target_oid};
use crate::hex::{decode_lower_hex, extract_blake3_pin_from_refname, to_hex};
use crate::hooks::{hash_standalone_object, verify_ref_commit_in_session};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const HEADER: &str = "# git-bolt-notebook-v1";
const MAX_NOTEBOOK_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TAG_PEEL_DEPTH: usize = 64;
const NOTEBOOK_RECOVERY_HINT: &str = " (hint: set GIT_BOLT_NOTEBOOK=<writable-dir>, set GIT_BOLT_NO_NOTEBOOK=1, or run `git bolt disable`)";
static SAVE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Create `dir` (and parents). Only sets `0700` on Unix when `dir` did not already exist
/// so passing `--notebook ./notebook.tsv` or `--alert-log /tmp/alerts.log` never alters
/// permissions of an existing unrelated parent directory.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    let existed = fs::symlink_metadata(dir).is_ok();
    fs::create_dir_all(dir).map_err(|e| format!("create dir {}: {e}{NOTEBOOK_RECOVERY_HINT}", dir.display()))?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Probe whether the notebook path (directory or flat `.tsv` file) can be written to
/// without modifying any existing notebook data (used by `git bolt doctor`).
pub(crate) fn check_notebook_writable(path: &Path) -> Result<(), String> {
    let probe_dir =
        if Notebook::is_single_file_path(path) { path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")) } else { path };
    refuse_symlink(path)?;
    // Walk up to the nearest existing ancestor if the notebook directory hasn't been created yet.
    let mut cur = probe_dir;
    while fs::symlink_metadata(cur).is_err() {
        match cur.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(p) => cur = p,
            None => break,
        }
    }
    let meta = fs::metadata(cur).map_err(|e| format!("inspect {}: {e}{NOTEBOOK_RECOVERY_HINT}", cur.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory{NOTEBOOK_RECOVERY_HINT}", cur.display()));
    }
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let probe = cur.join(format!(".git-bolt-doctor-probe.{}.{nanos}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(&probe).map_err(|e| format!("{} is not writable: {e}{NOTEBOOK_RECOVERY_HINT}", path.display()))?;
    drop(f);
    let _ = fs::remove_file(&probe);
    Ok(())
}

/// Refuse to read or overwrite a symlinked path.
pub(crate) fn refuse_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to read or overwrite symlinked path {}", path.display()));
        }
    }
    Ok(())
}

/// Open a regular (non-symlink) file bounded by `max_bytes`, returning `Ok(None)` only on `NotFound`.
fn open_bounded_regular_file_opt(path: &Path, max_bytes: u64, label: &str) -> Result<Option<File>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat {label} {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to read symlinked {label} {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("refusing to read non-regular {label} {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!("{label} {} exceeds {max_bytes}-byte safety limit", path.display()));
    }
    let file = File::open(path).map_err(|e| format!("open {label} {}: {e}", path.display()))?;
    let fmeta = file.metadata().map_err(|e| format!("fstat {label} {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!("refusing to read non-regular {label} {}", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.dev() != meta.dev() || fmeta.ino() != meta.ino() {
            return Err(format!("refusing to read swapped {label} {}", path.display()));
        }
    }
    Ok(Some(file))
}

/// Read a regular (non-symlink) UTF-8 file bounded by `MAX_METADATA_OBJECT_BYTES`.
pub(crate) fn read_bounded_regular_file(path: &Path) -> Result<String, String> {
    let max = MAX_METADATA_OBJECT_BYTES as u64;
    let file = open_bounded_regular_file_opt(path, max, "file")?.ok_or_else(|| format!("stat {}: file not found", path.display()))?;
    let mut raw = Vec::new();
    file.take(max + 1).read_to_end(&mut raw).map_err(|e| format!("read {}: {e}", path.display()))?;
    if raw.len() as u64 > max {
        return Err(format!("file {} exceeds {max}-byte safety limit", path.display()));
    }
    String::from_utf8(raw).map_err(|_| format!("file {} is not valid UTF-8", path.display()))
}

/// Atomically write `path` via a unique `create_new` sibling temp file + `sync_all` + rename,
/// refusing symlink targets. When `private_mode` is true, creates the parent dir as `0700`
/// and the file as `0600` on Unix.
pub(crate) fn atomic_write_new_file<F>(path: &Path, private_mode: bool, write_fn: F) -> Result<(), String>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), String>,
{
    refuse_symlink(path)?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    if private_mode {
        ensure_private_dir(parent)?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private_mode {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let (tmp_path, file) = {
        let mut last_err = None;
        let mut opened = None;
        for _ in 0..8 {
            let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
            let cand = parent.join(format!(".{file_name}.bolt.tmp.{}.{nanos}.{seq}", std::process::id()));
            match opts.open(&cand) {
                Ok(f) => {
                    opened = Some((cand, f));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_err = Some(e);
                    continue;
                }
                Err(e) => return Err(format!("open temp file {}: {e}{NOTEBOOK_RECOVERY_HINT}", cand.display())),
            }
        }
        match opened {
            Some(pair) => pair,
            None => return Err(format!("open temp file in {}: {}", parent.display(), last_err.unwrap())),
        }
    };
    let mut w = BufWriter::new(file);
    if let Err(e) = write_fn(&mut w) {
        drop(w);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    let file = w.into_inner().map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("flush temp file {}: {}", tmp_path.display(), e.error())
    })?;
    if let Err(e) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("sync temp file {}: {e}", tmp_path.display()));
    }
    drop(file);
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("rename {} -> {}: {e}", tmp_path.display(), path.display())
    })
}

/// Cross-platform OS advisory file lock (kernel-released automatically on process exit,
/// SIGINT, or SIGKILL — zero stale lockfiles).
pub(crate) struct FileLock(File);

impl FileLock {
    pub(crate) fn acquire(target_path: &Path) -> Result<Self, String> {
        let parent = target_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        ensure_private_dir(parent)?;
        let fname = target_path.file_name().and_then(|n| n.to_str()).unwrap_or("lock");
        let lock_path = parent.join(format!(".{fname}.lock"));
        refuse_symlink(&lock_path)?;
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&lock_path).map_err(|e| format!("open lock {}: {e}{NOTEBOOK_RECOVERY_HINT}", lock_path.display()))?;
        let fmeta = file.metadata().map_err(|e| format!("fstat lock {}: {e}", lock_path.display()))?;
        if !fmeta.file_type().is_file() {
            return Err(format!("refusing non-regular lock file {}", lock_path.display()));
        }
        refuse_symlink(&lock_path)?;
        for _ in 0..200 {
            match file.try_lock() {
                Ok(()) => return Ok(Self(file)),
                Err(fs::TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
                Err(fs::TryLockError::Error(e)) => return Err(format!("acquire lock {}: {e}{NOTEBOOK_RECOVERY_HINT}", lock_path.display())),
            }
        }
        Err(format!("timed out waiting for lock {}{NOTEBOOK_RECOVERY_HINT}", lock_path.display()))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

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

/// Append-only local `GitOid -> (ObjKind, B3Digest)` collision notebook.
/// Keyed by `GitOid` alone so cross-type OID reuse is unrepresentable by construction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Notebook {
    entries: BTreeMap<GitOid, (ObjKind, B3Digest)>,
}

impl Notebook {
    /// Resolve the default sharded notebook directory:
    /// `$GIT_BOLT_NOTEBOOK`, else `$XDG_DATA_HOME/git-bolt/notebook`,
    /// else `$HOME/.local/share/git-bolt/notebook` (on Windows:
    /// `%LOCALAPPDATA%\git-bolt\notebook` or `%USERPROFILE%\.local\share\git-bolt\notebook`).
    ///
    /// Both a 256-way sharded directory (`<dir>/<00..ff>.tsv`, O(1) incremental hook
    /// lookups even at 500k+ objects) and an explicit single `.tsv` file path are supported.
    pub fn default_path() -> Result<PathBuf, String> {
        if let Some(p) = env::var_os("GIT_BOLT_NOTEBOOK").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(p));
        }
        if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(xdg).join("git-bolt").join("notebook"));
        }
        #[cfg(windows)]
        if let Some(local) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local).join("git-bolt").join("notebook"));
        }
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
            .ok_or_else(|| "cannot determine home directory (set GIT_BOLT_NOTEBOOK or --notebook)".to_string())?;
        Ok(PathBuf::from(home).join(".local").join("share").join("git-bolt").join("notebook"))
    }

    /// True if `path` should be treated as a single flat `.tsv` file rather than
    /// a 256-way sharded `<dir>/<00..ff>.tsv` directory.
    pub fn is_single_file_path(path: &Path) -> bool {
        if let Ok(meta) = fs::symlink_metadata(path) {
            return meta.file_type().is_file();
        }
        path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("tsv"))
    }

    /// Count total entries across a single-file notebook or a 256-way sharded directory.
    /// Returns `Ok(0)` only when the path genuinely does not exist; permission, symlink, or parse errors fail closed.
    pub fn count_entries_at(path: &Path) -> Result<usize, String> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(format!("inspect notebook {}: {e}", path.display())),
        };
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to read symlinked notebook {}", path.display()));
        }
        if meta.file_type().is_file() {
            return Ok(Self::load(path)?.len());
        }
        let mut total = 0usize;
        for entry in fs::read_dir(path).map_err(|e| format!("read notebook dir {}: {e}", path.display()))? {
            let p = entry.map_err(|e| format!("read notebook dir entry: {e}"))?.path();
            let is_shard = p
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|s| s.strip_suffix(".tsv"))
                .is_some_and(|stem| stem.len() == 2 && crate::hex::is_lower_hex(stem));
            if is_shard {
                total += Self::load(&p)?.len();
            }
        }
        Ok(total)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, kind: ObjKind, oid: &GitOid) -> Option<B3Digest> {
        self.entries.get(oid).and_then(|&(k, d)| (k == kind).then_some(d))
    }

    /// Load a notebook from disk using a streaming line reader (capped at 256 MiB).
    /// A non-existent file yields an empty notebook; any symlink, non-regular file, truncated
    /// 0-byte file, malformed line, or conflicting duplicate/cross-type entry fails closed.
    pub fn load(path: &Path) -> Result<Self, String> {
        let Some(file) = open_bounded_regular_file_opt(path, MAX_NOTEBOOK_BYTES, "notebook")? else {
            return Ok(Self::default());
        };
        Self::parse_reader_bounded(BufReader::new(file.take(MAX_NOTEBOOK_BYTES + 1)), MAX_NOTEBOOK_BYTES)
            .map_err(|e| format!("notebook {}: {e}", path.display()))
    }

    fn parse_reader_bounded<R: BufRead>(mut reader: R, max_bytes: u64) -> Result<Self, String> {
        let mut line = String::new();
        let mut nb = Self::default();
        let mut lineno = 0usize;
        let mut total_bytes = 0u64;
        loop {
            line.clear();
            let n = reader.read_line(&mut line).map_err(|e| format!("read: {e}"))?;
            if n == 0 {
                break;
            }
            total_bytes = total_bytes.saturating_add(n as u64);
            if total_bytes > max_bytes {
                return Err(format!("exceeds {max_bytes}-byte safety limit"));
            }
            lineno += 1;
            let trimmed = line.strip_suffix('\n').unwrap_or(&line);
            let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
            if lineno == 1 {
                if trimmed != HEADER {
                    return Err(format!("line 1: expected header {HEADER:?}"));
                }
                continue;
            }
            Self::parse_entry_line(&mut nb, lineno, trimmed)?;
        }
        if lineno == 0 {
            return Err(format!("line 1: expected header {HEADER:?} (empty notebook file)"));
        }
        Ok(nb)
    }

    fn parse_entry_line(nb: &mut Self, lineno: usize, line: &str) -> Result<(), String> {
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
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
        let oid = GitOid::from_hex_auto(oid_s).map_err(|e| format!("line {lineno}: {e}"))?;
        let b3 = decode_lower_hex::<32>(b3_s).map_err(|e| format!("line {lineno}: invalid blake3 digest: {e}"))?;
        if let Err(col) = nb.check_and_record(kind, oid, b3) {
            return Err(format!("line {lineno}: internal notebook conflict: {col}"));
        }
        Ok(())
    }

    /// Parse strict `# git-bolt-notebook-v1` TSV text.
    /// Rejects truncated 0-byte files (`Notebook::load` handles `NotFound` separately).
    pub fn parse(raw: &str) -> Result<Self, String> {
        Self::parse_reader_bounded(Cursor::new(raw.as_bytes()), MAX_NOTEBOOK_BYTES)
    }

    /// Check an observation against the notebook and record it if unseen.
    /// Never overwrites an existing entry; returns `Err(Collision)` on same-kind digest
    /// mismatch OR cross-type Git OID reuse (`blob`/`tree`/`commit` sharing one OID).
    pub fn check_and_record(&mut self, kind: ObjKind, oid: GitOid, observed: B3Digest) -> Result<RecordOutcome, Collision> {
        match self.entries.get(&oid) {
            Some(&(k, recorded)) if k == kind && recorded == observed => Ok(RecordOutcome::Matched),
            Some(&(_, recorded)) => Err(Collision { kind, oid, recorded, observed }),
            None => {
                self.entries.insert(oid, (kind, observed));
                Ok(RecordOutcome::Added)
            }
        }
    }

    fn validate_serializable(&self) -> Result<(), String> {
        let mut size = HEADER.len() as u64 + 1;
        for (oid, &(kind, _)) in &self.entries {
            if kind == ObjKind::Tag {
                return Err("notebook v1 does not support tag entries".into());
            }
            let row = kind.as_str().len() as u64 + 1 + oid.format().hex_len() as u64 + 1 + 64 + 1;
            size = size.checked_add(row).ok_or_else(|| "notebook serialized size overflow".to_string())?;
            if size > MAX_NOTEBOOK_BYTES {
                return Err(format!("notebook exceeds {MAX_NOTEBOOK_BYTES}-byte limit; use a sharded notebook directory"));
            }
        }
        Ok(())
    }

    /// Atomically persist the notebook to `path` (`0600` on Unix), refusing symlinks.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate_serializable()?;
        atomic_write_new_file(path, true, |w| {
            writeln!(w, "{HEADER}").map_err(|e| format!("write notebook header: {e}"))?;
            for (&oid, &(kind, b3)) in &self.entries {
                writeln!(w, "{}\t{}\t{}", kind.as_str(), oid.to_hex(), to_hex(&b3)).map_err(|e| format!("write notebook entry: {e}"))?;
            }
            Ok(())
        })
    }

    /// Verify every entry in `observed` atomically against `self` (including intra-batch
    /// conflicts and cross-type Git OID collisions); on any collision return `Err` without
    /// mutating `self`. Returns `(added, matched)` on success.
    pub fn merge_observations(&mut self, observed: &[(ObjKind, GitOid, B3Digest)]) -> Result<(usize, usize), String> {
        let mut collisions: Vec<String> = Vec::new();
        let mut staged: BTreeMap<GitOid, (ObjKind, B3Digest)> = BTreeMap::new();
        let mut matched = 0usize;
        for &(kind, oid, dig) in observed {
            if kind == ObjKind::Tag {
                continue;
            }
            match self.entries.get(&oid).or_else(|| staged.get(&oid)) {
                Some(&(prev_kind, _)) if prev_kind != kind => collisions.push(format!(
                    "COLLISION DETECTED: cross-type Git OID {} recorded as {} and observed as {}",
                    oid.to_hex(),
                    prev_kind.as_str(),
                    kind.as_str()
                )),
                Some(&(_, prev_dig)) if prev_dig == dig => matched += 1,
                Some(&(_, prev_dig)) => collisions.push(Collision { kind, oid, recorded: prev_dig, observed: dig }.to_string()),
                None => {
                    staged.insert(oid, (kind, dig));
                }
            }
        }
        if !collisions.is_empty() {
            collisions.sort();
            collisions.dedup();
            return Err(collisions.join("\n"));
        }
        let added = staged.len();
        self.entries.extend(staged);
        Ok((added, matched))
    }

    /// Reload the latest on-disk notebook (single `.tsv` file OR 256-way sharded
    /// `<dir>/<00..ff>.tsv` directory), re-verify every observation in `observed`
    /// (failing atomically BEFORE writing any shard if any collision exists!), and
    /// persist any newly seen entries atomically if `!read_only`.
    /// When `!read_only`, acquires exclusive per-file/per-shard locks in deterministic
    /// ascending order so concurrent hooks and scans never race or deadlock; when
    /// `read_only` is true, creates no lockfiles so verification works on read-only mounts.
    pub fn merge_and_save_locked(path: &Path, observed: &[(ObjKind, GitOid, B3Digest)], read_only: bool) -> Result<(usize, usize, usize), String> {
        let single_file = Self::is_single_file_path(path);
        let targets: Vec<(PathBuf, Vec<(ObjKind, GitOid, B3Digest)>)> = if single_file {
            vec![(path.to_path_buf(), observed.to_vec())]
        } else {
            refuse_symlink(path)?;
            if !read_only {
                ensure_private_dir(path)?;
            }
            let mut by_shard: BTreeMap<u8, Vec<(ObjKind, GitOid, B3Digest)>> = BTreeMap::new();
            for &(kind, oid, dig) in observed {
                if kind != ObjKind::Tag {
                    by_shard.entry(oid.as_bytes()[0]).or_default().push((kind, oid, dig));
                }
            }
            by_shard.into_iter().map(|(b, items)| (path.join(format!("{b:02x}.tsv")), items)).collect()
        };

        // Acquire ONE directory-level lock for sharded notebooks (1 FD instead of up to 256,
        // avoiding macOS default `ulimit -n = 256` exhaustion while keeping full cross-shard
        // atomicity) or one per-file lock for single flat `.tsv` notebooks.
        let _lock = if read_only {
            None
        } else if single_file {
            Some(FileLock::acquire(path)?)
        } else {
            Some(FileLock::acquire(&path.join("notebook"))?)
        };

        let mut prepared: Vec<(PathBuf, Notebook, usize, usize)> = Vec::with_capacity(targets.len());
        let mut total_added = 0usize;
        let mut total_matched = 0usize;
        let mut all_errors: Vec<String> = Vec::new();

        for (target_path, items) in targets {
            let mut nb = Self::load(&target_path)?;
            let before = nb.len();
            match nb.merge_observations(&items) {
                Ok((added, matched)) => {
                    if !read_only && added > 0 {
                        nb.validate_serializable()?;
                    }
                    total_added += added;
                    total_matched += matched;
                    let persisted = if read_only { before } else { nb.len() };
                    prepared.push((target_path, nb, added, persisted));
                }
                Err(err) => all_errors.push(err),
            }
        }
        if !all_errors.is_empty() {
            return Err(all_errors.join("\n"));
        }
        if !read_only {
            for (target_path, nb, added, _) in &prepared {
                if *added > 0 {
                    nb.save(target_path)?;
                }
            }
        }
        drop(_lock);
        let total_persisted: usize = prepared.iter().map(|(_, _, _, p)| *p).sum();
        Ok((total_added, total_matched, total_persisted))
    }
}

fn read_fetch_head_oids(repo: &GitRepo) -> Result<Vec<GitOid>, String> {
    let fh = repo.git_dir.join("FETCH_HEAD");
    let Some(mut file) = open_bounded_regular_file_opt(&fh, MAX_METADATA_OBJECT_BYTES as u64, "FETCH_HEAD")? else {
        return Ok(Vec::new());
    };
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(|e| format!("read FETCH_HEAD: {e}"))?;
    let want_len = repo.object_format.hex_len();
    let mut out = Vec::new();
    for line in raw.split(|&b| b == b'\n') {
        let tok_bytes = line.split(|&b| b == b'\t' || b == b' ' || b == b'\r').next().unwrap_or(&[]);
        if tok_bytes.len() == want_len {
            if let Ok(tok) = std::str::from_utf8(tok_bytes) {
                if let Ok(oid) = GitOid::from_hex(tok, repo.object_format) {
                    out.push(oid);
                }
            }
        }
    }
    Ok(out)
}

pub(crate) fn peel_tag_chain(repo: &mut GitRepo, start: &GitOid) -> Result<(ObjKind, GitOid), String> {
    let mut cur = *start;
    let mut expected_kind: Option<ObjKind> = None;
    for _ in 0..MAX_TAG_PEEL_DEPTH {
        // Probe type first without reading full body so huge blob refs never hit metadata size caps.
        let (kind, _) = repo.object_info_oid(&cur)?;
        if let Some(exp) = expected_kind {
            if kind != exp {
                return Err(format!("tag target {} declared type {} but actual type is {}", cur.to_hex(), exp.as_str(), kind.as_str()));
            }
        }
        if kind != ObjKind::Tag {
            return Ok((kind, cur));
        }
        let (_, raw) = repo.read_object_oid(&cur)?;
        let (next_oid, declared_kind) = parse_tag_target_oid(&raw, repo.object_format)?;
        expected_kind = Some(declared_kind);
        cur = next_oid;
    }
    Err(format!("tag chain exceeded depth {MAX_TAG_PEEL_DEPTH}"))
}

struct CollectedDigests {
    refs_checked: usize,
    commits: usize,
    trees: usize,
    blobs: usize,
    observed: Vec<(ObjKind, GitOid, B3Digest)>,
}

impl CollectedDigests {
    fn into_report(self, added: usize, matched: usize, total_entries: usize) -> ScanReport {
        ScanReport {
            refs_checked: self.refs_checked,
            commits_checked: self.commits,
            trees_checked: self.trees,
            blobs_checked: self.blobs,
            added,
            matched,
            total_entries,
        }
    }
}

fn collect_repo_digests(repo: &mut GitRepo, allow_shallow: bool) -> Result<CollectedDigests, String> {
    if !allow_shallow && repo.has_shallow_grafts() {
        return Err("repository is a shallow clone (pass without --no-shallow or unshallow first)".into());
    }

    let mut refs = repo.for_each_ref_oid(None)?;
    if repo.head_symref()?.is_none() {
        let head_oid = repo.rev_parse_oid("HEAD")?;
        refs.push(("HEAD".to_owned(), head_oid));
    }
    for oid in read_fetch_head_oids(repo)? {
        match repo.object_info_oid(&oid) {
            Ok(_) => refs.push(("FETCH_HEAD".to_owned(), oid)),
            Err(e) if e.kind == StoreErrorKind::Missing => continue,
            Err(e) => return Err(format!("inspect FETCH_HEAD object {}: {}", oid.to_hex(), e.message)),
        }
    }

    let ctx = ContextKeys::new();
    let mut session = VerifySession::new(allow_shallow);
    let mut standalone_cache = DigestCache::memory_only();
    let mut refs_checked = 0usize;

    for (refname, oid) in &refs {
        let safe_ref = sanitize_for_tty(refname);
        let pin = if refname == "FETCH_HEAD" { None } else { extract_blake3_pin_from_refname(refname)? };
        let (target_kind, target_oid) = peel_tag_chain(repo, oid).map_err(|e| format!("scan ref {safe_ref}: {e}"))?;
        match target_kind {
            ObjKind::Commit => {
                let _ = verify_ref_commit_in_session(repo, &ctx, &safe_ref, &target_oid, pin.as_ref(), true, &mut session)?;
            }
            ObjKind::Tree | ObjKind::Blob => {
                if pin.is_some() {
                    return Err(format!("ref {safe_ref}: pins a BLAKE3 commit digest but points to a {}", target_kind.as_str()));
                }
                hash_standalone_object(repo, &ctx, target_kind, &target_oid, &mut standalone_cache)
                    .map_err(|e| format!("scan {} ref {safe_ref}: {e}", target_kind.as_str()))?;
            }
            ObjKind::Tag => continue,
        }
        refs_checked += 1;
    }

    let mut dedup: BTreeMap<GitOid, (ObjKind, B3Digest)> = BTreeMap::new();
    let (mut commits, mut trees, mut blobs) = (0usize, 0usize, 0usize);
    for (kind, oid, dig) in session.into_cache().iter_computed_digests().chain(standalone_cache.iter_computed_digests()) {
        if kind == ObjKind::Tag {
            continue;
        }
        match dedup.get(&oid) {
            Some(&(prev_kind, _)) if prev_kind != kind => {
                return Err(format!("COLLISION DETECTED: cross-type Git OID {} seen as {} and {}", oid.to_hex(), prev_kind.as_str(), kind.as_str()));
            }
            Some(&(_, prev_dig)) if prev_dig != dig => {
                return Err(Collision { kind, oid, recorded: prev_dig, observed: dig }.to_string());
            }
            Some(_) => {}
            None => {
                match kind {
                    ObjKind::Commit => commits += 1,
                    ObjKind::Tree => trees += 1,
                    ObjKind::Blob => blobs += 1,
                    ObjKind::Tag => {}
                }
                dedup.insert(oid, (kind, dig));
            }
        }
    }
    let observed = dedup.into_iter().map(|(o, (k, d))| (k, o, d)).collect();
    Ok(CollectedDigests { refs_checked, commits, trees, blobs, observed })
}

/// Scan every reachable commit, tree, and blob in `repo` (including `FETCH_HEAD` and
/// non-commit blob/tree refs; 100% read-only toward Git) and verify every computed
/// canonical BLAKE3 digest against `notebook`.
///
/// On any collision, returns `Err` listing all colliding objects and leaves
/// `notebook` untouched (no conflicting or partial entries are added).
pub fn scan_repo(repo: &mut GitRepo, notebook: &mut Notebook, allow_shallow: bool) -> Result<ScanReport, String> {
    let collected = collect_repo_digests(repo, allow_shallow)?;
    let (added, matched) = notebook.merge_observations(&collected.observed)?;
    Ok(collected.into_report(added, matched, notebook.len()))
}

/// Concurrency-safe scan + locked merge-and-persist against `notebook_path`.
/// Reloads the latest on-disk notebook under an exclusive lock before saving so
/// concurrent `git bolt watch` / `fetch` / `scan` processes can never lose updates
/// or miss a collision race.
pub fn scan_repo_to_path(repo: &mut GitRepo, notebook_path: &Path, allow_shallow: bool, read_only: bool) -> Result<ScanReport, String> {
    let collected = collect_repo_digests(repo, allow_shallow)?;
    let (added, matched, merged_total) = Notebook::merge_and_save_locked(notebook_path, &collected.observed, read_only)?;
    let total_entries =
        if Notebook::is_single_file_path(notebook_path) { merged_total } else { Notebook::count_entries_at(notebook_path).unwrap_or(merged_total) };
    Ok(collected.into_report(added, matched, total_entries))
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

    #[test]
    fn merge_and_save_locked_catches_conflicting_concurrent_observations() {
        let dir = env::temp_dir().join(format!("git-bolt-nb-lock-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let nb = dir.join("notebook.tsv");
        let oid = GitOid::Sha1([0x42; 20]);
        Notebook::merge_and_save_locked(&nb, &[(ObjKind::Commit, oid, [0xaa; 32])], false).unwrap();
        let err = Notebook::merge_and_save_locked(&nb, &[(ObjKind::Commit, oid, [0xbb; 32])], false).unwrap_err();
        assert!(err.contains("COLLISION DETECTED"), "err={err}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let existing = dir.join("shared-existing");
            fs::create_dir_all(&existing).unwrap();
            fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
            let nb2 = existing.join("nb.tsv");
            Notebook::merge_and_save_locked(&nb2, &[(ObjKind::Commit, oid, [0xaa; 32])], false).unwrap();
            let mode = fs::metadata(&existing).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "ensure_private_dir must not chmod an already-existing parent dir");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
