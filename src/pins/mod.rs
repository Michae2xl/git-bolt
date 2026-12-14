//! Read-only GitHub Actions & `.bolt/pins.lock` BLAKE3 pin verification
//! (`git bolt verify pins` & `git bolt lock`).
//!
//! - Workflow YAML files are strictly read-only (zero inline `# blake3:` comments,
//!   keeping Dependabot bumps clean).
//! - Default verification uses `--depth=1` `Bolt-Tree` (`b3_tree`) with `git ls-remote --tags`
//!   tag discovery in ephemeral temp repos (zero 281 MB clones, zero `--cache-dir` surface).
//! - Supports clean `.bolt/policy` (human) + `.bolt/pins.lock` (machine) separation and
//!   additive `--personal` policy overlays (`.git/bolt/policy` + `~/.config/git-bolt/policy`).

pub mod policy;

use crate::anchor::{AnchorDigestMode, verify_signed_anchor_tag_for_commit};
use crate::canonical::{B3Digest, ContextKeys, sanitize_for_tty};
use crate::chain::{ChainErrorKind, CommitmentStatus, compute_commit_tree_digest_oid, peel_to_commit_oid, verify_commit_chain_oid};
use crate::git::{GitOid, GitRepo, ObjectFormat, resolve_real_git, scrubbed_git_cmd};
use crate::hex::to_hex;
use crate::notebook::{FileLock, atomic_write_new_file, refuse_symlink};
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub use policy::{
    DEFAULT_LOCKFILE_REL, DEFAULT_POLICY_REL, LOCKFILE_HEADER, LockEntry, POLICY_HEADER, PinScope, PolicyLayer, UnlistedPolicy, WorkflowPin,
    collect_workflow_files, default_user_policy_path, is_valid_repo_segment, normalize_repo_key, parse_lockfile, parse_policy_file, parse_workflow_file,
    parse_workflow_uses_line, validate_remote_spec,
};

/// Default GitHub base URL used to turn `owner/repo` slugs into clone URLs.
pub const DEFAULT_GITHUB_BASE: &str = "https://github.com";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII exclusive private temporary directory removed automatically on drop.
/// Uses an unpredictable 128-bit BLAKE3-derived suffix and exclusive atomic `mkdir`
/// (`0o700` on Unix) so shared `/tmp` pre-creation attacks or symlink races cannot hijack it.
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(label: &str) -> Result<Self, String> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for attempt in 0u64..32 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0u128, |d| d.as_nanos());
            let mut h1 = RandomState::new().build_hasher();
            h1.write_u64(seq);
            let mut h2 = RandomState::new().build_hasher();
            h2.write_u64(attempt);
            let mut seed = [0u8; 44];
            seed[0..4].copy_from_slice(&pid.to_le_bytes());
            seed[4..12].copy_from_slice(&seq.to_le_bytes());
            seed[12..28].copy_from_slice(&nanos.to_le_bytes());
            seed[28..36].copy_from_slice(&h1.finish().to_le_bytes());
            seed[36..44].copy_from_slice(&h2.finish().to_le_bytes());
            let digest = crate::canonical::hash_with_context_key("git-bolt temp dir 2026-12-14", &seed);
            let dir = base.join(format!("git-bolt-pins-{label}-{}", to_hex(&digest[..16])));

            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut b = fs::DirBuilder::new();
                b.mode(0o700);
                b
            };
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            match builder.create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("create exclusive temp dir {}: {e}", dir.display())),
            }
        }
        Err("failed to create exclusive temporary directory after 32 attempts".into())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Distinct error classification so CI/users immediately separate routine Dependabot
/// bumps (`PolicyOrMissing`, exit code 1) from cryptographic attacks (`Collision`, exit code 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinFailureKind {
    PolicyOrMissing,
    Collision,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinError {
    pub kind: PinFailureKind,
    pub message: String,
}

impl PinError {
    pub fn policy(msg: impl Into<String>) -> Self {
        Self { kind: PinFailureKind::PolicyOrMissing, message: msg.into() }
    }

    pub fn collision(msg: impl Into<String>) -> Self {
        Self { kind: PinFailureKind::Collision, message: msg.into() }
    }
}

impl std::fmt::Display for PinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

/// Runtime options for [`verify_pins`] and [`lock_pins`].
#[derive(Clone, Debug)]
pub struct PinOptions {
    pub github_base: String,
    pub remote_map: BTreeMap<String, String>,
    pub allow_custom_remotes: bool,
    /// Force full-history `Bolt-Commit` verification on every pin (overrides `tree` scope).
    pub full_history: bool,
    /// Explicit CLI override for `unlisted` policy (`None` = use additive policy layers).
    pub unlisted_override: Option<UnlistedPolicy>,
}

impl Default for PinOptions {
    fn default() -> Self {
        Self {
            github_base: DEFAULT_GITHUB_BASE.to_owned(),
            remote_map: BTreeMap::new(),
            allow_custom_remotes: false,
            full_history: false,
            unlisted_override: None,
        }
    }
}

/// Summary returned by a clean [`verify_pins`] run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinVerifyReport {
    pub files_scanned: usize,
    pub pins_verified: usize,
    pub pins_skipped_unlisted: usize,
    pub unique_commits_checked: usize,
    pub verified_lines: Vec<String>,
}

#[derive(Clone, Debug)]
struct FetchedPin {
    digest: B3Digest,
    verified_tag: Option<String>,
    tag_error: Option<String>,
    tag_collision: bool,
}

impl FetchedPin {
    fn check_signed_tag(&self, need_signed_tag: bool) -> Result<(), (bool, String)> {
        if need_signed_tag && self.verified_tag.is_none() {
            return Err((self.tag_collision, self.tag_error.clone().unwrap_or_else(|| "no verified signed BLAKE3 anchor tag found".into())));
        }
        Ok(())
    }
}

fn resolve_remote_url(repo: &str, opts: &PinOptions) -> Result<String, String> {
    let norm = normalize_repo_key(repo);
    if let Some((_, mapped)) = opts.remote_map.iter().find(|(k, _)| normalize_repo_key(k) == norm) {
        return Ok(mapped.clone());
    }
    validate_remote_spec(repo, opts.allow_custom_remotes)?;
    if repo.contains("://") {
        return Ok(repo.to_owned());
    }
    let base = opts.github_base.trim_end_matches('/');
    Ok(format!("{base}/{norm}.git"))
}

fn init_bare_temp(real_git: &Path, dir: &Path, fmt: ObjectFormat) -> Result<(), String> {
    let init_args: Vec<&str> = match fmt {
        ObjectFormat::Sha1 => vec!["init", "--bare", "--quiet"],
        ObjectFormat::Sha256 => vec!["init", "--bare", "--object-format=sha256", "--quiet"],
    };
    let out = scrubbed_git_cmd(real_git, None)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(&init_args)
        .output()
        .map_err(|e| format!("git init --bare: {e}"))?;
    if !out.status.success() {
        return Err(format!("git init --bare failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(())
}

fn is_safe_remote_refname(refname: &str) -> bool {
    !refname.is_empty()
        && !refname.starts_with('-')
        && !refname.contains("..")
        && !refname.contains('*')
        && !refname.contains(':')
        && !refname.contains("@{")
        && !refname.ends_with('/')
        && !refname.ends_with('.')
        && !refname.ends_with(".lock")
        && !refname.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b'?' | b'[' | b'\\'))
}

/// Query `git ls-remote --tags` to find ONLY the tag ref(s) pointing to `oid_hex`
/// (annotated `^{}` tags or direct tags), so shallow fetches download only 1–2 tags
/// even on repositories with hundreds of historical releases.
fn discover_matching_tag_refs(real_git: &Path, dir: &Path, remote_url: &str, oid_hex: &str) -> Result<Vec<String>, String> {
    let out = scrubbed_git_cmd(real_git, None)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["ls-remote", "--tags", "--", remote_url])
        .output()
        .map_err(|e| format!("git ls-remote --tags {}: {e}", sanitize_for_tty(remote_url)))?;
    if !out.status.success() {
        return Err(format!("git ls-remote --tags {} failed: {}", sanitize_for_tty(remote_url), sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim())));
    }
    let mut tags = BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((sha, refname)) = line.split_once('\t') else {
            continue;
        };
        if sha != oid_hex {
            continue;
        }
        let clean_ref = refname.strip_suffix("^{}").unwrap_or(refname);
        if clean_ref.starts_with("refs/tags/") && is_safe_remote_refname(clean_ref) {
            tags.insert(clean_ref.to_owned());
        }
    }
    Ok(tags.into_iter().collect())
}

/// Fallback when a remote disables unadvertised direct SHA fetch: find any branch/tag ref matching `oid_hex`.
fn discover_matching_any_ref(real_git: &Path, dir: &Path, remote_url: &str, oid_hex: &str) -> Option<String> {
    let out = scrubbed_git_cmd(real_git, None).current_dir(dir).env("GIT_TERMINAL_PROMPT", "0").args(["ls-remote", "--", remote_url]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((sha, refname)) = line.split_once('\t') else {
            continue;
        };
        if sha == oid_hex {
            let clean = refname.strip_suffix("^{}").unwrap_or(refname);
            if (clean.starts_with("refs/heads/") || clean.starts_with("refs/tags/")) && is_safe_remote_refname(clean) {
                return Some(clean.to_owned());
            }
        }
    }
    None
}

fn fetch_and_compute(remote_url: &str, oid: GitOid, scope: PinScope, need_signed_tag: bool) -> Result<FetchedPin, PinError> {
    let real_git = resolve_real_git().map_err(PinError::policy)?;
    let tmp = TempDirGuard::create("fetch").map_err(PinError::policy)?;
    init_bare_temp(&real_git, tmp.path(), oid.format()).map_err(PinError::policy)?;
    let oid_hex = oid.to_hex();
    let shallow = scope == PinScope::Tree;

    if need_signed_tag {
        let tag_refs = discover_matching_tag_refs(&real_git, tmp.path(), remote_url, &oid_hex).map_err(PinError::policy)?;
        if !tag_refs.is_empty() {
            let mut args: Vec<String> = vec!["fetch".into(), "--no-tags".into(), "--quiet".into()];
            if shallow {
                args.push("--depth=1".into());
            }
            args.push("--".into());
            args.push(remote_url.to_owned());
            for tr in &tag_refs {
                args.push(format!("+{tr}:{tr}"));
            }
            let out = scrubbed_git_cmd(&real_git, None)
                .current_dir(tmp.path())
                .env("GIT_TERMINAL_PROMPT", "0")
                .args(&args)
                .output()
                .map_err(|e| PinError::policy(format!("git fetch tags {}: {e}", sanitize_for_tty(remote_url))))?;
            if !out.status.success() {
                return Err(PinError::policy(format!(
                    "git fetch tags {} ({oid_hex}) failed: {}",
                    sanitize_for_tty(remote_url),
                    sanitize_for_tty(String::from_utf8_lossy(&out.stderr).trim())
                )));
            }
        }
    }

    let has_oid = scrubbed_git_cmd(&real_git, None)
        .current_dir(tmp.path())
        .args(["cat-file", "-e", &format!("{oid_hex}^{{commit}}")])
        .output()
        .is_ok_and(|o| o.status.success());

    if !has_oid {
        let mut args: Vec<&str> = vec!["fetch", "--no-tags", "--quiet"];
        if shallow {
            args.push("--depth=1");
        }
        args.extend(["--", remote_url, &oid_hex]);
        let direct = scrubbed_git_cmd(&real_git, None)
            .current_dir(tmp.path())
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(&args)
            .output()
            .map_err(|e| PinError::policy(format!("git fetch {}: {e}", sanitize_for_tty(remote_url))))?;
        if !direct.status.success() {
            let mut fb_args: Vec<String> = vec!["fetch".into(), "--force".into(), "--no-tags".into(), "--quiet".into()];
            if shallow {
                fb_args.push("--depth=1".into());
            }
            fb_args.push("--".into());
            fb_args.push(remote_url.to_owned());
            if let Some(matched_ref) = discover_matching_any_ref(&real_git, tmp.path(), remote_url, &oid_hex) {
                fb_args.push(format!("+{matched_ref}:refs/bolt-tmp/target"));
            } else {
                fb_args.push("refs/heads/*:refs/bolt-tmp/heads/*".into());
                fb_args.push("refs/tags/*:refs/bolt-tmp/tags/*".into());
            }
            let fb = scrubbed_git_cmd(&real_git, None)
                .current_dir(tmp.path())
                .env("GIT_TERMINAL_PROMPT", "0")
                .args(&fb_args)
                .output()
                .map_err(|e| PinError::policy(format!("git fetch fallback {}: {e}", sanitize_for_tty(remote_url))))?;
            if !fb.status.success() {
                return Err(PinError::policy(format!(
                    "git fetch {} ({oid_hex}) failed: {}",
                    sanitize_for_tty(remote_url),
                    sanitize_for_tty(String::from_utf8_lossy(&fb.stderr).trim())
                )));
            }
        }
    }

    let mut repo = GitRepo::open(Some(tmp.path())).map_err(PinError::policy)?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid)
        .map_err(|e| if e.kind == ChainErrorKind::Mismatch { PinError::collision(e.message) } else { PinError::policy(e.message) })?;
    let ctx = ContextKeys::new();

    let (digest, anchor_mode) = match scope {
        PinScope::Tree => {
            let td = compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid).map_err(|e| {
                let msg = format!("remote {}@{oid_hex}: {}", sanitize_for_tty(remote_url), e.message);
                if e.kind == ChainErrorKind::Mismatch { PinError::collision(msg) } else { PinError::policy(msg) }
            })?;
            (td, AnchorDigestMode::Tree(td))
        }
        PinScope::Commit => {
            let rep = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, false, true).map_err(|e| {
                let msg = format!("remote {}@{oid_hex}: {}", sanitize_for_tty(remote_url), e.message);
                if e.kind == ChainErrorKind::Mismatch { PinError::collision(msg) } else { PinError::policy(msg) }
            })?;
            match &rep.status {
                CommitmentStatus::DigestMismatch { message } => {
                    return Err(PinError::collision(format!("remote {}@{oid_hex}: {message}", sanitize_for_tty(remote_url))));
                }
                other if other.failure_message().is_some() => {
                    return Err(PinError::policy(format!("remote {}@{oid_hex}: {}", sanitize_for_tty(remote_url), other.failure_message().unwrap())));
                }
                _ => {}
            }
            let cd = rep
                .digest
                .ok_or_else(|| PinError::policy(format!("remote {}@{oid_hex}: missing computed BLAKE3 commit digest", sanitize_for_tty(remote_url))))?;
            (cd, AnchorDigestMode::Commit(cd))
        }
    };

    if !need_signed_tag {
        return Ok(FetchedPin { digest, verified_tag: None, tag_error: None, tag_collision: false });
    }

    match verify_signed_anchor_tag_for_commit(&mut repo, &commit_oid, anchor_mode) {
        Ok(label) => Ok(FetchedPin { digest, verified_tag: Some(label), tag_error: None, tag_collision: false }),
        Err(e) => {
            let is_col = e.contains("COLLISION / DIGEST MISMATCH");
            Ok(FetchedPin { digest, verified_tag: None, tag_error: Some(e), tag_collision: is_col })
        }
    }
}

fn get_or_fetch(
    computed: &mut HashMap<(String, GitOid, PinScope, bool), FetchedPin>,
    url: &str,
    oid: GitOid,
    scope: PinScope,
    need_signed_tag: bool,
) -> Result<FetchedPin, PinError> {
    let key = (url.to_owned(), oid, scope, need_signed_tag);
    if let Some(hit) = computed.get(&key) {
        return Ok(hit.clone());
    }
    let f = fetch_and_compute(url, oid, scope, need_signed_tag)?;
    computed.insert(key, f.clone());
    Ok(f)
}

/// Shared effective-scope derivation used identically by both `verify_pins` and `lock_pins`:
/// returns `Commit` whenever `--full-history` is set or any policy layer demands `commit`
/// via either `pin` or `signed-tag`.
fn effective_policy_scope(repo: &str, layers: &[PolicyLayer], full_history: bool) -> PinScope {
    if full_history || layers.iter().any(|l| l.required_pins.get(repo) == Some(&PinScope::Commit) || l.signed_tags.get(repo) == Some(&PinScope::Commit)) {
        PinScope::Commit
    } else {
        PinScope::Tree
    }
}

/// Evaluate all workflow `uses:` pins and standalone lockfile entries against one or more
/// additive [`PolicyLayer`]s (repo `.bolt/policy`, plus optional `.git/bolt/policy` and
/// `~/.config/git-bolt/policy` when `--personal` is enabled).
pub fn verify_pins(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lock_entries: &BTreeMap<(String, GitOid), LockEntry>,
    opts: &PinOptions,
) -> Result<PinVerifyReport, PinError> {
    let mut wf_pins = Vec::new();
    let mut files_scanned = 0usize;
    for wf in workflow_files {
        wf_pins.extend(parse_workflow_file(wf).map_err(PinError::policy)?);
        files_scanned += 1;
    }

    let effective_unlisted = opts.unlisted_override.unwrap_or_else(|| {
        if layers.is_empty() || layers.iter().any(|l| l.unlisted == UnlistedPolicy::Error) { UnlistedPolicy::Error } else { UnlistedPolicy::Ignore }
    });

    let mut pre_errors: BTreeMap<(String, String), (Vec<String>, String)> = BTreeMap::new();
    let mut skipped_unlisted = 0usize;

    struct CheckTask {
        loc: String,
        repo: String,
        url: String,
        oid: GitOid,
        scope: PinScope,
        expected_lock: Option<LockEntry>,
        /// Policy layer labels requiring a Git-verified signed anchor tag.
        signed_layers: Vec<String>,
    }
    let mut tasks: Vec<CheckTask> = Vec::new();
    let mut seen_lock_keys: BTreeSet<(String, GitOid)> = BTreeSet::new();

    for pin in &wf_pins {
        let loc = format!("{}:{}", pin.source.display(), pin.line_no);
        let mut signed_layers: Vec<String> = Vec::new();
        let mut req_scope = if opts.full_history { PinScope::Commit } else { PinScope::Tree };
        let mut explicitly_governed = false;

        for layer in layers {
            if let Some(&sc) = layer.signed_tags.get(&pin.repo) {
                explicitly_governed = true;
                signed_layers.push(layer.label.clone());
                if sc == PinScope::Commit {
                    req_scope = PinScope::Commit;
                }
            }
            if let Some(&sc) = layer.required_pins.get(&pin.repo) {
                explicitly_governed = true;
                if sc == PinScope::Commit {
                    req_scope = PinScope::Commit;
                }
            }
        }

        let Some(oid) = pin.git_oid else {
            if explicitly_governed || effective_unlisted == UnlistedPolicy::Error {
                let msg = format!("UNPINNED REF: `{}@{}` must pin a full 40/64-hex commit SHA", pin.repo, sanitize_for_tty(&pin.git_ref));
                pre_errors.entry((pin.repo.clone(), pin.git_ref.clone())).or_insert_with(|| (Vec::new(), msg)).0.push(loc);
            } else {
                skipped_unlisted += 1;
            }
            continue;
        };

        let lock_hit = lock_entries.get(&(pin.repo.clone(), oid)).copied();
        if let Some(le) = lock_hit {
            seen_lock_keys.insert((pin.repo.clone(), oid));
            explicitly_governed = true;
            if le.scope == PinScope::Commit {
                req_scope = PinScope::Commit;
            }
        }

        if !explicitly_governed {
            if effective_unlisted == UnlistedPolicy::Ignore {
                skipped_unlisted += 1;
                continue;
            }
            let msg = format!(
                "UNLISTED / MISSING PIN: no `.bolt/policy` signed-tag rule or `.bolt/pins.lock` entry for `{}@{}` (run `git bolt lock` to pin, or add a `signed-tag` rule)",
                pin.repo,
                oid.to_hex()
            );
            pre_errors.entry((pin.repo.clone(), oid.to_hex())).or_insert_with(|| (Vec::new(), msg)).0.push(loc);
            continue;
        }

        let needs_lock = signed_layers.is_empty() || layers.iter().any(|l| l.required_pins.contains_key(&pin.repo));
        if needs_lock && lock_hit.is_none() {
            let msg = format!(
                "MISSING PIN: no recorded digest in `.bolt/pins.lock` for `{}@{}` (if this is a routine Dependabot bump, inspect the commit and run `git bolt lock`)",
                pin.repo,
                oid.to_hex()
            );
            pre_errors.entry((pin.repo.clone(), oid.to_hex())).or_insert_with(|| (Vec::new(), msg)).0.push(loc);
            continue;
        }
        if let Some(le) = lock_hit {
            if req_scope == PinScope::Commit && le.scope == PinScope::Tree && needs_lock {
                let msg = format!(
                    "MISSING PIN: policy requires full-history `commit` pin for `{}@{}` but `.bolt/pins.lock` only holds a `tree` pin (run `git bolt lock`)",
                    pin.repo,
                    oid.to_hex()
                );
                pre_errors.entry((pin.repo.clone(), oid.to_hex())).or_insert_with(|| (Vec::new(), msg)).0.push(loc);
                continue;
            }
        }

        let url = resolve_remote_url(&pin.repo, opts).map_err(PinError::policy)?;
        tasks.push(CheckTask { loc, repo: pin.repo.clone(), url, oid, scope: req_scope, expected_lock: lock_hit, signed_layers });
    }

    // Also verify standalone `.bolt/pins.lock` entries not referenced by workflow files,
    // applying the exact same policy layers (`signed-tag`, `pin commit`, `--full-history`)!
    for ((repo, oid), entry) in lock_entries {
        if seen_lock_keys.contains(&(repo.clone(), *oid)) {
            continue;
        }
        let mut signed_layers: Vec<String> = Vec::new();
        for layer in layers {
            if layer.signed_tags.contains_key(repo) {
                signed_layers.push(layer.label.clone());
            }
        }
        let mut req_scope = effective_policy_scope(repo, layers, opts.full_history);
        if entry.scope == PinScope::Commit {
            req_scope = PinScope::Commit;
        }
        if req_scope == PinScope::Commit && entry.scope == PinScope::Tree && signed_layers.is_empty() {
            let msg = format!(
                "MISSING PIN: policy/`--full-history` requires full-history `commit` pin for standalone `{repo}@{}` but `.bolt/pins.lock` only holds a `tree` pin",
                oid.to_hex()
            );
            pre_errors.entry((repo.clone(), oid.to_hex())).or_insert_with(|| (Vec::new(), msg)).0.push(DEFAULT_LOCKFILE_REL.to_owned());
            continue;
        }
        let url = resolve_remote_url(repo, opts).map_err(PinError::policy)?;
        tasks.push(CheckTask {
            loc: DEFAULT_LOCKFILE_REL.to_owned(),
            repo: repo.clone(),
            url,
            oid: *oid,
            scope: req_scope,
            expected_lock: Some(*entry),
            signed_layers,
        });
    }

    let mut computed: HashMap<(String, GitOid, PinScope, bool), FetchedPin> = HashMap::new();
    let mut verify_errors: BTreeMap<(String, GitOid), (Vec<String>, String)> = BTreeMap::new();
    let mut saw_collision = false;
    let mut verified_lines: Vec<String> = Vec::new();
    let mut verified_logged: BTreeSet<(String, GitOid)> = BTreeSet::new();
    let mut verified = 0usize;

    for task in tasks {
        let mut last_observed: Option<B3Digest> = None;
        let mut verified_via: Vec<String> = Vec::new();
        let mut task_failed = false;

        if let Some(lock_ent) = task.expected_lock {
            match get_or_fetch(&mut computed, &task.url, task.oid, lock_ent.scope, false) {
                Err(err) => {
                    if err.kind == PinFailureKind::Collision {
                        saw_collision = true;
                    }
                    verify_errors.entry((task.repo.clone(), task.oid)).or_insert_with(|| (Vec::new(), err.message)).0.push(task.loc.clone());
                    task_failed = true;
                }
                Ok(lock_fetch) => {
                    let observed = lock_fetch.digest;
                    let expected = lock_ent.digest;
                    last_observed = Some(observed);
                    if observed != expected {
                        saw_collision = true;
                        let msg = format!(
                            "COLLISION / DIGEST MISMATCH on `{}@{}` ({}): locked blake3:{}, fetched blake3:{}",
                            task.repo,
                            task.oid.to_hex(),
                            lock_ent.scope.as_str(),
                            to_hex(&expected),
                            to_hex(&observed),
                        );
                        verify_errors.entry((task.repo.clone(), task.oid)).or_insert_with(|| (Vec::new(), msg)).0.push(task.loc.clone());
                        task_failed = true;
                    } else {
                        verified_via.push(format!("pins.lock ({})", lock_ent.scope.as_str()));
                    }
                }
            }
        }

        if !task_failed && !task.signed_layers.is_empty() {
            match get_or_fetch(&mut computed, &task.url, task.oid, task.scope, true) {
                Err(err) => {
                    if err.kind == PinFailureKind::Collision {
                        saw_collision = true;
                    }
                    verify_errors.entry((task.repo.clone(), task.oid)).or_insert_with(|| (Vec::new(), err.message)).0.push(task.loc.clone());
                    task_failed = true;
                }
                Ok(fetched) => {
                    last_observed = Some(fetched.digest);
                    if let Err((is_col, tag_err)) = fetched.check_signed_tag(true) {
                        if is_col {
                            saw_collision = true;
                        }
                        let msg =
                            format!("[{}] SIGNED TAG VERIFICATION FAILED on `{}@{}`: {tag_err}", task.signed_layers.join("+"), task.repo, task.oid.to_hex());
                        verify_errors.entry((task.repo.clone(), task.oid)).or_insert_with(|| (Vec::new(), msg)).0.push(task.loc.clone());
                        task_failed = true;
                    } else if let Some(lbl) = &fetched.verified_tag {
                        verified_via.push(format!("tag {lbl} [{}]", task.signed_layers.join("+")));
                    }
                }
            }
        }

        if task_failed {
            continue;
        }
        verified += 1;
        if verified_logged.insert((task.repo.clone(), task.oid)) {
            if let Some(obs) = last_observed {
                let oid_hex = task.oid.to_hex();
                let b3_hex = to_hex(&obs);
                verified_lines.push(format!(
                    "  OK {}@{} <- {} [{}:blake3:{}...]",
                    task.repo,
                    &oid_hex[..12],
                    verified_via.join(" + "),
                    task.scope.as_str(),
                    &b3_hex[..12]
                ));
            }
        }
    }

    if !pre_errors.is_empty() || !verify_errors.is_empty() {
        let mut formatted: Vec<String> = Vec::with_capacity(pre_errors.len() + verify_errors.len());
        // Report collisions/verification errors first so exit code 2 and collision diagnostics
        // are never masked by earlier policy/missing-pin errors.
        for (locs, msg) in verify_errors.into_values() {
            formatted.push(format!("{}: {msg}", locs.join(", ")));
        }
        for (locs, msg) in pre_errors.into_values() {
            formatted.push(format!("{}: {msg}", locs.join(", ")));
        }
        return Err(if saw_collision { PinError::collision(formatted.join("\n")) } else { PinError::policy(formatted.join("\n")) });
    }

    let unique_commits: BTreeSet<(String, GitOid)> = computed.keys().map(|(u, o, _, _)| (u.clone(), *o)).collect();
    Ok(PinVerifyReport {
        files_scanned,
        pins_verified: verified,
        pins_skipped_unlisted: skipped_unlisted,
        unique_commits_checked: unique_commits.len(),
        verified_lines,
    })
}

/// Compute and atomically update `.bolt/pins.lock` for all non-signed-tag SHA-pinned
/// workflow `uses:` lines (never touching `.github/workflows/*.yml`).
///
/// - Preserves standalone lockfile entries for repos not present in workflows, adds newly
///   referenced workflow SHAs, and prunes stale SHAs of workflow repos.
/// - Acquires an exclusive lock when writing, refuses symlinked `.bolt/` parent dirs, and
///   verifies existing entries at their recorded scope **even when scope changes** — refusing
///   to overwrite a differing digest (exit code `2`) or silently downgrade `commit` to `tree`.
pub fn lock_pins(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lockfile_path: &Path,
    check_only: bool,
    opts: &PinOptions,
) -> Result<(usize, usize, usize), PinError> {
    if let Some(parent) = lockfile_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        refuse_symlink(parent).map_err(PinError::policy)?;
    }
    let _lock = if check_only { None } else { Some(FileLock::acquire(lockfile_path).map_err(PinError::policy)?) };
    let existing = if fs::symlink_metadata(lockfile_path).is_ok() { parse_lockfile(lockfile_path).map_err(PinError::policy)? } else { BTreeMap::new() };

    let mut desired: BTreeMap<(String, GitOid), LockEntry> = BTreeMap::new();
    let mut workflow_repos: BTreeSet<String> = BTreeSet::new();
    let mut computed: HashMap<(String, GitOid, PinScope, bool), FetchedPin> = HashMap::new();
    let mut checked = 0usize;

    for wf in workflow_files {
        for pin in parse_workflow_file(wf).map_err(PinError::policy)? {
            let Some(oid) = pin.git_oid else {
                continue;
            };
            workflow_repos.insert(pin.repo.clone());
            let is_signed_only =
                layers.iter().any(|l| l.signed_tags.contains_key(&pin.repo)) && !layers.iter().any(|l| l.required_pins.contains_key(&pin.repo));
            if is_signed_only {
                continue;
            }
            let scope = effective_policy_scope(&pin.repo, layers, opts.full_history);
            let url = resolve_remote_url(&pin.repo, opts).map_err(PinError::policy)?;
            let fetched = get_or_fetch(&mut computed, &url, oid, scope, false)?;
            checked += 1;

            let key = (pin.repo.clone(), oid);
            let entry = LockEntry { scope, digest: fetched.digest };
            if let Some(&prev) = existing.get(&key) {
                // Always verify against the previously recorded scope even when upgrading scope!
                let observed_prev = if prev.scope == entry.scope { entry.digest } else { get_or_fetch(&mut computed, &url, oid, prev.scope, false)?.digest };
                if observed_prev != prev.digest {
                    return Err(PinError::collision(format!(
                        "COLLISION / DIGEST MISMATCH: refusing to overwrite `{}` entry for `{}@{}` ({}:blake3:{} != {}:blake3:{})",
                        lockfile_path.display(),
                        pin.repo,
                        oid.to_hex(),
                        prev.scope.as_str(),
                        to_hex(&prev.digest),
                        prev.scope.as_str(),
                        to_hex(&observed_prev),
                    )));
                }
                if prev.scope == PinScope::Commit && entry.scope == PinScope::Tree {
                    return Err(PinError::policy(format!(
                        "refusing to downgrade `{}` entry for `{}@{}` from `commit` to `tree` (pass `--full-history` or set `pin {} commit`)",
                        lockfile_path.display(),
                        pin.repo,
                        oid.to_hex(),
                        pin.repo
                    )));
                }
            }
            desired.insert(key, entry);
        }
    }

    // Preserve standalone lockfile entries for repositories not referenced by any workflow file.
    for (k, &v) in &existing {
        if !workflow_repos.contains(&k.0) {
            desired.entry(k.clone()).or_insert(v);
        }
    }

    let added = desired.iter().filter(|(k, v)| existing.get(*k) != Some(*v)).count();
    let pruned = existing.keys().filter(|k| !desired.contains_key(*k)).count();
    if !check_only && (added > 0 || pruned > 0 || fs::symlink_metadata(lockfile_path).is_err()) {
        if let Some(parent) = lockfile_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|e| PinError::policy(format!("create lockfile dir {}: {e}", parent.display())))?;
        }
        atomic_write_new_file(lockfile_path, false, |w| {
            writeln!(w, "{LOCKFILE_HEADER}").map_err(|e| format!("write lockfile header: {e}"))?;
            for ((repo, oid), entry) in &desired {
                writeln!(w, "{repo}\t{}\t{}:blake3:{}", oid.to_hex(), entry.scope.as_str(), to_hex(&entry.digest))
                    .map_err(|e| format!("write lockfile entry: {e}"))?;
            }
            Ok(())
        })
        .map_err(PinError::policy)?;
    }

    Ok((checked, added, pruned))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_uses_parser_handles_pinned_floating_subpath_quoted_and_rejects_malformed() {
        let p = Path::new(".github/workflows/ci.yml");
        let sha = "a".repeat(40);

        let pin = parse_workflow_uses_line(p, 10, &format!("      - uses: Actions/Checkout@{sha} # v4.2.2")).unwrap().unwrap();
        assert_eq!(pin.repo, "actions/checkout");
        assert_eq!(pin.subpath, None);
        assert_eq!(pin.git_oid, Some(GitOid::Sha1([0xaa; 20])));

        let rw = parse_workflow_uses_line(p, 11, &format!("    uses: 'my-org/shared/.github/workflows/ci.yml@{sha}'")).unwrap().unwrap();
        assert_eq!(rw.repo, "my-org/shared");
        assert_eq!(rw.subpath.as_deref(), Some(".github/workflows/ci.yml"));

        let floating = parse_workflow_uses_line(p, 12, "      - uses: actions/checkout@v4").unwrap().unwrap();
        assert_eq!(floating.git_oid, None);

        assert!(parse_workflow_uses_line(p, 13, "      - uses: ./local-action").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 14, "      - uses: docker://alpine:3.20").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 15, "      # uses: actions/checkout@v4").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 16, "      - run: echo \"uses\"").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 17, &format!("      - uses: -evil/repo@{sha}")).is_err());
    }
}
