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
use crate::chain::{compute_commit_tree_digest_oid, peel_to_commit_oid, verify_commit_chain_oid};
use crate::git::{GitOid, GitRepo, ObjectFormat, resolve_real_git, scrubbed_git_cmd};
use crate::hex::to_hex;
use crate::notebook::{atomic_write_new_file, ensure_private_dir};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub use policy::{
    DEFAULT_LOCKFILE_REL, DEFAULT_POLICY_REL, LOCKFILE_HEADER, LockEntry, POLICY_HEADER, PinScope, PolicyLayer, UnlistedPolicy, WorkflowPin,
    collect_workflow_files, default_user_policy_path, is_valid_repo_segment, normalize_repo_key, parse_lockfile, parse_policy_file, parse_workflow_file,
    parse_workflow_uses_line, validate_remote_spec,
};

/// Default GitHub base URL used to turn `owner/repo` slugs into clone URLs.
pub const DEFAULT_GITHUB_BASE: &str = "https://github.com";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory removed automatically on drop.
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(label: &str) -> Result<Self, String> {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("git-bolt-pins-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        ensure_private_dir(&dir)?;
        Ok(Self(dir))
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

/// Query `git ls-remote --tags` to find ONLY the tag ref(s) pointing to `oid_hex`
/// (annotated `^{}` tags or direct tags), so shallow fetches download only 1–2 tags
/// even on repositories with hundreds of historical releases.
fn discover_matching_tag_refs(real_git: &Path, dir: &Path, remote_url: &str, oid_hex: &str) -> Result<Vec<String>, String> {
    let out = scrubbed_git_cmd(real_git, None)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["ls-remote", "--tags", "--", remote_url])
        .output()
        .map_err(|e| format!("git ls-remote --tags {remote_url}: {e}"))?;
    if !out.status.success() {
        return Err(format!("git ls-remote --tags {} failed: {}", sanitize_for_tty(remote_url), String::from_utf8_lossy(&out.stderr).trim()));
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
        if clean_ref.starts_with("refs/tags/") {
            tags.insert(clean_ref.to_owned());
        }
    }
    Ok(tags.into_iter().collect())
}

/// Fallback when a remote disables unadvertised direct SHA fetch: find any ref matching `oid_hex`.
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
            return Some(refname.strip_suffix("^{}").unwrap_or(refname).to_owned());
        }
    }
    None
}

fn fetch_and_compute(remote_url: &str, oid: GitOid, scope: PinScope, need_signed_tag: bool) -> Result<FetchedPin, String> {
    let real_git = resolve_real_git()?;
    let tmp = TempDirGuard::create("fetch")?;
    init_bare_temp(&real_git, tmp.path(), oid.format())?;
    let oid_hex = oid.to_hex();
    let shallow = scope == PinScope::Tree;

    if need_signed_tag {
        let tag_refs = discover_matching_tag_refs(&real_git, tmp.path(), remote_url, &oid_hex)?;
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
                .map_err(|e| format!("git fetch tags {remote_url}: {e}"))?;
            if !out.status.success() {
                return Err(format!("git fetch tags {} ({oid_hex}) failed: {}", sanitize_for_tty(remote_url), String::from_utf8_lossy(&out.stderr).trim()));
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
            .map_err(|e| format!("git fetch {remote_url}: {e}"))?;
        if !direct.status.success() {
            let mut fb_args: Vec<String> = vec!["fetch".into(), "--force".into(), "--no-tags".into(), "--quiet".into()];
            if shallow {
                fb_args.push("--depth=1".into());
            }
            fb_args.push("--".into());
            fb_args.push(remote_url.to_owned());
            if let Some(matched_ref) = discover_matching_any_ref(&real_git, tmp.path(), remote_url, &oid_hex) {
                fb_args.push(format!("+{matched_ref}:{matched_ref}"));
            } else {
                fb_args.push("refs/heads/*:refs/heads/*".into());
                fb_args.push("refs/tags/*:refs/tags/*".into());
            }
            let fb = scrubbed_git_cmd(&real_git, None)
                .current_dir(tmp.path())
                .env("GIT_TERMINAL_PROMPT", "0")
                .args(&fb_args)
                .output()
                .map_err(|e| format!("git fetch fallback {remote_url}: {e}"))?;
            if !fb.status.success() {
                return Err(format!("git fetch {} ({oid_hex}) failed: {}", sanitize_for_tty(remote_url), String::from_utf8_lossy(&fb.stderr).trim()));
            }
        }
    }

    let mut repo = GitRepo::open(Some(tmp.path()))?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
    let ctx = ContextKeys::new();

    let (digest, anchor_mode) = match scope {
        PinScope::Tree => {
            let td = compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid)
                .map_err(|e| format!("remote {}@{oid_hex}: {}", sanitize_for_tty(remote_url), e.message))?;
            (td, AnchorDigestMode::Tree(td))
        }
        PinScope::Commit => {
            let rep = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, false, true)?;
            if let Some(msg) = rep.status.failure_message() {
                return Err(format!("remote {}@{oid_hex}: {msg}", sanitize_for_tty(remote_url)));
            }
            let cd = rep.digest.ok_or_else(|| format!("remote {}@{oid_hex}: missing computed BLAKE3 commit digest", sanitize_for_tty(remote_url)))?;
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
) -> Result<FetchedPin, String> {
    let key = (url.to_owned(), oid, scope, need_signed_tag);
    if let Some(hit) = computed.get(&key) {
        return Ok(hit.clone());
    }
    let f = fetch_and_compute(url, oid, scope, need_signed_tag)?;
    computed.insert(key, f.clone());
    Ok(f)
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

    // Also verify standalone `.bolt/pins.lock` entries not referenced by workflow files.
    for ((repo, oid), entry) in lock_entries {
        if seen_lock_keys.contains(&(repo.clone(), *oid)) {
            continue;
        }
        let scope = if opts.full_history { PinScope::Commit } else { entry.scope };
        let url = resolve_remote_url(repo, opts).map_err(PinError::policy)?;
        tasks.push(CheckTask {
            loc: DEFAULT_LOCKFILE_REL.to_owned(),
            repo: repo.clone(),
            url,
            oid: *oid,
            scope,
            expected_lock: Some(*entry),
            signed_layers: Vec::new(),
        });
    }

    if !pre_errors.is_empty() {
        let formatted: Vec<String> = pre_errors.into_values().map(|(locs, msg)| format!("{}: {msg}", locs.join(", "))).collect();
        return Err(PinError::policy(formatted.join("\n")));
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

        // If a lockfile entry exists (with either matching or narrower scope, e.g. `--full-history`
        // checking a `tree` lock entry alongside full-history commit fetch), compare at the lock entry's scope.
        if let Some(lock_ent) = task.expected_lock {
            let lock_fetch = get_or_fetch(&mut computed, &task.url, task.oid, lock_ent.scope, false).map_err(PinError::policy)?;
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

        if !task_failed && !task.signed_layers.is_empty() {
            let fetched = get_or_fetch(&mut computed, &task.url, task.oid, task.scope, true).map_err(PinError::policy)?;
            last_observed = Some(fetched.digest);
            if let Err((is_col, tag_err)) = fetched.check_signed_tag(true) {
                if is_col {
                    saw_collision = true;
                }
                let msg = format!("[{}] SIGNED TAG VERIFICATION FAILED on `{}@{}`: {tag_err}", task.signed_layers.join("+"), task.repo, task.oid.to_hex());
                verify_errors.entry((task.repo.clone(), task.oid)).or_insert_with(|| (Vec::new(), msg)).0.push(task.loc.clone());
                task_failed = true;
            } else if let Some(lbl) = &fetched.verified_tag {
                verified_via.push(format!("tag {lbl} [{}]", task.signed_layers.join("+")));
            }
        } else if !task_failed && task.expected_lock.is_some_and(|e| e.scope != task.scope) {
            let full = get_or_fetch(&mut computed, &task.url, task.oid, task.scope, false).map_err(PinError::policy)?;
            last_observed = Some(full.digest);
            verified_via.push(format!("full-history ({})", task.scope.as_str()));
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

    if !verify_errors.is_empty() {
        let formatted: Vec<String> = verify_errors.into_values().map(|(locs, msg)| format!("{}: {msg}", locs.join(", "))).collect();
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
/// - Adds entries for newly referenced SHAs and prunes unreferenced workflow entries.
/// - Preserves standalone lockfile entries? No — lockfile tracks workflow SHA pins cleanly,
///   while verifying still-referenced entries first and **hard-failing with a collision error**
///   (never silently overwriting) if an existing `(repo, oid)` disagrees with remote bytes!
pub fn lock_pins(
    workflow_files: &[PathBuf],
    layers: &[PolicyLayer],
    lockfile_path: &Path,
    check_only: bool,
    opts: &PinOptions,
) -> Result<(usize, usize, usize), PinError> {
    let existing = if fs::symlink_metadata(lockfile_path).is_ok() { parse_lockfile(lockfile_path).map_err(PinError::policy)? } else { BTreeMap::new() };

    let mut desired: BTreeMap<(String, GitOid), LockEntry> = BTreeMap::new();
    let mut computed: HashMap<(String, GitOid, PinScope, bool), FetchedPin> = HashMap::new();
    let mut checked = 0usize;

    for wf in workflow_files {
        for pin in parse_workflow_file(wf).map_err(PinError::policy)? {
            let Some(oid) = pin.git_oid else {
                continue;
            };
            let is_signed_only =
                layers.iter().any(|l| l.signed_tags.contains_key(&pin.repo)) && !layers.iter().any(|l| l.required_pins.contains_key(&pin.repo));
            if is_signed_only {
                continue;
            }
            let scope = if opts.full_history || layers.iter().any(|l| l.required_pins.get(&pin.repo) == Some(&PinScope::Commit)) {
                PinScope::Commit
            } else {
                PinScope::Tree
            };
            let url = resolve_remote_url(&pin.repo, opts).map_err(PinError::policy)?;
            let fetched = get_or_fetch(&mut computed, &url, oid, scope, false).map_err(PinError::policy)?;
            checked += 1;

            let key = (pin.repo.clone(), oid);
            let entry = LockEntry { scope, digest: fetched.digest };
            if let Some(&prev) = existing.get(&key) {
                if prev.scope == entry.scope && prev.digest != entry.digest {
                    return Err(PinError::collision(format!(
                        "COLLISION / DIGEST MISMATCH: refusing to overwrite `{}` entry for `{}@{}` ({}:blake3:{} != {}:blake3:{})",
                        lockfile_path.display(),
                        pin.repo,
                        oid.to_hex(),
                        prev.scope.as_str(),
                        to_hex(&prev.digest),
                        entry.scope.as_str(),
                        to_hex(&entry.digest),
                    )));
                }
            }
            desired.insert(key, entry);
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
