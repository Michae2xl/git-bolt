//! Lightweight read-only repository watcher (`git bolt watch`) and safe fetch
//! wrapper (`git bolt fetch`).
//!
//! Purely read-only toward Git: never writes into `.git/objects`, `.git/config`,
//! commits, or signing keys. Watches `.git/HEAD`, `.git/FETCH_HEAD`,
//! `.git/packed-refs`, and `.git/refs/**` via `std::fs` metadata polling (zero
//! platform-specific dependencies) and logs any collision or anchor-tag alarm
//! to stderr and `~/.local/share/git-bolt/ALERTS.log`.

use crate::anchor::verify_all_anchor_tags;
use crate::git::GitRepo;
use crate::notebook::{Notebook, scan_repo_to_path};
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_REFS_DEPTH: usize = 64;

/// Default path for persistent collision/tamper alerts (`~/.local/share/git-bolt/ALERTS.log`).
pub fn default_alert_log_path() -> Result<PathBuf, String> {
    let nb = Notebook::default_path()?;
    let parent = nb.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    Ok(parent.join("ALERTS.log"))
}

fn file_stamp(path: &Path) -> Option<(u64, u128)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
    Some((meta.len(), mtime))
}

fn walk_refs_stamps(base: &Path, dir: &Path, depth: usize, out: &mut BTreeMap<String, (u64, u128)>) {
    if depth > MAX_REFS_DEPTH {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.filter_map(Result::ok) {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            walk_refs_stamps(base, &p, depth + 1, out);
        } else if meta.file_type().is_file() {
            let rel = p.strip_prefix(base).unwrap_or(&p).to_string_lossy().into_owned();
            let mtime = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
            out.insert(rel, (meta.len(), mtime));
        }
    }
}

/// Compute a fast read-only metadata fingerprint of a repository's Git ref state,
/// covering both `git_dir` (worktree-local `HEAD`/`FETCH_HEAD`) and `common_dir`
/// (shared `packed-refs` and `refs/**` in linked worktrees).
pub fn ref_state_fingerprint(git_dir: &Path, common_dir: &Path) -> BTreeMap<String, (u64, u128)> {
    let mut out = BTreeMap::new();
    for top in ["HEAD", "FETCH_HEAD", "packed-refs"] {
        if let Some(st) = file_stamp(&git_dir.join(top)) {
            out.insert(format!("git:{top}"), st);
        }
    }
    walk_refs_stamps(git_dir, &git_dir.join("refs"), 0, &mut out);
    if common_dir != git_dir {
        for top in ["packed-refs", "FETCH_HEAD"] {
            if let Some(st) = file_stamp(&common_dir.join(top)) {
                out.insert(format!("common:{top}"), st);
            }
        }
        let mut common_refs = BTreeMap::new();
        walk_refs_stamps(common_dir, &common_dir.join("refs"), 0, &mut common_refs);
        for (k, v) in common_refs {
            out.insert(format!("common:{k}"), v);
        }
    }
    out
}

/// Append a timestamped alert entry to `alert_log` (`0600` on Unix).
pub fn append_alert_log(alert_log: &Path, repo_path: &Path, message: &str) -> Result<(), String> {
    let parent = alert_log.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("create alert log dir {}: {e}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(alert_log).map_err(|e| format!("open alert log {}: {e}", alert_log.display()))?;
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let flat_msg = message.replace('\n', " | ");
    writeln!(file, "{secs}\t{}\t{flat_msg}", repo_path.display()).map_err(|e| format!("write alert log {}: {e}", alert_log.display()))?;
    file.sync_all().map_err(|e| format!("sync alert log {}: {e}", alert_log.display()))?;
    Ok(())
}

/// Run one concurrency-safe, read-only notebook + anchored-tag verification pass on `repo_path`.
pub fn check_repo_once(repo_path: &Path, nb_path: &Path, read_only: bool, allow_shallow: bool, verify_sig: bool) -> Result<String, String> {
    let mut repo = GitRepo::open(Some(repo_path))?;
    let scan = scan_repo_to_path(&mut repo, nb_path, allow_shallow, read_only)?;
    let tags = verify_all_anchor_tags(&mut repo, true, verify_sig, false, allow_shallow)?;
    Ok(format!(
        "{}: {} commit(s), {} tree(s), {} blob(s) (+{} new, {} matched), {} anchored tag(s) verified",
        repo_path.display(),
        scan.commits_checked,
        scan.trees_checked,
        scan.blobs_checked,
        scan.added,
        scan.matched,
        tags,
    ))
}

/// Watch one or more repositories read-only (or run a single pass when `once` is true).
pub fn watch_repos(
    repos: &[PathBuf],
    nb_path: &Path,
    alert_log: &Path,
    interval: Duration,
    once: bool,
    read_only: bool,
    verify_sig: bool,
) -> Result<(), String> {
    if repos.is_empty() {
        return Err("no repository paths provided to watch".into());
    }
    let mut resolved: Vec<(PathBuf, PathBuf, PathBuf)> = Vec::with_capacity(repos.len());
    for r in repos {
        let opened = GitRepo::open(Some(r))?;
        resolved.push((r.clone(), opened.git_dir, opened.common_dir));
    }

    let run_pass = |repo_path: &Path| -> Result<(), String> {
        match check_repo_once(repo_path, nb_path, read_only, true, verify_sig) {
            Ok(summary) => {
                println!("git-bolt watch: OK {summary}");
                Ok(())
            }
            Err(err) => {
                eprintln!("git-bolt watch: ALERT in {}: {err}", repo_path.display());
                let _ = append_alert_log(alert_log, repo_path, &err);
                Err(format!("{}: {err}", repo_path.display()))
            }
        }
    };

    if once {
        let mut failures = Vec::new();
        for (repo_path, _, _) in &resolved {
            if let Err(e) = run_pass(repo_path) {
                failures.push(e);
            }
        }
        return if failures.is_empty() { Ok(()) } else { Err(failures.join("\n")) };
    }

    let mut last_fp: Vec<BTreeMap<String, (u64, u128)>> = Vec::with_capacity(resolved.len());
    for (repo_path, git_dir, common_dir) in &resolved {
        let _ = run_pass(repo_path);
        last_fp.push(ref_state_fingerprint(git_dir, common_dir));
    }
    println!("git-bolt watch: monitoring {} repo(s) every {}s (read-only toward Git; alerts -> {})", resolved.len(), interval.as_secs(), alert_log.display());
    loop {
        std::thread::sleep(interval);
        for (idx, (repo_path, git_dir, common_dir)) in resolved.iter().enumerate() {
            let fp = ref_state_fingerprint(git_dir, common_dir);
            if fp != last_fp[idx] {
                last_fp[idx] = fp;
                let _ = run_pass(repo_path);
            }
        }
    }
}

/// Resolve an optional alert-log override (`--alert-log` / `$GIT_BOLT_ALERT_LOG` / default).
pub fn resolve_alert_log_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Some(p) = env::var_os("GIT_BOLT_ALERT_LOG").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(p));
    }
    default_alert_log_path()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ref_state_fingerprint_detects_shared_common_dir_updates() {
        let root = env::temp_dir().join(format!("git-bolt-watch-wt-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let git_dir = root.join("wt-git");
        let common_dir = root.join("common-git");
        fs::create_dir_all(git_dir.join("refs")).unwrap();
        fs::create_dir_all(common_dir.join("refs/heads")).unwrap();
        fs::write(git_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        let fp1 = ref_state_fingerprint(&git_dir, &common_dir);
        fs::write(common_dir.join("refs/heads/shared"), format!("{}\n", "a".repeat(40))).unwrap();
        let fp2 = ref_state_fingerprint(&git_dir, &common_dir);
        assert_ne!(fp1, fp2, "linked worktree watch must detect shared common_dir ref updates");
        let _ = fs::remove_dir_all(&root);
    }
}
