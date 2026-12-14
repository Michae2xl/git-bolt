//! Read-only GitHub Actions `uses:` and `.bolt.lock` BLAKE3 pin verification
//! (`git bolt check-pins` & `git bolt pin-workflows`).
//!
//! Protects cross-repository SHA-1/SHA-256 pins (reusable workflows, Actions,
//! submodules, and external Git dependencies) against SHA1DC-evading collisions
//! with zero commit mutation, zero `contents: write` CI permissions, and zero
//! remote transparency servers.

use crate::canonical::{B3Digest, ContextKeys, sanitize_for_tty};
use crate::chain::{peel_to_commit_oid, verify_commit_chain_oid};
use crate::git::{GitOid, GitRepo, ObjectFormat, resolve_real_git, scrubbed_git_cmd};
use crate::hex::{agree, decode_lower_hex, to_hex};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Header line required at the top of `.bolt.lock` files.
pub const LOCKFILE_HEADER: &str = "# git-bolt-pins-v1";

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
        fs::create_dir_all(&dir).map_err(|e| format!("create temp dir {}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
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

/// A parsed external Git pin from a workflow YAML `uses:` line or `.bolt.lock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinSpec {
    pub source: PathBuf,
    pub line_no: usize,
    pub repo: String,
    pub subpath: Option<String>,
    pub git_ref: String,
    pub git_oid: Option<GitOid>,
    pub expected_blake3: Option<B3Digest>,
}

/// Verification options for [`check_pins`] and [`pin_workflow_files`].
#[derive(Clone, Debug)]
pub struct PinOptions {
    pub github_base: String,
    pub remote_map: BTreeMap<String, String>,
    pub allow_unpinned: bool,
    /// Allow non-HTTPS schemes (`file://`, `http://`, `ssh://`) inside `.bolt.lock`
    /// (default `false` to prevent SSRF / local-file fetches from untrusted PR lockfiles;
    /// operator-supplied `--map` entries always remain allowed).
    pub allow_unsafe_remotes: bool,
}

impl Default for PinOptions {
    fn default() -> Self {
        Self { github_base: DEFAULT_GITHUB_BASE.to_owned(), remote_map: BTreeMap::new(), allow_unpinned: false, allow_unsafe_remotes: false }
    }
}

/// Summary returned by a clean [`check_pins`] run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinCheckReport {
    pub files_scanned: usize,
    pub pins_verified: usize,
    pub pins_unpinned: usize,
    pub unique_commits_fetched: usize,
}

/// Validate a GitHub `owner` or `repo` path segment strictly.
pub fn is_valid_repo_segment(seg: &str) -> bool {
    !seg.is_empty() && seg != "." && seg != ".." && !seg.starts_with('-') && seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn validate_remote_spec(spec: &str, allow_unsafe_remotes: bool) -> Result<(), String> {
    if spec.is_empty() || spec.starts_with('-') || spec.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(format!("invalid remote repository specifier {:?}", sanitize_for_tty(spec)));
    }
    if spec.starts_with("https://") {
        return Ok(());
    }
    if spec.starts_with("http://") || spec.starts_with("file://") || spec.starts_with("ssh://") {
        if allow_unsafe_remotes {
            return Ok(());
        }
        return Err(format!("refusing non-HTTPS remote specifier {:?} (pass --allow-local-remotes or --map to opt in)", sanitize_for_tty(spec)));
    }
    let parts: Vec<&str> = spec.split('/').collect();
    if parts.len() == 2 && is_valid_repo_segment(parts[0]) && is_valid_repo_segment(parts[1]) {
        return Ok(());
    }
    Err(format!("unsupported remote repository specifier {:?} (expected `owner/repo` or `https://...`)", sanitize_for_tty(spec)))
}

fn parse_oid_auto(raw: &str) -> Option<GitOid> {
    match raw.len() {
        40 => GitOid::from_hex(raw, ObjectFormat::Sha1).ok(),
        64 => GitOid::from_hex(raw, ObjectFormat::Sha256).ok(),
        _ => None,
    }
}

fn parse_comment_blake3(comment: &str) -> Result<Option<B3Digest>, String> {
    let mut found: Option<B3Digest> = None;
    for raw_tok in comment.split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']')) {
        if let Some(hex) = raw_tok.strip_prefix("blake3:") {
            let dig = decode_lower_hex::<32>(hex).map_err(|e| format!("malformed `blake3:` pin in comment ({raw_tok:?}): {e}"))?;
            found = agree(found, Some(dig), |a, b| format!("conflicting `blake3:` pins in same comment: {} vs {}", to_hex(a), to_hex(b)))?;
        }
    }
    Ok(found)
}

fn split_yaml_value_and_comment(rhs: &str) -> (&str, Option<&str>) {
    let trimmed = rhs.trim_start();
    if let Some(quote) = trimmed.chars().next().filter(|&c| c == '\'' || c == '"') {
        let rest = &trimmed[1..];
        if let Some(end) = rest.find(quote) {
            let val = &rest[..end];
            let after = rest[end + 1..].trim_start();
            let comment = after.strip_prefix('#').map(str::trim);
            return (val, comment);
        }
    }
    if let Some(idx) = trimmed.find('#') {
        if idx == 0 || trimmed.as_bytes()[idx - 1].is_ascii_whitespace() {
            return (trimmed[..idx].trim(), Some(trimmed[idx + 1..].trim()));
        }
    }
    (trimmed.trim(), None)
}

fn strip_yaml_comment_outside_quotes(line: &str) -> &str {
    let mut quote: Option<u8> = None;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &line[..i];
        }
    }
    line
}

fn detect_unsupported_uses_syntax(code_part: &str) -> Option<&'static str> {
    if code_part.contains("\"uses\"") || code_part.contains("'uses'") {
        return Some("quoted `uses` key is not supported; use plain `uses: owner/repo@<sha>`");
    }
    if code_part.contains('{') && code_part.contains("uses") && code_part.contains(':') {
        return Some("flow-mapping `{ uses: ... }` is not supported; use standard block `uses: owner/repo@<sha>`");
    }
    None
}

/// Parse a single workflow YAML line for an external `uses: owner/repo[/path]@<ref>` pin.
/// Fails closed on unsupported YAML constructs (block scalars `|`/`>`, empty multi-line
/// `uses:`, quoted `"uses":`/`'uses':`, flow mappings `{ uses: ... }`, or YAML anchors/aliases).
pub fn parse_workflow_uses_line(source: &Path, line_no: usize, line: &str) -> Result<Option<PinSpec>, String> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    let code_part = strip_yaml_comment_outside_quotes(trimmed);
    let after_dash = trimmed.strip_prefix('-').map_or(trimmed, str::trim_start);
    let Some(rhs) = after_dash.strip_prefix("uses").and_then(|s| s.trim_start().strip_prefix(':')) else {
        if let Some(reason) = detect_unsupported_uses_syntax(code_part) {
            return Err(format!("{}:{line_no}: {reason}", source.display()));
        }
        return Ok(None);
    };
    let (val, comment) = split_yaml_value_and_comment(rhs);
    if val.is_empty() || val.starts_with('|') || val.starts_with('>') || val.starts_with('&') || val.starts_with('*') {
        return Err(format!(
            "{}:{line_no}: multi-line, block-scalar, or anchored `uses:` syntax ({:?}) is not supported; write single-line `uses: owner/repo@<sha> # blake3:<64-hex>`",
            source.display(),
            sanitize_for_tty(val)
        ));
    }
    if val.starts_with("./") || val.starts_with(".\\") || val.starts_with("docker://") || val.contains("${{") {
        return Ok(None);
    }
    let Some((target, git_ref)) = val.rsplit_once('@') else {
        return Err(format!("{}:{line_no}: `uses:` entry {:?} is missing `@<ref>`", source.display(), sanitize_for_tty(val)));
    };
    let mut segs = target.split('/');
    let owner = segs.next().unwrap_or("");
    let repo_name = segs.next().unwrap_or("");
    if !is_valid_repo_segment(owner) || !is_valid_repo_segment(repo_name) {
        return Err(format!("{}:{line_no}: invalid GitHub `owner/repo` in `uses:` {:?}", source.display(), sanitize_for_tty(val)));
    }
    let rest_segs: Vec<&str> = segs.collect();
    let subpath = if rest_segs.is_empty() { None } else { Some(rest_segs.join("/")) };
    let expected_blake3 = match comment {
        Some(c) => parse_comment_blake3(c).map_err(|e| format!("{}:{line_no}: {e}", source.display()))?,
        None => None,
    };
    Ok(Some(PinSpec {
        source: source.to_path_buf(),
        line_no,
        repo: format!("{owner}/{repo_name}"),
        subpath,
        git_ref: git_ref.to_owned(),
        git_oid: parse_oid_auto(git_ref),
        expected_blake3,
    }))
}

/// Parse all external `uses:` pins from a GitHub Actions workflow YAML file.
pub fn parse_workflow_file(path: &Path) -> Result<Vec<PinSpec>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read workflow {}: {e}", path.display()))?;
    let mut pins = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        if let Some(pin) = parse_workflow_uses_line(path, idx + 1, line)? {
            pins.push(pin);
        }
    }
    Ok(pins)
}

/// Parse a strict `# git-bolt-pins-v1` `.bolt.lock` TSV file.
pub fn parse_lockfile(path: &Path) -> Result<Vec<PinSpec>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read lockfile {}: {e}", path.display()))?;
    let mut lines = raw.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return Ok(Vec::new());
    };
    if first != LOCKFILE_HEADER {
        return Err(format!("{}:1: expected header {LOCKFILE_HEADER:?}, got {first:?}", path.display()));
    }
    let mut pins = Vec::new();
    let mut seen: BTreeMap<(String, GitOid), B3Digest> = BTreeMap::new();
    for (idx, line) in lines {
        let lineno = idx + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut cols = line.split('\t');
        let repo = cols.next().ok_or_else(|| format!("{}:{lineno}: missing repository column", path.display()))?;
        let oid_s = cols.next().ok_or_else(|| format!("{}:{lineno}: missing git oid column", path.display()))?;
        let b3_s = cols.next().ok_or_else(|| format!("{}:{lineno}: missing blake3 column", path.display()))?;
        if cols.next().is_some() {
            return Err(format!("{}:{lineno}: unexpected extra column", path.display()));
        }
        validate_remote_spec(repo, true).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        let oid = parse_oid_auto(oid_s)
            .ok_or_else(|| format!("{}:{lineno}: invalid git commit oid {:?} (expected 40-hex sha1 or 64-hex sha256)", path.display(), oid_s))?;
        let b3 = decode_lower_hex::<32>(b3_s).map_err(|e| format!("{}:{lineno}: invalid blake3 digest: {e}", path.display()))?;
        if let Some(&prev) = seen.get(&(repo.to_owned(), oid)) {
            if prev != b3 {
                return Err(format!(
                    "{}:{lineno}: conflicting lockfile entries for {}@{}: {} vs {}",
                    path.display(),
                    repo,
                    oid.to_hex(),
                    to_hex(&prev),
                    to_hex(&b3)
                ));
            }
        } else {
            seen.insert((repo.to_owned(), oid), b3);
        }
        pins.push(PinSpec {
            source: path.to_path_buf(),
            line_no: lineno,
            repo: repo.to_owned(),
            subpath: None,
            git_ref: oid_s.to_owned(),
            git_oid: Some(oid),
            expected_blake3: Some(b3),
        });
    }
    Ok(pins)
}

fn resolve_remote_url(repo: &str, opts: &PinOptions) -> Result<String, String> {
    if let Some(mapped) = opts.remote_map.get(repo) {
        return Ok(mapped.clone());
    }
    validate_remote_spec(repo, opts.allow_unsafe_remotes)?;
    if repo.contains("://") {
        return Ok(repo.to_owned());
    }
    let base = opts.github_base.trim_end_matches('/');
    Ok(format!("{base}/{repo}.git"))
}

fn fetch_and_compute_commit_blake3(remote_url: &str, oid: GitOid) -> Result<B3Digest, String> {
    let real_git = resolve_real_git()?;
    let tmp = TempDirGuard::create("fetch")?;
    let init_args: Vec<&str> = match oid.format() {
        ObjectFormat::Sha1 => vec!["init", "--bare", "--quiet"],
        ObjectFormat::Sha256 => vec!["init", "--bare", "--object-format=sha256", "--quiet"],
    };
    let init = scrubbed_git_cmd(&real_git, None)
        .current_dir(tmp.path())
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(&init_args)
        .output()
        .map_err(|e| format!("git init --bare: {e}"))?;
    if !init.status.success() {
        return Err(format!("git init --bare failed: {}", String::from_utf8_lossy(&init.stderr).trim()));
    }

    let oid_hex = oid.to_hex();
    let direct = scrubbed_git_cmd(&real_git, None)
        .current_dir(tmp.path())
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["fetch", "--no-tags", "--quiet", "--", remote_url, &oid_hex])
        .output()
        .map_err(|e| format!("git fetch {remote_url}: {e}"))?;
    if !direct.status.success() {
        let fallback = scrubbed_git_cmd(&real_git, None)
            .current_dir(tmp.path())
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["fetch", "--no-tags", "--quiet", "--", remote_url, "refs/heads/*:refs/heads/*", "refs/tags/*:refs/tags/*"])
            .output()
            .map_err(|e| format!("git fetch fallback {remote_url}: {e}"))?;
        if !fallback.status.success() {
            return Err(format!("git fetch {} ({oid_hex}) failed: {}", sanitize_for_tty(remote_url), String::from_utf8_lossy(&fallback.stderr).trim()));
        }
    }

    let mut repo = GitRepo::open(Some(tmp.path()))?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
    let ctx = ContextKeys::new();
    let report = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, false, true)?;
    if let Some(msg) = report.status.failure_message() {
        return Err(format!("remote {}@{oid_hex}: {msg}", sanitize_for_tty(remote_url)));
    }
    report.digest.ok_or_else(|| format!("remote {}@{oid_hex}: missing computed BLAKE3 digest", sanitize_for_tty(remote_url)))
}

/// Collect workflow YAML files from explicit paths (files or directories).
pub fn collect_workflow_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for p in paths {
        if p.is_file() {
            out.push(p.clone());
        } else if p.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(p)
                .map_err(|e| format!("read dir {}: {e}", p.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|f| f.is_file() && matches!(f.extension().and_then(|s| s.to_str()), Some("yml" | "yaml")))
                .collect();
            entries.sort();
            out.extend(entries);
        } else {
            return Err(format!("workflow path does not exist: {}", p.display()));
        }
    }
    Ok(out)
}

/// Verify all workflow `uses:` pins and optional `.bolt.lock` entries.
pub fn check_pins(workflow_files: &[PathBuf], lockfile: Option<&Path>, opts: &PinOptions) -> Result<PinCheckReport, String> {
    let mut all_pins = Vec::new();
    let mut files_scanned = 0usize;
    for wf in workflow_files {
        all_pins.extend(parse_workflow_file(wf)?);
        files_scanned += 1;
    }
    if let Some(lf) = lockfile {
        all_pins.extend(parse_lockfile(lf)?);
        files_scanned += 1;
    }

    let mut errors = Vec::new();
    let mut unpinned = 0usize;
    let mut to_fetch: Vec<(usize, String, GitOid, B3Digest)> = Vec::new();

    for (idx, pin) in all_pins.iter().enumerate() {
        let Some(oid) = pin.git_oid else {
            unpinned += 1;
            if !opts.allow_unpinned {
                errors.push(format!(
                    "{}:{}: unpinned floating ref `{}@{}` (pin a 40/64-hex commit SHA and `# blake3:<64-hex>`)",
                    pin.source.display(),
                    pin.line_no,
                    pin.repo,
                    sanitize_for_tty(&pin.git_ref)
                ));
            }
            continue;
        };
        let Some(expected) = pin.expected_blake3 else {
            unpinned += 1;
            if !opts.allow_unpinned {
                errors.push(format!(
                    "{}:{}: missing `# blake3:<64-hex>` pin on `{}@{}` (run `git bolt pin-workflows --write`)",
                    pin.source.display(),
                    pin.line_no,
                    pin.repo,
                    oid.to_hex()
                ));
            }
            continue;
        };
        let url = resolve_remote_url(&pin.repo, opts)?;
        to_fetch.push((idx, url, oid, expected));
    }

    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }

    let mut computed: HashMap<(String, GitOid), B3Digest> = HashMap::new();
    let mut verified = 0usize;
    for (idx, url, oid, expected) in to_fetch {
        let observed = match computed.get(&(url.clone(), oid)) {
            Some(&d) => d,
            None => {
                let d = fetch_and_compute_commit_blake3(&url, oid)?;
                computed.insert((url.clone(), oid), d);
                d
            }
        };
        if observed != expected {
            let pin = &all_pins[idx];
            errors.push(format!(
                "{}:{}: PIN MISMATCH / POSSIBLE COLLISION on `{}@{}`: pinned blake3:{}, fetched blake3:{}",
                pin.source.display(),
                pin.line_no,
                pin.repo,
                oid.to_hex(),
                to_hex(&expected),
                to_hex(&observed),
            ));
        } else {
            verified += 1;
        }
    }

    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }

    Ok(PinCheckReport { files_scanned, pins_verified: verified, pins_unpinned: unpinned, unique_commits_fetched: computed.len() })
}

fn rewrite_uses_line_with_blake3(line: &str, expected: Option<B3Digest>, observed: B3Digest, allow_update: bool) -> Result<(String, bool), String> {
    let obs_hex = to_hex(&observed);
    if let Some(prev) = expected {
        if prev == observed {
            return Ok((line.to_owned(), false));
        }
        if !allow_update {
            return Err(format!("refusing to overwrite mismatched existing pin blake3:{} with blake3:{obs_hex} (pass --update to override)", to_hex(&prev)));
        }
        let needle = format!("blake3:{}", to_hex(&prev));
        let repl = format!("blake3:{obs_hex}");
        return Ok((line.replacen(&needle, &repl, 1), true));
    }
    let trimmed_end = line.trim_end_matches([' ', '\t']);
    let has_comment = trimmed_end.find("uses:").is_some_and(|u| split_yaml_value_and_comment(&trimmed_end[u + 5..]).1.is_some());
    let updated = if has_comment { format!("{trimmed_end} blake3:{obs_hex}") } else { format!("{trimmed_end} # blake3:{obs_hex}") };
    Ok((updated, true))
}

/// Compute canonical BLAKE3 digests for every SHA-pinned `uses:` line across `workflow_files`
/// and optionally rewrite the files atomically in-place (`write = true`).
pub fn pin_workflow_files(workflow_files: &[PathBuf], write: bool, allow_update: bool, opts: &PinOptions) -> Result<(usize, usize), String> {
    let mut computed: HashMap<(String, GitOid), B3Digest> = HashMap::new();
    let mut total_updated = 0usize;
    let mut total_pins = 0usize;

    for wf in workflow_files {
        let raw = fs::read_to_string(wf).map_err(|e| format!("read workflow {}: {e}", wf.display()))?;
        let had_trailing_nl = raw.ends_with('\n');
        let mut out_lines = Vec::new();
        let mut file_changed = false;

        for (idx, line) in raw.lines().enumerate() {
            let lineno = idx + 1;
            let Some(pin) = parse_workflow_uses_line(wf, lineno, line)? else {
                out_lines.push(line.to_owned());
                continue;
            };
            let Some(oid) = pin.git_oid else {
                out_lines.push(line.to_owned());
                continue;
            };
            total_pins += 1;
            let url = resolve_remote_url(&pin.repo, opts)?;
            let observed = match computed.get(&(url.clone(), oid)) {
                Some(&d) => d,
                None => {
                    let d = fetch_and_compute_commit_blake3(&url, oid)?;
                    computed.insert((url.clone(), oid), d);
                    d
                }
            };
            let (new_line, changed) =
                rewrite_uses_line_with_blake3(line, pin.expected_blake3, observed, allow_update).map_err(|e| format!("{}:{lineno}: {e}", wf.display()))?;
            if changed {
                file_changed = true;
                total_updated += 1;
            }
            out_lines.push(new_line);
        }

        if write && file_changed {
            if let Ok(meta) = fs::symlink_metadata(wf) {
                if meta.file_type().is_symlink() {
                    return Err(format!("refusing to overwrite symlinked workflow file {}", wf.display()));
                }
            }
            let mut new_content = out_lines.join("\n");
            if had_trailing_nl {
                new_content.push('\n');
            }
            let parent = wf.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
            let fname = wf.file_name().and_then(|n| n.to_str()).unwrap_or("workflow.yml");
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp = parent.join(format!(".{fname}.bolt.tmp.{}.{seq}", std::process::id()));
            let file = OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| format!("open temp workflow {}: {e}", tmp.display()))?;
            let mut w = BufWriter::new(file);
            w.write_all(new_content.as_bytes()).map_err(|e| format!("write temp workflow {}: {e}", tmp.display()))?;
            let file = w.into_inner().map_err(|e| format!("flush temp workflow: {}", e.error()))?;
            file.sync_all().map_err(|e| format!("sync temp workflow {}: {e}", tmp.display()))?;
            drop(file);
            fs::rename(&tmp, wf).map_err(|e| {
                let _ = fs::remove_file(&tmp);
                format!("rename {} -> {}: {e}", tmp.display(), wf.display())
            })?;
        }
    }

    Ok((total_updated, total_pins))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_uses_parser_handles_pinned_floating_subpath_quoted_and_rejects_malformed() {
        let p = Path::new(".github/workflows/ci.yml");
        let sha = "a".repeat(40);
        let b3 = "b".repeat(64);

        let pin = parse_workflow_uses_line(p, 10, &format!("      - uses: actions/checkout@{sha} # v4.2.2 blake3:{b3}")).unwrap().unwrap();
        assert_eq!(pin.repo, "actions/checkout");
        assert_eq!(pin.subpath, None);
        assert_eq!(pin.git_oid, Some(GitOid::Sha1([0xaa; 20])));
        assert_eq!(pin.expected_blake3, Some([0xbb; 32]));

        let rw = parse_workflow_uses_line(p, 11, &format!("    uses: 'my-org/shared/.github/workflows/ci.yml@{sha}' # blake3:{b3}")).unwrap().unwrap();
        assert_eq!(rw.repo, "my-org/shared");
        assert_eq!(rw.subpath.as_deref(), Some(".github/workflows/ci.yml"));
        assert_eq!(rw.expected_blake3, Some([0xbb; 32]));

        let floating = parse_workflow_uses_line(p, 12, "      - uses: actions/checkout@v4").unwrap().unwrap();
        assert_eq!(floating.git_oid, None);

        assert!(parse_workflow_uses_line(p, 13, "      - uses: ./local-action").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 14, "      - uses: docker://alpine:3.20").unwrap().is_none());
        assert!(parse_workflow_uses_line(p, 15, "      # uses: actions/checkout@v4").unwrap().is_none());

        assert!(parse_workflow_uses_line(p, 16, &format!("      - uses: actions/checkout@{sha} # blake3:nothex")).is_err());
        assert!(parse_workflow_uses_line(p, 17, &format!("      - uses: -evil/repo@{sha}")).is_err());
    }
}
