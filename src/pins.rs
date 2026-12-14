//! Read-only GitHub Actions `uses:` and `.bolt.lock` BLAKE3 pin verification
//! (`git bolt check-pins` & `git bolt pin-workflows`).
//!
//! Protects cross-repository SHA-1/SHA-256 pins (reusable workflows, Actions,
//! submodules, and external Git dependencies) against SHA1DC-evading collisions
//! with zero commit mutation, zero `contents: write` CI permissions, and zero
//! remote transparency servers.

use crate::anchor::verify_signed_anchor_tag_for_commit;
use crate::canonical::{B3Digest, ContextKeys, sanitize_for_tty};
use crate::chain::{peel_to_commit_oid, verify_commit_chain_oid};
use crate::git::{GitOid, GitRepo, ObjectFormat, resolve_real_git, scrubbed_git_cmd};
use crate::hex::{agree, decode_lower_hex, to_hex};
use crate::notebook::{FileLock, atomic_write_new_file, ensure_private_dir, read_bounded_regular_file, refuse_symlink};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Write;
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
    /// Allow raw URL remotes (`https://`, `http://`, `file://`, `ssh://`) inside `.bolt.lock`
    /// (default `false` so untrusted PR lockfiles can only name `owner/repo` slugs resolved
    /// via `--github-base` or operator-supplied CLI `--map`, preventing HTTPS/internal SSRF).
    pub allow_custom_remotes: bool,
    /// Require a cryptographically signed `Bolt-Commit: blake3:<64-hex>` tag on every
    /// pinned commit (eliminates consumer-side TOFU and Dependabot comment churn).
    pub verify_tags: bool,
    /// Specific `owner/repo` slugs required to verify via publisher-signed `Bolt-Commit`
    /// tags (leaving other third-party pins on `# blake3:<64-hex>` comments).
    pub signed_tag_repos: BTreeSet<String>,
    /// Optional per-repo SSH `allowed_signers` files (`--signed-tag-repo owner/repo=<path>`),
    /// isolating publisher keys so a key authorized for one repo cannot sign tags for another.
    pub signed_tag_signers: BTreeMap<String, PathBuf>,
    /// When true, check ONLY pins whose repository matches `--signed-tag-repo` (failing closed
    /// on unpinned or unsigned refs for those repos while skipping other third-party repos).
    pub only_signed_tag_repos: bool,
    /// Optional default SSH `allowed_signers` file passed to `git verify-tag` when checking
    /// publisher-signed anchor tags (overridden by `signed_tag_signers` per repo).
    pub allowed_signers: Option<PathBuf>,
    /// Optional directory for persistent bare Git mirrors (`--cache-dir` /
    /// `$GIT_BOLT_PIN_CACHE`) to avoid redundant full clones across CI runs.
    /// Canonical BLAKE3 digests are always recomputed from raw Git objects, and
    /// `refs/tags/*` are always refreshed with `--prune` when verifying signed tags.
    pub cache_dir: Option<PathBuf>,
}

/// Normalize GitHub `owner/repo` slugs to ASCII lowercase (GitHub slugs are case-insensitive);
/// preserve explicit URLs (`*://*`) verbatim.
pub fn normalize_repo_key(repo: &str) -> String {
    if repo.contains("://") { repo.to_owned() } else { repo.to_ascii_lowercase() }
}

impl PinOptions {
    pub fn requires_signed_tag(&self, repo: &str) -> bool {
        if self.verify_tags {
            return true;
        }
        let norm = normalize_repo_key(repo);
        self.signed_tag_repos.iter().any(|r| normalize_repo_key(r) == norm)
    }

    pub fn signers_for_repo(&self, repo: &str) -> Option<&Path> {
        let norm = normalize_repo_key(repo);
        if let Some((_, p)) = self.signed_tag_signers.iter().find(|(k, _)| normalize_repo_key(k) == norm) {
            return Some(p.as_path());
        }
        self.allowed_signers.as_deref()
    }
}

impl Default for PinOptions {
    fn default() -> Self {
        Self {
            github_base: DEFAULT_GITHUB_BASE.to_owned(),
            remote_map: BTreeMap::new(),
            allow_unpinned: false,
            allow_custom_remotes: false,
            verify_tags: false,
            signed_tag_repos: BTreeSet::new(),
            signed_tag_signers: BTreeMap::new(),
            only_signed_tag_repos: false,
            allowed_signers: None,
            cache_dir: std::env::var_os("GIT_BOLT_PIN_CACHE").filter(|v| !v.is_empty()).map(PathBuf::from),
        }
    }
}

/// Summary returned by a clean [`check_pins`] run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinCheckReport {
    pub files_scanned: usize,
    pub pins_verified: usize,
    pub pins_unpinned: usize,
    pub unique_commits_checked: usize,
    pub verified_lines: Vec<String>,
}

/// Validate a GitHub `owner` or `repo` path segment strictly.
pub fn is_valid_repo_segment(seg: &str) -> bool {
    !seg.is_empty() && seg != "." && seg != ".." && !seg.starts_with('-') && seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn validate_remote_spec(spec: &str, allow_custom_remotes: bool) -> Result<(), String> {
    if spec.is_empty() || spec.starts_with('-') || spec.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err(format!("invalid remote repository specifier {:?}", sanitize_for_tty(spec)));
    }
    if spec.starts_with("https://") || spec.starts_with("http://") || spec.starts_with("file://") || spec.starts_with("ssh://") {
        if allow_custom_remotes {
            return Ok(());
        }
        return Err(format!("refusing custom URL remote specifier {:?} (pass --allow-custom-remotes or --map to opt in)", sanitize_for_tty(spec)));
    }
    let parts: Vec<&str> = spec.split('/').collect();
    if parts.len() == 2 && is_valid_repo_segment(parts[0]) && is_valid_repo_segment(parts[1]) {
        return Ok(());
    }
    Err(format!("unsupported remote repository specifier {:?} (expected `owner/repo`)", sanitize_for_tty(spec)))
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

fn detect_unsupported_uses_syntax(after_dash: &str) -> Option<&'static str> {
    // Only inspect YAML key positions (not `run: echo "uses"` values!).
    let starts_quoted_uses =
        after_dash.strip_prefix("\"uses\"").or_else(|| after_dash.strip_prefix("'uses'")).is_some_and(|rest| rest.trim_start().starts_with(':'));
    if starts_quoted_uses {
        return Some("quoted `uses` key is not supported; use plain `uses: owner/repo@<sha>`");
    }
    let is_flow_mapping = if after_dash.starts_with('{') {
        true
    } else if let Some((key, val)) = after_dash.split_once(':') {
        key.trim() != "run" && val.trim_start().starts_with('{')
    } else {
        false
    };
    if is_flow_mapping && after_dash.contains("uses") && after_dash.contains(':') {
        return Some("flow-mapping `{ uses: ... }` is not supported; use standard block `uses: owner/repo@<sha>`");
    }
    None
}

/// Minimal indentation-based tracker for YAML block scalars (`run: |`, `script: >-`, etc.)
/// so shell script lines inside `run: |` are never misparsed as workflow `uses:` keys.
#[derive(Default)]
struct YamlBlockState {
    block_indent: Option<usize>,
}

impl YamlBlockState {
    /// Returns `true` if `line` is inside a previously opened non-`uses:` block scalar.
    fn step_in_block(&mut self, line: &str) -> bool {
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = line.trim_start();
        if let Some(bi) = self.block_indent {
            if trimmed.is_empty() || indent > bi {
                return true;
            }
            self.block_indent = None;
        }
        false
    }

    /// Record block scalar start if a non-`uses:` key ends with `|` or `>` indicator.
    fn note_non_uses_line(&mut self, line: &str) {
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return;
        }
        let code = strip_yaml_comment_outside_quotes(trimmed);
        let after_dash = code.strip_prefix('-').map_or(code, str::trim_start);
        if let Some((key, rhs)) = after_dash.split_once(':') {
            if key.trim() == "uses" {
                return;
            }
            let r = rhs.trim();
            if r.starts_with('|') || r.starts_with('>') {
                self.block_indent = Some(indent);
            }
        }
    }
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
    let after_dash_code = code_part.strip_prefix('-').map_or(code_part, str::trim_start);
    let after_dash = trimmed.strip_prefix('-').map_or(trimmed, str::trim_start);
    let Some(rhs) = after_dash.strip_prefix("uses").and_then(|s| s.trim_start().strip_prefix(':')) else {
        if let Some(reason) = detect_unsupported_uses_syntax(after_dash_code) {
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
        repo: format!("{}/{}", owner.to_ascii_lowercase(), repo_name.to_ascii_lowercase()),
        subpath,
        git_ref: git_ref.to_owned(),
        git_oid: GitOid::from_hex_auto(git_ref).ok(),
        expected_blake3,
    }))
}

/// Parse all external `uses:` pins from a GitHub Actions workflow YAML file.
pub fn parse_workflow_file(path: &Path) -> Result<Vec<PinSpec>, String> {
    let raw = read_bounded_regular_file(path)?;
    let mut pins = Vec::new();
    let mut block = YamlBlockState::default();
    for (idx, line) in raw.lines().enumerate() {
        if block.step_in_block(line) {
            continue;
        }
        if let Some(pin) = parse_workflow_uses_line(path, idx + 1, line)? {
            pins.push(pin);
        } else {
            block.note_non_uses_line(line);
        }
    }
    Ok(pins)
}

/// Parse a strict `# git-bolt-pins-v1` `.bolt.lock` TSV file (refusing symlinks,
/// non-regular files, and empty or headerless files).
pub fn parse_lockfile(path: &Path) -> Result<Vec<PinSpec>, String> {
    let raw = read_bounded_regular_file(path)?;
    let mut lines = raw.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return Err(format!("{}:1: empty lockfile (expected header {LOCKFILE_HEADER:?})", path.display()));
    };
    if first != LOCKFILE_HEADER {
        return Err(format!("{}:1: expected header {LOCKFILE_HEADER:?}", path.display()));
    }
    let mut pins = Vec::new();
    let mut seen: BTreeMap<(String, GitOid), B3Digest> = BTreeMap::new();
    for (idx, line) in lines {
        let lineno = idx + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut cols = line.split('\t');
        let repo_raw = cols.next().ok_or_else(|| format!("{}:{lineno}: missing repository column", path.display()))?;
        let oid_s = cols.next().ok_or_else(|| format!("{}:{lineno}: missing git oid column", path.display()))?;
        let b3_s = cols.next().ok_or_else(|| format!("{}:{lineno}: missing blake3 column", path.display()))?;
        if cols.next().is_some() {
            return Err(format!("{}:{lineno}: unexpected extra column", path.display()));
        }
        validate_remote_spec(repo_raw, true).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        let repo = normalize_repo_key(repo_raw);
        let oid = GitOid::from_hex_auto(oid_s)
            .map_err(|_| format!("{}:{lineno}: invalid git commit oid {:?} (expected 40-hex sha1 or 64-hex sha256)", path.display(), oid_s))?;
        let b3 = decode_lower_hex::<32>(b3_s).map_err(|e| format!("{}:{lineno}: invalid blake3 digest: {e}", path.display()))?;
        if let Some(&prev) = seen.get(&(repo.clone(), oid)) {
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
            seen.insert((repo.clone(), oid), b3);
        }
        pins.push(PinSpec {
            source: path.to_path_buf(),
            line_no: lineno,
            repo,
            subpath: None,
            git_ref: oid_s.to_owned(),
            git_oid: Some(oid),
            expected_blake3: Some(b3),
        });
    }
    Ok(pins)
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

#[derive(Clone, Debug)]
struct FetchedPin {
    digest: B3Digest,
    verified_tag: Option<String>,
    tag_error: Option<String>,
}

impl FetchedPin {
    fn check_signed_tag(&self, need_signed_tag: bool) -> Result<(), String> {
        if need_signed_tag && self.verified_tag.is_none() {
            return Err(self.tag_error.clone().unwrap_or_else(|| "no verified signed `Bolt-Commit` tag found".into()));
        }
        Ok(())
    }
}

fn get_or_fetch_pin(
    computed: &mut HashMap<(String, GitOid, Option<PathBuf>, bool), FetchedPin>,
    url: &str,
    oid: GitOid,
    signers: Option<&Path>,
    need_signed_tag: bool,
    opts: &PinOptions,
) -> Result<FetchedPin, String> {
    let key = (url.to_owned(), oid, signers.map(Path::to_path_buf), need_signed_tag);
    if let Some(hit) = computed.get(&key) {
        return Ok(hit.clone());
    }
    let fetched = fetch_and_verify_commit(url, oid, signers, need_signed_tag, opts)?;
    computed.insert(key, fetched.clone());
    Ok(fetched)
}

fn mirror_dir_for(cache_dir: &Path, remote_url: &str, fmt: ObjectFormat) -> Result<PathBuf, String> {
    refuse_symlink(cache_dir)?;
    ensure_private_dir(cache_dir)?;
    blake3_servil_core::initialize();
    let key_input = format!("{}\0{remote_url}", fmt.as_str());
    let hash = blake3_servil_core::convenience::hash(key_input.as_bytes());
    let slug = to_hex(&hash.as_bytes()[..16]);
    let mirror = cache_dir.join(format!("{slug}.git"));
    refuse_symlink(&mirror)?;
    Ok(mirror)
}

/// Reset a cached bare mirror's `config`, `hooks/`, and `objects/info/alternates`
/// before invoking any Git subprocess inside it so a poisoned CI cache (`actions/cache`)
/// can never inject `gpg.ssh.program`, `url.*.insteadOf`, `protocol.*.allow`,
/// `core.fsmonitor`, or Git hooks.
fn sanitize_bare_mirror(dir: &Path, fmt: ObjectFormat) -> Result<(), String> {
    let cfg_path = dir.join("config");
    let clean_cfg = match fmt {
        ObjectFormat::Sha1 => "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = true\n",
        ObjectFormat::Sha256 => "[core]\n\trepositoryformatversion = 1\n\tfilemode = false\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n",
    };
    atomic_write_new_file(&cfg_path, true, |w| w.write_all(clean_cfg.as_bytes()).map_err(|e| format!("reset mirror config {}: {e}", cfg_path.display())))?;

    let hooks_dir = dir.join("hooks");
    if let Ok(meta) = fs::symlink_metadata(&hooks_dir) {
        if meta.file_type().is_symlink() || meta.file_type().is_file() {
            let _ = fs::remove_file(&hooks_dir);
        } else if meta.file_type().is_dir() {
            let _ = fs::remove_dir_all(&hooks_dir);
        }
    }
    let alternates = dir.join("objects").join("info").join("alternates");
    if fs::symlink_metadata(&alternates).is_ok() {
        let _ = fs::remove_file(&alternates);
    }
    Ok(())
}

fn ensure_bare_repo(real_git: &Path, dir: &Path, fmt: ObjectFormat) -> Result<(), String> {
    let head = dir.join("HEAD");
    let valid_existing =
        fs::symlink_metadata(&head).is_ok_and(|m| m.file_type().is_file()) && fs::symlink_metadata(dir.join("objects")).is_ok_and(|m| m.file_type().is_dir());
    if !valid_existing {
        let _ = fs::remove_dir_all(dir);
        ensure_private_dir(dir)?;
        let init_args: Vec<&str> = match fmt {
            ObjectFormat::Sha1 => vec!["init", "--bare", "--quiet"],
            ObjectFormat::Sha256 => vec!["init", "--bare", "--object-format=sha256", "--quiet"],
        };
        let init = scrubbed_git_cmd(real_git, None)
            .current_dir(dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(&init_args)
            .output()
            .map_err(|e| format!("git init --bare: {e}"))?;
        if !init.status.success() {
            return Err(format!("git init --bare failed: {}", String::from_utf8_lossy(&init.stderr).trim()));
        }
    }
    sanitize_bare_mirror(dir, fmt)
}

fn repo_has_commit(real_git: &Path, dir: &Path, oid_hex: &str) -> bool {
    scrubbed_git_cmd(real_git, None)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["cat-file", "-e", &format!("{oid_hex}^{{commit}}")])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn fetch_into_mirror(real_git: &Path, dir: &Path, remote_url: &str, oid_hex: &str, need_tags: bool) -> Result<(), String> {
    if need_tags {
        // Always refresh and prune tags (`+refs/tags/*:refs/tags/*`) so deleted or newly
        // published upstream tags give identical verdicts between warm cache and cold runs.
        let tag_fetch = scrubbed_git_cmd(real_git, None)
            .current_dir(dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["fetch", "--force", "--prune", "--quiet", "--", remote_url, "+refs/tags/*:refs/tags/*"])
            .output()
            .map_err(|e| format!("git fetch tags {remote_url}: {e}"))?;
        if !tag_fetch.status.success() {
            return Err(format!("git fetch tags {} ({oid_hex}) failed: {}", sanitize_for_tty(remote_url), String::from_utf8_lossy(&tag_fetch.stderr).trim()));
        }
        if repo_has_commit(real_git, dir, oid_hex) {
            return Ok(());
        }
    }

    let direct = scrubbed_git_cmd(real_git, None)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["fetch", "--no-tags", "--quiet", "--", remote_url, oid_hex])
        .output()
        .map_err(|e| format!("git fetch {remote_url}: {e}"))?;
    if !direct.status.success() {
        let fallback = scrubbed_git_cmd(real_git, None)
            .current_dir(dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["fetch", "--force", "--no-tags", "--quiet", "--", remote_url, "refs/heads/*:refs/heads/*", "refs/tags/*:refs/tags/*"])
            .output()
            .map_err(|e| format!("git fetch fallback {remote_url}: {e}"))?;
        if !fallback.status.success() {
            return Err(format!("git fetch {} ({oid_hex}) failed: {}", sanitize_for_tty(remote_url), String::from_utf8_lossy(&fallback.stderr).trim()));
        }
    }
    Ok(())
}

fn fetch_and_verify_commit(remote_url: &str, oid: GitOid, signers: Option<&Path>, need_signed_tag: bool, opts: &PinOptions) -> Result<FetchedPin, String> {
    let real_git = resolve_real_git()?;
    let oid_hex = oid.to_hex();
    let _tmp_guard: Option<TempDirGuard>;
    let _lock_guard: Option<FileLock>;
    let mirror_path: PathBuf;

    if let Some(cache_dir) = &opts.cache_dir {
        mirror_path = mirror_dir_for(cache_dir, remote_url, oid.format())?;
        _lock_guard = Some(FileLock::acquire(&mirror_path)?);
        _tmp_guard = None;
        ensure_bare_repo(&real_git, &mirror_path, oid.format())?;
        // When verifying signed tags, ALWAYS refresh+prune tags so warm cache == cold run;
        // when not verifying tags, skip network fetch if commit is already in the mirror.
        if need_signed_tag || !repo_has_commit(&real_git, &mirror_path, &oid_hex) {
            fetch_into_mirror(&real_git, &mirror_path, remote_url, &oid_hex, need_signed_tag)?;
        }
    } else {
        let tmp = TempDirGuard::create("fetch")?;
        mirror_path = tmp.path().to_path_buf();
        _tmp_guard = Some(tmp);
        _lock_guard = None;
        ensure_bare_repo(&real_git, &mirror_path, oid.format())?;
        fetch_into_mirror(&real_git, &mirror_path, remote_url, &oid_hex, need_signed_tag)?;
    }

    let mut repo = GitRepo::open(Some(&mirror_path))?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
    let ctx = ContextKeys::new();
    let report = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, false, true)?;
    if let Some(msg) = report.status.failure_message() {
        return Err(format!("remote {}@{oid_hex}: {msg}", sanitize_for_tty(remote_url)));
    }
    let digest = report.digest.ok_or_else(|| format!("remote {}@{oid_hex}: missing computed BLAKE3 digest", sanitize_for_tty(remote_url)))?;

    if !need_signed_tag {
        return Ok(FetchedPin { digest, verified_tag: None, tag_error: None });
    }

    match verify_signed_anchor_tag_for_commit(&mut repo, &commit_oid, digest, signers) {
        Ok(tag) => Ok(FetchedPin { digest, verified_tag: Some(tag), tag_error: None }),
        Err(e) => Ok(FetchedPin { digest, verified_tag: None, tag_error: Some(e) }),
    }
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
///
/// When `lockfile` is present, `(repo, git_oid) -> blake3` entries in `.bolt.lock`
/// automatically supply expected BLAKE3 digests for workflow `uses:` lines that omit
/// inline `# blake3:` comments (keeping Dependabot `# vX.Y.Z` version comments clean).
/// If a Dependabot PR bumps a third-party SHA to a new OID not yet in `.bolt.lock`,
/// `check_pins` reports a missing-pin error rather than a false collision alarm.
pub fn check_pins(workflow_files: &[PathBuf], lockfile: Option<&Path>, opts: &PinOptions) -> Result<PinCheckReport, String> {
    let mut workflow_pins = Vec::new();
    let mut files_scanned = 0usize;
    for wf in workflow_files {
        workflow_pins.extend(parse_workflow_file(wf)?);
        files_scanned += 1;
    }

    let mut lock_pins = Vec::new();
    let mut lock_map: BTreeMap<(String, GitOid), B3Digest> = BTreeMap::new();
    if let Some(lf) = lockfile {
        lock_pins = parse_lockfile(lf)?;
        for lp in &lock_pins {
            if let (Some(oid), Some(b3)) = (lp.git_oid, lp.expected_blake3) {
                lock_map.insert((lp.repo.clone(), oid), b3);
            }
        }
        files_scanned += 1;
    }

    // Deduplicate/group errors cleanly by `(repo, ref)` so repeated `uses:` lines don't spam output.
    let mut pre_errors: BTreeMap<(String, String), (Vec<String>, String)> = BTreeMap::new();
    let mut unpinned = 0usize;
    struct PendingCheck {
        loc: String,
        repo: String,
        url: String,
        oid: GitOid,
        expected: Option<B3Digest>,
        source_label: &'static str,
        need_signed_tag: bool,
    }
    let mut pending: Vec<PendingCheck> = Vec::new();
    let mut seen_lock_keys: BTreeSet<(String, GitOid)> = BTreeSet::new();

    for pin in &workflow_pins {
        let need_signed_tag = opts.requires_signed_tag(&pin.repo);
        if opts.only_signed_tag_repos && !need_signed_tag {
            continue;
        }
        let loc = format!("{}:{}", pin.source.display(), pin.line_no);
        let Some(oid) = pin.git_oid else {
            unpinned += 1;
            if !opts.allow_unpinned {
                let msg = format!("unpinned floating ref `{}@{}` (pin a 40/64-hex commit SHA)", pin.repo, sanitize_for_tty(&pin.git_ref));
                pre_errors.entry((pin.repo.clone(), pin.git_ref.clone())).or_insert_with(|| (Vec::new(), msg)).0.push(loc);
            }
            continue;
        };
        let lock_dig = lock_map.get(&(pin.repo.clone(), oid)).copied();
        if lock_dig.is_some() {
            seen_lock_keys.insert((pin.repo.clone(), oid));
        }
        let expected = agree(pin.expected_blake3, lock_dig, |a, b| {
            format!("{loc}: conflicting BLAKE3 pins for `{}@{}`: inline {} vs .bolt.lock {}", pin.repo, oid.to_hex(), to_hex(a), to_hex(b))
        })?;
        if expected.is_none() && !need_signed_tag {
            unpinned += 1;
            if !opts.allow_unpinned {
                let msg = if lockfile.is_some() {
                    format!(
                        "MISSING PIN: no recorded BLAKE3 digest in `.bolt.lock` for `{}@{}` (if this is a routine version bump, inspect the commit and run `git bolt pin-workflows --lockfile .bolt.lock --write`)",
                        pin.repo,
                        oid.to_hex()
                    )
                } else {
                    format!(
                        "MISSING PIN: missing `# blake3:<64-hex>` pin (or `.bolt.lock` entry) on `{}@{}` (run `git bolt pin-workflows --lockfile .bolt.lock --write` or pass `--signed-tag-repo`)",
                        pin.repo,
                        oid.to_hex()
                    )
                };
                pre_errors.entry((pin.repo.clone(), oid.to_hex())).or_insert_with(|| (Vec::new(), msg)).0.push(loc);
            }
            continue;
        }
        let source_label = if need_signed_tag {
            "signed tag"
        } else if lock_dig.is_some() && pin.expected_blake3.is_none() {
            ".bolt.lock"
        } else {
            "inline"
        };
        let url = resolve_remote_url(&pin.repo, opts)?;
        pending.push(PendingCheck { loc, repo: pin.repo.clone(), url, oid, expected, source_label, need_signed_tag });
    }

    // Also check standalone `.bolt.lock` entries not already covered by a workflow `uses:` line.
    for lp in &lock_pins {
        let need_signed_tag = opts.requires_signed_tag(&lp.repo);
        if opts.only_signed_tag_repos && !need_signed_tag {
            continue;
        }
        let Some(oid) = lp.git_oid else {
            continue;
        };
        if seen_lock_keys.contains(&(lp.repo.clone(), oid)) {
            continue;
        }
        let url = resolve_remote_url(&lp.repo, opts)?;
        pending.push(PendingCheck {
            loc: format!("{}:{}", lp.source.display(), lp.line_no),
            repo: lp.repo.clone(),
            url,
            oid,
            expected: lp.expected_blake3,
            source_label: ".bolt.lock",
            need_signed_tag,
        });
    }

    if !pre_errors.is_empty() {
        let formatted: Vec<String> = pre_errors.into_values().map(|(locs, msg)| format!("{}: {msg}", locs.join(", "))).collect();
        return Err(formatted.join("\n"));
    }

    let mut computed: HashMap<(String, GitOid, Option<PathBuf>, bool), FetchedPin> = HashMap::new();
    let mut verify_errors: BTreeMap<(String, GitOid), (Vec<String>, String)> = BTreeMap::new();
    let mut verified_lines: Vec<String> = Vec::new();
    let mut verified_logged: BTreeSet<(String, GitOid)> = BTreeSet::new();
    let mut verified = 0usize;

    for item in pending {
        let signers = opts.signers_for_repo(&item.repo);
        let fetched = get_or_fetch_pin(&mut computed, &item.url, item.oid, signers, item.need_signed_tag, opts)?;
        let observed = fetched.digest;
        if let Some(expected) = item.expected {
            if observed != expected {
                let msg = format!(
                    "PIN MISMATCH / POSSIBLE COLLISION on `{}@{}`: pinned blake3:{}, fetched blake3:{}",
                    item.repo,
                    item.oid.to_hex(),
                    to_hex(&expected),
                    to_hex(&observed),
                );
                verify_errors.entry((item.repo, item.oid)).or_insert_with(|| (Vec::new(), msg)).0.push(item.loc);
                continue;
            }
        }
        let need_signed_tag = item.need_signed_tag;
        if let Err(tag_err) = fetched.check_signed_tag(need_signed_tag) {
            let msg = format!("SIGNED TAG VERIFICATION FAILED on `{}@{}`: {tag_err}", item.repo, item.oid.to_hex());
            verify_errors.entry((item.repo, item.oid)).or_insert_with(|| (Vec::new(), msg)).0.push(item.loc);
            continue;
        }
        verified += 1;
        if verified_logged.insert((item.repo.clone(), item.oid)) {
            let oid_hex = item.oid.to_hex();
            let b3_hex = to_hex(&observed);
            let via = match &fetched.verified_tag {
                Some(t) => format!("tag {t}"),
                None => item.source_label.to_owned(),
            };
            verified_lines.push(format!("  OK {}@{} <- {via} [blake3:{}...]", item.repo, &oid_hex[..12], &b3_hex[..12]));
        }
    }

    if !verify_errors.is_empty() {
        let formatted: Vec<String> = verify_errors.into_values().map(|(locs, msg)| format!("{}: {msg}", locs.join(", "))).collect();
        return Err(formatted.join("\n"));
    }

    Ok(PinCheckReport { files_scanned, pins_verified: verified, pins_unpinned: unpinned, unique_commits_checked: computed.len(), verified_lines })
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

/// Remove any inline `blake3:<64-hex>` token from a workflow `uses:` line when
/// migrating a repo to publisher-signed tag verification (`--signed-tag-repo`).
fn strip_inline_blake3_token(line: &str, prev: B3Digest) -> (String, bool) {
    let needle = format!("blake3:{}", to_hex(&prev));
    if !line.contains(&needle) {
        return (line.to_owned(), false);
    }
    let stripped = line.replacen(&needle, "", 1);
    let cleaned = if let Some(hash_idx) = stripped.rfind('#') {
        let after = stripped[hash_idx + 1..].trim();
        if after.is_empty() {
            stripped[..hash_idx].trim_end_matches([' ', '\t']).to_owned()
        } else {
            format!("{}# {after}", stripped[..hash_idx].trim_end_matches([' ', '\t']).to_owned() + " ")
        }
    } else {
        stripped.trim_end_matches([' ', '\t']).to_owned()
    };
    (cleaned, true)
}

/// Compute canonical BLAKE3 digests for every SHA-pinned `uses:` line across `workflow_files`
/// and optionally rewrite the files atomically in-place (`write = true`).
///
/// Repos verified via `--signed-tag-repo` / `--verify-tags` are verified against their
/// publisher-signed `Bolt-Commit` tags, never receive new inline `# blake3:` comments,
/// and have any existing inline `blake3:<64-hex>` token stripped cleanly so Dependabot
/// bumps stay friction-free.
pub fn pin_workflow_files(workflow_files: &[PathBuf], write: bool, allow_update: bool, opts: &PinOptions) -> Result<(usize, usize), String> {
    let mut computed: HashMap<(String, GitOid, Option<PathBuf>, bool), FetchedPin> = HashMap::new();
    let mut total_updated = 0usize;
    let mut total_pins = 0usize;

    for wf in workflow_files {
        let raw = read_bounded_regular_file(wf)?;
        let had_trailing_nl = raw.ends_with('\n');
        let mut out_lines = Vec::new();
        let mut file_changed = false;
        let mut block = YamlBlockState::default();

        for (idx, line) in raw.lines().enumerate() {
            let lineno = idx + 1;
            if block.step_in_block(line) {
                out_lines.push(line.to_owned());
                continue;
            }
            let Some(pin) = parse_workflow_uses_line(wf, lineno, line)? else {
                block.note_non_uses_line(line);
                out_lines.push(line.to_owned());
                continue;
            };
            let Some(oid) = pin.git_oid else {
                out_lines.push(line.to_owned());
                continue;
            };
            total_pins += 1;
            let url = resolve_remote_url(&pin.repo, opts)?;
            let need_signed_tag = opts.requires_signed_tag(&pin.repo);
            let signers = opts.signers_for_repo(&pin.repo);
            let fetched = get_or_fetch_pin(&mut computed, &url, oid, signers, need_signed_tag, opts)?;
            if let Err(tag_err) = fetched.check_signed_tag(need_signed_tag) {
                return Err(format!("{}:{lineno}: refusing to pin `{}@{}`: {tag_err}", wf.display(), pin.repo, oid.to_hex()));
            }
            if need_signed_tag {
                // Keep workflow line free of inline `# blake3:` so Dependabot bumps stay clean;
                // strip any existing redundant inline `blake3:` token if present.
                if let Some(prev) = pin.expected_blake3 {
                    let (new_line, changed) = strip_inline_blake3_token(line, prev);
                    if changed {
                        file_changed = true;
                        total_updated += 1;
                    }
                    out_lines.push(new_line);
                } else {
                    out_lines.push(line.to_owned());
                }
                continue;
            }
            let observed = fetched.digest;
            let (new_line, changed) =
                rewrite_uses_line_with_blake3(line, pin.expected_blake3, observed, allow_update).map_err(|e| format!("{}:{lineno}: {e}", wf.display()))?;
            if changed {
                file_changed = true;
                total_updated += 1;
            }
            out_lines.push(new_line);
        }

        if write && file_changed {
            let mut new_content = out_lines.join("\n");
            if had_trailing_nl {
                new_content.push('\n');
            }
            atomic_write_new_file(wf, false, |w| w.write_all(new_content.as_bytes()).map_err(|e| format!("write workflow {}: {e}", wf.display())))?;
        }
    }

    Ok((total_updated, total_pins))
}

/// Record canonical BLAKE3 digests for all non-signed-tag SHA-pinned workflow `uses:` lines
/// into a Dependabot-safe `.bolt.lock` file (leaving workflow YAML comments untouched).
/// Repos configured under `--signed-tag-repo` / `--verify-tags` are verified via their
/// signed tags and omitted from `.bolt.lock`.
pub fn pin_workflows_to_lockfile(
    workflow_files: &[PathBuf],
    lockfile: &Path,
    write: bool,
    allow_update: bool,
    opts: &PinOptions,
) -> Result<(usize, usize), String> {
    let mut entries: BTreeMap<(String, GitOid), B3Digest> = BTreeMap::new();
    if fs::symlink_metadata(lockfile).is_ok() {
        for lp in parse_lockfile(lockfile)? {
            if let (Some(oid), Some(b3)) = (lp.git_oid, lp.expected_blake3) {
                entries.insert((lp.repo, oid), b3);
            }
        }
    }

    let mut computed: HashMap<(String, GitOid, Option<PathBuf>, bool), FetchedPin> = HashMap::new();
    let mut total_pins = 0usize;
    let mut total_updated = 0usize;

    for wf in workflow_files {
        for pin in parse_workflow_file(wf)? {
            let Some(oid) = pin.git_oid else {
                continue;
            };
            total_pins += 1;
            let url = resolve_remote_url(&pin.repo, opts)?;
            let need_signed_tag = opts.requires_signed_tag(&pin.repo);
            let signers = opts.signers_for_repo(&pin.repo);
            let fetched = get_or_fetch_pin(&mut computed, &url, oid, signers, need_signed_tag, opts)?;
            if let Err(tag_err) = fetched.check_signed_tag(need_signed_tag) {
                return Err(format!("{}:{}: refusing to pin `{}@{}`: {tag_err}", pin.source.display(), pin.line_no, pin.repo, oid.to_hex()));
            }
            if need_signed_tag {
                continue;
            }
            if let Some(inline_b3) = pin.expected_blake3 {
                if inline_b3 != fetched.digest {
                    return Err(format!(
                        "{}:{}: conflicting inline `# blake3:{}` differs from fetched `{}` (remove the stale inline comment before writing `.bolt.lock`)",
                        pin.source.display(),
                        pin.line_no,
                        to_hex(&inline_b3),
                        to_hex(&fetched.digest)
                    ));
                }
            }
            let key = (pin.repo.clone(), oid);
            if let Some(&prev) = entries.get(&key) {
                if prev != fetched.digest {
                    if !allow_update {
                        return Err(format!(
                            "{}: refusing to overwrite mismatched existing lockfile entry for `{}@{}` (recorded {}, observed {}; pass --update to override)",
                            lockfile.display(),
                            pin.repo,
                            oid.to_hex(),
                            to_hex(&prev),
                            to_hex(&fetched.digest)
                        ));
                    }
                    entries.insert(key, fetched.digest);
                    total_updated += 1;
                }
            } else {
                entries.insert(key, fetched.digest);
                total_updated += 1;
            }
        }
    }

    if write && (total_updated > 0 || fs::symlink_metadata(lockfile).is_err()) {
        atomic_write_new_file(lockfile, false, |w| {
            writeln!(w, "{LOCKFILE_HEADER}").map_err(|e| format!("write lockfile header: {e}"))?;
            for ((repo, oid), b3) in &entries {
                writeln!(w, "{repo}\t{}\t{}", oid.to_hex(), to_hex(b3)).map_err(|e| format!("write lockfile entry: {e}"))?;
            }
            Ok(())
        })?;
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
