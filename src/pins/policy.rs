//! Policy (`.bolt/policy`), lockfile (`.bolt/pins.lock`), and fail-closed
//! GitHub Actions workflow `uses:` parsing.
//!
//! Workflow YAML files are strictly read-only — `git-bolt` never writes `# blake3:`
//! comments into `.github/workflows/*.yml`, keeping Dependabot bumps clean.

use crate::canonical::{B3Digest, sanitize_for_tty};
use crate::git::GitOid;
use crate::hex::{decode_lower_hex, to_hex};
use crate::notebook::read_bounded_regular_file;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Header line required at the top of `.bolt/policy` (and personal policy files).
pub const POLICY_HEADER: &str = "# git-bolt-policy-v2";

/// Header line required at the top of `.bolt/pins.lock`.
pub const LOCKFILE_HEADER: &str = "# git-bolt-pins-v2";

/// Default repo-relative policy path.
pub const DEFAULT_POLICY_REL: &str = ".bolt/policy";

/// Default repo-relative lockfile path.
pub const DEFAULT_LOCKFILE_REL: &str = ".bolt/pins.lock";

/// Digest scope for a dependency pin (`tree` = fast `--depth=1` `b3_tree`;
/// `commit` = full-history `b3_commit` back to root).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PinScope {
    Tree,
    Commit,
}

impl PinScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tree => "tree",
            Self::Commit => "commit",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "tree" => Ok(Self::Tree),
            "commit" => Ok(Self::Commit),
            other => Err(format!("invalid pin scope {other:?} (expected `tree` or `commit`)")),
        }
    }
}

/// Handling of workflow dependencies not explicitly listed in policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlistedPolicy {
    Error,
    Ignore,
}

impl UnlistedPolicy {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "error" => Ok(Self::Error),
            "ignore" => Ok(Self::Ignore),
            other => Err(format!("invalid `unlisted` policy {other:?} (expected `error` or `ignore`)")),
        }
    }
}

/// A parsed external Git `uses:` reference from a GitHub Actions workflow file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkflowPin {
    pub source: PathBuf,
    pub line_no: usize,
    pub repo: String,
    pub subpath: Option<String>,
    pub git_ref: String,
    pub git_oid: Option<GitOid>,
}

/// A single human-authored policy layer (`.bolt/policy`, `.git/bolt/policy`, or `~/.config/git-bolt/policy`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyLayer {
    pub label: String,
    pub unlisted: UnlistedPolicy,
    /// Repositories requiring a Git-verified signed anchor tag (`git verify-tag`).
    pub signed_tags: BTreeMap<String, PinScope>,
    /// Explicit `pin <repo> [tree|commit]` requirements declared in policy.
    pub required_pins: BTreeMap<String, PinScope>,
}

/// A machine-maintained entry in `.bolt/pins.lock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockEntry {
    pub scope: PinScope,
    pub digest: B3Digest,
}

/// Validate a GitHub `owner` or `repo` path segment strictly.
pub fn is_valid_repo_segment(seg: &str) -> bool {
    !seg.is_empty() && seg != "." && seg != ".." && !seg.starts_with('-') && seg.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Normalize GitHub `owner/repo` slugs to ASCII lowercase; preserve explicit URLs verbatim.
pub fn normalize_repo_key(repo: &str) -> String {
    if repo.contains("://") { repo.to_owned() } else { repo.to_ascii_lowercase() }
}

pub fn validate_remote_spec(spec: &str, allow_custom_remotes: bool) -> Result<(), String> {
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

/// Parse a strict `# git-bolt-policy-v2` file.
pub fn parse_policy_file(path: &Path, label: &str) -> Result<PolicyLayer, String> {
    let raw = read_bounded_regular_file(path)?;
    let mut lines = raw.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return Err(format!("{}:1: empty policy file (expected header {POLICY_HEADER:?})", path.display()));
    };
    if first.trim_end_matches('\r') != POLICY_HEADER {
        return Err(format!("{}:1: expected header {POLICY_HEADER:?}", path.display()));
    }

    let mut unlisted: Option<UnlistedPolicy> = None;
    let mut signed_tags: BTreeMap<String, PinScope> = BTreeMap::new();
    let mut required_pins: BTreeMap<String, PinScope> = BTreeMap::new();

    for (idx, raw_line) in lines {
        let lineno = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("unlisted") {
            let Some(rhs) = rest.trim_start().strip_prefix('=') else {
                return Err(format!("{}:{lineno}: expected `unlisted = error|ignore`", path.display()));
            };
            if unlisted.is_some() {
                return Err(format!("{}:{lineno}: duplicate `unlisted` directive", path.display()));
            }
            unlisted = Some(UnlistedPolicy::parse(rhs.trim()).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?);
            continue;
        }

        let toks: Vec<&str> = line.split_whitespace().collect();
        match toks[0] {
            "signed-tag" => {
                if toks.len() != 2 && toks.len() != 3 {
                    return Err(format!("{}:{lineno}: expected `signed-tag <owner/repo> [tree|commit]`", path.display()));
                }
                validate_remote_spec(toks[1], true).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
                let repo = normalize_repo_key(toks[1]);
                let scope = if toks.len() == 3 { PinScope::parse(toks[2]).map_err(|e| format!("{}:{lineno}: {e}", path.display()))? } else { PinScope::Tree };
                if signed_tags.insert(repo.clone(), scope).is_some() {
                    return Err(format!("{}:{lineno}: duplicate `signed-tag` rule for {repo:?}", path.display()));
                }
            }
            "pin" => {
                if toks.len() != 2 && toks.len() != 3 {
                    return Err(format!("{}:{lineno}: expected `pin <owner/repo> [tree|commit]`", path.display()));
                }
                validate_remote_spec(toks[1], true).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
                let repo = normalize_repo_key(toks[1]);
                let scope = if toks.len() == 3 { PinScope::parse(toks[2]).map_err(|e| format!("{}:{lineno}: {e}", path.display()))? } else { PinScope::Tree };
                if required_pins.insert(repo.clone(), scope).is_some() {
                    return Err(format!("{}:{lineno}: duplicate `pin` rule for {repo:?}", path.display()));
                }
            }
            other => {
                return Err(format!("{}:{lineno}: unknown policy directive {:?}", path.display(), sanitize_for_tty(other)));
            }
        }
    }

    Ok(PolicyLayer { label: label.to_owned(), unlisted: unlisted.unwrap_or(UnlistedPolicy::Error), signed_tags, required_pins })
}

/// Parse a strict `# git-bolt-pins-v2` `.bolt/pins.lock` file.
pub fn parse_lockfile(path: &Path) -> Result<BTreeMap<(String, GitOid), LockEntry>, String> {
    let raw = read_bounded_regular_file(path)?;
    let mut lines = raw.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return Err(format!("{}:1: empty lockfile (expected header {LOCKFILE_HEADER:?})", path.display()));
    };
    if first.trim_end_matches('\r') != LOCKFILE_HEADER {
        return Err(format!("{}:1: expected header {LOCKFILE_HEADER:?}", path.display()));
    }

    let mut out: BTreeMap<(String, GitOid), LockEntry> = BTreeMap::new();
    for (idx, raw_line) in lines {
        let lineno = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 3 {
            return Err(format!("{}:{lineno}: expected 3 tab-separated columns `<repo>\\t<oid>\\t(tree|commit):blake3:<64-hex>`", path.display()));
        }
        validate_remote_spec(cols[0], true).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        let repo = normalize_repo_key(cols[0]);
        let oid = GitOid::from_hex_auto(cols[1]).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        let (scope, hex) = if let Some(h) = cols[2].strip_prefix("tree:blake3:") {
            (PinScope::Tree, h)
        } else if let Some(h) = cols[2].strip_prefix("commit:blake3:") {
            (PinScope::Commit, h)
        } else {
            return Err(format!(
                "{}:{lineno}: invalid digest column {:?} (expected `tree:blake3:<64-hex>` or `commit:blake3:<64-hex>`)",
                path.display(),
                sanitize_for_tty(cols[2])
            ));
        };
        let digest = decode_lower_hex::<32>(hex).map_err(|e| format!("{}:{lineno}: invalid blake3 digest: {e}", path.display()))?;
        let entry = LockEntry { scope, digest };
        if let Some(&prev) = out.get(&(repo.clone(), oid)) {
            if prev != entry {
                return Err(format!(
                    "{}:{lineno}: conflicting lockfile entries for {}@{}: {}:{} vs {}:{}",
                    path.display(),
                    repo,
                    oid.to_hex(),
                    prev.scope.as_str(),
                    to_hex(&prev.digest),
                    entry.scope.as_str(),
                    to_hex(&entry.digest)
                ));
            }
        } else {
            out.insert((repo, oid), entry);
        }
    }
    Ok(out)
}

/// Resolve the user's global personal policy path (`$XDG_CONFIG_HOME/git-bolt/policy`
/// or `~/.config/git-bolt/policy`).
pub fn default_user_policy_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("git-bolt").join("policy"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(|h| PathBuf::from(h).join(".config").join("git-bolt").join("policy"))
}

// --- Fail-closed GitHub Actions workflow YAML `uses:` scanner (block-scalar aware) ---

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

fn split_yaml_value(rhs: &str) -> &str {
    let trimmed = rhs.trim_start();
    if let Some(quote) = trimmed.chars().next().filter(|&c| c == '\'' || c == '"') {
        let rest = &trimmed[1..];
        if let Some(end) = rest.find(quote) {
            return &rest[..end];
        }
    }
    if let Some(idx) = trimmed.find('#') {
        if idx == 0 || trimmed.as_bytes()[idx - 1].is_ascii_whitespace() {
            return trimmed[..idx].trim();
        }
    }
    trimmed.trim()
}

fn detect_unsupported_uses_syntax(after_dash: &str) -> Option<&'static str> {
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

#[derive(Default)]
struct YamlBlockState {
    block_indent: Option<usize>,
}

impl YamlBlockState {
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
pub fn parse_workflow_uses_line(source: &Path, line_no: usize, line: &str) -> Result<Option<WorkflowPin>, String> {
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
    let val = split_yaml_value(rhs);
    if val.is_empty() || val.starts_with('|') || val.starts_with('>') || val.starts_with('&') || val.starts_with('*') {
        return Err(format!(
            "{}:{line_no}: multi-line, block-scalar, or anchored `uses:` syntax ({:?}) is not supported; write single-line `uses: owner/repo@<sha>`",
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
    Ok(Some(WorkflowPin {
        source: source.to_path_buf(),
        line_no,
        repo: format!("{}/{}", owner.to_ascii_lowercase(), repo_name.to_ascii_lowercase()),
        subpath,
        git_ref: git_ref.to_owned(),
        git_oid: GitOid::from_hex_auto(git_ref).ok(),
    }))
}

/// Parse all external `uses:` references from a GitHub Actions workflow YAML file.
pub fn parse_workflow_file(path: &Path) -> Result<Vec<WorkflowPin>, String> {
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
