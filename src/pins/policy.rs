//! Policy (`.bolt/policy`), lockfile (`.bolt/pins.lock`), and fail-closed
//! GitHub Actions workflow `uses:` parsing.
//!
//! Workflow YAML files are strictly read-only — `git-bolt` never writes `# blake3:`
//! comments into `.github/workflows/*.yml`, keeping Dependabot bumps clean.

use crate::canonical::{B3Digest, sanitize_for_tty};
use crate::git::GitOid;
use crate::hex::{decode_lower_hex, to_hex};
use crate::notebook::read_bounded_regular_file;
use std::collections::{BTreeMap, BTreeSet};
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

// --- Fail-closed GitHub Actions workflow YAML `uses:` scanner (block-scalar & flow-aware) ---

fn strip_yaml_comment_outside_quotes(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if q == b'\'' && b == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn split_yaml_value(rhs: &str) -> &str {
    let trimmed = rhs.trim_start();
    if let Some(quote) = trimmed.chars().next().filter(|&c| c == '\'' || c == '"') {
        let rest = &trimmed[1..];
        let bytes = rest.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if quote == '"' && bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if quote == '\'' && bytes[i] == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            if bytes[i] == quote as u8 {
                return &rest[..i];
            }
            i += 1;
        }
    }
    strip_yaml_comment_outside_quotes(trimmed).trim()
}

/// True when `r` is a valid YAML block-scalar indicator (`|` or `>` followed by at most
/// one chomping indicator `+`/`-` and/or one indentation digit `1`..=`9`).
fn is_yaml_block_scalar_header(r: &str) -> bool {
    let Some(rest) = r.strip_prefix('|').or_else(|| r.strip_prefix('>')) else {
        return false;
    };
    let mut saw_chomp = false;
    let mut saw_digit = false;
    for b in rest.bytes() {
        if matches!(b, b'+' | b'-') && !saw_chomp {
            saw_chomp = true;
        } else if (b'1'..=b'9').contains(&b) && !saw_digit {
            saw_digit = true;
        } else {
            return false;
        }
    }
    true
}

/// Return true if `code` (already comment-stripped) contains a YAML mapping key named `uses`
/// (plain `uses:` or quoted `"uses":` / `'uses':`) outside string values, e.g. inside a flow
/// mapping `{ name: x, uses: evil/a@v1 }` or flow sequence `[{ uses: ... }]`, while NOT firing
/// on ordinary string values such as `env: { MESSAGE: "This build uses the shared cache" }`.
fn contains_flow_uses_key(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    let mut expect_key = true;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if matches!(b, b'{' | b'[' | b',' | b'?') {
            expect_key = true;
            i += 1;
            continue;
        }
        if matches!(b, b'}' | b']') {
            expect_key = false;
            i += 1;
            continue;
        }
        if b == b':' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace() || matches!(bytes[i + 1], b',' | b'}' | b']')) {
            expect_key = false;
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let q = b;
            let start = i + 1;
            i += 1;
            let mut has_escape = false;
            while i < bytes.len() {
                if q == b'"' && bytes[i] == b'\\' {
                    has_escape = true;
                    i += 2;
                    continue;
                }
                if q == b'\'' && bytes[i] == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    break;
                }
                i += 1;
            }
            let inner = &code[start..i.min(bytes.len())];
            if i < bytes.len() {
                i += 1;
            }
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let followed_by_colon = j < bytes.len() && bytes[j] == b':';
            if expect_key && followed_by_colon && (inner == "uses" || (q == b'"' && has_escape)) {
                return true;
            }
            expect_key = false;
            continue;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b':' | b',' | b'{' | b'}' | b'[' | b']') {
            i += 1;
        }
        let tok = &code[start..i];
        let mut j = i;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        let followed_by_colon = j < bytes.len() && bytes[j] == b':';
        if expect_key && followed_by_colon && tok == "uses" {
            return true;
        }
        expect_key = false;
    }
    false
}

/// Update net flow-collection bracket depth (`{`/`[` vs `}`/`]`) outside quotes on a
/// comment-stripped line, ignoring `run:` scalar lines.
fn flow_depth_delta(code: &str) -> isize {
    let after_dash = code.strip_prefix('-').filter(|r| r.is_empty() || r.starts_with(char::is_whitespace)).map_or(code, str::trim_start);
    if let Some((k, _)) = after_dash.split_once(':') {
        if k.trim() == "run" {
            return 0;
        }
    }
    let bytes = code.as_bytes();
    let mut quote: Option<u8> = None;
    let mut delta = 0isize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if q == b'\'' && b == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if b == b'{' || b == b'[' {
            delta += 1;
        } else if b == b'}' || b == b']' {
            delta -= 1;
        }
        i += 1;
    }
    delta
}

fn detect_unsupported_uses_syntax(after_dash: &str, in_flow: bool) -> Option<&'static str> {
    let starts_quoted_uses =
        after_dash.strip_prefix("\"uses\"").or_else(|| after_dash.strip_prefix("'uses'")).is_some_and(|rest| rest.trim_start().starts_with(':'));
    if starts_quoted_uses {
        return Some("quoted `uses` key is not supported; use plain `uses: owner/repo@<sha>`");
    }
    // Escaped double-quoted mapping key (e.g. `"u\x73es": ...`)
    if after_dash.starts_with('"') {
        let bytes = after_dash.as_bytes();
        let mut i = 1usize;
        let mut has_esc = false;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                has_esc = true;
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                if has_esc && after_dash[i + 1..].trim_start().starts_with(':') {
                    return Some("escaped quoted YAML mapping key is not supported; use plain `uses: owner/repo@<sha>`");
                }
                break;
            }
            i += 1;
        }
    }
    // Explicit YAML mapping key (`? uses`, `? "uses"`, `? 'uses'`)
    if let Some(rest) = after_dash.strip_prefix('?') {
        if rest.is_empty() || rest.starts_with(char::is_whitespace) {
            let k = rest.trim();
            if matches!(k, "uses" | "\"uses\"" | "'uses'") || (k.starts_with('"') && k.contains('\\')) {
                return Some("explicit YAML `? uses` key is not supported; use plain `uses: owner/repo@<sha>`");
            }
        }
    }
    // Anchored or tagged key (`&a uses:`, `!!str uses:`)
    if after_dash.starts_with('&') || after_dash.starts_with('!') {
        if let Some((_, rest)) = after_dash.split_once(char::is_whitespace) {
            let t = rest.trim_start();
            if t.strip_prefix("uses")
                .or_else(|| t.strip_prefix("\"uses\""))
                .or_else(|| t.strip_prefix("'uses'"))
                .is_some_and(|r| r.trim_start().starts_with(':'))
            {
                return Some("anchored or tagged `uses:` key is not supported; use plain `uses: owner/repo@<sha>`");
            }
        }
    }
    // Flow collections (`{ uses: ... }`, `steps: [{ uses: ... }]`, multi-line flow mappings)
    let is_flow_line = in_flow
        || after_dash.starts_with('{')
        || after_dash.starts_with('[')
        || after_dash.split_once(':').is_some_and(|(k, v)| {
            k.trim() != "run" && {
                let vt = v.trim_start();
                vt.starts_with('{') || vt.starts_with('[')
            }
        });
    if is_flow_line && contains_flow_uses_key(after_dash) {
        return Some("flow-collection `{ uses: ... }` is not supported; use standard block `uses: owner/repo@<sha>`");
    }
    None
}

#[derive(Default)]
struct YamlBlockState {
    block_indent: Option<usize>,
    flow_depth: usize,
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
        // Measure the actual mapping-key column so `- name: |` followed by sibling `uses:`
        // at column `indent + 2` exits the block scalar cleanly instead of skipping `uses:`.
        let (key_indent, after_dash) = if let Some(rest) = code.strip_prefix('-') {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                let trimmed_rest = rest.trim_start();
                let offset = code.len() - trimmed_rest.len();
                (indent + offset, trimmed_rest)
            } else {
                (indent, code)
            }
        } else {
            (indent, code)
        };
        if let Some((key, rhs)) = after_dash.split_once(':') {
            if key.trim() == "uses" {
                return;
            }
            let r = rhs.trim();
            if is_yaml_block_scalar_header(r) {
                self.block_indent = Some(key_indent);
                return;
            }
        }
        let delta = flow_depth_delta(code);
        self.flow_depth = self.flow_depth.saturating_add_signed(delta);
    }
}

fn parse_workflow_uses_line_with_flow(source: &Path, line_no: usize, line: &str, in_flow: bool) -> Result<Option<WorkflowPin>, String> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    let code_part = strip_yaml_comment_outside_quotes(trimmed);
    let after_dash_code = code_part.strip_prefix('-').filter(|r| r.is_empty() || r.starts_with(char::is_whitespace)).map_or(code_part, str::trim_start);
    let after_dash = trimmed.strip_prefix('-').filter(|r| r.is_empty() || r.starts_with(char::is_whitespace)).map_or(trimmed, str::trim_start);
    let Some(rhs) = (!in_flow).then(|| after_dash.strip_prefix("uses").and_then(|s| s.trim_start().strip_prefix(':'))).flatten() else {
        if let Some(reason) = detect_unsupported_uses_syntax(after_dash_code, in_flow) {
            return Err(format!("{}:{line_no}: {reason}", source.display()));
        }
        return Ok(None);
    };
    let val = split_yaml_value(rhs);
    if val.is_empty() || val.starts_with('|') || val.starts_with('>') || val.starts_with('&') || val.starts_with('*') || val.contains("${{") {
        return Err(format!(
            "{}:{line_no}: unsupported `uses:` syntax ({:?}); write single-line `uses: owner/repo@<sha>`",
            source.display(),
            sanitize_for_tty(val)
        ));
    }
    if val.starts_with("./") || val.starts_with(".\\") || val.starts_with("docker://") {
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

/// Parse a single workflow YAML line for an external `uses: owner/repo[/path]@<ref>` pin.
pub fn parse_workflow_uses_line(source: &Path, line_no: usize, line: &str) -> Result<Option<WorkflowPin>, String> {
    parse_workflow_uses_line_with_flow(source, line_no, line, false)
}

/// Validate that a workflow file uses only standard LF/CRLF line breaks (rejecting bare CR,
/// Unicode line breaks U+0085/U+2028/U+2029, and C0 controls other than TAB/LF/CR that YAML
/// 1.1 parsers may split differently from Rust `str::lines()`).
fn validate_workflow_line_breaks(path: &Path, raw: &str) -> Result<(), String> {
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
            return Err(format!("{}: contains bare CR (`\\r`) line break (ambiguous YAML line splitting)", path.display()));
        }
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r') {
            return Err(format!("{}: contains disallowed control byte 0x{b:02x}", path.display()));
        }
    }
    if raw.chars().any(|c| matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')) {
        return Err(format!("{}: contains non-ASCII YAML line separator (U+0085/U+2028/U+2029)", path.display()));
    }
    Ok(())
}

/// Parse all external `uses:` references from a GitHub Actions workflow YAML file.
pub fn parse_workflow_file(path: &Path) -> Result<Vec<WorkflowPin>, String> {
    let raw = read_bounded_regular_file(path)?;
    validate_workflow_line_breaks(path, &raw)?;
    let mut pins = Vec::new();
    let mut block = YamlBlockState::default();
    for (idx, line) in raw.lines().enumerate() {
        if block.step_in_block(line) {
            continue;
        }
        if let Some(pin) = parse_workflow_uses_line_with_flow(path, idx + 1, line, block.flow_depth > 0)? {
            pins.push(pin);
        } else {
            block.note_non_uses_line(line);
        }
    }
    Ok(pins)
}

/// Collect workflow YAML files from explicit paths (files or directories), deduplicating
/// overlapping inputs while preserving first-occurrence order.
pub fn collect_workflow_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut push_unique = |p: PathBuf| {
        let key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen.insert(key) {
            out.push(p);
        }
    };
    for p in paths {
        let meta = fs::symlink_metadata(p).map_err(|_| format!("workflow path does not exist: {}", p.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlinked workflow path: {}", p.display()));
        }
        if meta.file_type().is_file() {
            push_unique(p.clone());
        } else if meta.file_type().is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(p)
                .map_err(|e| format!("read dir {}: {e}", p.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|f| matches!(f.extension().and_then(|s| s.to_str()), Some("yml" | "yaml")))
                .collect();
            entries.sort();
            for f in entries {
                let fmeta = fs::symlink_metadata(&f).map_err(|e| format!("stat {}: {e}", f.display()))?;
                if fmeta.file_type().is_symlink() {
                    return Err(format!("refusing symlinked workflow file: {}", f.display()));
                }
                if fmeta.file_type().is_file() {
                    push_unique(f);
                }
            }
        } else {
            return Err(format!("unsupported workflow path: {}", p.display()));
        }
    }
    Ok(out)
}
