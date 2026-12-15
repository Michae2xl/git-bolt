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
    if let Some((owner, repo)) = spec.split_once('/') {
        if !repo.contains('/') && is_valid_repo_segment(owner) && is_valid_repo_segment(repo) {
            return Ok(());
        }
    }
    Err(format!("unsupported remote repository specifier {:?} (expected `owner/repo`)", sanitize_for_tty(spec)))
}

fn for_each_headered_line(path: &Path, expected_header: &str, kind: &str, mut f: impl FnMut(usize, &str) -> Result<(), String>) -> Result<(), String> {
    let raw = read_bounded_regular_file(path)?;
    let mut lines = raw.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return Err(format!("{}:1: empty {kind} (expected header {expected_header:?})", path.display()));
    };
    if first.trim_end_matches('\r') != expected_header {
        return Err(format!("{}:1: expected header {expected_header:?}", path.display()));
    }
    for (idx, raw_line) in lines {
        f(idx + 1, raw_line.trim_end_matches('\r'))?;
    }
    Ok(())
}

/// Parse a strict `# git-bolt-policy-v2` file.
pub fn parse_policy_file(path: &Path, label: &str) -> Result<PolicyLayer, String> {
    let mut unlisted: Option<UnlistedPolicy> = None;
    let mut signed_tags: BTreeMap<String, PinScope> = BTreeMap::new();
    let mut required_pins: BTreeMap<String, PinScope> = BTreeMap::new();

    for_each_headered_line(path, POLICY_HEADER, "policy file", |lineno, raw_line| {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix("unlisted") {
            let Some(rhs) = rest.trim_start().strip_prefix('=') else {
                return Err(format!("{}:{lineno}: expected `unlisted = error|ignore`", path.display()));
            };
            if unlisted.is_some() {
                return Err(format!("{}:{lineno}: duplicate `unlisted` directive", path.display()));
            }
            unlisted = Some(UnlistedPolicy::parse(rhs.trim()).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?);
            return Ok(());
        }

        let mut toks = line.split_whitespace();
        let (directive, target) = match toks.next().unwrap_or("") {
            "signed-tag" => ("signed-tag", &mut signed_tags),
            "pin" => ("pin", &mut required_pins),
            other => return Err(format!("{}:{lineno}: unknown policy directive {:?}", path.display(), sanitize_for_tty(other))),
        };
        let (Some(repo_tok), scope_tok, None) = (toks.next(), toks.next(), toks.next()) else {
            return Err(format!("{}:{lineno}: expected `{directive} <owner/repo> [tree|commit]`", path.display()));
        };
        validate_remote_spec(repo_tok, true).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        let repo = normalize_repo_key(repo_tok);
        let scope = scope_tok.map_or(Ok(PinScope::Tree), PinScope::parse).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        if target.insert(repo.clone(), scope).is_some() {
            return Err(format!("{}:{lineno}: duplicate `{directive}` rule for {repo:?}", path.display()));
        }
        Ok(())
    })?;

    Ok(PolicyLayer { label: label.to_owned(), unlisted: unlisted.unwrap_or(UnlistedPolicy::Error), signed_tags, required_pins })
}

/// Parse a strict `# git-bolt-pins-v2` `.bolt/pins.lock` file.
pub fn parse_lockfile(path: &Path) -> Result<BTreeMap<(String, GitOid), LockEntry>, String> {
    let mut out: BTreeMap<(String, GitOid), LockEntry> = BTreeMap::new();
    for_each_headered_line(path, LOCKFILE_HEADER, "lockfile", |lineno, line| {
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        let mut cols = line.split('\t');
        let (Some(repo_col), Some(oid_col), Some(digest_col), None) = (cols.next(), cols.next(), cols.next(), cols.next()) else {
            return Err(format!("{}:{lineno}: expected 3 tab-separated columns `<repo>\\t<oid>\\t(tree|commit):blake3:<64-hex>`", path.display()));
        };
        validate_remote_spec(repo_col, true).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        let repo = normalize_repo_key(repo_col);
        let oid = GitOid::from_hex_auto(oid_col).map_err(|e| format!("{}:{lineno}: {e}", path.display()))?;
        let (scope, hex) = digest_col.split_once(":blake3:").and_then(|(s, h)| PinScope::parse(s).ok().map(|sc| (sc, h))).ok_or_else(|| {
            format!(
                "{}:{lineno}: invalid digest column {:?} (expected `tree:blake3:<64-hex>` or `commit:blake3:<64-hex>`)",
                path.display(),
                sanitize_for_tty(digest_col)
            )
        })?;
        let digest = decode_lower_hex::<32>(hex).map_err(|e| format!("{}:{lineno}: invalid blake3 digest: {e}", path.display()))?;
        let entry = LockEntry { scope, digest };
        match out.entry((repo, oid)) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(entry);
            }
            std::collections::btree_map::Entry::Occupied(o) if *o.get() != entry => {
                let prev = *o.get();
                let (repo, _) = o.key();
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
            std::collections::btree_map::Entry::Occupied(_) => {}
        }
        Ok(())
    })?;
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

/// Scan a YAML quoted scalar starting at `bytes[start]` (`b'"'` or `b'\''`).
/// Returns `(end_idx, closed, has_escape)` where `end_idx` is the closing quote
/// index (or `bytes.len()` if unclosed).
fn scan_yaml_quoted(bytes: &[u8], start: usize) -> (usize, bool, bool) {
    let q = bytes[start];
    let mut i = start + 1;
    let mut has_escape = false;
    while i < bytes.len() {
        if q == b'"' && bytes[i] == b'\\' {
            has_escape = true;
            i = (i + 2).min(bytes.len());
            continue;
        }
        if q == b'\'' && bytes[i] == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
            i += 2;
            continue;
        }
        if bytes[i] == q {
            return (i, true, has_escape);
        }
        i += 1;
    }
    (bytes.len(), false, has_escape)
}

fn strip_yaml_dash(s: &str) -> &str {
    s.strip_prefix('-').filter(|r| r.is_empty() || r.starts_with(char::is_whitespace)).map_or(s, str::trim_start)
}

fn strip_yaml_comment_outside_quotes(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => {
                let (end, closed, _) = scan_yaml_quoted(bytes, i);
                if !closed {
                    break;
                }
                i = end + 1;
            }
            b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => return &line[..i],
            _ => i += 1,
        }
    }
    line
}

fn split_yaml_value(rhs: &str) -> &str {
    let trimmed = rhs.trim_start();
    if matches!(trimmed.as_bytes().first(), Some(b'\'' | b'"')) {
        let (end, closed, _) = scan_yaml_quoted(trimmed.as_bytes(), 0);
        if closed {
            return &trimmed[1..end];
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

/// True when `bytes[i]` is a YAML mapping value separator `:` (not an embedded colon such
/// as `https://...` or `ubuntu:22.04`).
fn is_yaml_colon_sep(bytes: &[u8], i: usize) -> bool {
    bytes[i] == b':' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace() || matches!(bytes[i + 1], b',' | b'}' | b']'))
}

/// Strip a leading YAML document-start marker (`---`) and any number of leading node
/// properties (`&anchor`, `!tag`) separated by ASCII whitespace.
fn strip_yaml_doc_and_properties(mut s: &str) -> &str {
    loop {
        let t = s.trim_start();
        if let Some(rest) = t.strip_prefix("---") {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                s = rest.trim_start();
                continue;
            }
        }
        if t.starts_with('&') || t.starts_with('!') {
            if let Some((_, rest)) = t.split_once(char::is_whitespace) {
                s = rest.trim_start();
                continue;
            }
        }
        return t;
    }
}

fn line_opens_flow(after_dash: &str) -> bool {
    let stripped = strip_yaml_doc_and_properties(after_dash);
    if stripped.starts_with('{') || stripped.starts_with('[') {
        return true;
    }
    if let Some((k, v)) = stripped.split_once(':') {
        if k.trim() != "run" {
            let val = strip_yaml_doc_and_properties(v);
            if val.starts_with('{') || val.starts_with('[') {
                return true;
            }
        }
    }
    false
}

/// True iff `code` (a comment-stripped workflow line in flow context) contains a mapping key
/// (`uses:`, `"uses":`, `'uses':`, escaped quoted key, alias key `*k`, or multi-line flow key)
/// outside string values, while NOT firing on ordinary string values such as
/// `env: { MESSAGE: "This build uses the shared cache", URL: https://example.com }`.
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
        // Always consume `:` (including JSON-style `"key":"val"`) so `i` strictly advances.
        if b == b':' {
            expect_key = false;
            i += 1;
            continue;
        }
        let (tok, is_suspicious_escape, is_quoted) = if b == b'"' || b == b'\'' {
            let (end, closed, has_escape) = scan_yaml_quoted(bytes, i);
            let inner = &code[i + 1..end];
            i = if closed { end + 1 } else { bytes.len() };
            (inner, b == b'"' && has_escape, true)
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b',' | b'{' | b'}' | b'[' | b']') && !is_yaml_colon_sep(bytes, i) {
                i += 1;
            }
            if i == start {
                i += 1;
            }
            (&code[start..i], false, false)
        };
        if expect_key && !is_quoted && (tok.starts_with('&') || tok.starts_with('!')) {
            // Node properties (`&anchor`, `!!str`) attach to the following key token.
            continue;
        }
        let rest = code[i..].trim_start();
        let followed_by_colon = rest.starts_with(':');
        let could_colon_next_line = rest.is_empty();
        if expect_key && !is_quoted && tok.starts_with('*') && (followed_by_colon || could_colon_next_line) {
            return true;
        }
        if expect_key && (followed_by_colon || could_colon_next_line) && (tok == "uses" || is_suspicious_escape) {
            return true;
        }
        expect_key = false;
    }
    false
}

/// Update net flow-collection bracket depth (`{`/`[` vs `}`/`]`) outside quotes on a
/// comment-stripped line, ignoring `run:` scalar lines.
fn flow_depth_delta(code: &str) -> isize {
    if let Some((k, _)) = strip_yaml_doc_and_properties(strip_yaml_dash(code)).split_once(':') {
        if k.trim() == "run" {
            return 0;
        }
    }
    let bytes = code.as_bytes();
    let mut delta = 0isize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' | b'"' => {
                let (end, closed, _) = scan_yaml_quoted(bytes, i);
                if !closed {
                    break;
                }
                i = end + 1;
            }
            b'{' | b'[' => {
                delta += 1;
                i += 1;
            }
            b'}' | b']' => {
                delta -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    delta
}

fn detect_unsupported_uses_syntax(after_dash: &str, in_flow: bool) -> Option<&'static str> {
    let stripped = strip_yaml_doc_and_properties(after_dash);
    if stripped.strip_prefix("\"uses\"").or_else(|| stripped.strip_prefix("'uses'")).is_some_and(|rest| rest.trim_start().starts_with(':')) {
        return Some("quoted `uses` key is not supported; use plain `uses: owner/repo@<sha>`");
    }
    if stripped.starts_with('"') {
        let (end, closed, has_esc) = scan_yaml_quoted(stripped.as_bytes(), 0);
        if has_esc && (!closed || stripped[end + 1..].trim_start().starts_with(':')) {
            return Some("escaped or multi-line quoted YAML mapping key is not supported; use plain `uses: owner/repo@<sha>`");
        }
    }
    if stripped.strip_prefix('?').is_some_and(|r| r.is_empty() || r.starts_with(char::is_whitespace)) {
        return Some("explicit YAML `?` mapping key is not supported; use plain `uses: owner/repo@<sha>`");
    }
    if stripped.starts_with('*') {
        return Some("YAML alias mapping key (`*...`) is not supported; use plain `uses: owner/repo@<sha>`");
    }
    if stripped != after_dash && stripped.strip_prefix("uses").is_some_and(|r| r.trim_start().starts_with(':')) {
        return Some("anchored, tagged, or document-prefixed `uses:` key is not supported; use plain `uses: owner/repo@<sha>`");
    }
    let is_flow_line = in_flow || line_opens_flow(after_dash);
    if is_flow_line && contains_flow_uses_key(stripped) {
        return Some("flow-collection `{ uses: ... }` is not supported; use standard block `uses: owner/repo@<sha>`");
    }
    None
}

enum UsesLine {
    Pin(WorkflowPin),
    IgnoredUses,
    NonUses,
}

#[derive(Default)]
struct YamlBlockState {
    block_indent: Option<usize>,
    flow_depth: usize,
}

impl YamlBlockState {
    fn scan_line(&mut self, source: &Path, line_no: usize, line: &str) -> Result<Option<WorkflowPin>, String> {
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = line.trim_start();
        if let Some(bi) = self.block_indent {
            if trimmed.is_empty() || indent > bi {
                return Ok(None);
            }
            self.block_indent = None;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(None);
        }
        let code = strip_yaml_comment_outside_quotes(trimmed);
        let after_dash = strip_yaml_dash(code);
        match parse_uses_after_dash(source, line_no, after_dash, self.flow_depth > 0)? {
            UsesLine::Pin(pin) => Ok(Some(pin)),
            UsesLine::IgnoredUses => Ok(None),
            UsesLine::NonUses => {
                // Measure the actual mapping-key column so `- name: |` followed by sibling `uses:`
                // at column `indent + 2` exits the block scalar cleanly instead of skipping `uses:`.
                let key_indent = indent + (code.len() - after_dash.len());
                if let Some((key, rhs)) = after_dash.split_once(':') {
                    if key.trim() == "uses" {
                        return Ok(None);
                    }
                    if is_yaml_block_scalar_header(rhs.trim()) {
                        self.block_indent = Some(key_indent);
                        return Ok(None);
                    }
                }
                // Only track flow bracket depth when already inside a flow collection or when this
                // line actually opens a flow collection, so unbalanced `[`/`{` in plain block values
                // like `- name: Build [linux` do not poison subsequent block `uses:` lines.
                if self.flow_depth > 0 || line_opens_flow(after_dash) {
                    self.flow_depth = self.flow_depth.saturating_add_signed(flow_depth_delta(code));
                }
                Ok(None)
            }
        }
    }
}

fn parse_uses_after_dash(source: &Path, line_no: usize, after_dash: &str, in_flow: bool) -> Result<UsesLine, String> {
    let Some(rhs) = (!in_flow).then(|| after_dash.strip_prefix("uses").and_then(|s| s.trim_start().strip_prefix(':'))).flatten() else {
        if let Some(reason) = detect_unsupported_uses_syntax(after_dash, in_flow) {
            return Err(format!("{}:{line_no}: {reason}", source.display()));
        }
        return Ok(UsesLine::NonUses);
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
        return Ok(UsesLine::IgnoredUses);
    }
    let Some((target, git_ref)) = val.rsplit_once('@') else {
        return Err(format!("{}:{line_no}: `uses:` entry {:?} is missing `@<ref>`", source.display(), sanitize_for_tty(val)));
    };
    let Some((owner, rest)) = target.split_once('/') else {
        return Err(format!("{}:{line_no}: invalid GitHub `owner/repo` in `uses:` {:?}", source.display(), sanitize_for_tty(val)));
    };
    let (repo_name, subpath) = match rest.split_once('/') {
        Some((r, sub)) => (r, Some(sub.to_owned())),
        None => (rest, None),
    };
    if !is_valid_repo_segment(owner) || !is_valid_repo_segment(repo_name) {
        return Err(format!("{}:{line_no}: invalid GitHub `owner/repo` in `uses:` {:?}", source.display(), sanitize_for_tty(val)));
    }
    Ok(UsesLine::Pin(WorkflowPin {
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
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    let after_dash = strip_yaml_dash(strip_yaml_comment_outside_quotes(trimmed));
    match parse_uses_after_dash(source, line_no, after_dash, false)? {
        UsesLine::Pin(pin) => Ok(Some(pin)),
        UsesLine::IgnoredUses | UsesLine::NonUses => Ok(None),
    }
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
        if let Some(pin) = block.scan_line(path, idx + 1, line)? {
            pins.push(pin);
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
        let meta = fs::symlink_metadata(p).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("workflow path does not exist: {}", p.display())
            } else {
                format!("cannot inspect workflow path {}: {e}", p.display())
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlinked workflow path: {}", p.display()));
        }
        if meta.file_type().is_file() {
            push_unique(p.clone());
        } else if meta.file_type().is_dir() {
            let mut entries: Vec<PathBuf> = Vec::new();
            for entry in fs::read_dir(p).map_err(|e| format!("read dir {}: {e}", p.display()))? {
                let path = entry.map_err(|e| format!("read dir entry {}: {e}", p.display()))?.path();
                if matches!(path.extension().and_then(|s| s.to_str()), Some("yml" | "yaml")) {
                    entries.push(path);
                }
            }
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
