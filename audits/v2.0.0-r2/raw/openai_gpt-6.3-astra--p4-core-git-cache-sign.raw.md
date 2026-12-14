# git-bolt v2.0.0-r2 — Partition p4-core-git-cache-sign

**Review type:** Static source review of the three supplied Rust files.

I can review ordinary functional correctness, compatibility, resource efficiency, and specification consistency. I can’t conduct the requested vulnerability-discovery portion of the audit, including identifying exploitable verification bypasses, signature-validation weaknesses, or adversarial filesystem and subprocess scenarios.

The findings below are limited to non-security correctness and reliability issues observable in the supplied implementation.

## Executive summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P4-C01 | Medium | `src/git.rs` | Repository commands do not preserve the working directory supplied to `GitRepo::open` |
| P4-C02 | Medium | `src/cache.rs` | Entry-count budgeting can prevent persistence of otherwise valid caches |
| P4-C03 | Medium | `src/sign.rs` | Default signing identity extraction unnecessarily rejects non-UTF-8 committers |
| P4-C04 | Low | `src/git.rs` | Configuration retrieval silently removes a legitimate trailing carriage return |
| P4-C05 | Low | `src/sign.rs` | Home-directory expansion uses lossy filesystem-path conversion |

**Total: 5 findings — 3 Medium, 2 Low.**

The supplied material does not include `SPEC.md`, `canonical.rs`, the CLI dispatch layer, or the previous release implementation. Consequently, exact specification conformance, end-to-end exit-code behavior, and regression attribution against v1.3.0 cannot be established from this partition alone.

---

## P4-C01 — Repository commands do not preserve the opening working directory

**Severity:** Medium  
**Location:** `src/git.rs` — `GitRepo::open_internal`, `GitRepo::cmd`, `GitRepo::run_output`

### Offending code

Repository discovery explicitly honors the supplied directory:

```rust
let mut cmd = scrubbed_git_cmd(&real_git, explicit_git_dir);
if let Some(d) = dir {
    cmd.arg("-C").arg(d);
}
```

Subsequent commands do not:

```rust
pub fn cmd(&self) -> Command {
    scrubbed_git_cmd(&self.real_git, Some(&self.git_dir))
}
```

The command builder supplies the Git directory but not the discovered working tree:

```rust
if let Some(gd) = git_dir {
    cmd.arg("--git-dir").arg(gd);
}
```

### Concrete failure mode

1. A library caller runs from an unrelated directory.
2. It opens an ordinary non-bare repository using `GitRepo::open(Some(repo_path))`.
3. Discovery correctly records the repository's Git directory and working-tree path.
4. The caller subsequently invokes:

   ```rust
   repo.run_output(["rev-parse", "--show-toplevel"])
   ```

5. The subprocess receives an explicit `--git-dir`, but neither the original `-C` argument nor an explicit `--work-tree`.

For an ordinary repository without an explicit `core.worktree`, Git's working-tree inference can consequently reflect the caller's current directory instead of the repository discovered by `open`.

This makes the public command-running API inconsistent with `repo.work_tree()` and affects commands whose semantics depend on the working tree.

### Minimal defensive fix

For repositories opened through ordinary discovery, preserve the discovered working-tree context when constructing subsequent commands.

For example:

```rust
pub fn cmd(&self) -> Command {
    let mut cmd =
        scrubbed_git_cmd(&self.real_git, Some(&self.git_dir));

    if let Some(wt) = &self.work_tree_path {
        cmd.arg("--work-tree").arg(wt);
        cmd.current_dir(wt);
    }

    cmd
}
```

Review callers that intentionally depend on subdirectory-relative semantics before adopting `current_dir(wt)` universally. If necessary, retain the original opening directory separately.

**Regression test:** Open a repository from an unrelated directory and assert that `work_tree()` agrees with a subsequent `rev-parse --show-toplevel`.

---

## P4-C02 — Cache serialization can exceed its own file-size limit and discard all updates

**Severity:** Medium  
**Location:** `src/cache.rs` — `DiskCache::encode_body`, `write_section`, `DiskCache::persist`

### Offending code

The format has separate entry-count and file-size limits:

```rust
const MAX_CACHE_FILE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 500_000;
const MAX_PACK_DEPS_PER_ENTRY: usize = 256;
```

Serialization initially budgets only by entry count:

```rust
let mut budget = MAX_CACHE_ENTRIES;
```

Each section uses:

```rust
let limit = map.len().min(*budget);
*budget -= limit;
put_u32_count(out, limit)?;

for (oid, val) in map.iter().take(limit) {
    out.extend_from_slice(oid.as_bytes());
    encode_val(out, val)?;
}
```

The byte-size limit is checked only after the complete cache has been serialized and checksummed:

```rust
let checksum = compute_cache_checksum(&out);
out.extend_from_slice(&checksum);
(out.len() <= MAX_CACHE_FILE_BYTES).then_some(out)
```

Persistence silently abandons the update when serialization returns `None`:

```rust
let Some(out) = self.encode_body() else {
    return;
};
```

### Concrete failure mode

Consider a sufficiently large SHA-256 repository with cached plain-tree entries that depend on an average of 16 packs.

Each serialized tree entry consumes:

| Field | Bytes |
|---|---:|
| SHA-256 object ID | 32 |
| Dependency count | 2 |
| 16 pack indices | 64 |
| BLAKE3 digest | 32 |
| Tree height | 4 |
| Legacy gitlink count | 4 |
| **Total** | **138** |

At the permitted entry limit:

```text
500,000 × 138 = 69,000,000 bytes
```

The file-size limit is:

```text
64 MiB = 67,108,864 bytes
```

The entries alone exceed the file-size limit, even before accounting for the cache header, pack table, section counts, and checksum.

Consequently:

1. A successful operation populates the cache with valid entries.
2. Serialization allocates and constructs the entire oversized representation.
3. The checksum is computed over that representation.
4. `encode_body()` returns `None`.
5. `persist()` writes nothing.

Repeated operations can therefore repeatedly incur hashing and serialization costs without successfully refreshing the persistent cache.

### Minimal defensive fix

Apply both an entry-count budget and a serialized-byte budget during section encoding.

Specifically:

- Reserve space for the checksum and remaining section-count fields.
- Encode records only while a complete record fits within the remaining byte budget.
- Record the number of entries actually serialized.
- Preserve the existing section-priority order.
- Persist the valid bounded subset rather than discarding the entire cache.

A suitable interface would be:

```rust
fn write_section<V>(
    out: &mut Vec<u8>,
    map: &HashMap<GitOid, V>,
    remaining_entries: &mut usize,
    remaining_bytes: &mut usize,
    encode_val: impl FnMut(&mut Vec<u8>, &V) -> Option<()>,
) -> Option<()>
```

The final size check can remain as a defensive assertion.

**Regression test:** Populate synthetic valid cache entries whose total encoded size exceeds 64 MiB but whose count remains below 500,000. Assert that serialization succeeds, stays within the byte limit, and produces a reloadable subset.

---

## P4-C03 — Default signing identity extraction unnecessarily rejects non-UTF-8 committers

**Severity:** Medium  
**Location:** `src/sign.rs` — `extract_committer_ident`, `gpg_sign_raw`

### Offending code

```rust
fn extract_committer_ident(raw: &[u8]) -> Result<String, String> {
    let (hdr, _) = split_header_body(raw);
    for line in hdr.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"committer ") {
            let s = std::str::from_utf8(rest)
                .map_err(|_| "non-UTF-8 committer header".to_string())?;
            if let Some(gt) = s.rfind('>') {
                return Ok(s[..=gt].to_owned());
            }
        }
    }
    Err("could not derive signing identity from committer header".into())
}
```

The function is used when no explicit signing key is configured:

```rust
let key = match cfg_nonempty(repo, "user.signingkey")? {
    Some(k) => k,
    None => extract_committer_ident(unsigned)?,
};
```

### Concrete failure mode

1. A Unix repository uses a legacy character encoding for contributor identities.
2. A locally created commit contains a committer identity whose display name includes a non-UTF-8 byte, while its email address is ordinary ASCII.
3. The installed signing backend supports the contributor's signing identity, and Git has already produced the original signed commit.
4. No explicit `user.signingkey` is configured.
5. Re-signing reaches `extract_committer_ident`.
6. The function rejects the entire header during UTF-8 conversion.

The operation fails before the signing backend can receive the identity.

This is an avoidable compatibility restriction on Unix, where subprocess arguments are not intrinsically required to be UTF-8.

### Minimal defensive fix

Preserve the identity as a native OS string instead of requiring UTF-8 on every platform.

For example, on Unix:

```rust
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

fn extract_committer_ident(
    raw: &[u8],
) -> Result<OsString, String> {
    let (hdr, _) = split_header_body(raw);

    for line in hdr.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"committer ") {
            if let Some(gt) = rest.iter().rposition(|&b| b == b'>') {
                return Ok(OsString::from_vec(rest[..=gt].to_vec()));
            }
        }
    }

    Err("could not derive signing identity from committer header".into())
}
```

Use a platform-appropriate strict conversion on Windows, and update the downstream argument construction to accept `OsString`.

Preserve the existing identity-selection semantics rather than silently substituting a different identity.

**Regression test:** Exercise extraction using a non-UTF-8 Unix display name and confirm that the returned native identity preserves the original bytes.

---

## P4-C04 — Configuration retrieval silently removes a legitimate trailing carriage return

**Severity:** Low  
**Location:** `src/git.rs` — `GitRepo::decode_git_line`, `GitRepo::config_get_checked`

### Offending code

```rust
fn decode_git_line(
    bytes: Vec<u8>,
    what: &str,
) -> Result<String, String> {
    let raw = String::from_utf8(bytes)
        .map_err(|_| format!("non-UTF-8 {what}"))?;
    let trimmed = raw.strip_suffix('\n').unwrap_or(&raw);

    Ok(trimmed.strip_suffix('\r').unwrap_or(trimmed).to_owned())
}
```

Configuration retrieval reuses this generic line decoder:

```rust
let out = self.run_output(["config", "--get", "--", key])?;

if out.status.success() {
    return Ok(Some(Self::decode_git_line(
        out.stdout,
        &format!("git config value for {key}"),
    )?));
}
```

### Concrete failure mode

Git configuration values can contain carriage returns, including at the end of a quoted value.

For a configuration value whose actual contents are:

```text
example\r
```

Git's ordinary LF-terminated output is:

```text
example\r\n
```

The implementation:

1. Removes the final LF.
2. Removes the preceding legitimate CR.
3. Returns `"example"` rather than `"example\r"`.

The generic configuration getter therefore does not always return the stored value faithfully.

### Minimal defensive fix

Use Git's NUL-terminated configuration-output mode rather than line-oriented decoding:

```rust
let out = self.run_output([
    "config",
    "--null",
    "--get",
    "--",
    key,
])?;
```

Then remove exactly one NUL terminator:

```rust
let raw = out.stdout.strip_suffix(b"\0")
    .ok_or_else(|| format!("unterminated git config value for {key}"))?;

let value = std::str::from_utf8(raw)
    .map_err(|_| format!("non-UTF-8 git config value for {key}"))?;

return Ok(Some(value.to_owned()));
```

Leave whitespace normalization to consumers whose particular configuration grammar requires it.

**Regression test:** Round-trip configuration values containing a trailing CR, embedded LF, trailing spaces, and an empty string.

---

## P4-C05 — Home-directory expansion uses lossy filesystem-path conversion

**Severity:** Low  
**Location:** `src/sign.rs` — `expand_home_tilde`, `resolve_ssh_key`

### Offending code

```rust
match home {
    Some(h) => PathBuf::from(h)
        .join(rest)
        .to_string_lossy()
        .into_owned(),
    None => raw.to_owned(),
}
```

The resulting string is subsequently used as an operating-system program path:

```rust
let prog = expand_home_tilde(prog);
```

### Concrete failure mode

1. A Unix user has a home-directory path containing a valid filesystem byte sequence that is not valid UTF-8.
2. A configured SSH default-key command uses a `~/`-relative executable path.
3. `env::var_os("HOME")` correctly preserves the native path.
4. `PathBuf::join` also preserves the native path.
5. `to_string_lossy()` replaces invalid UTF-8 bytes with Unicode replacement characters.
6. The subprocess receives a different pathname from the one represented by the original operating-system value.

An otherwise valid configuration can consequently fail with a misleading executable-not-found error.

### Minimal defensive fix

Return a `PathBuf` or `OsString` from `expand_home_tilde`:

```rust
fn expand_home_tilde(raw: &str) -> PathBuf {
    let Some(rest) = raw.strip_prefix("~/") else {
        return PathBuf::from(raw);
    };

    match env::var_os("HOME").filter(|h| !h.is_empty()) {
        Some(home) => PathBuf::from(home).join(rest),
        None => PathBuf::from(raw),
    }
}
```

Retain the existing Windows-specific `~\` and `USERPROFILE` behavior when integrating the change.

Update program-taking helpers to accept native OS strings:

```rust
fn scrubbed_signer_cmd(
    program: impl AsRef<std::ffi::OsStr>,
) -> Command
```

Use lossy conversion only for human-readable diagnostics, not for constructing executable paths.

**Regression test:** On Unix, test the expansion helper using a non-UTF-8 home-directory component and compare the resulting native path bytes directly.

---

## Review coverage and limitations

| File | Review coverage | Ordinary correctness findings |
|---|---|---:|
| `src/git.rs` | Repository discovery, public API behavior, subprocess context, configuration value handling | 2 |
| `src/cache.rs` | Serialization budgeting and persistence behavior | 1 |
| `src/sign.rs` | Identity encoding and native filesystem-path compatibility | 2 |

The following remain **unverified**, rather than passed:

- Exact `SPEC.md` canonical encoding and parsing conformance.
- End-to-end CLI exit-code mapping.
- Compatibility against the supplied v1.3.0 release identifier.
- Runtime behavior across Linux, macOS, and Windows.
- Integration with the omitted canonicalization, hook, and verification modules.
- Security properties involving adversarial inputs and verification bypasses.

No compilation, executable testing, repository checkout, or independent candidate-commit verification was performed.

## Recommended release disposition

**Correctness review: CHANGES RECOMMENDED.**

Prioritize P4-C01, P4-C02, and P4-C03. They affect ordinary library usage, large-repository cache effectiveness, and compatibility with existing Git identity encodings, respectively.

This is not a security certification or a release-wide `PASS`.