# git-bolt v2.0.0 — Partition Review

**Partition:** `p1-v2-anchors-pins-spec`  
**Candidate:** `700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5`  
**Review method:** Static inspection of the supplied source excerpts.

I can review ordinary functional correctness, compatibility, specification clarity, and non-security reliability issues. I can't perform the requested targeted vulnerability-discovery audit or provide actionable triggers for defeating this release candidate's integrity protections.

The following findings are limited to **ordinary functional defects affecting legitimate usage**. They are not a security assessment or release clearance.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P1-F01 | Medium | `src/pins/mod.rs` | Lock generation and verification disagree on combined policy scopes |
| P1-F02 | Medium | `src/pins/policy.rs` | Valid unrelated YAML flow mappings rejected as unsupported `uses:` syntax |
| P1-F03 | Medium | `src/anchor.rs` | Long legitimate tag messages exceed OS command-line limits |
| P1-F04 | Low | `src/pins/policy.rs` | Overlapping workflow input paths cause duplicate processing and inflated statistics |
| P1-F05 | Low | `src/anchor.rs` | Git command failures incorrectly reported as nonexistent tags |

---

## P1-F01 — Medium — Lock generation and verification disagree on combined policy scopes

**Location:** `src/pins/mod.rs` — `lock_pins()` and `verify_pins()`

### Offending code

`lock_pins()` selects the generated digest scope using:

```rust
let scope = if opts.full_history || layers.iter().any(|l|
    l.required_pins.get(&pin.repo) == Some(&PinScope::Commit))
{
    PinScope::Commit
} else {
    PinScope::Tree
};
```

Meanwhile, `verify_pins()` also considers the scope of signed-tag requirements:

```rust
if let Some(&sc) = layer.signed_tags.get(&pin.repo) {
    explicitly_governed = true;
    signed_layers.push(layer.label.clone());
    if sc == PinScope::Commit {
        req_scope = PinScope::Commit;
    }
}
```

### Concrete failure mode

A legitimate combined policy can request both a recorded pin and a full-history signed anchor:

```text
# git-bolt-policy-v2
pin example/project tree
signed-tag example/project commit
```

For a newly pinned dependency:

1. `lock_pins()` determines that a lock entry is required.
2. It generates a tree-scoped lock entry.
3. `verify_pins()` determines that the effective required scope is `Commit`.
4. Verification rejects the newly generated lockfile as insufficient.

The normal lock-then-verify workflow therefore cannot converge under this configuration without additional intervention.

### Minimal defensive fix

Extract effective-scope computation into a shared function used by both operations:

```rust
fn effective_scope(
    repo: &str,
    layers: &[PolicyLayer],
    full_history: bool,
) -> PinScope {
    if full_history || layers.iter().any(|layer| {
        layer.required_pins.get(repo) == Some(&PinScope::Commit)
            || layer.signed_tags.get(repo) == Some(&PinScope::Commit)
    }) {
        PinScope::Commit
    } else {
        PinScope::Tree
    }
}
```

Use this function when generating new entries and determining verification requirements. Keep existing-entry migration behavior separate and explicit.

**Regression test:** Generate a fresh lockfile under combined `pin tree` and `signed-tag commit` policy and confirm that the resulting entry has the scope expected by verification.

---

## P1-F02 — Medium — Unrelated YAML flow mappings produce false-positive syntax errors

**Location:** `src/pins/policy.rs` — `detect_unsupported_uses_syntax()`

### Offending code

```rust
if is_flow_mapping && after_dash.contains("uses")
    && after_dash.contains(':')
{
    return Some(
        "flow-mapping `{ uses: ... }` is not supported; \
         use standard block `uses: owner/repo@<sha>`"
    );
}
```

### Concrete failure mode

A valid workflow includes an ordinary environment mapping:

```yaml
env: { MESSAGE: "This build uses the shared cache" }
```

The scanner:

1. Recognizes a flow mapping.
2. Finds the substring `uses` inside an ordinary string value.
3. Rejects the workflow as containing unsupported `uses:` syntax.

There is no `uses` mapping key in this line.

This can reject legitimate workflows because of unrelated documentation, environment values, or configuration strings.

### Minimal defensive fix

Replace substring-based classification with key-aware YAML tokenization.

The scanner should distinguish:

- Mapping keys.
- Scalar values.
- Quoted strings.
- Comments.
- Structural punctuation.

Retain rejection of unsupported actual `uses` mappings while accepting unrelated string values containing that word.

**Regression test:**

```rust
#[test]
fn unrelated_env_flow_mapping_is_not_uses() {
    let path = Path::new(".github/workflows/ci.yml");
    let line = r#"env: { MESSAGE: "This build uses the shared cache" }"#;

    assert_eq!(
        parse_workflow_uses_line(path, 1, line),
        Ok(None)
    );
}
```

---

## P1-F03 — Medium — Tag messages are constrained by OS command-line length

**Location:** `src/anchor.rs` — `create_anchor_tag()`

### Offending code

```rust
let out = repo.run_output([
    "tag", flag, "-m", &full_msg, "--", &tag_name, &commit_hex
])?;
```

### Concrete failure mode

A maintainer creates an annotated release tag using a substantial generated changelog.

The entire changelog is passed as one process argument.

This introduces platform-dependent restrictions independent of Git's tag-object format:

- **Windows:** Process command lines are generally limited to approximately 32,767 UTF-16 code units.
- **Linux:** Individual arguments are subject to kernel-enforced length limits, commonly around 128 KiB on systems with 4 KiB pages.
- **macOS:** The aggregate argument and environment size is bounded.

Consequently, a legitimate tag message that Git could otherwise store may fail before Git starts.

The same release process may succeed on one operating system and fail on another.

### Minimal defensive fix

Supply the tag message through standard input using Git's `-F -` interface:

```text
git tag -s -F - -- <tag-name> <commit-oid>
```

Add or reuse a Git subprocess helper accepting input bytes:

```rust
let out = repo.run_output_with_input(
    ["tag", flag, "-F", "-", "--", &tag_name, &commit_hex],
    full_msg.as_bytes(),
)?;
```

The helper should propagate input-write failures and collect subprocess output without pipe deadlocks.

**Regression test:** Create and read back an unsigned annotated tag with a 256 KiB message on Linux, macOS, and Windows.

---

## P1-F04 — Low — Overlapping workflow inputs cause duplicate processing

**Location:** `src/pins/policy.rs` — `collect_workflow_files()`

### Offending code

```rust
if p.is_file() {
    out.push(p.clone());
}
```

and:

```rust
entries.sort();
out.extend(entries);
```

The function returns:

```rust
Ok(out)
```

without removing repeated paths.

### Concrete failure mode

A caller provides both a workflow directory and a specific file within it:

```text
.github/workflows
.github/workflows/ci.yml
```

Assuming the directory contains `ci.yml`, the returned collection includes that file twice.

Downstream, `verify_pins()` processes both occurrences:

```rust
for wf in workflow_files {
    wf_pins.extend(
        parse_workflow_file(wf).map_err(PinError::policy)?
    );
    files_scanned += 1;
}
```

This results in:

- Duplicate workflow parsing.
- Inflated `files_scanned`.
- Inflated `pins_verified`.
- Potentially repeated source locations in diagnostics.

The fetch cache does not eliminate the duplicate file-level accounting.

### Minimal defensive fix

At minimum, remove lexically identical input paths while preserving first-occurrence order:

```rust
let mut seen = std::collections::BTreeSet::new();
out.retain(|path| seen.insert(path.clone()));
Ok(out)
```

Document whether different lexical representations of the same file are intended to count independently.

**Regression test:** Collect a directory and one of its files together and assert that the file occurs once.

---

## P1-F05 — Low — Git resolution errors misreported as nonexistent tags

**Location:** `src/anchor.rs` — `verify_anchor_tag_with_options()`

### Offending code

```rust
let out = repo.run_output([
    "rev-parse", "--verify", "--quiet", &full_ref
])?;

if !out.status.success() {
    return Err(format!(
        "tag {:?} does not exist",
        sanitize_for_tty(bare)
    ));
}
```

### Concrete failure mode

The Git subprocess starts successfully but exits unsuccessfully because of a repository-level operational problem, such as a malformed local Git configuration.

The caller receives:

```text
tag "v2.0.0" does not exist
```

even though Git did not establish that the tag was absent.

The actual Git diagnostic is discarded, making ordinary repository troubleshooting unnecessarily difficult.

### Minimal defensive fix

Preserve the Git diagnostic and distinguish an unresolved ref from an operational command failure.

For example:

```rust
if !out.status.success() {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let detail = stderr.trim();

    if !detail.is_empty() {
        return Err(format!(
            "failed to resolve tag {:?}: {}",
            sanitize_for_tty(bare),
            sanitize_for_tty(detail),
        ));
    }

    return Err(format!(
        "could not resolve tag {:?}",
        sanitize_for_tty(bare)
    ));
}
```

A typed Git-command error abstraction would be preferable if one already exists elsewhere in the repository.

---

## Review coverage

| File | Functional review |
|---|---|
| `SPEC.md` | Reviewed as the supplied normative reference, particularly §6 |
| `src/anchor.rs` | Tag creation, ordinary portability, and diagnostic behavior |
| `src/pins/policy.rs` | Policy parsing, legitimate workflow compatibility, and input accounting |
| `src/pins/mod.rs` | Lock-generation and verification consistency |

### Limitations

The following were not established by this review:

- Cryptographic verification soundness.
- Resistance to adversarial Git objects or repositories.
- Integrity-enforcement and policy-bypass resistance.
- Filesystem and subprocess security.
- Concurrency security properties.
- End-to-end CLI exit-code behavior.
- Compatibility against the actual previous release.
- Successful compilation or execution of the proposed regression tests.

The supplied partition also references implementations outside the excerpts, including `GitRepo`, canonicalization, chain verification, notebook filesystem helpers, and CLI dispatch.

**Disposition: 2 Medium and 3 Low functional findings. Security assessment outstanding.**