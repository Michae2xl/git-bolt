# `git-bolt` v2.0.0-r2 — Partition review

**Partition:** `p1-v2-anchors-pins-spec`  
**Review method:** Static inspection of supplied source; no compilation, execution, or independent commit/digest validation.

I can review ordinary functional correctness, compatibility, diagnostics, and specification consistency. I can’t conduct targeted vulnerability discovery or provide concrete verification-bypass techniques against this release candidate. Accordingly, this is a **limited correctness review**, not a security clearance.

## Findings summary

| ID | Severity | File | Finding |
|---|---|---|---|
| P1-C01 | Medium | `src/pins/mod.rs` | SHA-1 temporary repository initialization depends on Git’s configured default object format |
| P1-C02 | Medium | `src/anchor.rs` | Explicit unsigned tag creation does not explicitly disable configured automatic signing |
| P1-C03 | Low | `src/anchor.rs` | Git’s default tag-message cleanup can modify supplied release messages |
| P1-C04 | Low | `src/pins/policy.rs` | Filesystem errors incorrectly reported as nonexistent workflow paths |
| P1-C05 | Low | `SPEC.md` | Contradictory classification of implementation details as normative requirements |

---

## P1-C01 — Medium — SHA-1 temporary repository initialization depends on Git defaults

**Location:** `src/pins/mod.rs` — `init_bare_temp`

```rust
let args: &[&str] = match fmt {
    ObjectFormat::Sha1 => &["init", "--bare", "--quiet"],
    ObjectFormat::Sha256 => &["init", "--bare", "--object-format=sha256", "--quiet"],
};
```

**Concrete failure mode**

1. A user runs a Git version supporting `init.defaultObjectFormat`.
2. Their effective Git configuration selects SHA-256 as the default for newly initialized repositories.
3. The user performs an ordinary pin operation against a SHA-1 repository.
4. The SHA-1 initialization branch does not explicitly request SHA-1.
5. If that configuration is visible to the subprocess, Git initializes the temporary repository using SHA-256 instead.
6. The subsequent fetch cannot operate normally across the incompatible object formats.

This creates an unnecessary configuration-dependent compatibility failure.

**Minimal defensive fix**

Explicitly select both object formats:

```rust
let args: &[&str] = match fmt {
    ObjectFormat::Sha1 => &[
        "init", "--bare", "--object-format=sha1", "--quiet",
    ],
    ObjectFormat::Sha256 => &[
        "init", "--bare", "--object-format=sha256", "--quiet",
    ],
};
```

If compatibility with Git versions predating `--object-format` is required, use an initialization-specific `GIT_DEFAULT_HASH=sha1` override or a version-aware implementation instead.

**Dependency qualification:** The supplied partition does not include `scrubbed_git_cmd`; confirm whether it already suppresses the relevant Git configuration before classifying this as reproducible in the distributed binary.

---

## P1-C02 — Medium — Unsigned tag creation does not explicitly disable automatic signing

**Location:** `src/anchor.rs` — `create_anchor_tag`

```rust
let flag = if opts.sign { "-s" } else { "-a" };
```

```rust
let out = repo.run_output_with_input(
    ["tag", flag, "-F", "-", "--", &tag_name, &commit_hex],
    full_msg.as_bytes(),
)?;
```

**Concrete failure mode**

1. A developer has configured Git to sign tags automatically using `tag.gpgSign`.
2. They explicitly request an unsigned annotated anchor tag.
3. The implementation supplies `-a`, which requests an annotated tag but does not explicitly override automatic signing configuration.
4. Git can still request signing credentials or fail because the configured signing facility is unavailable.

The observed behavior contradicts the explicit unsigned operation and can make the suggested recovery instruction ineffective:

```rust
"or pass `--unsigned` for an unsigned BLAKE3 anchor tag."
```

**Minimal defensive fix**

Explicitly disable signing for the unsigned operation:

```rust
let mut args = vec!["tag"];

if opts.sign {
    args.push("-s");
} else {
    args.extend(["-a", "--no-sign"]);
}

args.extend(["-F", "-", "--", &tag_name, &commit_hex]);

let out = repo.run_output_with_input(args, full_msg.as_bytes())?;
```

Check the supported Git-version floor for `--no-sign`. A command-scoped `-c tag.gpgSign=false` override is an alternative for compatibility.

---

## P1-C03 — Low — Git cleanup can modify supplied release messages

**Location:** `src/anchor.rs` — `create_anchor_tag`

```rust
let base_msg = opts.message.as_deref().unwrap_or(name).trim_end_matches('\n');
```

```rust
let full_msg = if base_msg.is_empty() {
    trailers
} else {
    format!("{base_msg}\n\n{trailers}")
};
```

```rust
let out = repo.run_output_with_input(
    ["tag", flag, "-F", "-", "--", &tag_name, &commit_hex],
    full_msg.as_bytes(),
)?;
```

**Concrete failure mode**

A developer supplies a conventional Markdown release message:

```text
# Release 2.0

## Changes

Improved compatibility.
```

Git's default tag-message cleanup can remove commentary lines and normalize whitespace. Consequently, the persisted tag message can lose Markdown headings or otherwise differ from the message constructed by `git-bolt`.

This matters particularly because the implementation explicitly supports large release changelogs through stdin.

**Minimal defensive fix**

Request verbatim cleanup:

```rust
let out = repo.run_output_with_input(
    [
        "tag",
        flag,
        "--cleanup=verbatim",
        "-F",
        "-",
        "--",
        &tag_name,
        &commit_hex,
    ],
    full_msg.as_bytes(),
)?;
```

If message preservation is not intended, document the cleanup behavior instead. The current API documentation does not communicate that Git may modify the human-authored message.

---

## P1-C04 — Low — Filesystem errors misreported as missing workflow paths

**Location:** `src/pins/policy.rs` — `collect_workflow_files`

```rust
let meta = fs::symlink_metadata(p)
    .map_err(|_| format!("workflow path does not exist: {}", p.display()))?;
```

**Concrete failure mode**

An existing workflow directory cannot be inspected because of a permission problem, filesystem I/O failure, or an operating-system path-length restriction.

Regardless of the actual underlying error, the user receives:

```text
workflow path does not exist: <path>
```

This incorrectly identifies the failure and directs users toward changing workflow paths rather than resolving the actual filesystem problem.

**Minimal defensive fix**

Preserve the original error and distinguish genuine absence:

```rust
let meta = fs::symlink_metadata(p).map_err(|e| {
    if e.kind() == std::io::ErrorKind::NotFound {
        format!("workflow path does not exist: {}", p.display())
    } else {
        format!("cannot inspect workflow path {}: {e}", p.display())
    }
})?;
```

This also makes the diagnostic consistent with the later per-file metadata handling:

```rust
.map_err(|e| format!("stat {}: {e}", f.display()))?;
```

---

## P1-C05 — Low — Specification contradicts its stated implementation-independence

**Location:** `SPEC.md` — introductory paragraphs, §§3.1–3.3

The introduction states:

> Implementation details (memoization, header insertion placement, input caps, session caches) are deliberately *not* part of this spec; they live in [DESIGN.md](DESIGN.md) and do not affect conformance.

However, the same document subsequently prescribes those details.

**§3.1:**

> git-bolt places them immediately after the `committer ` header block

**§3.2:**

> Maintain a fresh, memory-only memoization map for blobs, plain trees, and commits for the duration of the operation.

**§3.3:**

> separated by exact ASCII spaces (`0x20`) on stdin (capped at 64 MiB)

**Concrete failure mode**

An independent implementation uses a different evaluation strategy while producing identical canonical digests and externally observable verification results.

The introduction indicates that memoization strategy does not affect conformance, whereas §3.2 prescribes a particular strategy. A conformance reviewer or formalization author therefore lacks an unambiguous basis for deciding which obligations are normative.

This is more than editorial inconsistency given the specification's stated objective of supporting machine-checked proofs.

**Minimal defensive fix**

Explicitly distinguish normative rules from reference implementation behavior.

For example, replace the introductory sentence with:

> Canonical encodings, verification outcomes, coverage reporting, and explicitly stated operational requirements are normative. Descriptions of traversal strategy, memoization, and session-cache organization are informative reference implementation details unless expressly marked otherwise.

Then label implementation-specific algorithm steps as informative, retaining operational constraints that are intentionally normative.

---

## Review disposition

| File | Ordinary correctness review | Findings |
|---|---|---|
| `SPEC.md` | Reviewed | P1-C05 |
| `src/anchor.rs` | Reviewed | P1-C02, P1-C03 |
| `src/pins/policy.rs` | Reviewed | P1-C04 |
| `src/pins/mod.rs` | Reviewed | P1-C01 |

**Result: 5 limited correctness and compatibility findings — 2 Medium, 3 Low.**

The findings are based on static inspection, not executed reproductions. The implementations of `GitRepo`, subprocess environment isolation, CLI exit-code dispatch, and other imported helpers were not supplied in this partition.

**No security PASS or release-readiness certification is issued.**