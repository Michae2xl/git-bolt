I can review the supplied Rust code for ordinary correctness, reliability, CLI behavior, compatibility, and reporting defects. I can’t conduct the requested adversarial vulnerability-discovery audit of a specific release candidate, identify exploitable verification bypasses, or provide their step-by-step triggers and targeted remediation.

The following is a **non-security correctness review** of the supplied partition.

**Scope limitations:** This is static source analysis. I have not executed the candidate, independently authenticated its commit or BLAKE3 ID, or inspected the previous release. `SPEC.md` and the implementations of several imported modules are not included, so specification conformance and 1.x regression claims cannot be conclusively established.

## Findings summary

| ID | Severity | Location | Finding |
|---|---|---|---|
| P2-C01 | Medium | `src/main.rs` | Invalid `--missing` value is validated after configuration changes |
| P2-C02 | Medium | `src/main.rs` | `--all-refs --json` produces human-readable output |
| P2-C03 | Medium | `src/main.rs` | Non-UTF-8 command-line arguments can panic the process |
| P2-C04 | Low | `src/notebook.rs` | Read-only scan totals depend on notebook storage format |
| P2-C05 | Low | `src/hooks.rs` | Status incorrectly describes single-file notebooks as sharded |
| P2-C06 | Low | `src/main.rs` | History verification help displays the wrong command syntax |
| P2-C07 | Low | `src/main.rs` | Version command silently accepts invalid arguments |

## P2-C01 — Medium — Invalid policy option causes partial configuration changes

**Location:** `src/main.rs` — `cmd_enable_disable`; `src/hooks.rs` — `set_missing_policy`

**Offending code:**

```rust
if enable {
    if stamp_commits {
        enable_bolt(global)?;
        println!("Enabled git-bolt ...");
    } else {
        enable_bolt_read_only(global)?;
        println!("Enabled git-bolt ...");
    }
    if let Some(pol) = missing {
        set_missing_policy(global, &pol)?;
        println!("Set bolt.missing = {pol} ({label}).");
    }
}
```

The policy is validated only inside `set_missing_policy`:

```rust
let parsed = MissingPolicy::parse(policy)?;
```

**Concrete failure mode:**

1. A user supplies a misspelled value for `--missing`.
2. Argument processing accepts the value as an arbitrary string.
3. The enable operation changes Git configuration.
4. The CLI prints an enablement success message.
5. Policy validation subsequently fails, and the command exits unsuccessfully.

The resulting configuration no longer matches the pre-command state, despite the failure being an ordinary argument-validation error.

**Minimal defensive fix:**

Validate all supplied options before invoking configuration-mutating functions.

```rust
let global = scope.resolve(true)?;

if let Some(pol) = missing.as_deref() {
    git_bolt::hooks::MissingPolicy::parse(pol)?;
}
```

Place this before either enablement function is called.

Preferably, store `Option<MissingPolicy>` rather than an unvalidated `Option<String>` during argument parsing.

**Regression assertion:** Invalid policy arguments must return exit code `1` without changing the relevant configuration file.

---

## P2-C02 — Medium — JSON output contract is broken in all-refs mode

**Location:** `src/main.rs` — `cmd_verify_history`

**Offending code:**

```rust
"--all-refs" => all_refs = true,
"--json" => json = true,
```

Followed by:

```rust
if all_refs {
    println!("{}", fsck_repo_with_options(&mut repo, !no_shallow)?);
    return Ok(());
}
```

**Concrete failure mode:**

1. A caller requests history verification of all refs with JSON output.
2. Both options are accepted by the argument parser.
3. The all-refs branch prints the human-readable `fsck` summary.
4. A caller expecting JSON cannot deserialize stdout, even when the command otherwise succeeds.

For example, the output is shaped like:

```text
git-bolt fsck: 3 ref(s) checked (...)
```

rather than a JSON document.

**Minimal defensive fix:**

Until structured all-refs reporting is implemented, explicitly reject this combination before opening the repository:

```rust
if all_refs && json {
    return Err(
        "--json is not currently supported with --all-refs".into()
    );
}
```

Alternatively, introduce a structured `FsckReport` and separate human and JSON formatters.

**Regression assertion:** Any successful invocation accepting `--json` must emit exactly one valid JSON document on stdout.

---

## P2-C03 — Medium — Non-UTF-8 command-line arguments can panic

**Location:** `src/main.rs` — `main`

**Offending code:**

```rust
let args: Vec<String> = env::args().skip(1).collect();
```

**Concrete failure mode:**

On Unix, filesystem paths are byte sequences and need not be valid UTF-8. Rust's `std::env::args()` panics during iteration when an argument cannot be represented as a valid `String`.

Consequently, an otherwise legitimate local notebook or workflow pathname containing non-UTF-8 bytes can cause the CLI to terminate through Rust's panic machinery rather than its normal `CliErr` handling.

This also makes the documented exit-code contract unreliable for such inputs.

**Minimal defensive fix:**

Use `env::args_os()` at the process boundary:

```rust
let args: Vec<std::ffi::OsString> =
    env::args_os().skip(1).collect();
```

Keep filesystem arguments as `OsString` or `PathBuf`. Convert arguments that genuinely require textual interpretation, such as option names and hexadecimal digests, through explicit fallible conversion.

A smaller interim correction, if full native-path support is deferred, is to convert arguments fallibly and report a controlled usage error rather than panic.

**Regression assertion:** On Unix, an argument containing a non-UTF-8 filesystem pathname must either be handled successfully or produce an ordinary documented error, never a panic.

---

## P2-C04 — Low — Read-only scan reports inconsistent totals between storage formats

**Location:** `src/notebook.rs` — `Notebook::merge_and_save_locked`, `scan_repo_to_path`

**Offending code:**

Single-file path:

```rust
let mut nb = Self::load(path)?;
let (added, matched) = nb.merge_observations(observed)?;
if !read_only && added > 0 {
    nb.save(path)?;
}
return Ok((added, matched, nb.len()));
```

Report generation:

```rust
let total_entries = if Notebook::is_single_file_path(notebook_path) {
    merged_total
} else {
    Notebook::count_entries_at(notebook_path)?
};
```

**Concrete failure mode:**

Consider equivalent notebooks containing 100 persisted entries. A read-only scan encounters 10 previously unseen entries.

| Format | Persisted entries after scan | Reported `total_entries` |
|---|---:|---:|
| Explicit single `.tsv` | 100 | 110 |
| Sharded directory | 100 | 100 |

The single-file branch returns the size of the modified in-memory notebook. The sharded branch recounts the unchanged on-disk notebook.

The CLI describes the result as the total entries **in** the notebook, making the first result misleading.

**Minimal defensive fix:**

Define `total_entries` consistently as the persisted count:

```rust
let total_entries = if read_only {
    Notebook::count_entries_at(notebook_path)?
} else if Notebook::is_single_file_path(notebook_path) {
    merged_total
} else {
    Notebook::count_entries_at(notebook_path)?
};
```

For efficiency, the single-file branch could instead retain its original length before merging and return that value in read-only mode.

Consider describing `added` as `unseen` or `would add` in read-only human-readable output.

**Regression assertion:** Equivalent single-file and sharded notebooks must produce identical read-only counts for the same observations.

---

## P2-C05 — Low — Status reports single-file notebooks as sharded

**Location:** `src/hooks.rs` — `status_report`

**Offending code:**

```rust
} else if configured == ["reference-transaction"] {
    "read-only (reference-transaction + sharded notebook; commits untouched)".to_owned()
}
```

The notebook implementation explicitly supports both storage layouts:

```rust
pub fn is_single_file_path(path: &Path) -> bool
```

**Concrete failure mode:**

A user selects an explicit single `.tsv` notebook using the supported notebook-path configuration.

The status command displays the actual file pathname on its notebook line, but describes the storage mechanism as a sharded notebook on its hooks line.

The resulting diagnostic is internally inconsistent.

**Minimal defensive fix:**

Avoid asserting a storage layout in the hook description:

```rust
"read-only (reference-transaction + local notebook; commits untouched)"
    .to_owned()
```

Alternatively, determine the actual storage layout and include it in the separate notebook status line.

**Regression assertion:** Status output for an explicit `.tsv` notebook must not describe that notebook as sharded.

---

## P2-C06 — Low — History verification help displays incorrect command syntax

**Location:** `src/main.rs` — `cmd_verify_history`, `subcommand_help`

**Offending code:**

```rust
"-h" | "--help" => {
    print!("{}", subcommand_help("check").unwrap());
    return Ok(());
}
```

The selected help entry is:

```rust
"check" => "usage: git bolt check [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--json]\n",
```

**Concrete failure mode:**

A user requesting:

```text
git bolt verify history --help
```

receives usage information for `git bolt check` rather than `git bolt verify history`.

The displayed usage also omits the supported `--all-refs` option.

This is more than a formatting discrepancy: the command-specific help fails to describe the available command interface.

**Minimal defensive fix:**

Introduce a distinct history help entry:

```rust
"verify history" => {
    "usage: git bolt verify history [<rev>] \
     [--expect <64-hex>] [--no-shallow] [--strict] \
     [--verify-submodules] [--all-refs] [--json]\n"
}
```

Pass the invoked command name into the shared handler so that compatibility aliases retain their appropriate usage text.

**Regression assertion:** Each public command and compatibility alias must display its own invocation syntax and supported options.

---

## P2-C07 — Low — Version command silently accepts invalid arguments

**Location:** `src/main.rs` — `main`, version dispatch arm

**Offending code:**

```rust
"-V" | "--version" | "version" => {
    if args.get(1).is_some_and(|a| matches!(a.as_str(), "-h" | "--help")) {
        print!("{}", subcommand_help("version").unwrap());
    } else {
        println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
    }
    Ok(())
}
```

**Concrete failure mode:**

The documented usage is:

```text
git bolt version
```

However, additional unsupported positional arguments or unknown options are silently accepted, and the command returns success.

This is inconsistent with the validation behavior of adjacent commands such as `status`, `doctor`, `coverage`, and `fsck`.

**Minimal defensive fix:**

Validate the complete remaining argument slice:

```rust
"-V" | "--version" | "version" => {
    match &args[1..] {
        [] => {
            println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        [arg] if matches!(arg.as_str(), "-h" | "--help") => {
            print!("{}", subcommand_help("version").unwrap());
            Ok(())
        }
        _ => Err("usage: git bolt version".into()),
    }
}
```

**Regression assertion:** Unsupported version-command arguments must return the documented usage-error exit code.

## File coverage

| File | Ordinary correctness review |
|---|---|
| `src/lib.rs` | No independent correctness defect identified in the supplied module declarations |
| `src/notebook.rs` | P2-C04 |
| `src/hooks.rs` | P2-C01, P2-C05 |
| `src/main.rs` | P2-C01, P2-C02, P2-C03, P2-C06, P2-C07 |

## Recommended release disposition

**Seven ordinary correctness and compatibility findings: three Medium and four Low.**

I would prioritize P2-C01 through P2-C03 before release because they affect configuration consistency, machine-readable CLI contracts, and predictable process termination.

The remaining findings should be suitable for straightforward regression tests.

**This is not a security-audit PASS or a specification-conformance certification.** The supplied material and the scope of this review do not establish either conclusion.