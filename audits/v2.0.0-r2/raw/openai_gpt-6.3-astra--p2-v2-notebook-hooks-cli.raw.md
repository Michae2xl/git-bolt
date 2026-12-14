# git-bolt v2.0.0-r2 — Correctness and reliability review

**Partition:** `p2-v2-notebook-hooks-cli`  
**Candidate:** `52b9cc7846574bbd176783b81ada1f24946e64bf`  
**Review method:** Static inspection of the four supplied source files.

I can review ordinary software correctness, persistence-format consistency, compatibility, resource management, and CLI behavior. I can’t conduct the targeted vulnerability-discovery portion of this request or provide triggers for defeating the repository’s integrity protections.

The following findings are limited to non-security correctness and reliability defects.

**Scope limitations:** `SPEC.md`, the previous release source, and the implementations of imported modules were not supplied. I have not independently checked out or executed the candidate. Consequently, this is not a certification of specification conformance, backward compatibility, or security properties.

## Findings summary

| ID | Severity | Location | Defect |
|---|---|---|---|
| P2-C01 | Medium | `src/notebook.rs` | Notebook writer can produce files that its own reader rejects |
| P2-C02 | Medium | `src/notebook.rs` | Sharded notebook operations can exhaust ordinary process file-descriptor limits |
| P2-C03 | Medium | `src/notebook.rs` | Public notebook API permits objects that cannot survive serialization and reload |
| P2-C04 | Low | `src/hooks.rs` | Doctor incorrectly parses valid executable paths containing shell-like text |
| P2-C05 | Low | `src/main.rs` | Explicit creation-mode options are silently accepted in formatting mode |

---

## P2-C01 — Medium — Notebook writer can produce an unreadable notebook

**Location:** `src/notebook.rs` — `Notebook::save`, `Notebook::load`, `open_bounded_regular_file_opt`

### Offending code

The reader enforces a maximum serialized size:

```rust
const MAX_NOTEBOOK_BYTES: u64 = 256 * 1024 * 1024;
```

```rust
if meta.len() > max_bytes {
    return Err(format!(
        "{label} {} exceeds {max_bytes}-byte safety limit",
        path.display()
    ));
}
```

The writer has no corresponding size check:

```rust
pub fn save(&self, path: &Path) -> Result<(), String> {
    atomic_write_new_file(path, true, |w| {
        writeln!(w, "{HEADER}")
            .map_err(|e| format!("write notebook header: {e}"))?;
        for (&oid, &(kind, b3)) in &self.entries {
            writeln!(w, "{}\t{}\t{}",
                kind.as_str(), oid.to_hex(), to_hex(&b3))
                .map_err(|e| format!("write notebook entry: {e}"))?;
        }
        Ok(())
    })
}
```

### Concrete failure mode

1. A user maintains a supported single-file notebook using `--notebook notebook.tsv`.
2. Normal use accumulates entries across repositories or a sufficiently large repository.
3. The serialized notebook grows beyond 256 MiB.
4. `Notebook::save` successfully writes and replaces the previous notebook.
5. A subsequent `Notebook::load` rejects the newly saved file as oversized.

For scale, one SHA-1 blob entry consumes 111 serialized bytes, including separators and newline. Approximately 2.42 million such entries are sufficient to reach the limit.

The result is a successful save that violates the reader's acceptance criteria.

### Minimal defensive fix

Calculate the exact serialized size before replacing the existing notebook, using checked arithmetic:

```rust
fn serialized_size(&self) -> Result<u64, String> {
    let mut size = HEADER.len() as u64 + 1;

    for (oid, (kind, _)) in &self.entries {
        let row_size = kind.as_str().len() as u64
            + 1
            + oid.format().hex_len() as u64
            + 1
            + 64
            + 1;

        size = size.checked_add(row_size)
            .ok_or_else(|| "notebook size overflow".to_string())?;
    }

    Ok(size)
}
```

At the beginning of `save`:

```rust
if self.serialized_size()? > MAX_NOTEBOOK_BYTES {
    return Err(format!(
        "notebook would exceed {MAX_NOTEBOOK_BYTES}-byte limit; \
         use a sharded notebook"
    ));
}
```

For batch persistence, perform the size validation on every prepared notebook before beginning the save loop.

**Regression test:** Establish that every successful save produces a file accepted by `Notebook::load`, including the exact size boundary.

---

## P2-C02 — Medium — Sharded notebook operations can exhaust process file descriptors

**Location:** `src/notebook.rs` — `Notebook::merge_and_save_locked`, `FileLock`

### Offending code

```rust
pub(crate) struct FileLock(File);
```

```rust
let mut locks: Vec<FileLock> =
    Vec::with_capacity(targets.len());
```

```rust
for (target_path, items) in targets {
    if !read_only {
        locks.push(FileLock::acquire(&target_path)?);
    }

    let mut nb = Self::load(&target_path)?;
```

All locks remain open until after persistence:

```rust
drop(locks);
```

### Concrete failure mode

1. A user scans an ordinary repository containing enough objects to populate all 256 notebook shards.
2. The writable merge opens and retains one file descriptor per shard lock.
3. Additional descriptors are needed for standard streams, Git subprocess communication, notebook reads, and temporary files.
4. On a system with a soft descriptor limit of 256, the operation fails before completing.

This is particularly relevant to Unix environments configured with relatively low per-process descriptor limits.

The deterministic ordering addresses acquisition order but does not address the number of simultaneously open files.

### Minimal defensive fix

Use a bounded-descriptor locking design for sharded notebooks, such as a single notebook-directory advisory lock covering the complete reload, merge, and persistence operation.

Ensure every writer accessing that notebook uses the same locking protocol. Retain the existing single-file locking behavior for independent flat notebooks.

If changing the locking protocol is deferred, at minimum:

- Document the required descriptor limit.
- Produce an actionable diagnostic for descriptor exhaustion.
- Include a Unix CI test under a 256-descriptor soft limit.

**Trade-off:** A directory-wide lock reduces parallelism between independent shards but simplifies the implementation and bounds descriptor consumption.

---

## P2-C03 — Medium — Public notebook API accepts entries that cannot be reloaded

**Location:** `src/notebook.rs` — `Notebook::check_and_record`, `Notebook::save`, `Notebook::parse_entry_line`

### Offending code

The public insertion method accepts every `ObjKind`:

```rust
pub fn check_and_record(
    &mut self,
    kind: ObjKind,
    oid: GitOid,
    observed: B3Digest,
) -> Result<RecordOutcome, Collision> {
    match self.entries.get(&oid) {
        // ...
        None => {
            self.entries.insert(oid, (kind, observed));
            Ok(RecordOutcome::Added)
        }
    }
}
```

Serialization likewise accepts every stored kind:

```rust
writeln!(
    w,
    "{}\t{}\t{}",
    kind.as_str(),
    oid.to_hex(),
    to_hex(&b3)
)
```

However, parsing accepts only three kinds:

```rust
let kind = match kind_s {
    "blob" => ObjKind::Blob,
    "tree" => ObjKind::Tree,
    "commit" => ObjKind::Commit,
    other => return Err(format!(
        "line {lineno}: unsupported object kind {other:?}"
    )),
};
```

Meanwhile, the batch API explicitly excludes tags:

```rust
if kind == ObjKind::Tag {
    continue;
}
```

### Concrete failure mode

A Rust library consumer can:

1. Construct an empty `Notebook`.
2. Successfully call `check_and_record` with `ObjKind::Tag`.
3. Successfully call `save`.
4. Attempt to reload the resulting notebook.
5. Receive an unsupported-object-kind error.

The public API therefore permits an in-memory state that the persistence format cannot represent, despite reporting successful insertion and serialization.

### Minimal defensive fix

Keep the v1 notebook format unchanged and reject nonrepresentable entries before writing:

```rust
if self.entries.values().any(|(kind, _)| {
    *kind == ObjKind::Tag
}) {
    return Err(
        "notebook v1 does not support tag entries".into()
    );
}
```

For a longer-term API correction, introduce a checked insertion method whose error type can distinguish unsupported object kinds from actual collisions.

Avoid manufacturing a `Collision` value for an unsupported kind: that would conflate two unrelated conditions.

**Regression test:** Exercise the complete public insertion → save → load lifecycle for every `ObjKind` variant.

---

## P2-C04 — Low — Doctor misparses valid executable paths containing `; exec `

**Location:** `src/hooks.rs` — `extract_hook_exe_path`

### Offending code

```rust
let tail = cmd
    .rsplit_once("; exec ")
    .map_or(cmd.trim(), |(_, rhs)| rhs.trim());
```

The generated hook command correctly single-quotes executable paths:

```rust
format!(
    "[ -x {q_exe} ] || {{ {hint}; exit 1; }}; \
     exec {q_exe} __hook-{event}"
)
```

However, the diagnostic parser searches for the delimiter without considering quoting.

### Concrete failure mode

Consider a valid Unix installation path:

```text
/opt/tools; exec stable/git-bolt
```

The generated command contains:

```text
exec '/opt/tools; exec stable/git-bolt' __hook-post-commit
```

The final occurrence of `; exec ` is inside the quoted pathname.

`rsplit_once` therefore selects the wrong occurrence, and the diagnostic parser extracts an incorrect executable name.

Consequently, `git bolt doctor` can report a missing or non-executable binary despite the correctly configured executable existing.

### Minimal defensive fix

Parse the known generated command structure rather than locating the last textual occurrence of a shell token.

For generated commands, the executable already appears in the initial executable test:

```rust
if let Some(rest) = cmd.trim().strip_prefix("[ -x ") {
    let (path, tail) = unquote_posix_single_quoted(rest)?;

    if tail.starts_with(" ] ||") {
        return Some(path);
    }
}
```

Retain a separate parser for the legacy command forms.

### Regression test

```rust
#[test]
fn extract_hook_path_with_exec_text() {
    let exe = "/opt/tools; exec stable/git-bolt";
    let cmd = hook_command(exe, "post-commit", true);

    assert_eq!(
        extract_hook_exe_path(&cmd).as_deref(),
        Some(exe)
    );
}
```

---

## P2-C05 — Low — Creation-mode options silently accepted in formatting mode

**Location:** `src/main.rs` — `cmd_tag`

### Offending code

```rust
let mut unsigned = false;
```

```rust
"-s" | "--sign" | "--anchor" => unsigned = false,
"--unsigned" => unsigned = true,
```

Creation-only option detection is based solely on the resulting boolean value:

```rust
let has_create_flags =
    lightweight || unsigned || digest_name || message.is_some();
```

Formatting mode rejects creation flags using that derived value:

```rust
TagMode::Format => {
    if has_create_flags {
        return Err(
            "cannot combine --format with -m/--message, \
             --lightweight, --unsigned, or --digest-name".into()
        );
    }
```

### Concrete failure mode

These commands specify a creation-mode option alongside formatting mode:

```text
git bolt tag release --format --sign
git bolt tag release --format --anchor
```

The parser accepts the explicit option, but setting `unsigned = false` produces the same internal state as specifying no signing option.

As a result, formatting proceeds without reporting that the creation-mode option has no effect.

This is inconsistent with the rejection of the corresponding `--unsigned` option.

### Minimal defensive fix

Track whether the user explicitly supplied a creation-mode option separately from its effective value.

For example:

```rust
let mut signing_requested = false;
```

```rust
"-s" | "--sign" | "--anchor" => {
    signing_requested = true;
    unsigned = false;
}
"--unsigned" => {
    signing_requested = true;
    unsigned = true;
}
```

Then use:

```rust
let has_create_flags = lightweight
    || signing_requested
    || digest_name
    || message.is_some();
```

A cleaner alternative is an `Option<SigningMode>` enum that distinguishes unspecified behavior from explicit signed and unsigned selections.

---

## File coverage

| File | Review result |
|---|---|
| `src/lib.rs` | No concrete ordinary correctness defect identified in the supplied module declarations |
| `src/notebook.rs` | P2-C01, P2-C02, P2-C03 |
| `src/hooks.rs` | P2-C04 |
| `src/main.rs` | P2-C05 |

## Recommended remediation order

1. **P2-C01:** Make successful notebook persistence consistent with the reader's size restrictions.
2. **P2-C03:** Ensure notebook serialization and public insertion APIs agree on supported object kinds.
3. **P2-C02:** Bound simultaneous descriptor usage for ordinary sharded notebook operations.
4. **P2-C05:** Make CLI option compatibility independent of default boolean values.
5. **P2-C04:** Correct generated-command diagnostic parsing.

**Result: Five concrete correctness and reliability findings — three Medium and two Low.**

A partition-wide `PASS` is not warranted. The security, integrity-verification, and formal specification-conformance properties remain unassessed by this review.