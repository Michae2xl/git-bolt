# Audit result: FAIL — 24 findings (5 High, 10 Medium, 9 Low)

**Scope and confidence.** I reviewed `src/lib.rs`, `src/notebook.rs`, `src/hooks.rs` and `src/main.rs` by reading only; nothing was compiled or run. `chain.rs`, `git.rs`, `anchor.rs`, `pins.rs`, `hex.rs` and `cache.rs` are outside this partition. Findings that depend on their behaviour are marked **[cross-check]** and should be confirmed there before release.

---

## High

### H-1 — High [cross-check] · Hook and fsck never check `report.status` or re-assert the pin
**Location:** `src/hooks.rs`, `verify_single_ref_inner`
```rust
let report = verify_commit_chain_in_session_oid(repo, ctx, &commit_oid, b3_pin.as_ref(), compute_plain_digest, session)
    .map_err(|e| format!("ref {}: {}", sanitize_for_tty(refname), e.message))?;
if !report.tip_carries_lines && !is_local_ref && let Some(warning) = enforce_missing_policy(...)
...
Ok(Some((report.tip_carries_lines, commit_oid, report.digest)))
```
**Failure mode:**
1. `notebook.rs::collect_repo_digests` calls the same function and then rejects on `report.status.failure_message()`. That implies the function can return `Ok` with a failing status.
2. The reference-transaction hook and `fsck` only look at `tip_carries_lines` and `digest`. A `Malformed` or `DigestMismatch` status would be accepted, and the digest written to the notebook.
3. Nothing here checks `report.digest == b3_pin`. The hook session is `new_with_disk_cache(true)` (shallow allowed), so if the digest is `None` at a shallow boundary, a `+blake3-` or `Bolt-Commit` pin may pass unverified.
4. `cmd_id` has the same gap (`verify_commit_chain_oid(...)?` then prints `report.digest`).

**Fix:** After the call, add:
```rust
if let Some(msg) = report.status.failure_message() { return Err(format!("ref {}: {msg}", ...)); }
if let Some(pin) = b3_pin { if report.digest != Some(pin) { return Err("... DIGEST MISMATCH / pin not verifiable ...") } }
```
Apply the same status check in `cmd_id`. Add the same pin check in `inspect_revision_oid` (`want_dig.is_some() && report.digest != want_dig` → error).

### H-2 — High · `git bolt verify` from a subdirectory silently skips all pins and exits 0
**Location:** `src/main.rs`, `discover_workflows`, `cmd_verify_all`, `load_policy_layers`; `src/hooks.rs`, `status_report`
```rust
let def_wf = PathBuf::from(".github").join("workflows");
if def_wf.is_dir() { paths.push(def_wf); }
...
let has_policy = policy_path.as_deref().is_some_and(Path::is_file) || Path::new(DEFAULT_POLICY_REL).is_file();
let has_lock = lf.is_file();
if wf_files.is_empty() && !has_lock && !has_policy { "0 pin files".to_owned() }
```
**Failure mode:**
1. `GitRepo::open(None)` discovers the repository upward, but `.github/workflows`, `.bolt/policy` and `.bolt/pins.lock` are resolved against the current directory.
2. `cd src && git bolt verify` (or a CI step with `working-directory:`) prints `OK (...; 0 pin files)` and exits 0.
3. An explicit `--lockfile typo.lock` or `--policy missing` is silently treated as absent via `is_file()`. The same `if lf.is_file() {…} else { BTreeMap::new() }` exists in `cmd_verify_pins`.
4. A PR that replaces `.bolt/policy` with a directory or dangling symlink gets the same "absent" treatment.

**Fix:** Resolve defaults against the worktree top-level. Hard-error when an explicitly passed `--policy` or `--lockfile` does not exist or is not a regular file. Fail if a default path exists but is not a regular file.

### H-3 — High · `git bolt fetch` skips verification when `git fetch` exits non-zero
**Location:** `src/main.rs`, `cmd_fetch`
```rust
if !status.success() {
    return Err(format!("git fetch failed with exit status {:?}", status.code()).into());
}
```
**Failure mode:**
1. `git fetch` exits 1 on any per-ref rejection (for example "would clobber existing tag" or a non-fast-forward) while still updating every other ref.
2. A malicious remote moves one tag permanently. Every `git bolt fetch` then exits 1 with an ordinary fetch error.
3. The notebook scan and anchor-tag verification never run for the refs that did update. The user sees no collision alarm (exit 2).

**Fix:** Always run the scan and tag verification after the fetch. Report the fetch failure afterwards and exit with the higher of the two codes.

### H-4 — High · Failed verification after fetch leaves refs on the bad objects; hint is wrong
**Location:** `src/main.rs`, `cmd_fetch`
```rust
.map_err(|e| format!("{e}\nHint: to purge dangling fetched objects run `git gc --prune=now --no-cruft`"))?;
```
**Failure mode:**
1. In zero-hook mode, `git fetch` has already committed the remote-tracking refs and tags before the scan runs.
2. On a collision the refs still point at the offending objects. They are not dangling, so `gc` removes nothing.
3. A later `git merge origin/main` consumes them.
4. If the user force-prunes, stale `FETCH_HEAD` entries then break every later scan (see M-9).

**Fix:** Snapshot `for-each-ref` before the fetch and restore it with `update-ref --stdin` on failure, or fetch into a quarantine namespace and promote after verification. At minimum, print the refs that now point at unverified objects and correct the hint.

### H-5 — High [cross-check] · Default `verify` and `fetch` do not enforce `+blake3-` pins on non-tag refs
**Location:** `src/notebook.rs`, `collect_repo_digests`
```rust
let report = verify_commit_chain_in_session_oid(repo, &ctx, &target_oid, None, true, &mut session)
```
**Failure mode:**
1. The scan passes `None` as the expected digest for every ref.
2. `cmd_verify_all` and `cmd_fetch` then call only `verify_all_anchor_tags`, which by name covers tags.
3. A ref such as `refs/remotes/origin/release+blake3-<hex>` whose commit does not match the pin passes `git bolt verify` and `git bolt fetch` with exit 0.
4. In 1.x, bare `git bolt verify` went through the revision path that extracts the refname pin, so this is also a regression. `fsck` and the hook do enforce it.

**Fix:** In `collect_repo_digests`, call `extract_blake3_pin_from_refname(refname)?` and pass the pin through. Alternatively run the `verify_single_ref` loop from `cmd_verify_all` and `cmd_fetch`.

---

## Medium

### M-1 — Medium · Exit code 1 vs 2 is decided by substring match on the error text
**Location:** `src/main.rs`, `CliErr::from_msg`
```rust
let code = if lower.contains("collision") || lower.contains("digest mismatch") || lower.contains("blake3 mismatch") { 2 } else { 1 };
```
Typed kinds are discarded by `.map_err(|e| e.message)`, `format!("ref …: {}", e.message)` and `Err(msg.into())` in `cmd_verify_history`, `inspect_revision_oid`, `collect_repo_digests`, `verify_single_ref_inner` and `cmd_id --tree`.

**Failure mode:**
- False 2: a plain ref `refs/remotes/origin/fix-collision-test` under `bolt.missing=error` yields "ref … has no BLAKE3 bolt headers" and exits 2. So does a lock timeout or I/O error on `--notebook /tmp/collision-db/nb.tsv`, or any git stderr containing the word.
- False 1: "conflicting +blake3- name (…) vs Bolt-Commit body (…)" exits 1. Any `DigestMismatch` message from `chain.rs` that lacks the three magic substrings also exits 1.

**Fix:** Carry a typed `enum Failure { Mismatch, Policy, Usage, Io }` end to end. Map `CommitmentStatus::DigestMismatch` and `ChainErrorKind::Mismatch` to 2 explicitly. Never classify from text that contains attacker-controlled names.

### M-2 — Medium · `--all-refs` silently discards `--expect`, `--strict`, `--json`, `--verify-submodules` and `<rev>`
**Location:** `src/main.rs`, `cmd_verify_history`
```rust
if all_refs {
    println!("{}", fsck_repo_with_options(&mut repo, !no_shallow)?);
    return Ok(());
}
```
**Failure mode:** `git bolt verify history --all-refs --expect <wrong-digest> --strict` exits 0. On a fully plain repository it prints "0 carrying commits — no BLAKE3 commitments verified". With `--json` it emits non-JSON text.

**Fix:** Reject these combinations with exit 1, or implement them.

### M-3 — Medium · Stale lockfile after SIGINT/SIGKILL blocks every ref update
**Location:** `src/notebook.rs`, `FileLock::acquire`
```rust
for _ in 0..100 { ... Err(e) if e.kind() == AlreadyExists => std::thread::sleep(Duration::from_millis(50)), ...
Err(format!("timed out waiting for lock {} (remove stale lock if no git-bolt process is running)", ...))
```
**Failure mode:**
1. Ctrl-C during `git fetch` kills the hook without running `Drop`. `.<shard>.tsv.lock` stays; the PID is written but never read.
2. With `bolt.notebook=true`, every later ref transaction that touches that shard waits 5 s and then aborts. Commit, fetch and checkout are blocked across all repositories until the file is removed by hand.
3. A full `scan` holds up to 256 shard locks across load, merge and 256 `fsync`s. On slow disks this can exceed 5 s and abort concurrent hooks the same way.

**Fix:** Use OS advisory locks on a persistent lock file (`File::try_lock`, stable since Rust 1.89, no `unsafe`). Alternatively, on timeout read the PID, check liveness and mtime, and steal a dead lock. Make the timeout proportional or configurable.

### M-4 — Medium · Notebook is keyed by `(kind, oid)`; cross-type collisions and tag objects are invisible
**Location:** `src/notebook.rs`
```rust
entries: BTreeMap<(ObjKind, GitOid), B3Digest>
...
if kind == ObjKind::Tag { continue; }
```
`hooks.rs::verify_ref_batch_oid` uses the same key shape.

**Failure mode:**
1. A chosen-prefix SHA-1 collision can make the same OID a `blob` in one clone and a `commit` or `tree` in another. Both rows are recorded as "Added" with no alarm.
2. Annotated tag objects are peeled and never recorded. Two colliding tag objects with different targets are never detected; each target is recorded independently. Excluding tags may be by design for notebook v1.

**Fix:** Index by `GitOid` alone and treat a kind disagreement as a collision. Add a canonical tag digest in a v2 notebook format, or document the gap explicitly in `SPEC.md`.

### M-5 — Medium · `bolt.missing=error` is bypassed for remote commits landing in "local" namespaces
**Location:** `src/hooks.rs`, `is_local_operational_ref`
```rust
|| refname.starts_with("refs/heads/") || refname.starts_with("refs/notes/") || refname.starts_with("refs/replace/") ...
```
**Failure mode:** The doc comment says these refs update "without incoming remote commits". That is false for:
- `git fetch origin pull/1/head:pr1`
- `git pull <url> <branch>` (only `FETCH_HEAD` is written, then `refs/heads/*` fast-forwards)
- a push into a non-bare repository
- `git fetch origin 'refs/replace/*:refs/replace/*'`

All of these admit plain history under `bolt.missing=error`.

**Fix:** Apply the exemption only when the new tip is not introduced from outside. Simplest: enforce the policy on these namespaces whenever the new commit is not already reachable from pre-transaction local refs. Never exempt `refs/replace/*`.

### M-6 — Medium · `--no-shallow` and doctor look for `shallow` in the per-worktree git dir
**Location:** `src/notebook.rs`, `collect_repo_digests`; `src/hooks.rs`, `doctor_report`
```rust
if !allow_shallow && repo.git_dir.join("shallow").exists() {
...
let shallow = repo.git_dir.join("shallow").exists();
```
**Failure mode:** In a linked worktree `git_dir` is `.git/worktrees/<n>`, but `shallow` lives in `common_dir`. The guard is skipped and doctor prints `shallow=false`. The strict guarantee then rests on `VerifySession` alone. **[cross-check]**

**Fix:** Use `repo.common_dir.join("shallow")` or `git rev-parse --is-shallow-repository`.

### M-7 — Medium · Notebook has no write-side size bound but a hard read-side bound
**Location:** `src/notebook.rs`, `read_bounded_regular_file` vs `Notebook::save`
```rust
if meta.len() > MAX_METADATA_OBJECT_BYTES as u64 { return Err(... "exceeds ... safety limit") }
```
**Failure mode:** A full scan records every commit, tree and blob at roughly 110–135 bytes per row. Once a single-file notebook or one shard exceeds the cap, it can never be loaded again. Every scan, and every hook touching that shard, fails permanently. Whether this is reachable at the advertised "500k+ objects" depends on the constant in `git.rs`. **[cross-check]**

**Fix:** Give notebooks their own, larger limit with a streaming line parser. Refuse in `save` any write that would exceed the read limit.

### M-8 — Medium · `enable` can print "commits are never rewritten" while stamping hooks stay active
**Location:** `src/hooks.rs`, `enable_bolt_read_only`; `src/main.rs`, `cmd_enable_disable`
```rust
run_git_config(global, &["--unset-all", &format!("hook.bolt-{event}.event")], &[5])?;
```
**Failure mode:**
1. Stamping hooks are removed only in the selected scope. A 1.x user with global stamping hooks who runs `git bolt enable --local` still gets commits rewritten and, with `bolt.resign` defaulting to true, re-signed.
2. `git bolt disable` defaults to global and prints "Disabled" while local hooks remain.
3. `--missing bogus` is validated only after the hooks are installed, leaving partial state on exit 1.

**Fix:** Inspect both scopes with `--show-scope` and warn or fail when hooks remain in the other scope. Validate `--missing` before any mutation.

### M-9 — Medium · `FETCH_HEAD` handling: non-UTF-8 aborts, stale OIDs abort, symlink is skipped
**Location:** `src/notebook.rs`, `read_fetch_head_oids` and its use in `collect_repo_digests`
```rust
if meta.file_type().is_symlink() || !meta.file_type().is_file() { return Ok(Vec::new()); }
let raw = fs::read_to_string(&fh).map_err(|e| format!("read FETCH_HEAD: {e}"))?;
```
**Failure mode:**
1. A remote branch name or URL with non-UTF-8 bytes makes `read_to_string` fail. `scan`, `verify` and `fetch` all fail until the file is deleted, so a remote can cause denial of service.
2. Git does not treat `FETCH_HEAD` as a GC root. After a prune (including the one the hint recommends), `peel_tag_chain` hits a missing object and every scan fails.
3. A symlinked `FETCH_HEAD` is silently ignored, which is fail-open.

**Fix:** Read bytes and parse only the leading 40/64 hex characters. Skip `FETCH_HEAD` OIDs whose objects are missing, with a warning. Return an error for symlinks and non-regular files.

### M-10 — Medium · Hook command pins the canonicalised executable path
**Location:** `src/hooks.rs`, `current_exe_str`
```rust
let canon = fs::canonicalize(&exe).unwrap_or(exe);
```
**Failure mode:** A stable symlink such as `/opt/homebrew/bin/git-bolt` resolves to a versioned Cellar, Nix-store or asdf path. After an upgrade and cleanup, `[ -x … ] || exit 1` blocks every ref transaction in every repository for a global install.

**Fix:** Store the non-canonical invoked path, preferring the PATH entry that resolves to the current executable. Have doctor warn when the stored path differs from that entry.

---

## Low

### L-1 — Low · Non-UTF-8 arguments and closed stdout produce exit 101
**Location:** `src/main.rs`, `main` (`env::args().skip(1).collect()`); `src/hooks.rs`, `run_post_merge_hook` (`env::args().nth(2)`); all `println!` calls.

**Failure mode:** A non-UTF-8 revision or path argument (or an unpaired surrogate on Windows) panics in `env::args()`. `git bolt coverage -v | head -1` panics on EPIPE. Both exit 101, outside the documented 0/1/2 contract.

**Fix:** Use `args_os()` and return exit 1 on invalid Unicode. Write output with `writeln!` and handle `BrokenPipe`.

### L-2 — Low · `git bolt fetch` denylist is bypassable and incomplete
**Location:** `src/main.rs`, `is_forbidden_fetch_arg`
```rust
|| arg.starts_with("--upload-pack=")
```
**Failure mode:** Git accepts unique option prefixes, so `--upl=<cmd>` or `--upload-pa <cmd>` passes the filter. `--filter=` (turns the repository into a partial clone) and `--recurse-submodules` (fetches into repositories that are never scanned) are also allowed. Note that `-C`, `-c` and `--git-dir` are not fetch options in this position.

**Fix:** Use an allowlist of fetch options, or reject any argument that is a prefix-abbreviation of a forbidden long option. Pass `--no-recurse-submodules` unless submodules are scanned.

### L-3 — Low · Anchor-tag checks swallow read errors and miss non-`refs/tags/` and non-UTF-8 cases
**Location:** `src/hooks.rs`, `verify_single_ref_inner` and `parse_ref_tx_lines`
```rust
if let Ok((ObjKind::Tag, raw_tag)) = repo.read_object_oid(new_oid) {
...
let refname = String::from_utf8_lossy(refname_b).into_owned();
```
**Failure mode:**
1. Any read error, such as a size cap, skips the `Bolt-Tree`, `Bolt-Commit` and rename checks.
2. Anchors are not enforced for tags fetched to `refs/remote-tags/*` or `refs/namespaces/*/refs/tags/*`.
3. Lossy decoding makes `v\xff` and `v\xfe` compare equal in the rename check if the anchor parser is also lossy. **[cross-check]**

**Fix:** Propagate errors other than "object is not a tag". Apply anchor checks to any ref whose direct target is a tag object. Compare tag names as bytes.

### L-4 — Low [cross-check] · Tree refs are digested with an empty gitlink map, risking a false collision
**Location:** `src/notebook.rs`, `collect_repo_digests`
```rust
let empty_gitlinks = BTreeMap::new();
let _ = compute_tree_digest_oid(repo, &ctx, &target_oid, &empty_gitlinks, &mut standalone_cache)
```
**Failure mode:** If a tree digest depends on the commit's `bolt-gitlink` assertions, the same tree OID can legitimately have two digests (commit context vs bare tree ref). The dedup step or the notebook would then report `COLLISION DETECTED` and exit 2.

**Fix:** Confirm in `chain.rs`. If context-dependent, do not record trees that contain gitlinks, or key them by the gitlink context.

### L-5 — Low · Notebook strictness gaps
**Location:** `src/notebook.rs`, `parse`, `merge_and_save_locked`, `default_path`, `atomic_write_new_file`

**Failure mode:**
- A 0-byte file parses as a valid empty notebook, so truncation resets trust-on-first-use.
- `--read-only` with a non-existent or mistyped `--notebook` passes vacuously as "+N new".
- A relative `XDG_DATA_HOME` or `GIT_BOLT_NOTEBOOK` creates a fresh notebook per working directory.
- Shard files are not checked to contain only OIDs with their prefix.
- The parent directory is not fsynced after rename.
- A leftover `.tmp.<pid>.<seq>` file collides on PID reuse.

**Fix:** Require the header whenever the file exists. Error on `--read-only` when the notebook is missing. Require absolute paths. Validate the shard prefix. Fsync the directory. Retry temp-file creation with a new sequence number.

### L-6 — Low · Config handling details
**Location:** `src/hooks.rs`, `set_missing_policy`, `bolt_notebook_enabled`, `doctor_report`

**Failure mode:**
- `run_git_config(global, &["bolt.missing", …])` has no `--replace-all`, so it fails with exit 5 when the key is multi-valued.
- `bolt.notebook` is parsed by hand, so a valueless `[bolt] notebook` (true in Git) aborts every transaction.
- Doctor prints `PASS policy: bolt.missing = ignore (default)` on any `git config` failure, including a corrupt config.
- Doctor reports a hook as PASS without checking that the matching `.event` key exists.

**Fix:** Use `--replace-all` and `--type=bool`. Distinguish exit 1 from other failures. Check the `.event` key.

### L-7 — Low · `peel_tag_chain` reads whole objects and ignores the declared target type
**Location:** `src/notebook.rs`, `peel_tag_chain`
```rust
let (kind, raw) = repo.read_object_oid(&cur)?; ... let (next_oid, _declared_kind) = parse_tag_target_oid(...)
```
**Failure mode:** A ref pointing at a large blob or tree is fully buffered, or rejected by the metadata cap, although a streaming hasher exists. A tag whose `type` header disagrees with its real target is accepted.

**Fix:** Query the type with `--batch-check` first. Verify the declared kind equals the actual kind.

### L-8 — Low · Silent downgrade paths
**Location and failure mode:**
- `notebook.rs::collect_repo_digests`: `if let Ok(head_oid) = repo.rev_parse_oid("HEAD")` skips an unreadable detached HEAD, where `fsck` uses `?`.
- `hooks.rs::inspect_revision_oid`: `if verify_submodules && report.status == Verified` skips `--verify-submodules` for any non-Verified status with no note.
- `hooks.rs::hook_disabled`: `GIT_BOLT_SKIP_HOOK=1` disables verification with no stderr trace.

**Fix:** Propagate the error, print a "submodules not verified" line (or fail under `--strict`), and emit a one-line stderr notice when the bypass is active.

### L-9 — Low · Unsanitised attacker-influenced strings in terminal output
**Location:** `src/notebook.rs` (`format!("scan ref {refname}: …")`, `format!("ref {refname}: {msg}")`); `src/hooks.rs`, `format_verify_report_oid_human` (`unknown_companion_algorithms.join(", ")`)

**Failure mode:** Refnames can carry C1 controls. Algorithm names come from commit headers, if the codec does not restrict the alphabet. **[cross-check]**

**Fix:** Apply `sanitize_for_tty` to both, as is done elsewhere in `hooks.rs`.

---

## Compatibility note

Bare `git bolt verify` and `git bolt verify --no-shallow` now run notebook, tags and pins instead of the HEAD history check. They no longer print `OK <rev>` and no longer enforce a `+blake3-` pin on the current branch (see H-5). I could not confirm the 1.x behaviour from this partition; if 1.x made these guarantees, document the change or keep a compatibility route.