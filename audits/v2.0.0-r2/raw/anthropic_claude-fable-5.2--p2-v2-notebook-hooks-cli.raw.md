# Audit of `git-bolt` v2.0.0-r2, partition p2-v2-notebook-hooks-cli: FAIL, 19 findings

**Verdict: not a PASS.** I found 1 High, 6 Medium and 12 Low defects, plus six items that can only be confirmed in other partitions.

**Scope limits.** Nothing was compiled or run; this is a read-through of the four files supplied. `SPEC.md`, `git.rs`, `chain.rs`, `anchor.rs`, `pins.rs`, `hex.rs` and `canonical.rs` were not in the partition, so I could not check spec conformance directly. Findings that depend on those modules say so.

## Summary

| ID | Severity | Location | Defect |
|---|---|---|---|
| F1 | High | `main.rs::restore_refs_snapshot` | Rollback script dereferences symrefs, so it aborts when `origin/HEAD` and its branch both moved |
| F2 | Medium | `main.rs::restore_refs_snapshot`, `cmd_fetch` | Rollback force-reverts unrelated refs with no compare-and-swap; `FETCH_HEAD` not neutralised |
| F3 | Medium | `main.rs::CliErr::from_msg`, `hooks.rs::verify_ref_commit_in_session` | Exit code 1 vs 2 decided by substring search over text containing ref names and paths |
| F4 | Medium | `main.rs::cmd_fetch` | Notebook path resolved after the fetch; failure skips both verification and rollback |
| F5 | Medium | `main.rs::cmd_verify_all` | Present-but-empty `pins.lock` is treated as "pins not configured" and exits 0 |
| F6 | Medium | `hooks.rs::verify_single_ref_inner`, `verify_ref_batch_oid` | Read errors swallowed, silently skipping anchor enforcement and notebook recording |
| F7 | Medium | `notebook.rs::peel_tag_chain`, `hooks.rs::verify_single_ref_inner` | Whole object body read just to learn its type |
| F8 | Low | `hooks.rs::inspect_revision_oid` | `--expect` / pin not re-checked against the reported digest |
| F9 | Low | `notebook.rs::FileLock::acquire` | Refuses a symlinked parent directory (macOS `/tmp`), in write mode only |
| F10 | Low | `notebook.rs` file openers | `lstat` then open by path; size cap not enforced on the read |
| F11 | Low | `notebook.rs::atomic_write_new_file` | Stale temp file plus PID reuse blocks the shard permanently |
| F12 | Low | `notebook.rs::FileLock::acquire`, `merge_and_save_locked` | 10 s lock timeout while a full scan holds every shard lock |
| F13 | Low | `notebook.rs::scan_repo_to_path` | Cosmetic recount after a successful merge can fail the scan and roll back a fetch |
| F14 | Low | `hooks.rs::coverage_report_verbose` | Failing commitment status ignored; tip counted as "carrying" |
| F15 | Low | `hooks.rs::status_report`, `doctor_report`, `main.rs::cmd_enable_disable` | Misleading protection state |
| F16 | Low | `hooks.rs::current_exe_str` | Canonicalised path pins hooks to a version-specific install directory |
| F17 | Low | `hooks.rs::run_post_rewrite_hook` | Empty stdin stamps whatever `HEAD` is |
| F18 | Low | `hooks.rs::create_bolt_tag` | `--lightweight` honours `tag.gpgSign`; failed post-verify leaves the tag |
| F19 | Low | `hooks.rs::is_local_operational_ref` | Doc comment and code disagree on the exempt ref list |

---

## High

### F1 — High — Fetch rollback aborts when a symbolic ref and its target both moved

**Location:** `src/main.rs`, `restore_refs_snapshot`

```rust
(Some(old_oid), Some(cur_oid)) if old_oid != cur_oid => {
    script.push_str(&format!("update {name} {}\n", old_oid.to_hex()));
}
...
(None, Some(_)) => { script.push_str(&format!("delete {name}\n")); }
...
let out = repo.run_output_with_input(["update-ref", "--stdin"], script.as_bytes())?;
```

**Failure mode:**
1. An ordinary clone has `refs/remotes/origin/HEAD` as a symref to `refs/remotes/origin/main`. `for_each_ref_oid(None)` lists it with its resolved OID (assumption: `git.rs` does not filter symrefs; `collect_repo_digests` only special-cases `HEAD`).
2. `git bolt fetch` moves `origin/main`. Verification fails on a collision or anchor mismatch.
3. The script contains both `update refs/remotes/origin/HEAD <old>` and `update refs/remotes/origin/main <old>`.
4. `update-ref --stdin` dereferences by default, so Git rejects the whole transaction ("multiple updates for '…' (including one via symref '…') are not allowed").
5. No ref is restored. The user sees only the WARNING line and the rejected objects stay referenced.

A second variant: when fetch itself creates `origin/HEAD` (recent Git does this when it is missing), the script emits `delete refs/remotes/origin/HEAD`. That is dereferenced too, so it targets the branch rather than the symref.

This is the default clone layout and the most likely branch to move, so rollback fails in the main case it exists for.

**Fix:**
- Have the snapshot carry `%(symref)` and exclude symbolic refs from the diff, since their referents are restored directly.
- Emit `option no-deref` before every command.
- For symrefs created by the fetch, emit `option no-deref` + `delete <name>`.
- Add a regression test: clone, advance the remote default branch, force a verify failure, assert refs equal the snapshot.

---

## Medium

### F2 — Medium — Rollback force-reverts unrelated refs and leaves `FETCH_HEAD` live

**Location:** `src/main.rs`, `restore_refs_snapshot` and `cmd_fetch`

```rust
let all_names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
... "update {name} {old}" / "create {name} {old}" / "delete {name}"
```

**Failure mode:**
- **Concurrent local work is destroyed.** The diff covers every ref and carries no expected-old value. If the user or an IDE commits or creates a branch between the snapshot and the rollback (a window covering the network fetch plus a full repository scan), `refs/heads/*` is force-reset or the new branch deleted. A checked-out branch then disagrees with its index and worktree.
- **`FETCH_HEAD` still names the rejected OIDs.** In zero-hook mode a following `git merge FETCH_HEAD` or `git pull` consumes them with no check. Every later `git bolt scan` also re-reads them and keeps failing until `gc`.
- **Rollback can be vetoed by git-bolt's own hook.** The `update-ref` runs without `GIT_BOLT_SKIP_HOOK=1`, so an installed `reference-transaction` hook re-verifies the old tips. If the hook rejects one (for example a plain old tip after `bolt.missing` was later tightened to `error`), the rollback aborts.

**Fix:**
- Add compare-and-swap to every command: `update <ref> <old> <after>`, `delete <ref> <after>`, `create` only if still absent.
- Restrict rollback to refs the fetch changed (parse `git fetch --porcelain`), or at minimum exclude `refs/heads/`, `refs/stash` and `refs/bisect/`.
- On rollback, remove or truncate `$GIT_DIR/FETCH_HEAD`.
- Run the rollback with `GIT_BOLT_SKIP_HOOK=1`.

### F3 — Medium — Exit code 1 vs 2 is decided by substring search over attacker-influenced text

**Location:** `src/main.rs`, `CliErr::from_msg`; `src/hooks.rs`, `verify_ref_commit_in_session`

```rust
let lower = msg.to_ascii_lowercase();
let code = if lower.contains("collision") || lower.contains("digest mismatch") || lower.contains("blake3 mismatch") { 2 } else { 1 };
```
```rust
verify_commit_chain_in_session_oid(...).map_err(|e| format!("ref {safe_ref}: {}", e.message))?;
if let Some(msg) = report.status.failure_message() { return Err(format!("ref {safe_ref}: {msg}")); }
```

**Failure mode:**
- **False exit 2.** Messages embed ref names, paths, CLI arguments and Git stderr. With `bolt.missing=error` and a branch `refs/remotes/origin/fix-collision-test`, `git bolt fsck` reports "ref … has no BLAKE3 bolt headers" and exits 2. The same happens for `git bolt scan --collision` (unknown option), a notebook under `~/collision-db/`, or a nonexistent revision named `collision-x`. CI that treats 2 as a cryptographic alarm fires falsely.
- **False exit 1.** `verify_ref_commit_in_session` discards `ChainErrorKind::Mismatch` and the `CommitmentStatus::DigestMismatch` variant. Whether scan, fetch, fsck and the hooks return 2 for a real chain mismatch then depends on `chain.rs` wording containing one of three substrings. `check_commitment_status` in `main.rs` maps the variant explicitly, which suggests the wording is not guaranteed.

**Fix:**
- Carry the classification in the type: return `{ kind: Collision | Other, message }` from `hooks` and `notebook`.
- In `verify_ref_commit_in_session`, map `e.kind == Mismatch` and `DigestMismatch { .. }` to the collision kind.
- Delete the substring heuristic. If that is too invasive for this release, match only a fixed sentinel prefix that library code emits and user data cannot.

### F4 — Medium — Notebook path is resolved after the fetch; failure skips verification and rollback

**Location:** `src/main.rs`, `cmd_fetch`

```rust
let status = scrubbed_git_cmd(&real_git, None)...args(["fetch", "--no-recurse-submodules"])...status()...;
// Always verify fetched objects/refs even when `git fetch` exited non-zero ...
let path = resolve_notebook_path(nb_path)?;
```

**Failure mode:** Run `git bolt fetch` with `HOME`, `USERPROFILE`, `XDG_DATA_HOME` and `GIT_BOLT_NOTEBOOK` all unset (cron, `env -i`, minimal containers). The fetch completes and refs move. `Notebook::default_path()` then errors and `?` returns before `scan_repo_to_path` and before `restore_refs_snapshot`. The exit code is 1, but unverified refs stay in place, which contradicts the comment directly above.

**Fix:** Move `resolve_notebook_path(nb_path)?` above the snapshot and fetch, alongside `resolve_real_git()`. Any fallible step after the fetch must go through the rollback path.

### F5 — Medium — `git bolt verify` treats a present-but-empty `pins.lock` as "not configured"

**Location:** `src/main.rs`, `cmd_verify_all`

```rust
if layers.is_empty() && locks.is_empty() && !pin_args.explicitly_configured() {
    if wf_files.is_empty() { "0 pin files".to_owned() } else { "pins not configured (no .bolt/policy or .bolt/pins.lock)".to_owned() }
```

**Failure mode:**
1. A repo uses only `.bolt/pins.lock` with no `.bolt/policy`.
2. A pull request truncates `pins.lock` to its header and changes a workflow `uses:` SHA.
3. `load_lockfile` returns an empty map. `git bolt verify` prints `OK (… pins not configured …)` and exits 0.
4. `git bolt verify pins` on the same tree does call `verify_pins`, so the two commands disagree. The status text also wrongly says the file is absent.

`--personal` with no personal layer present is skipped the same way.

**Fix:** Decide "configured" by file presence, not emptiness. Use `default_path_present(root/.bolt/policy)` or `default_path_present(root/.bolt/pins.lock)` or `explicitly_configured()` or `pin_args.personal`. When configured, always call `verify_and_print`.

### F6 — Medium — Hook swallows read errors, silently skipping anchor enforcement and notebook recording

**Location:** `src/hooks.rs`, `verify_single_ref_inner` and `verify_ref_batch_oid`

```rust
if let Ok((ObjKind::Tag, raw_tag)) = repo.read_object_oid(new_oid) {   // Err => anchors skipped
```
```rust
if res.is_none() && record_notebook {
    if let Ok((kind, _)) = repo.object_info_oid(&new_oid) {            // Err => nothing recorded
        hash_standalone_object(repo, &ctx, kind, &new_oid, &mut standalone_cache)...
```

**Failure mode:**
- If the tag read fails (size cap, `cat-file` hiccup, transient I/O), the rename check and the `Bolt-Tree` / `Bolt-Commit` pins are dropped and the ref is verified as if it carried no anchors. It stays fail-closed only if `peel_to_commit_oid` happens to fail the same way.
- An `object_info_oid` error silently skips notebook recording.
- For a tag pointing at a blob or tree, `kind` is `Tag` and `hash_standalone_object` does nothing. The peeled object is never checked against the notebook in the hook, whereas `scan` does peel and hash it.

**Fix:**
- Use `match repo.read_object_oid(new_oid) { Ok((ObjKind::Tag, raw)) => …, Ok(_) => {}, Err(e) => return Err(format!("ref {safe_ref}: {e}")) }`. Better still, probe the type first with `object_info_oid` (see F7).
- Propagate `object_info_oid` errors with `?`.
- When `kind == Tag`, peel with `peel_tag_chain` (move it to a shared location) and hash the final blob or tree.

### F7 — Medium (confirm against `git.rs`) — Whole object read just to learn its type

**Location:** `src/notebook.rs`, `peel_tag_chain`; `src/hooks.rs`, `verify_single_ref_inner`

```rust
let (kind, raw) = repo.read_object_oid(&cur)?;
if kind != ObjKind::Tag { return Ok((kind, cur)); }
```

**Failure mode:** A remote publishes a ref (or `FETCH_HEAD` entry) pointing directly at a very large blob. Scan, fetch and the hook read the entire body before discovering it is not a tag.
- If `read_object_oid` is unbounded, memory grows with the blob, defeating `hash_blob_streaming_oid`.
- If it is capped at `MAX_METADATA_OBJECT_BYTES`, `peel_tag_chain` errors, the scan fails, and `git bolt fetch` rolls back everything. One oversized blob ref blocks all fetches from that remote.

**Fix:** Call `repo.object_info_oid(&cur)` first. Call `read_object_oid` only when the kind is `Tag`. Do the same in `verify_single_ref_inner`.

---

## Low

### F8 — Low (defence in depth; confirm against `chain.rs`) — `--expect` / pin not re-checked against the reported digest

**Location:** `src/hooks.rs`, `inspect_revision_oid`

```rust
let mut report = inspect_commit_chain_oid(repo, &ctx, &commit_oid, want_dig.as_ref(), !no_shallow, true)?;
```

**Failure mode:** `verify_ref_commit_in_session` has an explicit `report.digest != Some(*expected)` check, which implies the chain verifier can return a non-failing report without a matching digest (for example at a shallow boundary). The CLI path has no such check. `git bolt verify history --expect <hex>` on a shallow clone without `--strict` could print `UNVERIFIED … <unavailable: shallow boundary>` and exit 0.

**Fix:** After the call, add: if `want_dig` is `Some(w)`, the status has no failure message, and `report.digest != Some(w)`, return an error (exit 2 on a different digest, exit 1 when unavailable).

### F9 — Low — Lock acquisition refuses a symlinked parent directory, in write mode only

**Location:** `src/notebook.rs`, `FileLock::acquire`

```rust
refuse_symlink(parent)?;
```

**Failure mode:** On macOS `/tmp` is a symlink. `git bolt scan --notebook /tmp/nb.tsv` fails with "refusing to read or overwrite symlinked path /tmp". With `--read-only` the same path works, since no lock is taken, and `atomic_write_new_file` does not apply this rule either. Via `git bolt fetch --notebook /tmp/nb.tsv` the failure triggers a full ref rollback. The `ensure_private_dir` doc comment cites `/tmp/...` as a supported path.

**Fix:** Drop the parent check. The final-component checks on the lock and data files already cover the hazard.

### F10 — Low — `lstat` then open by path; size cap not enforced on the read

**Location:** `src/notebook.rs`, `open_bounded_regular_file_opt`, `read_bounded_regular_file`, `FileLock::acquire`

```rust
let meta = fs::symlink_metadata(path)... ; File::open(path)
file.read_to_string(&mut out)
opts.read(true).write(true).create(true); ... opts.open(&lock_path)
```

**Failure mode:**
- In a shared directory (`--notebook /tmp/shared/nb.tsv`), the path can be swapped for a symlink between the check and the open. For the lock file, `O_CREAT` then creates or opens an arbitrary target as the victim.
- A file that grows after the `stat` is read past `max_bytes`.

**Fix:**
- After opening, compare `file.metadata()` device and inode with a fresh `symlink_metadata(path)` and require a regular file. This needs no extra dependency.
- Read through `file.take(max_bytes + 1)` and fail if the limit is exceeded.

### F11 — Low — Stale temp file plus PID reuse blocks the shard permanently

**Location:** `src/notebook.rs`, `atomic_write_new_file`

```rust
let tmp_path = parent.join(format!(".{file_name}.bolt.tmp.{}.{seq}", std::process::id()));
opts.write(true).create_new(true);
```

**Failure mode:** A process is killed between create and rename. In containers PIDs are small and reused, so a later process with the same PID and `seq == 0` gets `AlreadyExists`. Every hook touching that shard then fails until someone cleans up by hand. Leftover temp files are never collected.

**Fix:** On `AlreadyExists`, remove the stale temp and retry once. This is safe for notebook saves because the caller holds the exclusive lock. Alternatively add a time-based nonce to the name.

### F12 — Low — 10-second lock timeout while a full scan holds every shard lock

**Location:** `src/notebook.rs`, `FileLock::acquire` (`for _ in 0..200 { … sleep(50ms) }`) and `merge_and_save_locked`

**Failure mode:** `git bolt scan` or `verify` takes up to 256 shard locks and keeps them while loading and rewriting every shard. A concurrent `reference-transaction` hook needing any of those shards fails with "timed out waiting for lock" if the scan holds them for more than 10 seconds, plausible on a large notebook. The user's commit or fetch is rejected.

**Fix:** In scan mode, lock, merge and save shard by shard after a lock-free pre-check of all shards for collisions, re-checking under each lock. Otherwise make the hook's wait substantially longer or configurable.

### F13 — Low — Cosmetic recount after a successful merge can fail the scan and roll back a fetch

**Location:** `src/notebook.rs`, `scan_repo_to_path`

```rust
let total_entries = if Notebook::is_single_file_path(notebook_path) { merged_total } else { Notebook::count_entries_at(notebook_path)? };
```

**Failure mode:** Verification and persistence have already succeeded. `count_entries_at` then re-parses every `*.tsv` in the directory with no lock. A stray non-notebook `.tsv` (for example `backup.tsv`) makes the scan return `Err`. In `cmd_fetch` that triggers a full ref rollback over a display statistic. It is also a full notebook re-read on every scan or fetch.

**Fix:** Count only `[0-9a-f]{2}.tsv`. Make the recount non-fatal (report "unknown" on error), or compute the total without re-reading.

### F14 — Low — `coverage` ignores failing commitment status

**Location:** `src/hooks.rs`, `coverage_report_verbose`

```rust
let rep = verify_commit_chain_in_session_oid(repo, &ctx, &commit_oid, None, false, &mut session)?;
if rep.tip_carries_lines { carrying_refs += 1; }
```

**Failure mode:** `rep.status.failure_message()` is never consulted, unlike in `verify_ref_commit_in_session`. If the verifier returns `Ok` with a `Malformed` or `DigestMismatch` status, the tip is counted as "carrying BLAKE3 headers" and the command exits 0. The `?` also drops the ref-name context.

**Fix:** Return `Err(format!("ref {}: {msg}", sanitize_for_tty(refname)))` on a failure message, or reuse `verify_ref_commit_in_session`.

### F15 — Low — `status`, `doctor` and `enable` can misreport protection state

**Location:** `src/hooks.rs`, `status_report` and `doctor_report`; `src/main.rs`, `cmd_enable_disable`

**Failure mode:**
- `status` and `doctor` test only `hook.bolt-<event>.command`. A missing `.event` leaves the hook inert but still reported as "read-only (reference-transaction + local notebook …)" or PASS. This state is reachable when `configure_hooks` fails partway, since it is not atomic.
- A hook disabled through Git's per-hook `enabled` key (name from memory) is reported the same way.
- "+ local notebook" is printed without reading `bolt.notebook` or `GIT_BOLT_NO_NOTEBOOK`.
- `git bolt enable --local` prints "commits are never rewritten" while global `--stamp-commits` hooks remain active for that repo.

**Fix:**
- Derive state from `git hook list <event>` (already required for 2.56+).
- Read `bolt.notebook` before claiming the notebook is active.
- In `enable --local`, warn when stamping hooks exist in another scope.

### F16 — Low — Canonicalised executable path pins hooks to a version-specific install directory

**Location:** `src/hooks.rs`, `current_exe_str`

```rust
let canon = fs::canonicalize(&exe).unwrap_or(exe);
```

**Failure mode:** On macOS with Homebrew, `/opt/homebrew/bin/git-bolt` resolves to `…/Cellar/git-bolt/2.0.0/bin/git-bolt`. After an upgrade that path is gone, the `[ -x … ]` guard fails closed, and every ref-updating Git command in every repo is blocked until the user repairs global config by hand. Nix and similar layouts behave the same.

**Fix:** Store the non-canonical absolute `current_exe()` path, stripping only the Windows verbatim prefix. Have `doctor` warn when the configured path differs from the running binary.

### F17 — Low — `post-rewrite` with empty stdin stamps whatever `HEAD` is

**Location:** `src/hooks.rs`, `run_post_rewrite_hook`

```rust
if saw_any && !head_was_rewritten { return Ok(()); }
stamp_head(&mut repo, head_oid, None)
```

**Failure mode:** With empty or closed stdin (a mis-wired or manually invoked hook), `saw_any` is false. `HEAD` is then rewritten, and possibly re-signed, even if it is a foreign fetched commit. `run_post_merge_hook` explicitly guards against exactly this.

**Fix:** `if !head_was_rewritten { return Ok(()); }`.

### F18 — Low — `--lightweight` honours `tag.gpgSign`; a failed post-verify leaves the tag

**Location:** `src/hooks.rs`, `create_bolt_tag`

```rust
repo.run_output(["tag", "--", &tag, &commit_hex])?
...
let _ = verify_bolt_tag(repo, &tag)?;
```

**Failure mode:**
- With `tag.gpgSign=true`, `git tag <name> <commit>` creates a signed tag object and launches an editor for the message. From a captured subprocess this hangs or aborts, and the result is not lightweight.
- If the post-creation verification fails, the new tag is left in place.

**Fix:**
- Create lightweight tags with `git update-ref refs/tags/<tag> <commit> <zero-oid>`, or pass `--no-sign`.
- On post-verify failure, delete the tag with compare-and-swap before returning the error.

### F19 — Low — Doc comment and code disagree on the exempt ref list

**Location:** `src/hooks.rs`, `is_local_operational_ref`

```rust
/// ... `refs/bisect/*`, `refs/replace/*`, `refs/jj/*` ...
|| refname.starts_with("refs/rewritten/")
```

**Failure mode:** The doc promises `refs/replace/*` is exempt from `bolt.missing`; the code exempts `refs/rewritten/` instead. Either the documented contract is wrong, or `git replace` is unexpectedly blocked under `bolt.missing=error`.

**Fix:** Reconcile with `SPEC.md`. I would keep `refs/rewritten/` and leave `refs/replace/` non-exempt, since replace refs substitute objects, then correct the comment.

---

## Items to confirm in other partitions

These could not be resolved from the four files supplied. Each would be a finding if the stated condition holds.

1. **`verify_all_anchor_tags(&mut repo, true, …)`** in `cmd_verify_all` and `cmd_fetch`. `cmd_tag` passes `only_digest_bound` in that position. If the parameter means "only `+blake3-`-named tags", then `verify` and `fetch` skip the default `git bolt tag <name>` anchors while reporting "N anchored tag(s)".
2. **`compute_plain_digest = false` with a pin** (`fsck`, or the hook when `bolt.notebook=false`). If the verifier returns `digest: None` for a plain commit, every `Bolt-Commit` or `+blake3-` pin on an unstamped commit (the v2 default) fails with "COLLISION / DIGEST MISMATCH (… could not be verified)" and exit 2.
3. **`extract_blake3_pin_from_refname(rev)` on a non-ref expression** in `inspect_revision_oid`, for example `v1+blake3-<hex>^{commit}`. It must error or enforce the pin, never return `None`.
4. **Lossy ref names versus `parsed.inner_name`.** If `anchor.rs` also decodes lossily, two different non-UTF-8 tag names both become U+FFFD and pass the rename check.
5. **`VerifySession::iter_session_digests` and disk-cache hits.** If cache hits are excluded, objects cached while the notebook was off are never recorded.
6. **`format_verify_report_oid_human`** prints `unknown_companion_algorithms` without `sanitize_for_tty`. This is safe only if the header parser restricts algorithm tokens to a safe alphabet.