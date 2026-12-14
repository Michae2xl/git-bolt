Below are the concrete correctness, reliability, and defensive-integrity defects identified in partition `p2-v2-notebook-hooks-cli` (`src/lib.rs`, `src/notebook.rs`, `src/hooks.rs`, `src/main.rs`).

---

### Finding 1 — High
**Location:** `src/main.rs`, `restore_refs_snapshot` and `cmd_fetch`
```rust
fn restore_refs_snapshot(repo: &GitRepo, before: &BTreeMap<String, GitOid>) -> Result<(), String> {
    let after: BTreeMap<String, GitOid> = repo.for_each_ref_oid(None)?.into_iter().collect();
    let mut script = String::new();
    let all_names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for name in all_names {
        match (before.get(name), after.get(name)) {
            (Some(old_oid), Some(cur_oid)) if old_oid != cur_oid => {
                script.push_str(&format!("update {name} {}\n", old_oid.to_hex()));
            }
            ...
        }
    }
    ...
    let out = repo.run_output_with_input(["update-ref", "--stdin"], script.as_bytes())?;
```

**Concrete Failure Mode:**
When `git bolt fetch` detects a collision or tag verification failure, its ref rollback fails on standard cloned repositories and leaves `FETCH_HEAD` poisoned:
1. **Symbolic-ref transaction abort:** Every standard `git clone` creates a symbolic ref `refs/remotes/origin/HEAD -> refs/remotes/origin/<default-branch>`. `repo.for_each_ref_oid(None)` resolves symbolic refs to their target OID, so both `refs/remotes/origin/HEAD` and `refs/remotes/origin/main` change from `OLD` to `NEW` when a colliding commit is fetched onto the default branch. `restore_refs_snapshot` emits both `update refs/remotes/origin/HEAD <OLD>` and `update refs/remotes/origin/main <OLD>` to `git update-ref --stdin` **without `--no-deref`**. Git dereferences `origin/HEAD` to `origin/main` and aborts the entire rollback with `fatal: multiple updates for ref 'refs/remotes/origin/main' not allowed`, leaving the colliding refs in place.
2. **Unrolled-back `FETCH_HEAD`:** `cmd_fetch` never snapshots or restores `.git/FETCH_HEAD`. On failure (including `git bolt fetch origin <ref>` which only updates `FETCH_HEAD`), `.git/FETCH_HEAD` still points to the rejected colliding commit, allowing `git merge FETCH_HEAD` / `git checkout FETCH_HEAD` to consume it and causing every subsequent `git bolt scan` / `verify` / `fetch` to keep failing on the stale `FETCH_HEAD`.
3. **Hook interference & quoting during rollback:** `restore_refs_snapshot` runs `update-ref --stdin` without `GIT_BOLT_SKIP_HOOK=1` (so an active `reference-transaction` hook under `bolt.missing=error` can block rollback to a pre-fetch plain ref) and without `-z` (so refnames containing quotes can be misparsed).

**Minimal Defensive Fix:**
- Snapshot non-symbolic refs (filtering out entries with non-empty `%(symref)` in `for-each-ref`, or snapshotting symrefs separately with `symref-update`) and run `update-ref --stdin -z --no-deref` with `.env("GIT_BOLT_SKIP_HOOK", "1")`.
- Snapshot `<git_dir>/FETCH_HEAD` (existence and bytes, refusing symlinks) before `git fetch`, and restore or remove it inside the rollback handler on verification failure.

---

### Finding 2 — High
**Location:** `src/main.rs`, `cmd_verify_all` and `cmd_fetch`
```rust
// cmd_verify_all:
let scan = scan_repo_to_path(&mut repo, &path, !no_shallow, read_only)?;
let tags = verify_all_anchor_tags(&mut repo, true, verify_sig, false, !no_shallow)?;

// cmd_fetch:
let verify_res: Result<(git_bolt::notebook::ScanReport, usize), String> = scan_repo_to_path(&mut repo, &path, true, read_only).and_then(|scan| {
    let tags = verify_all_anchor_tags(&mut repo, true, verify_sig, false, true)?;
    Ok((scan, tags))
});
```

**Concrete Failure Mode:**
Both `git bolt fetch` and `git bolt verify` persist newly observed digests into the user's local notebook **before** verifying `Bolt-Tree:` / `Bolt-Commit:` anchor tags (`scan_repo_to_path` does not inspect tag trailers).
1. A user runs `git bolt fetch --verify-sig` (or `git bolt verify --verify-sig`) on a repository whose commit `C_legit` is not yet in their notebook.
2. An attacker serves a SHA-1-colliding commit `C_evil` (same SHA-1 as `C_legit`) together with the legitimately signed anchor tag `v1.0` embedding `Bolt-Commit: <blake3(C_legit)>` and `Bolt-Tree: <blake3(T_legit)>`.
3. `scan_repo_to_path` runs first (with `read_only = false`) and **permanently writes `(sha1, blake3(C_evil))` and its trees/blobs into the user's notebook**.
4. `verify_all_anchor_tags` then detects the `Bolt-Commit`/`Bolt-Tree` mismatch and rejects the fetch, rolling back refs—but the notebook remains poisoned with the attacker's rejected objects, causing future fetches of the legitimate `C_legit` to fail as a collision.

**Minimal Defensive Fix:**
Run `verify_all_anchor_tags(...)` **before** `scan_repo_to_path(...)` in both `cmd_fetch` and `cmd_verify_all` so objects from a failed anchor-tag check are never persisted to the notebook.

---

### Finding 3 — High
**Location:** `src/notebook.rs`, `Notebook::merge_and_save_locked`
```rust
let mut locks: Vec<FileLock> = Vec::with_capacity(targets.len());
let mut prepared: Vec<(PathBuf, Notebook, usize, usize)> = Vec::with_capacity(targets.len());
...
for (target_path, items) in targets {
    if !read_only {
        locks.push(FileLock::acquire(&target_path)?);
    }
    let mut nb = Self::load(&target_path)?;
```

**Concrete Failure Mode:**
In the default 256-way sharded notebook mode, any repository with roughly 1,500+ total commits, trees, and blobs spans all 256 shard prefixes (`00`..`ff`), so `targets.len() == 256`. `merge_and_save_locked` opens a separate lock file for every touched shard and holds **all 256 `FileLock` descriptors open simultaneously** in `locks` until after all shards are loaded, merged, and saved. Combined with stdin/stdout/stderr (3 FDs), `GitRepo`'s persistent `cat-file --batch-command` pipes (2–3 FDs), and the shard/temp file opened by `load`/`save` (1 FD), this requires ~262 simultaneous open file descriptors. On macOS, where the default soft `RLIMIT_NOFILE` is **256**, `git bolt scan`, `git bolt verify`, `git bolt fetch`, and the `reference-transaction` hook fail with `open lock .../.fa.tsv.lock: Too many open files (os error 24)` on ordinary medium-sized repositories.

**Minimal Defensive Fix:**
For a sharded notebook directory `path`, acquire a single directory-level advisory lock (`FileLock::acquire(&path.join("notebook"))?` -> `<path>/.notebook.lock`) before the loop instead of up to 256 per-shard locks (keeping per-file locking for single-file `.tsv` notebooks). This caps lock FDs at 1 while preserving full cross-shard atomicity and deadlock freedom.

---

### Finding 4 — Medium
**Location:** `src/hooks.rs`, `coverage_report_verbose`
```rust
let rep = verify_commit_chain_in_session_oid(repo, &ctx, &commit_oid, None, false, &mut session)?;
if rep.tip_carries_lines {
    carrying_refs += 1;
} else {
    plain_refs.push(refname.clone());
}
```

**Concrete Failure Mode:**
`verify_commit_chain_in_session_oid` returns `Ok(VerifyReportOid)` with `status` set to `DigestMismatch`, `Malformed`, `Stale`, or `Unsupported` when a commit's `bolt-*` headers fail verification (which is why `verify_ref_commit_in_session` explicitly checks `report.status.failure_message()`). `coverage_report_verbose` pays the full cost of chain verification but discards `rep.status`. If any ref tip carries tampered, colliding, stale, or malformed BLAKE3 headers, `git bolt coverage` silently counts it as a valid carrying tip (`carrying_refs += 1`) and exits `0` instead of failing closed (`2` on digest mismatch, `1` on malformed/stale).

**Minimal Defensive Fix:**
Check `rep.status.failure_message()` right after `verify_commit_chain_in_session_oid`:
```rust
if let Some(msg) = rep.status.failure_message() {
    return Err(format!("ref {}: {msg}", sanitize_for_tty(refname)));
}
```

---

### Finding 5 — Medium
**Location:** `src/hooks.rs`, `verify_ref_batch_oid` and `hash_standalone_object`
```rust
let res = verify_single_ref_inner(repo, &ctx, &u.refname, &new_oid, missing_policy, record_notebook, &mut session)?;
if res.is_none() && record_notebook {
    if let Ok((kind, _)) = repo.object_info_oid(&new_oid) {
        hash_standalone_object(repo, &ctx, kind, &new_oid, &mut standalone_cache).map_err(|e| format!("ref {}: {e}", sanitize_for_tty(&u.refname)))?;
    }
}
```

**Concrete Failure Mode:**
When a ref update in the `reference-transaction` hook points to an **annotated tag targeting a blob or tree** (e.g., an annotated PGP-key blob tag), `verify_single_ref_inner` returns `Ok(None)` (`NotACommit`). `verify_ref_batch_oid` then inspects `new_oid` directly via `repo.object_info_oid(&new_oid)`, which returns `ObjKind::Tag` instead of the peeled target. `hash_standalone_object` ignores `ObjKind::Tag`, so the target blob or tree is never hashed, never checked against the local notebook for collisions, and never recorded—inconsistent with `collect_repo_digests` in `src/notebook.rs`, which peels tag chains first. In addition, `if let Ok(...)` silently swallows any store/read error from `object_info_oid` instead of failing closed.

**Minimal Defensive Fix:**
Expose `peel_tag_chain` as `pub(crate)` from `src/notebook.rs` (or a shared helper), call `let (kind, target_oid) = peel_tag_chain(repo, &new_oid)?;` when `res.is_none() && record_notebook` (failing closed on error), and pass `(kind, &target_oid)` to `hash_standalone_object`.

---

### Finding 6 — Medium
**Location:** `src/hooks.rs`, `run_post_commit_hook`, `run_post_merge_hook`, `run_post_rewrite_hook`
```rust
pub fn run_post_commit_hook() -> Result<(), String> {
    if hook_disabled() {
        return Ok(());
    }
    let mut repo = GitRepo::open(None)?;
```
(Same `GitRepo::open(None)?` pattern in `run_post_merge_hook` and `run_post_rewrite_hook`, unlike `open_repo_for_ref_tx`.)

**Concrete Failure Mode:**
`GitRepo::open(None)` invokes `scrubbed_git_cmd`, which strips `GIT_DIR` and discovers the repository solely from `cwd`. `run_reference_transaction_hook` avoids this via `open_repo_for_ref_tx()`, which checks `env::var_os("GIT_DIR")` and calls `GitRepo::open_with_git_dir`. The other three hooks do not. When a user runs Git with a detached gitdir and worktree (e.g., `git --git-dir=$HOME/.cfg.git --work-tree=$HOME commit`), Git exports `GIT_DIR` and executes the hook in `--work-tree`, which has no `.git` directory. The hook either fails (`not a git repository`) or—if `--work-tree` sits inside an unrelated parent Git repository—opens the **wrong** repository and rewrites that repository's `HEAD`.

**Minimal Defensive Fix:**
Rename `open_repo_for_ref_tx` to `open_repo_for_hook` and call it in `run_post_commit_hook`, `run_post_merge_hook`, and `run_post_rewrite_hook`.

---

### Finding 7 — Low
**Location:** `src/main.rs`, `cmd_tag`
```rust
"-s" | "--sign" | "--anchor" => unsigned = false,
"--unsigned" => unsigned = true,
...
let has_create_flags = lightweight || unsigned || digest_name || message.is_some();
...
if lightweight && (message.is_some() || unsigned || digest_name) {
    return Err("cannot combine --lightweight with -m/--message, --unsigned, or --digest-name".into());
}
```

**Concrete Failure Mode:**
Because `-s` / `--sign` / `--anchor` only mutates `unsigned = false` instead of recording an explicit flag:
1. `git bolt tag --lightweight -s v1.0` silently ignores `-s` and creates an **unsigned** lightweight tag instead of rejecting the conflicting options.
2. `git bolt tag -s --unsigned v1.0` (or `--unsigned -s`) silently lets the last flag win instead of rejecting conflicting signing options.
3. `git bolt tag -s --verify v1.0` silently ignores `-s` and verifies the tag **without** checking its signature (instead of failing and pointing the user to `--verify-sig`).

**Minimal Defensive Fix:**
Track `let mut sign_explicit = false;` for `"-s" | "--sign" | "--anchor"`, include `sign_explicit` in `has_create_flags`, reject `sign_explicit && unsigned`, and reject `lightweight && sign_explicit`.