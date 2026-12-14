### Finding P2-1 — Critical: `reference-transaction` hook only checks and records tip commits in the local Notebook, missing ancestor-commit, tree, blob, and non-commit-ref collisions

- **Location:** `src/hooks.rs`, `verify_ref_batch_oid` (and `verify_single_ref_inner`):
  ```rust
        if let Some((_, commit_oid, maybe_dig)) = verify_single_ref_inner(repo, &ctx, &u.refname, &new_oid, missing_policy, record_notebook, &mut session)? {
            if record_notebook {
                if let Some(dig) = maybe_dig {
                    let key = (ObjKind::Commit, commit_oid);
                    if let Some(&prev) = observed.get(&key) { ... } else {
                        observed.insert(key, dig);
                    }
                }
            }
        }
  ```
- **Concrete Failure Mode:**
  1. A user runs `git bolt enable` (v2 default read-only mode: `reference-transaction` hook + `bolt.notebook = true`) and already has a benign blob `B` (SHA-1 `X`, `blake3_good`) or commit `P` (SHA-1 `Y`, `blake3_good`) recorded in their sharded notebook.
  2. An attacker serves a `git fetch` introducing a brand-new tip commit `C_new` (fresh unseen SHA-1 `Z`) whose tree references colliding blob `B'` (same SHA-1 `X`, `blake3_evil != blake3_good`), or whose ancestry includes colliding commit `P'` (same SHA-1 `Y`, `blake3_evil != blake3_good`), or a tag pointing directly to colliding blob/tree `B'`.
  3. `verify_ref_batch_oid` only inserts the single tip `(ObjKind::Commit, commit_oid)` into `observed`; it never inspects the commits, trees, and blobs computed inside `session` (contrast with `collect_repo_digests` in `src/notebook.rs`, which iterates `session.into_cache().iter_computed_digests()`), and `verify_single_ref_inner` returns `Ok(None)` for direct blob/tree refs without hashing them.
  4. Because `(Commit, Z)` is unseen, `Notebook::merge_and_save_locked` succeeds, the known collision on `X`/`Y` is completely bypassed, and the hook exits `0`.
  5. Additionally, none of the fetched intermediate commits, trees, or blobs are ever recorded into the notebook by the hook (and on shallow plain commits where `report.digest` is `None`, not even the tip's tree/blobs are checked or recorded).
- **Minimal Defensive Fix:**
  Expose computed `(ObjKind, GitOid, B3Digest)` entries from `VerifySession` before persisting its disk cache, and when `record_notebook` is enabled:
  1. Also hash direct blob/tree refs into a cache/session (as `collect_repo_digests` does).
  2. Collect all computed `(ObjKind, GitOid, B3Digest)` entries (commits, trees, and blobs) from the session into `observed`, checking for intra-batch conflicts.
  3. Pass the full `observed` set to `Notebook::merge_and_save_locked(&nb_path, &obs_vec, false)?` **before** calling `session.persist_cache()`.

---

### Finding P2-2 — High: `Path::is_file()` checks silently drop `.bolt/policy`, `.bolt/pins.lock`, and explicit `--policy`/`--lockfile` paths on dangling symlinks, directories, or missing files

- **Location:** `src/main.rs`, `load_policy_layers`, `cmd_verify_all`, `cmd_verify_pins`; `src/hooks.rs`, `status_report`:
  ```rust
  // src/main.rs — load_policy_layers
  let def = Path::new(DEFAULT_POLICY_REL);
  if def.is_file() {
      layers.push(parse_policy_file(def, "repo")?);
  }
  ```
  ```rust
  // src/main.rs — cmd_verify_all
  let lf = lockfile_path.unwrap_or_else(|| PathBuf::from(DEFAULT_LOCKFILE_REL));
  let has_policy = policy_path.as_deref().is_some_and(Path::is_file) || Path::new(DEFAULT_POLICY_REL).is_file();
  let has_lock = lf.is_file();
  if wf_files.is_empty() && !has_lock && !has_policy {
      "0 pin files".to_owned()
  } else {
      let layers = load_policy_layers(policy_path.as_deref(), personal)?;
      let locks = if has_lock { parse_lockfile(&lf)? } else { BTreeMap::new() };
  ```
  ```rust
  // src/main.rs — cmd_verify_pins
  let lf = lockfile_path.unwrap_or_else(|| PathBuf::from(DEFAULT_LOCKFILE_REL));
  let locks = if lf.is_file() { parse_lockfile(&lf)? } else { BTreeMap::new() };
  ```
- **Concrete Failure Mode:**
  1. **PR attack replacing `.bolt/` files with dangling symlinks or directories:** Git tracks symlinks natively. If an attacker opens a PR replacing `.bolt/policy` and/or `.bolt/pins.lock` with a dangling symlink (e.g. `ln -s /nonexistent .bolt/policy`) or a directory, `Path::is_file()` follows symlinks and returns `false`. Both `load_policy_layers` and `cmd_verify_all`/`cmd_verify_pins` silently treat the policy and/or lockfile as absent before `parse_policy_file`/`parse_lockfile` can reject the symlink—silently dropping `signed-tag`, `pin`, `unlisted = error`, and lockfile BLAKE3 enforcement.
  2. **Explicit CLI paths silently ignored:**
     - `git bolt verify pins --lockfile /missing/pins.lock` silently substitutes an empty lock map (`BTreeMap::new()`) because `lf.is_file()` is `false`.
     - `git bolt verify --policy /missing/policy` (or `--lockfile /missing/pins.lock`) in a repo with no `.github/workflows` has `has_policy == false` and `has_lock == false`, silently skipping verification with `0 pin files` and exit code `0`.
     - `git bolt verify --personal` skips loading personal policy files when the repo has no `.github/workflows`, `.bolt/policy`, or `.bolt/pins.lock`.
- **Minimal Defensive Fix:**
  - When `--policy` or `--lockfile` is explicitly provided on the CLI, call `parse_policy_file` / `parse_lockfile` unconditionally (failing closed if missing, symlinked, or non-regular) and never bypass via `wf_files.is_empty()`.
  - For default optional paths (`.bolt/policy`, `.bolt/pins.lock`, personal policy paths, and `.github/workflows`), inspect via `fs::symlink_metadata(path)`: treat the path as absent **only** on `io::ErrorKind::NotFound`, and fail closed on symlinks, wrong file types, or stat errors. Also include `personal` policy layers in `cmd_verify_all`'s skip check.

---

### Finding P2-3 — High: `verify`, `verify pins`, `lock`, and `status` resolve `.bolt/policy`, `.bolt/pins.lock`, and `.github/workflows` against CWD instead of the Git repository root

- **Location:** `src/main.rs`, `load_policy_layers`, `discover_workflows`, `cmd_verify_all`, `cmd_verify_pins`, `cmd_lock`; `src/hooks.rs`, `status_report`:
  ```rust
  let def = Path::new(DEFAULT_POLICY_REL);
  ...
  let def_wf = PathBuf::from(".github").join("workflows");
  ...
  let lf = lockfile_path.unwrap_or_else(|| PathBuf::from(DEFAULT_LOCKFILE_REL));
  ```
- **Concrete Failure Mode:**
  When `git bolt verify` is invoked from any subdirectory of a repository (e.g., `cd crates/foo && git bolt verify`), `GitRepo::open(None)` succeeds and scans the full Git repository, but `discover_workflows`, `load_policy_layers`, and `has_lock`/`has_policy` check `crates/foo/.github/workflows`, `crates/foo/.bolt/policy`, and `crates/foo/.bolt/pins.lock`. Finding none, `git bolt verify` silently skips all workflow pin and policy verification, prints `0 pin files`, and exits `0` even when `.github/workflows/*.yml` contains a tampered/colliding pin. Similarly, `git bolt lock` fails or writes `crates/foo/.bolt/pins.lock`, and `git bolt status` reports `policy: none` / `pins: none`.
- **Minimal Defensive Fix:**
  Resolve the repository worktree top-level directory (via `git rev-parse --show-toplevel` when inside a non-bare repo, falling back to CWD outside a repo) and join default relative paths (`DEFAULT_POLICY_REL`, `DEFAULT_LOCKFILE_REL`, `.github/workflows`) against that root whenever explicit CLI paths are not supplied.

---

### Finding P2-4 — High: `Notebook::merge_observations` silently swallows intra-batch cryptographic collisions via `let _ = self.check_and_record(...)`

- **Location:** `src/notebook.rs`, `Notebook::merge_observations` (called by `Notebook::merge_and_save_locked` and `scan_repo`):
  ```rust
        for &(kind, oid, dig) in observed {
            if kind == ObjKind::Tag {
                continue;
            }
            if let Some(recorded) = self.get(kind, &oid) {
                if recorded == dig {
                    matched += 1;
                } else {
                    collisions.push(Collision { kind, oid, recorded, observed: dig });
                }
            } else {
                staged.push((kind, oid, dig));
            }
        }
        ...
        let added = staged.len();
        for (kind, oid, dig) in staged {
            let _ = self.check_and_record(kind, oid, dig);
        }
        Ok((added, matched))
  ```
- **Concrete Failure Mode:**
  `Notebook::merge_observations` and `Notebook::merge_and_save_locked` are `pub fn` APIs accepting an arbitrary slice `&[(ObjKind, GitOid, B3Digest)]`. If `observed` contains two entries with the same `(kind, oid)` and different digests `d1 != d2` where `(kind, oid)` is not already in `self`:
  1. Both entries miss `self.get` and are appended to `staged`, leaving `collisions` empty.
  2. In the commit loop, the second `self.check_and_record(kind, oid, d2)` returns `Err(Collision { .. })`, which is silently discarded by `let _ =`.
  3. The method mutates `self` (and `merge_and_save_locked` persists `d1` to disk) and returns `Ok((2, 0))` with zero error.
  4. Duplicate identical observations `(kind, oid, d1)` in `observed` also overcount `added`.
- **Minimal Defensive Fix:**
  Stage unseen entries in a `BTreeMap<(ObjKind, GitOid), B3Digest>`. If `(kind, oid)` is already staged with a different digest, push a `Collision` to `collisions`; if equal, count as `matched` (or deduplicate). Only insert staged entries into `self` once `collisions.is_empty()`.

---

### Finding P2-5 — High: `git bolt verify history --all-refs` silently ignores `--strict`, `--expect`, `--verify-submodules`, `--json`, and `<rev>`

- **Location:** `src/main.rs`, `cmd_verify_history`:
  ```rust
    let mut repo = GitRepo::open(None)?;
    if all_refs {
        println!("{}", fsck_repo_with_options(&mut repo, !no_shallow)?);
        return Ok(());
    }
  ```
- **Concrete Failure Mode:**
  Running `git bolt verify history --all-refs --strict` (or `git bolt verify --all-refs --strict`, `--expect <64-hex>`, `--verify-submodules`, `--json`, or `<rev>`) jumps directly to `fsck_repo_with_options` and exits `0` without enforcing `--strict`, `--expect`, or `--verify-submodules` and without emitting JSON. On a repository containing only plain commits (default `bolt.missing=ignore`), `git bolt verify --all-refs --strict` succeeds with exit code `0` despite `--strict` requiring verified BLAKE3 commitments.
- **Minimal Defensive Fix:**
  Before executing `all_refs`, reject incompatible flags (`rev.is_some() || expected.is_some() || json || strict || verify_submodules`) with a clear error message, or explicitly implement `--strict` and `--verify-submodules` across all refs while rejecting `--expect`, `--json`, and `<rev>`.

---

### Finding P2-6 — Medium: Brittle substring exit-code classification in `CliErr::from_msg` misclassifies digest mismatches (`1` instead of `2`) and non-collision errors (`2` instead of `1`)

- **Location:** `src/main.rs`, `CliErr::from_msg`, `cmd_verify_history`, `cmd_id`; `src/hooks.rs`, `verify_single_ref_inner`:
  ```rust
  // src/main.rs — CliErr::from_msg
  let lower = msg.to_ascii_lowercase();
  let code = if lower.contains("collision") || lower.contains("digest mismatch") || lower.contains("blake3 mismatch") { 2 } else { 1 };
  ```
  ```rust
  // src/main.rs — cmd_verify_history
  if strict {
      let _ = report.require_verified()?;
      ...
  } else if let Some(msg) = report.status.failure_message() {
      return Err(msg.into());
  }
  ```
  ```rust
  // src/main.rs — cmd_id
  let dig = compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid).map_err(|e| e.message)?;
  ```
- **Concrete Failure Mode:**
  1. In `cmd_verify_history`, `report.status` already carries the structured `CommitmentStatus::DigestMismatch { message }` variant, yet it discards the enum and passes `msg` through `CliErr::from_msg`. Any mismatch message not containing the exact substrings `"collision"`, `"digest mismatch"`, or `"blake3 mismatch"` (e.g. `"bolt-tree mismatch"` or `"expected ..., got ..."`) exits with code `1` instead of `2`.
  2. In `cmd_id`, `.map_err(|e| e.message)?` strips `ChainErrorKind::Mismatch`, bypassing `impl From<ChainError> for CliErr`.
  3. In `hooks.rs` (`verify_single_ref_inner`), a conflict between a `+blake3-` refname and a `Bolt-Commit` tag body formats `"conflicting +blake3- name (...) vs Bolt-Commit body (...)"`, which exits `1` instead of `2`.
  4. Conversely, an ordinary I/O/permission error whose path contains `"collision"` (e.g. `--notebook /tmp/collision-test/nb.tsv`) is misclassified as exit code `2` (`COLLISION / DIGEST MISMATCH`).
- **Minimal Defensive Fix:**
  - In `cmd_verify_history`, match `CommitmentStatus::DigestMismatch { message }` explicitly and return `Err(CliErr { code: 2, msg: message.clone() })`.
  - In `cmd_id`, propagate `ChainError` directly with `?` (removing `.map_err(|e| e.message)`).
  - Include `"DIGEST MISMATCH"` in the `+blake3-` vs `Bolt-Commit` conflict message (or return a structured error kind from `notebook`/`hooks` rather than classifying exit code `2` by substring matching on arbitrary error text).

---

### Finding P2-7 — Medium: Shallow-clone checks inspect `repo.git_dir.join("shallow")` instead of `repo.common_dir.join("shallow")`, failing open in linked worktrees

- **Location:** `src/notebook.rs`, `collect_repo_digests`; `src/hooks.rs`, `doctor_report`:
  ```rust
  // src/notebook.rs
  if !allow_shallow && repo.git_dir.join("shallow").exists() {
      return Err("repository is a shallow clone (pass without --no-shallow or unshallow first)".into());
  }
  ```
  ```rust
  // src/hooks.rs
  let shallow = repo.git_dir.join("shallow").exists();
  ```
- **Concrete Failure Mode:**
  In a Git linked worktree (`git worktree add`), `repo.git_dir` points to `<main>/.git/worktrees/<name>`, while Git stores the repository's shallow boundary file at `<main>/.git/shallow` (`repo.common_dir.join("shallow")`). Running `git bolt scan --no-shallow` / `git bolt verify --no-shallow` inside a linked worktree of a shallow clone bypasses the shallow pre-check (and passes if refs only target blobs/trees or carrying commits above the graft), and `git bolt doctor` falsely reports `shallow=false`.
- **Minimal Defensive Fix:**
  Check `repo.common_dir.join("shallow").exists() || repo.git_dir.join("shallow").exists()` in both locations.

---

### Finding P2-8 — Medium: `peel_tag_chain` in `src/notebook.rs` ignores the tag object's declared target type (`_declared_kind`)

- **Location:** `src/notebook.rs`, `peel_tag_chain`:
  ```rust
  fn peel_tag_chain(repo: &mut GitRepo, start: &GitOid) -> Result<(ObjKind, GitOid), String> {
      let mut cur = *start;
      for _ in 0..MAX_TAG_PEEL_DEPTH {
          let (kind, raw) = repo.read_object_oid(&cur)?;
          if kind != ObjKind::Tag {
              return Ok((kind, cur));
          }
          let (next_oid, _declared_kind) = parse_tag_target_oid(&raw, repo.object_format)?;
          cur = next_oid;
      }
      Err(format!("tag chain exceeded depth {MAX_TAG_PEEL_DEPTH}"))
  }
  ```
- **Concrete Failure Mode:**
  A malformed or type-confused annotated tag declaring `type commit` while targeting a `blob` or `tree` (or vice versa) is silently peeled by `git bolt scan`, `git bolt verify`, and `git bolt fetch` without failing closed on the mismatch between the tag's `type` header and the actual object kind.
- **Minimal Defensive Fix:**
  Track `expected_kind: Option<ObjKind>` across iterations and return an error if `expected_kind.is_some_and(|exp| exp != kind)`.

---

### Finding P2-9 — Medium: `collect_repo_digests` silently swallows errors on corrupt detached `HEAD`, silently skips symlinked `FETCH_HEAD`, and fails on valid non-UTF-8 branch names in `FETCH_HEAD`

- **Location:** `src/notebook.rs`, `collect_repo_digests` and `read_fetch_head_oids`:
  ```rust
  // collect_repo_digests
  Some(1) => {
      if let Ok(head_oid) = repo.rev_parse_oid("HEAD") {
          refs.push(("HEAD".to_owned(), head_oid));
      }
  }
  ```
  ```rust
  // read_fetch_head_oids
  if meta.file_type().is_symlink() || !meta.file_type().is_file() {
      return Ok(Vec::new());
  }
  ...
  let raw = fs::read_to_string(&fh).map_err(|e| format!("read FETCH_HEAD: {e}"))?;
  ```
- **Concrete Failure Mode:**
  1. `git symbolic-ref -q HEAD` exits `0` for symbolic/unborn `HEAD` and `1` only for detached/non-symbolic `HEAD`. Using `if let Ok(...)` silently skips a corrupt or unreadable detached `HEAD` during `scan`/`verify`/`fetch` (unlike `fsck_repo_with_options`, which propagates `?`).
  2. If `.git/FETCH_HEAD` is replaced with a symlink, `read_fetch_head_oids` silently returns `Ok(Vec::new())` instead of failing closed.
  3. Because Git refnames are arbitrary byte sequences, fetching a remote branch with non-UTF-8 bytes writes non-UTF-8 text into `FETCH_HEAD`, causing `fs::read_to_string` to fail and break `git bolt scan` / `git bolt fetch`.
- **Minimal Defensive Fix:**
  - Propagate `let head_oid = repo.rev_parse_oid("HEAD")?;` in the `Some(1)` arm.
  - In `read_fetch_head_oids`, return `Err(...)` if `FETCH_HEAD` is a symlink or non-regular file, and read raw bytes (`fs::read(&fh)`), splitting lines on `b'\n'` and parsing only the leading ASCII hex token before `b'\t'`/`b' '`.

---

### Finding P2-10 — Medium: `cmd_fetch` blocks `--upload-pack` only by exact name, allowing bypass via Git's abbreviated `--upload=...` option

- **Location:** `src/main.rs`, `is_forbidden_fetch_arg`:
  ```rust
  fn is_forbidden_fetch_arg(arg: &str) -> bool {
      matches!(arg, "-C" | "-c" | "--git-dir" | "--work-tree" | "--config-env" | "--upload-pack" | "--exec-path")
          || arg.starts_with("--git-dir=")
          || arg.starts_with("--work-tree=")
          || arg.starts_with("--config-env=")
          || arg.starts_with("--upload-pack=")
          || arg.starts_with("--exec-path=")
  }
  ```
- **Concrete Failure Mode:**
  Git's `parse-options` accepts unambiguous long-option prefixes. Passing `git bolt fetch -- --upload=<cmd>` (or `--upload-p=<cmd>`, `--upload <cmd>`) bypasses `is_forbidden_fetch_arg`, and `git fetch` accepts it as `--upload-pack=<cmd>`, executing an arbitrary local command `<cmd>`.
- **Minimal Defensive Fix:**
  Extract the flag name before `=` (when `arg.starts_with("--")`) and reject any unambiguous prefix of `--upload-pack` (e.g. `name.starts_with("--upload")`), as well as prefixes of the other blocked long options.

---

### Finding P2-11 — Low: `cmd_tag` silently ignores extra positional arguments and creation flags with `--verify` / `--verify-all`

- **Location:** `src/main.rs`, `cmd_tag`:
  ```rust
    if let Some(t) = verify_one {
        let v = verify_anchor_tag_with_options(&mut repo, &t, verify_sig, false, strict, false)?;
        ...
        return Ok(());
    }
    if verify_all {
        let count = verify_all_anchor_tags(&mut repo, only_digest_bound, verify_sig, strict, false)?;
        ...
        return Ok(());
    }
  ```
- **Concrete Failure Mode:**
  `git bolt tag --verify v1.0 v2.0` silently ignores `v2.0` and exits `0` without ever verifying `v2.0`; `git bolt tag --verify-all v1.0` silently ignores `v1.0`; and `--unsigned`, `--digest-name`, `--lightweight`, and `-m` are silently ignored when combined with `--verify` or `--verify-all`.
- **Minimal Defensive Fix:**
  When `verify_one.is_some() || verify_all`, return an error if `!positionals.is_empty()` or if any creation-only flag (`unsigned`, `digest_name`, `lightweight`, `message.is_some()`) was supplied.

---

### Finding P2-12 — Low: `Notebook::load` silently accepts an existing 0-byte (truncated) notebook file as valid and empty

- **Location:** `src/notebook.rs`, `Notebook::load` and `Notebook::parse`:
  ```rust
    pub fn parse(raw: &str) -> Result<Self, String> {
        let mut lines = raw.lines().enumerate();
        let Some((_, first)) = lines.next() else {
            return Ok(Self::default());
        };
        if first != HEADER {
            return Err(format!("line 1: expected header {HEADER:?}"));
        }
  ```
- **Concrete Failure Mode:**
  `Notebook::save` always writes `# git-bolt-notebook-v1\n`, and `Notebook::load` already handles non-existent files via `ErrorKind::NotFound => Ok(Self::default())`. If an existing notebook file or shard on disk is truncated to 0 bytes (by crash or tampering), `Notebook::load` silently treats it as a valid empty notebook instead of failing closed on a missing header, erasing prior collision records without warning.
- **Minimal Defensive Fix:**
  In `Notebook::parse`, return `Err(format!("line 1: expected header {HEADER:?} (empty notebook file)"))` when `lines.next()` is `None` (retaining `NotFound => Ok(Self::default())` in `Notebook::load`).