### Audit Findings — Partition `p4-core-git-cache-sign`

---

#### P4-1 — High
- **Location:** `src/cache.rs`, `ObjectIndex::scan`
  ```rust
  for entry in entries {
      let entry = entry.ok()?;
      let fname = entry.file_name();
      let Some(name) = fname.to_str() else {
          continue;
      };
      if name.ends_with(".pack") {
          let hash = parse_pack_stem(name, ".pack", format)?;
          pack_paths.insert(hash, entry.path());
      } else if name.ends_with(".idx") {
          let hash = parse_pack_stem(name, ".idx", format)?;
          idx_paths.insert(hash, entry.path());
      }
  }
  ```
  and in the loose-object scan directly below:
  ```rust
  if dstr.len() != 2 || !is_lower_hex(dstr) {
      continue;
  }
  ...
  if fstr.starts_with("tmp_obj_") || fstr.len() != loose_rest_len || !is_lower_hex(fstr) {
      continue;
  }
  ```
- **Concrete Failure Mode:**
  1. **Non-UTF-8 packfile bypass (Unix):** Git's `prepare_packed_git_one()` loads every `<stem>.idx` + `<stem>.pack` pair in `objects/pack/` regardless of whether `<stem>` is valid UTF-8 or matches `pack-<hex>`. While `ObjectIndex::scan` fails closed (`return None`) for any non-standard UTF-8 `.pack`/`.idx` name (via `parse_pack_stem(...)?`), `let Some(name) = fname.to_str() else { continue; };` silently skips non-UTF-8 entries in `objects/pack/`. Objects in such a packfile are invisible to `ObjectIndex::check_disjoint` and `ObjectIndex::locate`, so `store_is_disjoint` can remain `true` and `locate(oid)` can return `ObjectLocation::UniquePack(old_pack)` instead of `Ambiguous`, allowing `DiskCache` to serve stale cached digests for an OID that Git can read from the unindexed packfile.
  2. **Case-insensitive filesystem loose-object shadowing (macOS APFS / Windows NTFS):** On case-insensitive filesystems, Git resolves a lowercase loose-object path `objects/aa/bb...` to a file stored with uppercase hex characters (e.g., `objects/AA/bb...` or `objects/aa/BB...`), whereas `ObjectIndex::scan` silently skips any fanout directory or loose file failing `is_lower_hex`. Such a loose object is invisible to `locate` and `check_disjoint`, allowing it to shadow a cached packed object without marking the OID `Ambiguous`.
- **Minimal Defensive Fix:**
  - In the `objects/pack/` loop, fail closed on non-UTF-8 filenames (matching the loose-object inner loop):
    ```rust
    let name = fname.to_str()?;
    ```
  - In the loose-object scanner, fail closed (`return None`) if a 2-character directory name in `objects/` or a `loose_rest_len`-character file name inside it consists of ASCII hex digits (`bytes().all(|b| b.is_ascii_hexdigit())`) but is not strictly lowercase (`!is_lower_hex(...)`).

---

#### P4-2 — High
- **Location:** `src/sign.rs`, `sign_ssh`
  ```rust
  fn sign_ssh(repo: &GitRepo, stripped: &StrippedSig, unsigned: &[u8]) -> Result<String, String> {
      let orig_pk = extract_ssh_sig_pubkey(&stripped.orig_armor)?;
      let program = cfg_program(repo, "gpg.ssh.program")?.unwrap_or_else(|| "ssh-keygen".to_owned());
      let (key_val, is_literal) = resolve_ssh_key(repo)?;

      with_private_temp_dir(&repo.git_dir, |tmp_dir| {
          verify_ssh_sig(&program, &tmp_dir, "orig", &stripped.unsigned_raw, &stripped.orig_armor)
              .map_err(|e| format!("original SSH commit signature did not verify over unsigned commit payload ({e})"))?;
          ...
          verify_ssh_sig(&program, &tmp_dir, "new", unsigned, &norm)?;
  ```
- **Concrete Failure Mode:** In Git (`gpg-interface.c`), `gpg.ssh.program` is used only for signing (`-Y sign`), while verification always invokes `ssh-keygen`. Widely deployed SSH signing shims configured via `gpg.ssh.program` — notably 1Password's `op-ssh-sign` and similar agent/hardware wrappers — only implement `-Y sign` and reject `-Y check-novalidate`. Because `bolt.resign` is enabled by default, every `git commit -S` using such a backend fails with `original SSH commit signature did not verify over unsigned commit payload (... -Y check-novalidate (orig) failed ...)`.
- **Minimal Defensive Fix:** Verify SSH signatures with `"ssh-keygen"` (matching Git's `gpg-interface.c`), or try `verify_ssh_sig(&program, ...)` and fall back to `verify_ssh_sig("ssh-keygen", ...)` when `program != "ssh-keygen"` and `&program` fails. Both remain strictly fail-closed because invalid signatures still fail cryptographic verification under `ssh-keygen -Y check-novalidate`, while restoring compatibility with signing-only `gpg.ssh.program` backends and custom `ssh-keygen` paths.

---

#### P4-3 — Medium
- **Location:** `src/git.rs`, `GitRepo::resolve_full_refname` and `GitRepo::for_each_ref_oid`
  ```rust
  pub fn resolve_full_refname(&self, rev: &str) -> Result<Option<String>, String> {
      let out = self.run_output(["rev-parse", "--symbolic-full-name", rev])?;
      if !out.status.success() {
          return Ok(None);
      }
      let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
      if s.is_empty() { Ok(None) } else { Ok(Some(s)) }
  }

  pub fn for_each_ref_oid(&self, pattern: Option<&str>) -> Result<Vec<(String, GitOid)>, String> {
      let mut args: Vec<OsString> = vec!["for-each-ref".into(), "--format=%(objectname) %(refname)".into()];
      if let Some(p) = pattern {
          args.push(p.into());
      }
  ```
- **Concrete Failure Mode:**
  1. `resolve_full_refname` does not pass `--end-of-options` before `rev` (unlike `rev_parse_oid`). Any `rev` starting with `-` (e.g., `--all`, `--branches`, `--git-dir`, `--show-toplevel`) is interpreted by `git rev-parse` as an option and succeeds with non-refname or multi-line output returned as `Ok(Some(...))`. Similarly, a revision range such as `main..dev` exits 0 and returns multi-line output (`"refs/heads/dev\n^refs/heads/main"`) as a single refname. In addition, `String::from_utf8_lossy` silently replaces non-UTF-8 refname bytes with `U+FFFD` rather than failing closed like `head_symref` and `for_each_ref_oid`.
  2. `for_each_ref_oid` does not insert `--` (or `--end-of-options`) before `pattern`, so a `pattern` starting with `-` (e.g., `--count=0`, `--format=...`) is parsed by `git for-each-ref` as an option instead of a ref pattern.
- **Minimal Defensive Fix:**
  - In `resolve_full_refname`, invoke `["rev-parse", "--symbolic-full-name", "--end-of-options", rev]`, decode stdout strictly with `String::from_utf8(out.stdout).map_err(|_| "non-UTF-8 refname".to_string())?`, strip only trailing `\r`/`\n`, and reject any result containing `\n`.
  - In `for_each_ref_oid`, push `"--".into()` before `args.push(p.into())`.

---

#### P4-4 — Medium
- **Location:** `src/git.rs`, `BatchProc` and `GitRepo`
  ```rust
  struct BatchProc {
      child: Child,
      stdin: BufWriter<ChildStdin>,
      stdout: BufReader<ChildStdout>,
  }
  ```
  (Neither `BatchProc` nor `GitRepo` implements `Drop`; `BatchProc::shutdown` is only called on error paths where `keep == false`.)
- **Concrete Failure Mode:** After any successful `object_info_oid`, `read_object_oid`, or `stream_object_oid` call, `self.batch` holds `Some(BatchProc)`. When `GitRepo` is dropped normally, `BatchProc::shutdown` is never invoked, `Child` is dropped without `wait()` (and before `stdin` closes due to field declaration order), leaving an unreaped zombie `git cat-file --batch-command` process on Unix until the parent exits. On Windows, the unawaited child can remain running briefly while holding open file handles to `.git/objects/pack/*` after `GitRepo` is dropped, causing immediate subsequent repacks, `git gc`, or repository directory cleanup to fail with sharing violations.
- **Minimal Defensive Fix:** Wrap `stdin` (and `stdout`) in `Option<...>` inside `BatchProc` and implement `Drop for BatchProc` so pipes are dropped first and `self.child` is always reaped (killing if needed, e.g., during unwind):
  ```rust
  impl Drop for BatchProc {
      fn drop(&mut self) {
          drop(self.stdin.take());
          drop(self.stdout.take());
          let _ = self.child.kill();
          let _ = self.child.wait();
      }
  }
  ```

---

#### P4-5 — Medium
- **Location:** `src/git.rs`, `GitRepo::open_internal`
  ```rust
  let work_tree_path = if is_bare || explicit_git_dir.is_some() {
      None
  } else {
      let mut wt_cmd = scrubbed_git_cmd(&real_git, explicit_git_dir);
      if let Some(d) = dir {
          wt_cmd.arg("-C").arg(d);
      }
      wt_cmd.args(["rev-parse", "--show-toplevel"]);
      match wt_cmd.output() {
          Ok(o) if o.status.success() => String::from_utf8(o.stdout)
              .ok()
              .map(|s| s.strip_suffix('\n').unwrap_or(&s).to_owned())
              .filter(|s| !s.is_empty())
              .map(PathBuf::from)
              .or_else(|| git_dir.parent().map(Path::to_path_buf)),
          _ => git_dir.parent().map(Path::to_path_buf),
      }
  };
  ```
- **Concrete Failure Mode:** In a linked worktree (`git_dir` = `<main>/.git/worktrees/<name>`) or submodule (`git_dir` = `<super>/.git/modules/<name>`), `--is-bare-repository` is `false`. If `GitRepo::open` is invoked while cwd/`dir` is inside `git_dir` (causing `rev-parse --show-toplevel` to fail), or on Unix when the worktree path contains non-UTF-8 bytes (causing `String::from_utf8` to return `Err`, even though `path_from_bytes` was used for `git_dir` and `common_dir` directly above), the fallback `git_dir.parent()` silently returns `<main>/.git/worktrees` or `<super>/.git/modules` — an internal Git metadata directory — as `repo.work_tree()`. On Windows, `strip_suffix('\n')` also fails to strip a trailing `\r` if CRLF is emitted.
- **Minimal Defensive Fix:** Decode `o.stdout` using the existing `path_from_bytes` helper after stripping trailing `\n` and `\r`, and only fall back to `git_dir.parent()` when `git_dir.file_name() == Some(OsStr::new(".git"))` (otherwise return `None`).

---

#### P4-6 — Low
- **Location:**
  - `src/git.rs`, `GitRepo::open_internal` and `scrubbed_git_cmd`:
    ```rust
    for var in ["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_INDEX_FILE"] {
        cmd.env_remove(var);
    }
    ...
    let shallow_file = common_dir.join("shallow");
    if shallow_file.exists() {
        let raw = fs::read_to_string(&shallow_file)...
    ```
  - `src/cache.rs`, `has_active_lines` and `ObjectIndex::scan`:
    ```rust
    fn has_active_lines(path: &Path) -> bool {
        if !path.exists() {
            return false;
        }
        match fs::read_to_string(path) { ... }
    }
    ```
- **Concrete Failure Mode:**
  1. `Path::exists()` swallows all I/O errors (such as `PermissionDenied` on `common_dir/info` or a dangling symlink) and returns `false`. An unreadable or dangling-symlink `common_dir/shallow` silently leaves `repo.shallow` empty instead of failing closed; an unreadable or dangling-symlink `objects/info/alternates` or `info/grafts` silently leaves `DiskCache` enabled.
  2. `scrubbed_git_cmd` and `ObjectIndex::scan` do not scrub/check `GIT_GRAFT_FILE`, which Git honors to override `info/grafts` from the environment.
- **Minimal Defensive Fix:** Replace `path.exists()` with `fs::symlink_metadata(path)`: treat only `io::ErrorKind::NotFound` as absent and fail closed on any other error or non-regular file. Add `"GIT_GRAFT_FILE"` to `scrubbed_git_cmd`'s `env_remove` list and disable `ObjectIndex::scan` whenever `GIT_GRAFT_FILE` is set and non-empty.

---

#### P4-7 — Low
- **Location:** `src/git.rs`, `GitRepo::hash_object_write_oid`
  ```rust
  child.stdin.take().unwrap().write_all(bytes).map_err(|e| format!("write git hash-object: {e}"))?;
  let out = child.wait_with_output().map_err(|e| format!("wait git hash-object: {e}"))?;
  ```
- **Concrete Failure Mode:** If `git hash-object -w` exits early with an error (e.g., read-only object store, disk full, invalid object) while `bytes` exceeds the OS pipe buffer, `write_all` fails with `BrokenPipe` and returns without calling `child.wait()`, leaking a zombie process and discarding the actual stderr diagnostic from `git hash-object`.
- **Minimal Defensive Fix:** Write `bytes` to `stdin` on a scoped thread concurrently with `child.wait_with_output()` (the same pattern already used by `run_with_stdin` in `src/sign.rs`), checking `write_res?` when `out.status.success()` and reporting `out.stderr` otherwise.