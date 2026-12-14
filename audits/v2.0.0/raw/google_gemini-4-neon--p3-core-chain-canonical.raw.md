### Audit Summary — Partition `p3-core-chain-canonical`

Audited all 8 files (`src/hex.rs`, `src/canonical.rs`, `src/chain/{mod,parse,hash,verify,stamp,cache}.rs`). Found **6 concrete defects** (2 High, 3 Medium, 1 Low).

---

### P3-1 — High: Space-prefixed continuation lines on `bolt-* blake3` headers silently pass verification and are stripped unhashed

- **Location**:
  - `src/chain/parse.rs`, `parse_commit_detailed` (lines 212–217) and `parse_bolt_header_line` (lines 130–183):
    ```rust
    for b in HeaderBlocks::new(header_bytes) {
        if let Some(line) = b.first
            && let Err(e) = parse_bolt_header_line(line, fmt, &mut st)
        {
            record_err(&mut first_err, e);
        }
    }
    ```
  - `src/canonical.rs`, `build_canonical_commit` (lines 406–413):
    ```rust
    for block in HeaderBlocks::new(header_bytes) {
        if block.first.is_some_and(is_stripped_commit_header) {
            continue;
        }
        out.extend_from_slice(block.raw);
        out.push(b'\n');
        kept_any = true;
    }
    ```
- **Concrete Failure Mode**:
  1. Take any valid `Carrying` commit (even one pinned via `+blake3-<64-hex>`).
  2. Append one or more space-prefixed continuation lines immediately after a `bolt-tree blake3`, `bolt-parent blake3`, or `bolt-gitlink blake3` header (for example, `bolt-tree blake3 <tree_oid> <b3_tree>\n arbitrary-hidden-data`).
  3. `HeaderBlocks::new(header_bytes)` groups the header line and its continuation lines into a single `HeaderBlock { first: Some(first_line), raw: full_multiline_slice }`.
  4. `parse_commit_detailed` passes only `b.first` to `parse_bolt_header_line` and never checks whether `b.raw` contains continuation lines (`b.raw.len() != line.len()`), so the commit parses as `CommitClassOid::Carrying` instead of `ChainErrorKind::Malformed`.
  5. `build_canonical_commit` skips the entire `block.raw` (including all continuation lines), producing the **exact same `b3_commit` digest**.
  6. `verify_commit_chain_oid` returns `CommitmentStatus::Verified` (even with `expected_digest = Some(&pin)`), allowing malformed multi-line `bolt-* blake3` headers and arbitrary unauthenticated/malleable continuation payloads in verified commits.
- **Minimal Defensive Fix**:
  Pass `has_continuation = b.raw.len() != line.len()` into `parse_bolt_header_line`, and once `strip_blake3_token(rest)` matches a `blake3` header, fail closed if `has_continuation` is `true`:
  ```rust
  if has_continuation {
      return Err(ChainError::malformed(format!("malformed multi-line {header_name} blake3 header")));
  }
  ```
  (Also confirm in `src/git.rs` that `parse_commit_tree_and_parents_oid` rejects continuation lines on `tree` / `parent` headers for the same reason.)

---

### P3-2 — High: Windows path traversal, UNC/SMB probe, and skipped nested non-UTF-8 submodule directories in `walk_checked_out_gitlinks`

- **Location**: `src/chain/hash.rs`, `walk_checked_out_gitlinks` (lines 187–206):
  ```rust
  #[cfg(not(unix))]
  let child_path = match std::str::from_utf8(&e.name) {
      Ok(name_str) => dir_path.join(name_str),
      Err(_) if e.is_gitlink => return Err(ChainError::malformed("non-UTF-8 submodule path cannot be verified on this platform")),
      Err(_) => continue,
  };
  if e.is_dir {
      if tree_has_gitlink(repo, &e.oid, cache)? && std::fs::symlink_metadata(&child_path).is_ok_and(|m| m.file_type().is_dir()) {
          stack.push((e.oid, child_path, depth + 1));
      }
  } else if e.is_gitlink && std::fs::symlink_metadata(child_path.join(".git")).is_ok() {
      visit(e.oid, &canon_wt, canon_modules.as_deref(), &child_path)?;
  }
  ```
- **Concrete Failure Mode**:
  1. `validate_tree_entry_name` (`src/canonical.rs:195`) forbids only empty names, `.`, `..`, `/`, and NUL, so an attacker-controlled remote Git tree can legally contain a `160000` gitlink (or `040000` subtree containing a gitlink) named `\\attacker.example\share\sub`, `C:\outside\repo`, `..\..\outside`, or `a\b`.
  2. On Windows, `dir_path.join(name_str)` replaces `dir_path` for UNC or drive-prefixed names and traverses directories for `\`-separated names.
  3. Before `open_contained_submodule` is ever invoked, `std::fs::symlink_metadata(child_path.join(".git"))` (or `symlink_metadata(&child_path)`) probes that path via Win32 filesystem APIs — initiating an outbound SMB connection (and potential NTLMv2 hash leak) for UNC names, probing arbitrary paths outside the worktree, and bypassing per-component symlink checks when `name_str` contains `\`.
  4. Additionally, on `#[cfg(not(unix))]`, a non-UTF-8 directory entry (`e.is_dir`) containing a gitlink (`tree_has_gitlink == true`) hits `Err(_) => continue` and is silently skipped rather than returning `ChainError::malformed`.
- **Minimal Defensive Fix**:
  On `#[cfg(not(unix))]`:
  1. Validate that `name_str` contains neither `\` nor `:` and that `Path::new(name_str).components()` yields exactly one `Component::Normal(_)` before joining and calling `symlink_metadata` (skipping or failing closed on invalid Windows entry names without touching the filesystem).
  2. For non-UTF-8 names (`Err(_)`), return `ChainError::malformed(...)` when `e.is_gitlink || (e.is_dir && tree_has_gitlink(repo, &e.oid, cache)?)`.
  3. Also check `std::fs::symlink_metadata(&child_path).is_ok_and(|m| m.file_type().is_dir())` before probing `child_path.join(".git")` on all platforms so symlinked gitlink paths are not dereferenced even for the `.git` stat.

---

### P3-3 — Medium: `resolve_local_gitlinks_cached` silently swallows `Mismatch`/`Malformed` submodule verification failures during stamping

- **Location**: `src/chain/hash.rs`, `resolve_local_gitlinks_cached` (lines 226–244):
  ```rust
  walk_checked_out_gitlinks(repo, root_tree, cache, |gitlink_oid, canon_wt, canon_modules, child_path| {
      if !out.contains_key(&gitlink_oid)
          && let Ok(Some(mut sub_repo)) = open_contained_submodule(canon_wt, canon_modules, child_path)
          && sub_repo.object_format == gitlink_oid.format()
          && let Ok(rep) = verify_commit_chain_oid(&mut sub_repo, ctx, &gitlink_oid, None, true, true)
          && let Some(sub_b3) = rep.digest
      {
          out.insert(gitlink_oid, sub_b3);
      }
      Ok(())
  })?;
  ```
- **Concrete Failure Mode**:
  1. A locally checked-out submodule contains the committed `gitlink_oid`, but that submodule commit (or one of its ancestors) has forged `bolt-tree` / `bolt-parent` headers (`ChainErrorKind::Mismatch`) or malformed `bolt-*` headers (`ChainErrorKind::Malformed`).
  2. When stamping a superproject commit (`stamp_parsed_commit_in_cache` / `add_blake3_headers_to_commit*`), `verify_commit_chain_oid` correctly rejects the submodule commit with `Err(ChainError { kind: Mismatch | Malformed, .. })`.
  3. `let Ok(rep) = ...` silently swallows the hard verification failure, omits `gitlink_oid` from `GitlinkOidMap`, and stamps the superproject commit with a legacy `0x01 || sha1` / `0x03 || sha256` gitlink entry and no error or warning.
- **Minimal Defensive Fix**:
  Match on `verify_commit_chain_oid(...)` explicitly: ignore only `ChainErrorKind::Incomplete | ChainErrorKind::ShallowBoundary` (commit not fetched locally or shallow plain graft), and propagate `ChainErrorKind::Mismatch | ChainErrorKind::Malformed` so stamping fails closed on forged or malformed submodules.

---

### P3-4 — Medium: `insert_bolt_headers_oid` strips non-`blake3` companion `bolt-*` headers

- **Location**: `src/chain/stamp.rs`, `insert_bolt_headers_oid` (lines 21–27):
  ```rust
  for block in HeaderBlocks::new(header_bytes) {
      if let Some(first) = block.first
          && (first.starts_with(HEADER_TREE_PREFIX) || first.starts_with(HEADER_PARENT_PREFIX) || first.starts_with(HEADER_GITLINK_PREFIX))
      {
          continue;
      }
      new_chunks.push(block.raw.to_vec());
  ```
- **Concrete Failure Mode**:
  1. `parse_commit_detailed` and `VerifyReport` explicitly support multi-algorithm coexistence (`CommitClassOid::Unsupported`, `unknown_companion_algorithms`), allowing commits to carry companion `bolt-* <other-algo>` headers alongside `blake3`.
  2. When stamping runs on an `Unsupported` commit (carrying valid `bolt-tree <other-algo>` headers and no `blake3` headers) or a multi-algorithm `Stale` commit, `stamp_parsed_commit_in_cache` invokes `insert_bolt_headers_oid`.
  3. Because `insert_bolt_headers_oid` matches only the bare prefixes (`bolt-tree `, `bolt-parent `, `bolt-gitlink `) without checking the `blake3` algorithm token, it silently deletes all non-`blake3` companion headers.
- **Minimal Defensive Fix**:
  Only strip `bolt-tree `, `bolt-parent `, and `bolt-gitlink ` blocks whose payload is `blake3` or starts with `blake3 ` (matching `parse.rs`'s `strip_blake3_token` / `rest == HEADER_ALGO_TOKEN.as_bytes()`), preserving companion algorithm headers intact.

---

### P3-5 — Medium: Unbounded `.git` file read and pre-open `commondir` escape in `open_contained_submodule`

- **Location**: `src/chain/hash.rs`, `open_contained_submodule` (lines 125–142):
  ```rust
  if dg_meta.file_type().is_file() {
      let Ok(raw) = std::fs::read_to_string(&dot_git) else {
          return Ok(None);
      };
      let Some(rest) = raw.lines().next().and_then(|l| l.strip_prefix("gitdir:")) else {
          return Ok(None);
      };
      let target_raw = Path::new(rest.trim());
      let resolved = if target_raw.is_absolute() { target_raw.to_path_buf() } else { canon_child.join(target_raw) };
      if !path_in_allowed_roots(&resolved, &canon_child, canon_modules) {
          return Ok(None);
      }
  } else if !dg_meta.file_type().is_dir() {
      return Ok(None);
  }
  let sub_repo = GitRepo::open(Some(&canon_child))?;
  if path_in_allowed_roots(&sub_repo.git_dir, &canon_child, canon_modules) && path_in_allowed_roots(&sub_repo.common_dir, &canon_child, canon_modules) {
      Ok(Some(sub_repo))
  } else {
      Ok(None)
  }
  ```
- **Concrete Failure Mode**:
  1. **Unbounded allocation (DoS)**: If an attacker-controlled working tree places a very large regular file at `<submodule>/.git`, `std::fs::read_to_string(&dot_git)` reads the entire file into memory solely to inspect its first line.
  2. **Pre-open `commondir` escape**: A `.git` directory inside `canon_child` (or a `.git` file pointing to a directory inside `canon_child`) passes the pre-open `path_in_allowed_roots(&resolved, ...)` check, but can contain a `commondir` file pointing outside `canon_child` and `canon_modules`. `GitRepo::open(Some(&canon_child))` executes `git` against that external `commondir` (reading its `config`, etc.) *before* the post-open `path_in_allowed_roots(&sub_repo.common_dir, ...)` check rejects it.
- **Minimal Defensive Fix**:
  1. Reject `.git` files larger than a small bound (e.g., `dg_meta.len() > 64 * 1024`) or read with `Read::take(65_536)`.
  2. Before calling `GitRepo::open(Some(&canon_child))`, inspect `<candidate_gitdir>/commondir` (rejecting symlinks and bounding read size); if present, resolve it relative to `<candidate_gitdir>` and verify `path_in_allowed_roots` before spawning `git`.

---

### P3-6 — Low: `build_canonical_commit` collides distinct bodyless, headerless root commits (`b"tree <oid>"` vs `b"tree <oid>\n"`)

- **Location**: `src/canonical.rs`, `build_canonical_commit` (lines 414–418):
  ```rust
  if let Some(body) = body_opt {
      out.push(b'\n');
      out.extend_from_slice(body);
  } else if (kept_any || !parent_b3s.is_empty()) && out.ends_with(b"\n") {
      out.pop();
  }
  ```
- **Concrete Failure Mode**:
  For two distinct raw root commit byte strings lacking `author`/`committer`/body:
  - `b"tree <oid>"` (no trailing LF): `kept_any == false`, `parent_b3s.is_empty() == true`, so `out.pop()` is skipped and the function returns `b"tree <tree_b3>\n"`.
  - `b"tree <oid>\n"` (single trailing LF): `HeaderBlocks` yields a trailing