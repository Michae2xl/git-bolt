# Audit of `git-bolt` v2.0.0-r2, partition p4-core-git-cache-sign

**Result: not a PASS.** I found no Critical or High defects, but 4 Medium and 9 Low findings.

This was a static read only; nothing was compiled or run. `SPEC.md`, `canonical.rs`, `hex.rs` and the callers were not supplied, so conformance is judged against stock Git behaviour as I recall it, not re-checked against Git source. P4-03 and P4-04 depend on code outside this partition and are marked conditional.

## Medium

### P4-01 — Medium — Cache binds digests to a start-of-hook snapshot and never revalidates before persisting
**Location:** `src/cache.rs`, `DiskCache::put_blob` / `put_tree_plain` / `put_verified_commit` / `persist`
```rust
match self.index.locate(&oid) {
    ObjectLocation::UniquePack(pack_idx) => { ... self.blobs_pack.insert(oid, (pack_idx, dig));
```
**Failure mode:**
1. The hook starts and `ObjectIndex::scan` sees OID `o` only in pack A.
2. A concurrent fetch lands pack B, which also contains `o` with colliding content. Git's index-pack collision check only fires if A's copy was already visible to that fetch.
3. The lazily spawned `cat-file --batch-command` now sees both packs and may serve `o` from B.
4. `put_blob(o, digest(B-bytes))` records the digest as bound to pack A, and `persist()` writes it.
5. While B exists, later scans return `Ambiguous`. If B alone disappears (for example `repack -a -d` with A marked `.keep`), the entry validates and A's bytes are accepted under B's digest.

The window is narrow, but it breaks invariant 1, which the module documents as guaranteed, in exactly the colliding-object case the tool exists for.

**Fix:** In `persist()`, re-run `ObjectIndex::scan` and skip the write unless the pack set (hash, pack fingerprint, idx fingerprint) is identical and every entry added this session still `locate`s to the same place. Also spawn the batch process before the scan so Git's view is never newer than the snapshot.

### P4-02 — Medium — `gpg.ssh.defaultKeyCommand` parsing eats backslashes and diverges from Git
**Location:** `src/sign.rs`, `split_git_cmdline`, used by `resolve_ssh_key`
```rust
'\\' => { let next = chars.next().ok_or("unterminated backslash escape in command")?; cur.push(next);
```
**Failure mode:** Git splits this setting on whitespace only (`strvec_split`), with no quote or backslash processing. On Windows, `defaultKeyCommand = C:\Users\me\bin\keycmd.exe` becomes `C:Usersmebinkeycmd.exe`. The spawn fails, so re-signing fails for a configuration under which `git commit -S` works. Quoted arguments also resolve differently from Git on every OS.

**Fix:** Replace it with a plain `split_ascii_whitespace()` to match Git. Drop `expand_home_tilde` on the program too, since Git does not expand it.

### P4-03 — Medium (conditional on callers) — Ambiguous refnames resolve to `Ok(None)`
**Location:** `src/git.rs`, `GitRepo::resolve_full_refname`
```rust
if trimmed.is_empty() { return Ok(None); }
if trimmed.contains('\n') { return Err(format!("revision {:?} resolved to multiple refs", ...
```
**Failure mode:** If both `refs/heads/v1` and `refs/tags/v1` exist, `git rev-parse --verify --symbolic-full-name v1` prints an error to stderr, prints nothing to stdout, and exits 0. The function returns `Ok(None)`, meaning "not a ref". The multi-line check is dead code because Git never prints two names here. Any caller that picks branch-versus-tag policy or pin lookup from this result silently takes the raw-revision path.

**Fix:** When stdout is empty and the exit is 0, return `Err` if stderr contains `is ambiguous`. Better, resolve candidates explicitly with `for-each-ref` over `refs/heads/<rev>`, `refs/tags/<rev>` and `refs/remotes/<rev>`, and error if more than one matches. Add `--end-of-options` for consistency with `rev_parse_oid`.

### P4-04 — Medium (conditional on `canonical.rs`/callers) — "Strict" tree parser accepts duplicate and unsorted entries
**Location:** `src/git.rs`, `parse_git_tree_oid`
```rust
validate_tree_entry_name(name)?;
... entries.push(GitTreeEntry { ... });
```
**Failure mode:** A remote tree can carry two entries with the same name (for example `.bolt` twice, or a file and a directory of the same name), or entries out of Git order. The digest covers both, but any name-based lookup in git-bolt takes the first match. Git's checkout and tree-walk may take another. The content that policy checks see can therefore differ from the content that lands on disk.

**Fix:** In the parse loop, keep the previous entry and require strictly ascending Git tree order (`base_name_compare`, with directories compared as `name/`). That rejects both duplicates and mis-sorted trees. Skip this if the check is already enforced downstream.

## Low

### P4-05 — Low — No-lazy-fetch boundary is not enforced on older Git
**Location:** `src/git.rs`, `scrubbed_git_cmd`: `.env("GIT_NO_LAZY_FETCH", "1")`

**Failure mode:** The variable only exists from roughly Git 2.44/2.45, while `--batch-command` needs only 2.36. On versions in between, a partial clone's `cat-file` contacts the promisor remote from inside a hook, contrary to the module's stated guarantee.

**Fix:** Parse `git version` once in `open_internal` and refuse (or refuse only when `is_partial_clone()`) below the version that honours the variable.

### P4-06 — Low — Environment isolation gaps
**Location:** `src/git.rs`, `scrubbed_git_cmd` variable list; `src/cache.rs`, `ObjectIndex::scan` env checks

**Failure mode:**
- `GIT_SHALLOW_FILE` is not scrubbed and not checked by the cache. Git subprocesses use it, while `open_internal` reads `<common_dir>/shallow`, so the two can disagree on shallow boundaries.
- Legacy `GIT_CONFIG` redirects only `git config`, so `config_get_checked` can read a different file than Git itself uses.

**Fix:** Add both to the `env_remove` list, and make `scan` return `None` when `GIT_SHALLOW_FILE` is set. Do not scrub `GIT_CONFIG_PARAMETERS` or `GIT_CONFIG_COUNT`; the re-sign path needs `git -c user.signingkey=…` to propagate.

### P4-07 — Low — `resolve_real_git_with` path handling
**Location:** `src/git.rs`
```rust
.filter(|p| is_executable_file(p)).map(|p| fs::canonicalize(&p).unwrap_or(p))
```
**Failure mode:**
- The canonicalised path is returned and executed. A `git` symlink to an argv[0]-dispatching wrapper (distrobox `host-exec` style) is run under the wrong name and fails. On Windows this also yields `\\?\` paths in doctor output.
- Empty or relative `PATH` entries make `d.join("git")` relative to the current directory, so an executable `./git` inside an untrusted checkout can be selected.
- A set but invalid `GIT_BOLT_REAL_GIT` is silently skipped in favour of `PATH`.

**Fix:** Canonicalise only for the `avoid_exe` comparison and return the original absolute candidate. Skip `PATH` entries that are not absolute. Return an error if the override is set but not an executable file.

### P4-08 — Low — GnuPG status lines share a file descriptor with log output
**Location:** `src/sign.rs`, `verify_gpg_like_sig`: `cmd.args(["--status-fd=2", "--verify"])`

**Failure mode:** `VALIDSIG` is parsed from the same stream as free-form `gpg:` diagnostics. This is the SigSpoof class of weakness, and interleaved writes can also cause spurious "did not emit VALIDSIG" failures. Git uses fd 1 for verification.

**Fix:** Use `--status-fd=1` and parse `out.stdout`. `--verify` writes nothing else to stdout.

### P4-09 — Low — Signer program lookup differs from Git
**Location:** `src/sign.rs`, `SigFormat::program`
```rust
Self::OpenPgp => (&["gpg.openpgp.program", "gpg.program"], "gpg"),
Self::X509 => (&["gpg.x509.program", "gpgsm.program"], "gpgsm"),
```
**Failure mode:** In Git, `gpg.program` and `gpg.openpgp.program` are aliases and the last one in config order wins. Here `gpg.openpgp.program` always wins, so a repo-local `gpg.program` overriding a global `gpg.openpgp.program` makes git-bolt sign with a different binary than Git did. `gpgsm.program` is not a Git key at all.

**Fix:** Use `git config --get-regexp '^gpg\.(openpgp\.)?program$'` and take the last line. Remove `gpgsm.program`.

### P4-10 — Low — Cache persistence can fail silently forever, and temp artefacts leak
**Location:** `src/cache.rs`, `encode_body`: `(out.len() <= MAX_CACHE_FILE_BYTES).then_some(out)`; `persist`; `src/sign.rs`, `with_private_temp_dir`

**Failure mode:**
- With many packs, composite entries carry up to 256 dependencies, about 1 KiB each. 500k such entries exceed 64 MiB, so `encode_body` returns `None` on every hook. The cache freezes, and each hook still pays the full encode cost.
- A process killed mid-write leaves `bolt-cache.tmp.<pid>.<seq>` (up to 64 MiB) or `bolt-resign-*` (containing the commit payload) behind permanently.

**Fix:** Budget by bytes in `write_section` and stop adding entries when the limit is near. In `ObjectIndex::scan` and `create_private_temp_dir`, opportunistically delete temp entries older than about an hour.

### P4-11 — Low — Tag header parser ignores position
**Location:** `src/git.rs`, `parse_tag_target_oid`: `for line in header_bytes.split(...) { if let Some(rest) = line.strip_prefix(b"object ")`

**Failure mode:** Git requires `object` on line 1 and `type` on line 2. This parser accepts them anywhere in the header, so git-bolt classifies and digests tags that Git treats as corrupt. That contradicts the stated goal of not misclassifying malformed tags.

**Fix:** Require line 1 to be `object <hex>`, line 2 to be `type <kind>`, and line 3 to start with `tag `. Keep the duplicate rejection.

### P4-12 — Low — Unbounded subprocess spawning on missing objects
**Location:** `src/git.rs`, `annotate_missing` → `is_partial_clone`

**Failure mode:** Each `Missing` result spawns one or two `git config` processes. A remote tree with tens of thousands of absent gitlink or promisor targets turns each existence probe into several forks.

**Fix:** Memoise the result in a `OnceCell<bool>` on `GitRepo`.

### P4-13 — Low — `hash_object_write_oid` trusts the returned OID without read-back
**Location:** `src/git.rs`: `GitOid::from_hex(String::from_utf8_lossy(&out.stdout).trim(), self.object_format)`

**Failure mode:** If an object with that OID already exists, Git keeps the existing bytes. The caller then points refs at an object whose content it never confirmed. This is unlikely to be exploitable for commits, but colliding objects are the tool's declared threat model.

**Fix:** After writing, `read_object_oid` and compare kind and bytes. Fail on mismatch.

## Checked and found sound

- **Batch framing:** kill-on-error, keep-on-Missing, the `limit() != 0` check and the 512-byte header bound all hold.
- **Size cap:** the 64 MiB check happens before allocation.
- **`.idx` v2 parsing:** fanout monotonicity, bucket prefixes, strict ordering and the trailer-versus-filename check are all enforced.
- **Cache fail-closed behaviour:** uppercase fanout directories, alternates and grafts all disable the cache.
- **Cache loading:** the remap of old to new pack indices and the EOF check are correct.
- **Signature header handling:** `gpgsig` versus `gpgsig-sha256` selection, bodyless-commit attach, and continuation-line re-indenting match Git.
- **Signature wire parsing:** the base64, SSHSIG, OpenPGP packet and BER bounds checks are correct.