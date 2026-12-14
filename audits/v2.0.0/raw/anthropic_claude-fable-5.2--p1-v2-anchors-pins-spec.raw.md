# Audit result for partition `p1-v2-anchors-pins-spec`: FAIL — 16 concrete defects

This is a static review only; nothing was compiled or run. Helpers outside this partition (`ensure_private_dir`, `parse_digest_bound_tag_name`, `read_bounded_regular_file`, `scrubbed_git_cmd`, `atomic_write_new_file`) were not visible, and findings that depend on their behaviour say so.

| ID | Severity | Summary |
|---|---|---|
| P1-01 | Critical | Block-scalar tracker skips sibling `uses:` after `- key: \|` |
| P1-02 | High | Flow sequences and multi-line flow mappings bypass the `uses:` scanner |
| P1-03 | High | Scanner line splitting differs from YAML (bare CR, NEL/LS/PS) |
| P1-04 | High | `git bolt lock` overwrites an entry without checking it when scope changes |
| P1-05 | Medium | Early return in `verify_pins` discards a detected collision (exit 1 instead of 2) |
| P1-06 | Medium | Name pin detected by `contains("+blake3-")`, not the §4 grammar |
| P1-07 | Medium | Signed name-pinned tag without body trailer reported as COLLISION and aborts search |
| P1-08 | Medium | Double `refs/tags/` strip verifies the wrong tag |
| P1-09 | Medium | Predictable temp directory, non-exclusive creation |
| P1-10 | Medium | `lock` silently prunes standalone entries; no concurrency guard |
| P1-11 | Low | `require_carrying` / `allow_shallow` ignored for tree-only anchors |
| P1-12 | Low | Scope derivation differs between `verify_pins` and `lock_pins` |
| P1-13 | Low | Trailer parsing is looser than the spec |
| P1-14 | Low | Unsanitized remote stderr; remote ref names used as refspecs |
| P1-15 | Low | `${{` in `uses:` silently skipped; local actions not followed |
| P1-16 | Low | `SPEC.md` defects |

---

## P1-01 — Critical — Block-scalar tracker skips a sibling `uses:` after `- key: |`

**Location:** `src/pins/policy.rs`, `YamlBlockState::note_non_uses_line` and `step_in_block`
```rust
let indent = line.bytes().take_while(|&b| b == b' ').count();
...
let after_dash = code.strip_prefix('-').map_or(code, str::trim_start);
...
if r.starts_with('|') || r.starts_with('>') { self.block_indent = Some(indent); }
```
```rust
if trimmed.is_empty() || indent > bi { return true; }
```

**Failure mode:** `indent` is the column of the `-`, not of the key. Sibling keys of that step sit at `dash + 2`, which is `> bi`, so they are treated as block content and skipped.
```yaml
      - name: |
          Checkout
        uses: evil/action@main      # indent 8 > 6, never parsed
```
The same happens with `- if: >` and similar. The floating, unlisted action is invisible, and `verify pins` exits 0. Ordinary non-malicious workflows with this layout also have their pins silently unverified.

**Fix:** Record the key column: `indent + (trimmed.len() - after_dash.len())` when a dash was stripped. Add a regression test for `- name: |` followed by a sibling `uses:`.

## P1-02 — High — Flow sequences and multi-line flow mappings bypass the `uses:` scanner

**Location:** `src/pins/policy.rs`, `detect_unsupported_uses_syntax`
```rust
let is_flow_mapping = if after_dash.starts_with('{') { true }
    else if let Some((key, val)) = after_dash.split_once(':') {
        key.trim() != "run" && val.trim_start().starts_with('{')
    } else { false };
```

**Failure mode:** Each of these returns `Ok(None)` and exits 0:
- `steps: [{uses: evil/a@main}]` — the value starts with `[`, not `{`.
- A line starting with `[`, e.g. `[{"uses": "evil/a@main"}]`.
- A multi-line flow mapping whose `uses` is not first on its line:
  ```yaml
      - {
          name: x, uses: evil/a@main }
  ```
- If the consuming parser accepts them: `- &a uses: evil/a@main`, `!!str uses: …`, and explicit keys (`? uses` / `: evil/a@main`).

SPEC §6.3 says unsupported `uses:` forms and anchors fail closed.

**Fix:** After handling the plain `uses:` case, fail closed if the comment-stripped line contains a `uses` token outside quotes that is followed by optional whitespace and `:`. Also fail closed on any flow collection opener (`{` or `[`) outside quotes other than an allow-listed scalar list, and on `?`, `&`, `*`, or `!` in key position. Longer term, use a real YAML tokenizer.

## P1-03 — High — Scanner line splitting differs from YAML

**Location:** `src/pins/policy.rs`, `parse_workflow_file`
```rust
for (idx, line) in raw.lines().enumerate() {
```

**Failure mode:** `str::lines()` splits only on `\n` and `\r\n`. YAML treats a bare `\r` as a line break, and YAML 1.1 parsers (libyaml, go-yaml, YamlDotNet) also treat U+0085, U+2028 and U+2029 as breaks. I have not confirmed which of these GitHub's own parser honours. A PR can contain:
```
# harmless comment<CR>      - uses: evil/action@main<LF>
```
The scanner sees one comment line; a YAML parser sees a step.

**Fix:** In `parse_workflow_file`, reject any workflow containing a `\r` not followed by `\n`, or any of U+0085, U+2028, U+2029, or other C0 controls except TAB.

## P1-04 — High — `git bolt lock` overwrites an entry without checking it when scope changes

**Location:** `src/pins/mod.rs`, `lock_pins`
```rust
if let Some(&prev) = existing.get(&key) {
    if prev.scope == entry.scope && prev.digest != entry.digest {
        return Err(PinError::collision(...
```
```rust
desired.insert(key, entry);
```

**Failure mode:**
1. The lockfile holds `actions/x  <sha>  tree:blake3:T`.
2. The remote now serves a SHA-1-colliding commit for `<sha>`.
3. The developer runs `git bolt lock --full-history`, or adds `pin actions/x commit`. `verify_pins` itself tells them to "run `git bolt lock`".
4. `prev.scope != entry.scope`, so no comparison happens. `commit:blake3:D'` of the attacker's content replaces `T`, with exit 0.

The reverse silently downgrades `commit` to `tree`. This violates SPEC §6.3: "MUST refuse to overwrite an existing `(repo-spec, git-oid)` with a different digest (exit code 2)".

**Fix:** When `prev.scope != entry.scope`, also call `get_or_fetch(.., prev.scope, false)` and return `PinError::collision` if it differs from `prev.digest`. Refuse a `commit`→`tree` downgrade without an explicit flag.

## P1-05 — Medium — Early return in `verify_pins` discards a detected collision

**Location:** `src/pins/mod.rs`, the `verify_pins` task loop and `fetch_and_compute`
```rust
let lock_fetch = get_or_fetch(&mut computed, &task.url, task.oid, lock_ent.scope, false).map_err(PinError::policy)?;
```
The same `?` pattern appears on the two other `get_or_fetch` calls in the loop.

**Failure mode:**
- Task A records `saw_collision = true`. Task B's fetch then fails (remote down, or an attacker-controlled remote refuses a different OID). The `?` returns `PinError::policy` containing only B's message. The exit code is 1 and the collision evidence is lost.
- Separately, a `digest_mismatch` from `verify_commit_chain_oid` on fetched content (`rep.status.failure_message()`) is returned as a plain `String` and so is also classified as exit 1.

**Fix:** Accumulate fetch errors into `verify_errors` and continue; pick the exit class at the end with collision taking precedence. Have `fetch_and_compute` return a typed error that distinguishes transport failures from digest failures, instead of the `e.contains("COLLISION / DIGEST MISMATCH")` substring check.

## P1-06 — Medium — Name pin detected by substring, not the §4 grammar

**Location:** `src/anchor.rs`, `verify_anchor_tag_with_options`, `verify_signed_anchor_tag_for_commit`, `tag_has_bolt_anchor`
```rust
let name_commit = if bare.contains("+blake3-") { Some(parse_digest_bound_tag_name(bare)?.1) } else { None };
```

**Failure mode:**
- **Fail-open:** §4 pins are tokens split on `/`, `.` or `+`. Tags such as `rel/blake3-<H>`, `v2.blake3-<H>` or `blake3-<H>` are pins for `check`, `fsck` and the hook, but `name_commit` is `None` here. With `verify_sig = false`, an annotated tag whose attacker-written `Bolt-Tree:` matches the substituted commit passes `git bolt tag --verify`, and `H` is never compared.
- **Fail-closed regression:** Assuming `parse_digest_bound_tag_name` errors on non-pins, a descriptive name that §4 explicitly allows (e.g. `x+blake3-migrate-hashing`) cannot be verified. `tag_has_bolt_anchor` returns `true` for it, so one such tag aborts `verify_all_anchor_tags(only_anchored = true)`.

**Fix:** Run the §4 refname pin extractor on `refs/tags/<bare>` unconditionally, giving `Ok(None)`, `Ok(Some(pin))` or `Err(malformed)`. Use its result in all three functions.

## P1-07 — Medium — Signed name-pinned tag without body trailer is reported as COLLISION and aborts the search

**Location:** `src/anchor.rs`, `verify_signed_anchor_tag_for_commit`
```rust
if parsed.commit_digest != Some(name_commit) {
    return Err(format!("COLLISION / DIGEST MISMATCH on authorized tag {:?}: +blake3- name disagrees ...
```

**Failure mode:** A validly signed tag `v1.3.0+blake3-<H>` with no `Bolt-Commit:` body gives `None != Some(H)`. This is the 1.x style, if 1.x tags carried only the name pin. The function returns immediately with a collision string, so exit code is 2, and any other valid v2 anchor tag on the same commit is never tried. `verify_anchor_tag_with_options` accepts the same tag, so the two paths disagree. A second `?`, on `parse_digest_bound_tag_name(bare)?`, also aborts the loop.

**Fix:** Hard-fail only when both digests are present and differ. If the body is absent, use the signed name pin as the commit digest in `Commit` mode. In `Tree` mode, push a `candidate_errors` entry and `continue`.

## P1-08 — Medium — Double `refs/tags/` strip verifies the wrong tag

**Location:** `src/anchor.rs`, `verify_anchor_tag_with_options`, called from `verify_all_anchor_tags` and `create_anchor_tag`
```rust
let bare = tag.strip_prefix("refs/tags/").unwrap_or(tag);
```

**Failure mode:** The ref `refs/tags/refs/tags/v1` (pushable by a remote) reaches `verify_all_anchor_tags` as `bare = "refs/tags/v1"`. It is stripped again to `v1`, so `refs/tags/v1` is verified twice and the nested tag never. The same applies to the post-create self-check in `create_anchor_tag`, unless `validate_tag_prefix` rejects such names.

Also, `rev-parse --verify refs/tags/<bare>` applies DWIM and revision syntax. `refs/heads/refs/tags/<bare>` can satisfy "tag exists".

**Fix:** Strip the prefix only at the CLI boundary. Have internal callers pass the full refname. Resolve with `show-ref --verify -- refs/tags/<name>` or `rev-parse --symbolic-full-name`, and require an exact match.

## P1-09 — Medium — Predictable temp directory, non-exclusive creation

**Location:** `src/pins/mod.rs`, `TempDirGuard::create`
```rust
let dir = std::env::temp_dir().join(format!("git-bolt-pins-{label}-{}-{seq}", std::process::id()));
let _ = fs::remove_dir_all(&dir);
ensure_private_dir(&dir)?;
```

**Failure mode:** On a shared `/tmp`, another user pre-creates `git-bolt-pins-fetch-<pid>-0`. The removal fails silently. What happens next depends on `ensure_private_dir`:
- If it accepts an existing path, `git init --bare` and `git fetch +ref:ref` run inside an attacker-owned directory. A planted `config` there can set `core.sshCommand`, `core.fsmonitor` and similar.
- If the path is a symlink (on systems without `protected_symlinks`), they run inside a victim directory and force-update its refs.
- At minimum it is a trivial denial of service.

**Fix:** Use a random name (128 bits from the OS), exclusive `mkdir` with mode `0700` (`DirBuilder::new().mode(0o700).create`), no pre-removal, and retry on `AlreadyExists`.

## P1-10 — Medium — `lock` silently prunes standalone entries; no concurrency guard

**Location:** `src/pins/mod.rs`, `lock_pins`
```rust
let pruned = existing.keys().filter(|k| !desired.contains_key(*k)).count();
```
`desired` is built only from workflow pins.

**Failure mode:**
- `verify_pins` deliberately verifies standalone lock entries, and URL repo-specs can only ever be standalone. Any `git bolt lock` run deletes all of them without a warning.
- `existing` is read at the start and rewritten at the end with no lock or re-read. Two concurrent `lock` runs lose entries.
- `fs::create_dir_all(parent)` follows a symlinked `.bolt/`.

**Fix:** Preserve non-workflow entries, or require `--prune`. Take an exclusive lockfile, re-parse, and compare before `atomic_write_new_file`. Reject the write if `symlink_metadata` shows the parent directory is a symlink.

## P1-11 — Low — `require_carrying` and `allow_shallow` ignored for tree-only anchors

**Location:** `src/anchor.rs`, `verify_anchor_tag_with_options`, the `tree_only` return and the final `let tree_dig = body_tree.expect("checked non-none above");` return.

**Failure mode:** A tag with only `Bolt-Tree:` returns `Ok` without calling `verify_commit_chain_oid`, even when `require_carrying = true` or `allow_shallow = false`. The returned `digest` is sometimes `b3_tree` and sometimes `b3_commit`, with no discriminator. The `tree_only` path returns `commit_digest: expected_commit`, which was not verified.

**Fix:** Return an error, or run the chain check, when `require_carrying` is set. Replace `digest` with an enum (reuse `AnchorDigestMode`). Return `commit_digest: None` when it was not recomputed.

## P1-12 — Low — Scope derivation differs between `verify_pins` and `lock_pins`

**Location:** `src/pins/mod.rs`. `verify_pins` raises `req_scope` from `signed_tags`; `lock_pins` uses only `required_pins.get(..) == Some(&PinScope::Commit)`.

**Failure mode:**
- Policy `signed-tag o/r commit` plus `pin o/r` makes verify demand a commit pin ("run `git bolt lock`"), but `lock` always writes `tree`. The state can never be satisfied.
- With `--full-history` on a standalone `tree` entry, the `else if … e.scope != task.scope` branch computes `b3_commit`, compares it to nothing, and prints `OK … full-history (commit) [commit:blake3:…]`.

**Fix:** Share one scope-resolution function between the two. Label the uncompared digest as "computed, not pinned", or require a commit pin.

## P1-13 — Low — Trailer parsing is looser than the spec

**Location:** `src/anchor.rs`, `parse_bolt_trailer`
```rust
let val = rest.trim();
```

**Failure mode:** `Bolt-Tree:blake3:…` and `Bolt-Tree: \t blake3:… ` are accepted. SPEC §6.1 gives the exact form `Bolt-Tree: blake3:<64-lowercase-hex>` and calls the formats "strictly parsed".

**Fix:** Require `line == format!("{PREFIX}{hex}")` after stripping one optional trailing `\r`.

## P1-14 — Low — Unsanitized remote stderr; remote ref names used as refspecs

**Location:** `src/pins/mod.rs` (`fetch_and_compute`, `discover_matching_*`) and `src/anchor.rs` (`format_verify_tag_failure`)
```rust
String::from_utf8_lossy(&out.stderr).trim()
```
```rust
args.push(format!("+{tr}:{tr}"));
```

**Failure mode:**
- Remote sideband text (`remote: …`) goes to the terminal or CI log unsanitized; only the URL passes through `sanitize_for_tty`.
- Advertised names containing `*` or `:` become glob or invalid refspecs.
- The any-ref fallback can write `refs/replace/*` into the temp repository. This is harmless only while every later call sets `GIT_NO_REPLACE_OBJECTS`.
- Fetches have no timeout or size bound.

**Fix:** Sanitize all child stderr. Accept only names that pass `git check-ref-format` and start with `refs/tags/` or `refs/heads/`. Fetch into a private namespace such as `refs/bolt-tmp/*`.

## P1-15 — Low — `${{` in `uses:` silently skipped; local actions not followed

**Location:** `src/pins/policy.rs`, `parse_workflow_uses_line`
```rust
if val.starts_with("./") || ... || val.contains("${{") { return Ok(None); }
```

**Failure mode:** `${{` is legal in Git ref names (`evil/a@x${{y`). Skipping is safe only if GitHub always rejects it. `./local` composite actions are skipped and their own `action.yml` `uses:` lines are never scanned.

**Fix:** Return an error on `${{`. Document, or follow, local `action.yml` files.

## P1-16 — Low — `SPEC.md` defects

- **Stale status line:** "`git-bolt` `1.x` specification" while §6 defines v2.0 formats.
- **§6.1(4) vs §4:** §6.1 says "`+blake3-<64-hex>` suffix", but §4 allows `/` and `.` delimiters. This is the root of P1-06.
- **§2.3 step 5:** "if at least one header line or parent line was emitted" is ambiguous. It is unclear whether the step-1 `tree` line or an emitted blank line counts. For bodyless inputs `tree X`, `tree X\n` and `tree X\n\n`, different readings give different or colliding canonical bytes. Labels `C3`, `C4`, `C6` and `#13` are undefined. State this as exact byte rules and add test vectors.
- **§3.3:** Step 2 defines "local/operational ref"; step 5 switches to "local branch". The `bolt.missing` behaviour for `refs/notes/*`, `refs/stash` and similar is undefined.
- **§6.3:** Silent on scope-change overwrites (P1-04) and on pruning standalone entries (P1-10). It also claims fail-closed parsing that the code does not deliver (P1-01 to P1-03).

---

**Not counted as a defect:** `signed-tag <repo>` accepts any signer that `git verify-tag` trusts globally. There is no per-repo signer binding. SPEC §6.3 chooses this deliberately, but it should be stated in §5.3.