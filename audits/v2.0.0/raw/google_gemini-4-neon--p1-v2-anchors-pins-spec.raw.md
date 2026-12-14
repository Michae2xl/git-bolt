### Audit Summary (`p1-v2-anchors-pins-spec`)

Found **7 concrete defects** across `src/pins/policy.rs`, `src/pins/mod.rs`, and `src/anchor.rs`: **1 Critical**, **3 High**, **2 Medium**, and **1 Low**.

---

### Finding P1-01 — Critical: Sequence-item block scalars (`- name: >-`) silently hide `uses:` steps in workflow YAML

- **Location:** `src/pins/policy.rs`, `YamlBlockState::step_in_block` and `YamlBlockState::note_non_uses_line` (lines 298–327)
  ```rust
  fn step_in_block(&mut self, line: &str) -> bool {
      let indent = line.bytes().take_while(|&b| b == b' ').count();
      let trimmed = line.trim_start();
      if let Some(bi) = self.block_indent {
          if trimmed.is_empty() || indent > bi {
              return true;
          }
          self.block_indent = None;
      }
      false
  }

  fn note_non_uses_line(&mut self, line: &str) {
      let indent = line.bytes().take_while(|&b| b == b' ').count();
      ...
      let code = strip_yaml_comment_outside_quotes(trimmed);
      let after_dash = code.strip_prefix('-').map_or(code, str::trim_start);
      if let Some((key, rhs)) = after_dash.split_once(':') {
          if key.trim() == "uses" {
              return;
          }
          let r = rhs.trim();
          if r.starts_with('|') || r.starts_with('>') {
              self.block_indent = Some(indent);
          }
      }
  }
  ```
- **Concrete Failure Mode:**
  For a standard YAML sequence-item mapping where the first key is on the same line as `-`, `indent` measures the column of `-`, **not** the column of the mapping key. Consequently, any sibling key (such as `uses:`) in the same step has `indent > bi` and is silently skipped as block-scalar text:
  1. An attacker opens a PR adding valid, idiomatic GitHub Actions YAML:
     ```yaml
     jobs:
       build:
         runs-on: ubuntu-latest
         steps:
           - name: >-
               Checkout repository
             uses: attacker/backdoor@main
     ```
  2. On `- name: >-`, `indent` is `6` (column of `-`), so `block_indent` becomes `Some(6)` instead of `Some(8)` (column of `name:`).
  3. On `uses: attacker/backdoor@main`, `indent` is `8`; `8 > 6` is `true`, so `step_in_block` returns `true` and skips the line without ever invoking `parse_workflow_uses_line`.
  4. `git bolt verify pins` exits `0` even under `unlisted = error` and `signed-tag` policy, while GitHub Actions executes `attacker/backdoor@main`.
- **Minimal Defensive Fix:**
  Compute the actual mapping-key column when the line starts with `-` (and only when `-` is followed by whitespace), and verify `r` is a valid YAML block-scalar indicator (`|` or `>` followed only by optional chomping `[+-]` and/or indent digit `[1-9]`):
  ```rust
  let (key_indent, after_dash) = if let Some(rest) = code.strip_prefix('-') {
      if rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_whitespace()) {
          let trimmed_rest = rest.trim_start();
          let offset = code.len() - trimmed_rest.len();
          (indent + offset, trimmed_rest)
      } else {
          (indent, code)
      }
  } else {
      (indent, code)
  };
  if let Some((key, rhs)) = after_dash.split_once(':') {
      if key.trim() == "uses" {
          return;
      }
      let r = rhs.trim();
      if is_yaml_block_scalar_header(r) {
          self.block_indent = Some(key_indent);
      }
  }
  ```
  where `is_yaml_block_scalar_header(r)` checks that `r` starts with `|` or `>` and any remaining characters are at most one chomping indicator (`+`/`-`) and/or one ASCII digit (`1`–`9`).

---

### Finding P1-02 — High: Valid GitHub Actions YAML `uses:` constructs evade fail-closed detection (`\" #`, flow sequences, multi-line flow mappings, explicit keys)

- **Location:** `src/pins/policy.rs`, `strip_yaml_comment_outside_quotes` (lines 244–256), `detect_unsupported_uses_syntax` (lines 274–292), and `parse_workflow_uses_line` (lines 330–345)
  ```rust
  fn strip_yaml_comment_outside_quotes(line: &str) -> &str {
      let mut quote: Option<u8> = None;
      let bytes = line.as_bytes();
      for (i, &b) in bytes.iter().enumerate() {
          if let Some(q) = quote {
              if b == q {
                  quote = None;
              }
          } else if b == b'\'' || b == b'"' {
              quote = Some(b);
          } else if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
              return &line[..i];
          }
      }
      line
  }
  ```
  ```rust
  let is_flow_mapping = if after_dash.starts_with('{') {
      true
  } else if let Some((key, val)) = after_dash.split_once(':') {
      key.trim() != "run" && val.trim_start().starts_with('{')
  } else {
      false
  };
  ```
- **Concrete Failure Mode:**
  Each of the following valid YAML 1.2 / GitHub Actions workflow snippets silently returns `Ok(None)` from `parse_workflow_uses_line`, letting an unverified action pass `git bolt verify pins` with exit code `0` (violating SPEC §6.3 fail-closed workflow parsing):
  1. **Escaped quote before `#` inside a single-line flow mapping:**
     ```yaml
     - { name: "x\" #", uses: attacker/evil@v1 }
     ```
     `strip_yaml_comment_outside_quotes` ignores the `\` before `"`, exits quote state early, and truncates the line at ` #`, erasing `uses: attacker/evil@v1` before `detect_unsupported_uses_syntax` inspects `after_dash_code`.
  2. **Flow sequence on `steps:`:**
     ```yaml
     steps: [{ uses: attacker/evil@v1 }]
     ```
     `val.trim_start()` begins with `[`, not `{`, so `is_flow_mapping` is `false`.
  3. **Multi-line flow mapping:**
     ```yaml
     steps:
       - {
           name: checkout, uses: attacker/evil@v1
         }
     ```
     Line `- {` does not contain `"uses"`; line `name: checkout, uses: ...` neither starts with `{` nor has `{` after `:`.
  4. **YAML explicit mapping key / escaped quoted key:**
     ```yaml
     steps:
       - ? uses
         : attacker/evil@v1
     ```
     or `"u\x73es": attacker/evil@v1` — neither matches `strip_prefix("uses")` nor `strip_prefix("\"uses\"")`.
- **Minimal Defensive Fix:**
  1. In `strip_yaml_comment_outside_quotes`, track `\` escapes while inside `"` quotes and `''` doubled quotes while inside `'` quotes.
  2. Track open flow-collection depth (`{`/`}` and `[`/`]` outside quotes/comments, skipping `run:` values) across lines in `YamlBlockState`, and reject any line where `flow_depth > 0` (or `val.trim_start().starts_with('[')` / `'{'`) that contains a `uses` key token followed by `:`.
  3. In `detect_unsupported_uses_syntax`, also fail closed on YAML explicit mapping keys (`after_dash.starts_with('?')` followed by whitespace and `uses`/`"uses"`/`'uses'`) and double-quoted mapping keys containing `\` escape sequences (e.g., `"..." :`).

---

### Finding P1-03 — High: `lock_pins` skips collision check when `prev.scope != entry.scope`, allowing a SHA-1 collision to silently overwrite `.bolt/pins.lock`

- **Location:** `src/pins/mod.rs`, `lock_pins` (lines 556–573)
  ```rust
  let key = (pin.repo.clone(), oid);
  let entry = LockEntry { scope, digest: fetched.digest };
  if let Some(&prev) = existing.get(&key) {
      if prev.scope == entry.scope && prev.digest != entry.digest {
          return Err(PinError::collision(format!(
              "COLLISION / DIGEST MISMATCH: refusing to overwrite `{}` entry for `{}@{}` ({}:blake3:{} != {}:blake3:{})",
              ...
          )));
      }
  }
  desired.insert(key, entry);
  ```
- **Concrete Failure Mode:**
  1. `.bolt/pins.lock` pins `(owner/repo, <sha1>)` at `tree:blake3:<H_good>`.
  2. A remote attacker substitutes a SHA-1-colliding commit at the same `<sha1>` with malicious tree `<H_evil>` and commit digest `<C_evil>`.
  3. The maintainer runs `git bolt lock --full-history` (or upgrades `.bolt/policy` to `pin owner/repo commit` and runs `git bolt lock`).
  4. Because `prev.scope` (`Tree`) != `entry.scope` (`Commit`), `prev.scope == entry.scope` is `false`. `lock_pins` never checks the remote's `b3_tree` against `<H_good>` and overwrites `.bolt/pins.lock` with `commit:blake3:<C_evil>`, exiting `0`.
  5. The same bypass occurs in reverse (`Commit` -> `Tree`) if scope narrows, violating SPEC §6.3 ("`git bolt lock` MUST refuse to overwrite an existing `(repo-spec, git-oid)` with a different digest (exit code `2`)").
- **Minimal Defensive Fix:**
  Whenever `existing.get(&key)` returns `Some(&prev)`, verify the existing digest at `prev.scope` even when `prev.scope != entry.scope`:
  ```rust
  if let Some(&prev) = existing.get(&key) {
      let observed_prev = if prev.scope == entry.scope {
          entry.digest
      } else {
          get_or_fetch(&mut computed, &url, oid, prev.scope, false)
              .map_err(PinError::policy)?
              .digest
      };
      if observed_prev != prev.digest {
          return Err(PinError::collision(format!(
              "COLLISION / DIGEST MISMATCH: refusing to overwrite `{}` entry for `{}@{}` ({}:blake3:{} != {}:blake3:{})",
              lockfile_path.display(),
              pin.repo,
              oid.to_hex(),
              prev.scope.as_str(),
              to_hex(&prev.digest),
              prev.scope.as_str(),
              to_hex(&observed_prev),
          )));
      }
  }
  ```

---

### Finding P1-04 — High: Standalone `.bolt/pins.lock` entries bypass `signed-tag` / `commit` policy rules and silently pass `--full-history` without verifying any commit digest

- **Location:** `src/pins/mod.rs`, `verify_pins` (lines 421–437 and 494–498)
  ```rust
  // Also verify standalone `.bolt/pins.lock` entries not referenced by workflow files.
  for ((repo, oid), entry) in lock_entries {
      if seen_lock_keys.contains(&(repo.clone(), *oid)) {
          continue;
      }
      let scope = if opts.full_history { PinScope::Commit } else { entry.scope };
      let url = resolve_remote_url(repo, opts).map_err(PinError::policy)?;
      tasks.push(CheckTask {
          loc: DEFAULT_LOCKFILE_REL.to_owned(),
          repo: repo.clone(),
          url,
          oid: *oid,
          scope,
          expected_lock: Some(*entry),
          signed_layers: Vec::new(),
      });
  }
  ```
  ```rust
  } else if !task_failed && task.expected_lock.is_some_and(|e| e.scope != task.scope) {
      let full = get_or_fetch(&mut computed, &task.url, task.oid, task.scope, false).map_err(PinError::policy)?;
      last_observed = Some(full.digest);
      verified_via.push(format!("full-history ({})", task.scope.as_str()));
  }
  ```
- **Concrete Failure Mode:**
  1. **Policy & `--personal` bypass:** If `.bolt/policy` or a `--personal` policy layer declares `signed-tag owner/repo [tree|commit]` or `pin owner/repo commit`, a standalone entry in `.bolt/pins.lock` for `owner/repo` gets `signed_layers: Vec::new()` and `scope = entry.scope`. Neither the signed-tag requirement nor the `commit` scope requirement is enforced.
  2. **Unchecked `--full-history` pass:** If the user passes `--full-history` against a standalone `tree:blake3:<H>` lockfile entry, `verify_pins` checks the `tree` digest, then executes the `else if` branch at lines 494–498 which computes `full.digest` (`b3_commit`), **never compares it to any expected digest**, logs `OK ... pins.lock (tree) + full-history (commit)`, and exits `0` — giving a false full-history guarantee even if the commit's history was substituted with a colliding ancestor chain (same tree, different ancestry).
- **Minimal Defensive Fix:**
  Apply the same policy-layer resolution (`signed_layers`, `req_scope`, `needs_lock`, and rejecting `req_scope == PinScope::Commit && entry.scope == PinScope::Tree && needs_lock` with `MISSING PIN`) to standalone lockfile entries as to workflow pins, and remove the unverified `else if` branch at lines 494–498 (since any `commit` scope requirement must be backed by either a `commit` lockfile entry or a verified `Bolt-Commit:` signed tag).

---

### Finding P1-05 — Medium: `verify_anchor_tag_with_options` ignores `require_carrying` and skips `verify_commit_chain_oid` on `Bolt-Tree:`-only tags (and ignores `require_carrying` in `--tree-only` mode)

- **Location:** `src/anchor.rs`, `verify_anchor_tag_with_options` (lines 260–301)
  ```rust
  if tree_only {
      let tree_dig = body_tree.ok_or_else(|| { ... })?;
      ...
      return Ok(VerifiedAnchorTag { ... });
  }

  if let Some(exp_commit) = expected_commit {
      let report = verify_commit_chain_oid(repo, &ctx, &commit_oid, Some(&exp_commit), allow_shallow, true)?;
      if require_carrying {
          let _ = report.require_verified()?;
      } else if let Some(msg) = report.status.failure_message() {
          return Err(msg.to_owned());
      }
      ...
      return Ok(...);
  }

  let tree_dig = body_tree.expect("checked non-none above");
  Ok(VerifiedAnchorTag {
      tag: bare.to_owned(),
      commit_oid,
      tree_digest: Some(tree_dig),
      commit_digest: None,
      digest: tree_dig,
      signature_verified: verify_sig,
      signer,
  })
  ```
- **Concrete Failure Mode:**
  1. When an annotated/signed tag carries only `Bolt-Tree:` (no `Bolt-Commit:` and no `+blake3-`), `expected_commit` is `None`. `verify_anchor_tag_with_options` returns `Ok(...)` at line 293 without ever invoking `verify_commit_chain_oid` or checking `require_carrying`.
  2. A strict caller passing `require_carrying = true` accepts a plain, stale, malformed, or tampered-ancestry commit.
  3. Even with `require_carrying = false` in default full-history mode (`tree_only = false`), a `Bolt-Tree:`-only tag pointing to a carrying commit with corrupted `bolt-parent` headers or a tampered carrying ancestor silently passes verification.
  4. Similarly, when `tree_only = true` and `require_carrying = true`, `require_carrying` is silently ignored.
- **Minimal Defensive Fix:**
  - In the `tree_only == false && expected_commit.is_none()` fallback path, run `verify_commit_chain_oid(repo, &ctx, &commit_oid, None, allow_shallow, false)?` and enforce `if require_carrying { let _ = report.require_verified()?; } else if let Some(msg) = report.status.failure_message() { return Err(msg.to_owned()); }`.
  - In the `tree_only == true` path, if `require_carrying` is `true`, return an explicit error (since full carrying-chain verification is incompatible with shallow `--tree-only` mode).

---

### Finding P1-06 — Medium: Predictable `/tmp` directory with `remove_dir_all` + `ensure_private_dir` in `TempDirGuard::create` (CWE-377)

- **Location:** `src/pins/mod.rs`, `TempDirGuard::create` (lines 38–46)
  ```rust
  impl TempDirGuard {
      fn create(label: &str) -> Result<Self, String> {
          let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
          let dir = std::env::temp_dir().join(format!("git-bolt-pins-{label}-{}-{seq}", std::process::id()));
          let _ = fs::remove_dir_all(&dir);
          ensure_private_dir(&dir)?;
          Ok(Self(dir))
      }
  ```
- **Concrete Failure Mode:**
  1. The temp path `git-bolt-pins-fetch-<pid>-<seq>` is deterministic and predictable in shared temp directories (`/tmp` on multi-user Linux/macOS or shared Windows temp dirs).
  2. On Unix with sticky `/tmp`, a local unprivileged user can pre-create `/tmp/git-bolt-pins-fetch-<pid>-0`: `remove_dir_all` fails (silently ignored via `let _ =`) and `ensure_private_dir` fails with `EPERM` on `chmod(0o700)`, causing a trivial local DoS against `git bolt verify pins` / `git bolt lock`.
  3. Between `remove_dir_all` and `ensure_private_dir` (and on platforms where `0o700` is not enforced, such as Windows), a local attacker racing directory creation can place a crafted Git `config` (e.g., `core.sshCommand`, `gpg.program`, or `core.fsmonitor`) inside the directory before `git fetch` / `git verify-tag` runs in `current_dir(tmp.path())`.
- **Minimal Defensive Fix:**
  Never call `remove_dir_all` on a predictable path in `std::env::temp_dir()`. Derive an unpredictable suffix (e.g., BLAKE3 of PID, `seq`, `SystemTime` nanos, and `RandomState` hash) and create the directory exclusively in a single atomic `mkdir` (`std::os::unix::fs::DirBuilderExt::mode(0o700)` + `DirBuilder::new().create(&dir)` on Unix; `fs::create_dir(&dir)` on Windows), retrying with a fresh suffix on `ErrorKind::AlreadyExists`.

---

### Finding P1-07 — Low: Cryptographic `DigestMismatch` in a remote carrying commit chain is misclassified as exit code `1` (`PolicyOrMissing`) instead of `2` (`Collision`)

- **Location:** `src/pins/mod.rs`, `fetch_and_compute` (lines 285–291), `verify_pins` (lines 456, 479, 495), and `lock_pins` (line 554)
  ```rust
  PinScope::Commit => {
      let rep = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, false, true)?;
      if let Some(msg) = rep.status.failure_message() {
          return Err(format!("remote {}@{oid_hex}: {msg}", sanitize_for_tty(remote_url)));
      }
      ...
  ```
  ```rust
  let lock_fetch = get_or_fetch(&mut computed, &task.url, task.oid, lock_ent.scope, false).map_err(PinError::policy)?;
  ```
- **Concrete Failure Mode:**
  When `verify_pins` or `lock_pins` verifies a `commit`-scope pin against a carrying remote repository whose commit chain contains a SHA-1 collision (`CommitmentStatus::DigestMismatch`), `fetch_and_compute` returns a plain `Err(String)` and callers unconditionally map it via `.map_err(PinError::policy)?`. The CLI then exits with code `1` (documented on `PinFailureKind` as routine Dependabot bump / policy error) instead of exit code `2` (cryptographic collision / tamper), defeating CI alerting that distinguishes exit code `2` from exit code `1`.
- **Minimal Defensive Fix:**
  Have `fetch_and_compute` and `get_or_fetch` return `Result<FetchedPin, PinError>`, returning `PinError::collision(...)` when `rep.status` is `CommitmentStatus::DigestMismatch` and `PinError::policy(...)` for transport/missing-object errors.