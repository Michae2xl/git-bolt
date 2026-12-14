### Audit Findings — Partition `p1-v2-anchors-pins-spec`

---

#### P1-01 — **Critical**: Deterministic Infinite Loop (100% CPU Hang) in Workflow Flow-Key Scanner

- **Location**: `src/pins/policy.rs`, `contains_flow_uses_key` (lines 349–366)
  ```rust
        if b == b':' && (i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace() || matches!(bytes[i + 1], b',' | b'}' | b']')) {
            expect_key = false;
            i += 1;
            continue;
        }
        let (tok, is_suspicious_escape) = if b == b'"' || b == b'\'' {
            ...
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && !matches!(bytes[i], b':' | b',' | b'{' | b'}' | b'[' | b']') {
                i += 1;
            }
            (&code[start..i], false)
        };
  ```
- **Concrete Failure Mode**:
  Whenever `contains_flow_uses_key` scans any flow-collection line containing `:` not immediately followed by end-of-line, ASCII whitespace, `,`, `}`, or `]` — including completely normal GitHub Actions workflows such as:
  - `env: { URL: https://example.com }` (`:` followed by `/`)
  - `matrix: { image: [ubuntu:22.04] }` (`:` followed by `2`)
  - `outputs: {"a":"b"}` (JSON-style YAML 1.2 `:` followed by `"`)
  
  the `if b == b':' && ...` guard evaluates to `false`, execution enters the `else` branch, and the inner `while` loop terminates immediately because `bytes[i] == b':'`. Index `i` is never incremented, causing `git bolt verify pins` and `git bolt lock` to hang indefinitely at 100% CPU. (An untrusted PR can also trivially DoS CI verification with a single `{ a: b:c }` line.)
- **Minimal Defensive Fix**:
  Always consume `:` so `i` strictly advances on every iteration, and treat `:` after a quoted key (JSON-style `"key":"val"`) as a key-value separator:
  ```rust
        if b == b':' {
            expect_key = false;
            i += 1;
            continue;
        }
  ```
  Additionally, in the `else` branch, only treat `:` as a token terminator when it is a YAML separator (end-of-line, whitespace, `,`, `}`, or `]`), or assert progress (`debug_assert!(i > start)`) so plain tokens like `https://example.com` and `ubuntu:22.04` scan as single tokens without splitting at internal colons.

---

#### P1-02 — **High**: Fail-Closed Verification Bypasses in Workflow YAML `uses:` Scanner (Multi-Line, Explicit, Escaped, and Alias Keys)

- **Location**: `src/pins/policy.rs`, `detect_unsupported_uses_syntax` (lines 408–443) and `contains_flow_uses_key` (lines 329–374)
  ```rust
    if after_dash.starts_with('"') {
        let (end, closed, has_esc) = scan_yaml_quoted(after_dash.as_bytes(), 0);
        if closed && has_esc && after_dash[end + 1..].trim_start().starts_with(':') {
            return Some("escaped quoted YAML mapping key is not supported; use plain `uses: owner/repo@<sha>`");
        }
    }
    if let Some(rest) = after_dash.strip_prefix('?').filter(|r| r.is_empty() || r.starts_with(char::is_whitespace)) {
        let k = rest.trim();
        if matches!(k, "uses" | "\"uses\"" | "'uses'") || (k.starts_with('"') && k.contains('\\')) {
            return Some("explicit YAML `? uses` key is not supported; use plain `uses: owner/repo@<sha>`");
        }
    }
  ```
- **Concrete Failure Mode**:
  All of the following are valid YAML 1.1/1.2 constructs accepted by GitHub Actions that cause `parse_workflow_file` to return `Ok(vec![])` (zero pins, zero errors, exit code `0`), silently bypassing `.bolt/policy` and `.bolt/pins.lock`:
  1. **Explicit `?` key on its own line**:
     ```yaml
     steps:
       - ?
           uses
         : evil/action@v1
     ```
     (`?` has empty `k` on line 1, `uses` has no `:` on line 2, and `: evil/action@v1` has no `uses` on line 3.)
  2. **Multi-line flow mapping separating `uses` and `:` across lines**:
     ```yaml
     steps:
       - {
           uses
           : evil/action@v1
         }
     ```
     (`contains_flow_uses_key` requires `followed_by_colon` on the same line as `uses`.)
  3. **Double-quoted key with YAML escaped line continuation (`\`)**:
     ```yaml
     steps:
       - "us\
         es": evil/action@v1
     ```
     (YAML 1.2 §7.3.1 folds `"us\\\n  es"` to `"uses"`, but `scan_yaml_quoted` returns `closed == false` on line 1, skipping the `closed && has_esc` check.)
  4. **YAML alias mapping key**:
     ```yaml
     x-k: &k uses
     jobs:
       b:
         runs-on: ubuntu-latest
         steps:
           - *k : evil/action@v1
     ```
     (`detect_unsupported_uses_syntax` checks `&` and `!`, not `*`.)
- **Minimal Defensive Fix**:
  Fail closed on these unsupported YAML structural forms in workflow files (outside non-`uses:` block scalars):
  1. Reject any explicit mapping key line starting with `?` (standalone `?` or `? <anything>`), rather than only `? uses` on one line.
  2. Reject any line starting with an unclosed double-quoted scalar containing `\` (or track multi-line quoted scalar state across lines and reject multi-line quoted mapping keys).
  3. Reject alias keys (`after_dash.starts_with('*')` followed by whitespace/colon or in flow context).
  4. Inside flow context (`in_flow`), track pending key state across lines (or reject any flow-collection key token matching `uses` / quoted `"uses"` / `'uses'` / escaped quote even when `:` is not on the same line, or reject flow-collection keys followed by end-of-line when the next non-empty line starts with `:`).

---

#### P1-03 — **High**: Fail-Closed Verification Bypasses via Anchored/Tagged/Document-Start Flow Collections and Anchored/Tagged `uses:` Keys

- **Location**: `src/pins/policy.rs`, `detect_unsupported_uses_syntax` (lines 422–441) and `contains_flow_uses_key` (lines 354–372)
  ```rust
    if after_dash.starts_with('&') || after_dash.starts_with('!') {
        if let Some((_, rest)) = after_dash.split_once(char::is_whitespace) {
            let t = rest.trim_start();
            if t.strip_prefix("uses") ... { ... }
        }
    }
    let is_flow_line = in_flow
        || after_dash.starts_with('{')
        || after_dash.starts_with('[')
        || after_dash.split_once(':').is_some_and(|(k, v)| k.trim() != "run" && matches!(v.trim_start().as_bytes().first(), Some(b'{' | b'[')));
  ```
- **Concrete Failure Mode**:
  All of the following valid YAML constructs silently bypass `parse_workflow_file` (`Ok(vec![])`, exit code `0`):
  1. **Anchor or tag preceding a flow collection on a mapping value or sequence item**:
     - `steps: &s [{ uses: evil/action@v1 }]`
     - `steps: !!seq [{ uses: evil/action@v1 }]`
     - `- &s { uses: evil/action@v1 }`
     - `- !!map { uses: evil/action@v1 }`
     (`v.trim_start()` / `after_dash` starts with `&` or `!`, not `{` or `[`, so `is_flow_line` is `false`.)
  2. **Document-start `---` followed by a flow mapping**:
     - `--- { on: push, jobs: { b: { runs-on: ubuntu-latest, steps: [{ uses: evil/action@v1 }] } } }`
     (`after_dash` starts with `---`, and the first `:` is `on: push`, so `is_flow_line` is `false`.)
  3. **Anchor or tag preceding `uses` inside a flow mapping**:
     - `- { &a uses: evil/action@v1 }`
     - `- { !!str uses: evil/action@v1 }`
     (`contains_flow_uses_key` parses `&a` / `!!str` as a normal token and sets `expect_key = false` before reaching `uses:`.)
  4. **Both an anchor and a tag on a block `uses:` key**:
     - `- &a !!str uses: evil/action@v1`
     (`detect_unsupported_uses_syntax` only strips a single `&`/`!` token via one `split_once`.)
- **Minimal Defensive Fix**:
  1. Add a helper `strip_yaml_node_properties(s: &str) -> &str` that loops while `s` starts with `&` or `!` (skipping the property token and following whitespace), and also strip a leading `--- ` document marker before checking `is_flow_line` and `uses:`.
  2. Apply `strip_yaml_node_properties` both to `after_dash` and to `v.trim_start()` after `:` when computing `is_flow_line`, and when checking for anchored/tagged `uses:` keys.
  3. Inside `contains_flow_uses_key`, when `expect_key` is `true` and the scanned plain token starts with `&` or `!`, keep `expect_key = true` instead of flipping it to `false` (and reject `*` alias tokens in key position).

---

#### P1-04 — **Medium**: `verify_signed_anchor_tag_for_commit_typed` Violates SPEC §6.1 Rules 4 & 5

- **Location**: `src/anchor.rs`, `verify_signed_anchor_tag_for_commit_typed` (lines 426–460)
  ```rust
        let combined_commit = agree(name_commit, parsed.commit_digest, |a, b| { ... })
            .map_err(|e| (true, e))?;
        let signed_dig = match expected {
            AnchorDigestMode::Tree(_) => match parsed.tree_digest {
                Some(d) => d,
                None => {
                    candidate_errors.push(format!("{bare}: signed tag has no `Bolt-Tree:` trailer (pass `--full-history` or re-tag with v2)"));
                    continue;
                }
            },
            AnchorDigestMode::Commit(_) => match combined_commit {
                Some(d) => d,
                None => {
                    candidate_errors.push(format!("{bare}: signed tag has no `Bolt-Commit:` trailer or `+blake3-` pin"));
                    continue;
                }
            },
        };
        if signed_dig != expected.bytes() { ... }
  ```
- **Concrete Failure Mode**:
  1. **SPEC §6.1 Rule 5 (`Bolt-Tree:` ignored in `Commit` mode)**: During `git bolt verify pins` with `signed-tag <repo> commit` or `--full-history`, `AnchorDigestMode::Commit(cd)` checks only `combined_commit` and never recomputes or verifies `parsed.tree_digest`. A signed tag carrying a valid `Bolt-Commit:` alongside a mismatched `Bolt-Tree:` passes `verify_signed_anchor_tag_for_commit_typed` (exit `0`), contradicting SPEC §6.1 rule 5 ("recompute `b3_tree` (when `Bolt-Tree:` is present) and `b3_commit` (when `Bolt-Commit:` or a §4 name pin is present) of the peeled target commit (§2) and verify exact equality") and disagreeing with `verify_anchor_tag_oid`.
  2. **SPEC §6.1 Rule 4 (`+blake3-` name pin without `Bolt-Commit:` in `Tree` mode)**: During shallow `AnchorDigestMode::Tree(td)` verification, a signed tag carrying a §4 `+blake3-<64-hex>` name pin and `Bolt-Tree:` but omitting a matching `Bolt-Commit:` body trailer is accepted (`agree(Some(nc), None, ...)` returns `Ok(Some(nc))`, which is then ignored), contradicting SPEC §6.1 rule 4 ("in shallow `--tree-only` mode MUST be accompanied by a matching signed `Bolt-Commit:` body trailer") and disagreeing with `verify_anchor_tag_oid` (lines 285–289).
- **Minimal Defensive Fix**:
  - In `AnchorDigestMode::Tree(_)`: require `if let Some(nc) = name_commit { if parsed.commit_digest != Some(nc) { candidate_errors.push(...); continue; } }`.
  - In `AnchorDigestMode::Commit(_)`: if `let Some(exp_tree) = parsed.tree_digest`, compute `let actual_tree = compute_commit_tree_digest_oid(repo, &ContextKeys::new(), commit_oid).map_err(|e| (false, e.message))?;` and return `Err((true, format!("COLLISION / DIGEST MISMATCH on authorized signed tag {:?} Bolt-Tree: ...", ...)))` when `actual_tree != exp_tree`.

---

#### P1-05 — **Medium**: `flow_depth_delta` Misclassifies Unbalanced `{`/`[` in Plain Block Scalars as Open Flow Collections

- **Location**: `src/pins/policy.rs`, `flow_depth_delta` (lines 378–406) and `YamlBlockState::note_non_uses_line` (lines 483–484)
  ```rust
        let delta = flow_depth_delta(code);
        self.flow_depth = self.flow_depth.saturating_add_signed(delta);
  ```
- **Concrete Failure Mode**:
  In YAML, `[` and `{` are valid characters inside plain (unquoted) block scalar values (e.g., `- name: Build [linux` or `- name: Stage {1`). Because `note_non_uses_line` applies `flow_depth_delta` to every non-`run:` line even when `self.flow_depth == 0` and the line does not start a flow collection, `self.flow_depth` becomes `1` for the remainder of the file. Every subsequent valid block `uses: owner/repo@<sha>` line in the workflow is then misclassified as `in_flow == true` and rejected with `flow-collection { uses: ... } is not supported`.
- **Minimal Defensive Fix**:
  In `YamlBlockState::note_non_uses_line`, only update `self.flow_depth` via `flow_depth_delta` when `self.flow_depth > 0` OR the line actually opens a flow collection (after stripping leading `-`, `---`, `&anchor`/`!tag`, or `<key>:`, the value begins with `{` or `[`).

---

#### P1-06 — **Low**: `collect_workflow_files` Silently Swallows `read_dir` Iteration Errors

- **Location**: `src/pins/policy.rs`, `collect_workflow_files` (lines 596–601)
  ```rust
            let mut entries: Vec<PathBuf> = fs::read_dir(p)
                .map_err(|e| format!("read dir {}: {e}", p.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|f| matches!(f.extension().and_then(|s| s.to_str()), Some("yml" | "yaml")))
                .collect();
  ```
- **Concrete Failure Mode**:
  If `fs::read_dir(p)` yields an I/O error on an entry during directory traversal, `.filter_map(Result::ok)` silently discards the error instead of failing closed, allowing workflow files to be skipped without error.
- **Minimal Defensive Fix**:
  Propagate every `read_dir` entry error:
  ```rust
            let mut entries: Vec<PathBuf> = Vec::new();
            for entry in fs::read_dir(p).map_err(|e| format!("read dir {}: {e}", p.display()))? {
                let path = entry.map_err(|e| format!("read dir entry {}: {e}", p.display()))?.path();
                if matches!(path.extension().and_then(|s| s.to_str()), Some("yml" | "yaml")) {
                    entries.push(path);
                }
            }
  ```