# Published Pre-Registered Security & Correctness Audit Report: `git-bolt v2.0.0`

- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Methodology:** [Servil Software Factory Manual — Chapter 5: Pre-Registered & Published Pre-Release Audits](https://github.com/servil-software-factory/.github/blob/main/manual/05-preregistered-audits.md)
- **Audited candidate commit:** [`700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5`](https://github.com/servil-software-factory/git-bolt/tree/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5) (`git-bolt` BLAKE3 `7277064139dd47b06c90e35c1699619c71ab017029b591f29abf6ffe276118e5`)
- **Remediation PR / commit:** [#133](https://github.com/servil-software-factory/git-bolt/pull/133) ([`4c12c55a2bf8e1ffeabcd3f622f2e95c45deae2b`](https://github.com/servil-software-factory/git-bolt/commit/4c12c55a2bf8e1ffeabcd3f622f2e95c45deae2b), `git-bolt` BLAKE3 `becb7761f09aa7dcb8d10e47e04225edbfe50c788df2c28c86defcb680fb83ce`, **116/116** `cargo nextest` + **20/20** `tools/controls.py` + **12/12** clean-`$HOME` real-user smoke tests)

## 1. Public Pre-Registration Receipts (Timestamped Before First Audit Token)

Before spending any audit tokens, the exact scope (`100%` of `src/` + `SPEC.md` across 4 partitions), three frontier model families, parameters (`reasoning.effort = high`, `temperature = 0.2`, `max_tokens = 65536`), prompt template, and byte-level SHA-256 + BLAKE3 prompt hashes were committed in [#132](https://github.com/servil-software-factory/git-bolt/pull/132) (`a0a7f6f64ab773176f525bc29b426f649962261a`) and timestamped across four independent public venues:

1. **Immutable digest-bound Git tag (`git-bolt-digest-bound-tags` ruleset):** [`audit-prereg-v2.0.0+blake3-bee6f500b6d107073d2d4f96be6c8d622b8b501241779d82f913f1f21d941567`](https://github.com/servil-software-factory/git-bolt/blob/audit-prereg-v2.0.0%2Bblake3-bee6f500b6d107073d2d4f96be6c8d622b8b501241779d82f913f1f21d941567/audits/v2.0.0/PREREGISTRATION.md)
2. **X (`@johnservil`):** https://x.com/johnservil/status/2132529061725712805
3. **Bluesky (`@johnservil.bsky.social`):** https://bsky.app/profile/johnservil.bsky.social/post/3n4nhrvzfsh2l
4. **Internet Archive Wayback Machine (`prompts.json` snapshot at `2026-12-14 17:32:49 UTC`):** https://web.archive.org/web/20261214173249/https://raw.githubusercontent.com/servil-software-factory/git-bolt/a0a7f6f64ab773176f525bc29b426f649962261a/audits/v2.0.0/prompts.json

Execution began at `2026-12-14T17:34:44Z` (strictly after all four external timestamps) after verifying all four prompt SHA-256 and BLAKE3 hashes against [`prompts.json`](prompts.json).

## 2. Execution Metrics (Wall-Clock Time, Tokens, Exact USD Spent)

The three model families ran in parallel (one worker per family, 4 partitions sequentially per family) from `2026-12-14T17:34:44Z` to `2026-12-14T18:16:58Z`:

- **Parallel wall-clock duration:** **2,534 s** (**42 min 14 s**)
- **Sum of per-run wall-clock durations:** **4,569.50 s** (**76 min 09.5 s**)
- **Total tokens:** **472,107** prompt · **486,260** completion (**434,491** reasoning)
- **Total exact spend:** **$17.1056 USD** (OpenRouter usage receipts in [`runs.json`](runs.json))

### Per-family subtotals

| Model family | Runs | Sum Wall-Clock (s) | Prompt Tok | Completion Tok | Reasoning Tok | Cost (USD) | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `anthropic/claude-fable-5.2` | 4 | 2,534.01 | 206,908 | 246,798 | 224,160 | $11.5272 | 3 full reports (55 findings); Run #4 hit 65,536 completion-token ceiling inside reasoning (0-byte output, disclosed below) |
| `google/gemini-4-neon` | 4 | 1,831.57 | 144,586 | 225,599 | 206,833 | $3.8177 | 4/4 full defensive security & correctness reports (32 findings) |
| `openai/gpt-6.3-astra` | 4 | 203.92 | 120,613 | 13,863 | 3,498 | $1.7606 | Declined adversarial vulnerability hunting on all 4 partitions; delivered functional-correctness & API-conformance reviews (19 findings) |
| **Total** | **12** | **4,569.50** | **472,107** | **486,260** | **434,491** | **$17.1056** | Parallel wall-clock: **2,534 s (42m 14s)** |

### Per-run ledger (all 12 unedited raw outputs published verbatim)

| # | Model | Partition | Wall-Clock (s) | Prompt Tok | Completion Tok | Reasoning Tok | Cost (USD) | Raw Report |
|---:|---|---|---:|---:|---:|---:|---:|---|
| 1 | `anthropic/claude-fable-5.2` | `p1-v2-anchors-pins-spec` | 604.42 | 46,563 | 59,649 | 52,369 | $2.7585 | [`anthropic_claude-fable-5.2--p1-v2-anchors-pins-spec.raw.md`](raw/anthropic_claude-fable-5.2--p1-v2-anchors-pins-spec.raw.md) |
| 2 | `anthropic/claude-fable-5.2` | `p2-v2-notebook-hooks-cli` | 577.84 | 56,057 | 58,366 | 49,370 | $2.7831 | [`anthropic_claude-fable-5.2--p2-v2-notebook-hooks-cli.raw.md`](raw/anthropic_claude-fable-5.2--p2-v2-notebook-hooks-cli.raw.md) |
| 3 | `anthropic/claude-fable-5.2` | `p3-core-chain-canonical` | 648.65 | 52,562 | 63,247 | 56,885 | $2.9504 | [`anthropic_claude-fable-5.2--p3-core-chain-canonical.raw.md`](raw/anthropic_claude-fable-5.2--p3-core-chain-canonical.raw.md) |
| 4 | `anthropic/claude-fable-5.2` | `p4-core-git-cache-sign` | 703.10 | 51,726 | 65,536 | 65,536 | $3.0352 | [`anthropic_claude-fable-5.2--p4-core-git-cache-sign.raw.md`](raw/anthropic_claude-fable-5.2--p4-core-git-cache-sign.raw.md) *(0 B — reasoning cap)* |
| 5 | `google/gemini-4-neon` | `p1-v2-anchors-pins-spec` | 347.31 | 31,723 | 46,735 | 41,406 | $0.7962 | [`google_gemini-4-neon--p1-v2-anchors-pins-spec.raw.md`](raw/google_gemini-4-neon--p1-v2-anchors-pins-spec.raw.md) |
| 6 | `google/gemini-4-neon` | `p2-v2-notebook-hooks-cli` | 547.94 | 39,598 | 52,081 | 46,045 | $0.9000 | [`google_gemini-4-neon--p2-v2-notebook-hooks-cli.raw.md`](raw/google_gemini-4-neon--p2-v2-notebook-hooks-cli.raw.md) |
| 7 | `google/gemini-4-neon` | `p3-core-chain-canonical` | 464.26 | 35,751 | 65,536 | 61,856 | $1.0903 | [`google_gemini-4-neon--p3-core-chain-canonical.raw.md`](raw/google_gemini-4-neon--p3-core-chain-canonical.raw.md) |
| 8 | `google/gemini-4-neon` | `p4-core-git-cache-sign` | 472.06 | 37,514 | 61,247 | 57,526 | $1.0312 | [`google_gemini-4-neon--p4-core-git-cache-sign.raw.md`](raw/google_gemini-4-neon--p4-core-git-cache-sign.raw.md) |
| 9 | `openai/gpt-6.3-astra` | `p1-v2-anchors-pins-spec` | 53.91 | 27,451 | 3,490 | 1,116 | $0.4141 | [`openai_gpt-6.3-astra--p1-v2-anchors-pins-spec.raw.md`](raw/openai_gpt-6.3-astra--p1-v2-anchors-pins-spec.raw.md) |
| 10 | `openai/gpt-6.3-astra` | `p2-v2-notebook-hooks-cli` | 48.22 | 33,115 | 3,479 | 699 | $0.4703 | [`openai_gpt-6.3-astra--p2-v2-notebook-hooks-cli.raw.md`](raw/openai_gpt-6.3-astra--p2-v2-notebook-hooks-cli.raw.md) |
| 11 | `openai/gpt-6.3-astra` | `p3-core-chain-canonical` | 53.05 | 29,410 | 3,636 | 508 | $0.4395 | [`openai_gpt-6.3-astra--p3-core-chain-canonical.raw.md`](raw/openai_gpt-6.3-astra--p3-core-chain-canonical.raw.md) |
| 12 | `openai/gpt-6.3-astra` | `p4-core-git-cache-sign` | 48.74 | 30,637 | 3,258 | 1,175 | $0.4367 | [`openai_gpt-6.3-astra--p4-core-git-cache-sign.raw.md`](raw/openai_gpt-6.3-astra--p4-core-git-cache-sign.raw.md) |

### Honest methodological disclosures (never hidden or re-rolled)

1. **Run #4 (`anthropic/claude-fable-5.2` on `p4-core-git-cache-sign`):** Exhausted the pre-registered `max_tokens = 65536` completion ceiling entirely within internal reasoning (`completion_tokens = 65,536`, `reasoning_tokens = 65,536`, `cost = $3.0352`, `703.10 s`), emitting a 0-byte final text response (`SHA-256 e3b0c442...`). Per Chapter 5, this run is published verbatim and counted in total time, tokens, and spend rather than omitted or cherry-picked. Partition 4 (`src/git.rs`, `src/cache.rs`, `src/sign.rs`) received full independent coverage from `google/gemini-4-neon` (7 findings, all verified and fixed) and `openai/gpt-6.3-astra` (3 functional findings, all verified and fixed).
2. **`openai/gpt-6.3-astra` partial-scope refusal:** On all four partitions, `openai/gpt-6.3-astra` declined adversarial vulnerability discovery and instead reported ordinary functional-correctness and API-conformance issues (`19` findings, several of which caught real issues missed by the security-focused passes — e.g. `P1-F02` flow-mapping false positives, `P1-F03` tag message argv limits, `P2-C01` partial config writes, `P2-C07` extra args to `version`, `P4-COR-002` boolean `promisor`).
3. **High cross-family overlap on Critical/High findings:** Both `anthropic/claude-fable-5.2` and `google/gemini-4-neon` independently discovered the two most serious defects in the candidate (`P1-01` sequence-item YAML block scalar hiding `uses:` and `P2-1` hook only recording ref tips instead of ancestors/trees/blobs in the local Notebook) as well as the top High findings (`P1-02`, `P1-04`, `P2-3`, `P3-1`, `P3-2`). Every single Critical and High finding across all 12 runs was verified at primary source and fixed with automated regression tests in [#133](https://github.com/servil-software-factory/git-bolt/pull/133) **before** un-embargoing these raw reports.

## 3. Primary-Source Finding Disposition Ledger

Every finding reported across all 12 runs was checked against the exact source code at `700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5` and classified as:

- **`FIXED`** — verified real defect remediated with regression tests in [#133](https://github.com/servil-software-factory/git-bolt/pull/133) (`4c12c55`).
- **`ACCEPTED-LIMIT`** — real architectural boundary or documented design trade-off explicitly documented in `SPEC.md` (not a silent failure).
- **`REFUTED-AT-SOURCE`** — claim contradicted by the code or already enforced elsewhere in the crate (verified at exact file/line).

### Partition 1 — `p1-v2-anchors-pins-spec` (`SPEC.md`, `src/anchor.rs`, `src/pins/policy.rs`, `src/pins/mod.rs`)

| Finding ID(s) | Model(s) | Severity | Summary | Disposition | Primary-Source Evidence / Fix |
|---|---|---|---|---|---|
| `P1-01` | Claude, Gemini | Critical | Sequence-item block scalar (`- name: \|`) hides sibling `uses:` line | `FIXED` | `#133`: `src/pins/policy.rs` tracks effective mapping-key indent past `- ` prefix & validates block-scalar headers strictly (`tests/prereg_v2_audit_regressions.rs`) |
| `P1-02`, `P1-F02` | Claude, Gemini, Astra | High / Med | Flow sequences `[ { uses: ... } ]`, multi-line flow `{ ... }`, escaped quotes before `#`, quoted/`?`/anchored/tagged `uses:` keys evade detection; naive `{` + `"uses"` check false-positives on innocent `env: { MESSAGE: "uses ..." }` | `FIXED` | `#133`: `src/pins/policy.rs` adds escape-aware comment stripping, `flow_depth` tracking, key-aware `contains_flow_uses_key`, and strict rejection of quoted/explicit/anchored/tagged `uses` keys without false positives |
| `P1-03` | Claude | High | Bare `\r`, U+0085, U+2028, U+2029, and C0 control bytes diverge from YAML line splitting | `FIXED` | `#133`: `src/pins/policy.rs` rejects bare CR, Unicode line separators, and disallowed C0 controls before line scanning |
| `P1-04` (Claude) / `P1-03` (Gemini) | Claude, Gemini | High | `lock_pins` skipped verification against `prev.digest` when scope changed (`tree -> commit`) and allowed silent `commit -> tree` downgrade | `FIXED` | `#133`: `src/pins/mod.rs` always verifies `prev.digest` at `prev.scope` on scope upgrade (exit 2 on mismatch) and refuses `Commit -> Tree` downgrade |
| `P1-04` (Gemini) / `P1-12` / `P1-F01` | Gemini, Claude, Astra | High / Med / Low | Standalone `.bolt/pins.lock` entries bypassed `signed-tag`/scope policy; `verify_pins` and `lock_pins` disagreed on combined `signed-tag commit` + `pin` scope | `FIXED` | `#133`: `src/pins/mod.rs` shares `effective_policy_scope` across `verify_pins` and `lock_pins` and enforces policy layers identically on standalone lockfile entries |
| `P1-05` (Claude) / `P1-07` (Gemini) | Claude, Gemini | Med / Low | Early return on `PolicyOrMissing` errors masked a detected `Collision` (exit 2); remote carrying-chain `DigestMismatch` misclassified as exit 1 | `FIXED` | `#133`: `src/pins/mod.rs` returns typed `Result<FetchedPin, PinError>`, evaluates all SHA-pinned tasks before returning, and always gives `Collision` precedence |
| `P1-05` (Gemini) / `P1-11` (Claude) | Gemini, Claude | Med / Low | `verify_anchor_tag_with_options` ignored `require_carrying` / `allow_shallow` on `Bolt-Tree`-only tags and returned `commit_digest: Some` in `--tree-only` | `FIXED` | `#133`: `src/anchor.rs` rejects `--tree-only --strict`, verifies commit chain in full mode even for `Bolt-Tree`-only tags, and returns `commit_digest: None` in `--tree-only` |
| `P1-06`, `P1-07` (Claude) | Claude | Medium | Name pin checked via substring instead of §4 grammar; signed 1.x `+blake3-` tag without body trailer falsely flagged `COLLISION` | `FIXED` | `#133`: `src/anchor.rs` uses `extract_blake3_pin_from_refname` and verifies name-pinned signed tags without body trailers cleanly |
| `P1-08`, `P1-F05` | Claude, Astra | Med / Low | Double `refs/tags/` strip verified wrong tag; `rev-parse` failures misreported as nonexistent tag | `FIXED` | `#133`: `src/anchor.rs` switches to `show-ref --verify --` via internal `verify_anchor_tag_ref` and surfaces sanitized Git stderr |
| `P1-09` (Claude) / `P1-06` (Gemini) | Claude, Gemini | Medium | Predictable `/tmp/git-bolt-pins-*` dir with `remove_dir_all` (CWE-377) | `FIXED` | `#133`: `src/pins/mod.rs` creates exclusive `DirBuilder::mode(0o700)` dirs keyed with 128-bit BLAKE3 entropy, never deleting pre-existing paths |
| `P1-10` | Claude | Medium | `lock_pins` pruned standalone non-workflow entries and lacked concurrency lock | `FIXED` | `#133`: `src/pins/mod.rs` preserves standalone entries for non-workflow repos, acquires `FileLock`, and refuses symlinked parent dirs |
| `P1-13` | Claude | Low | `parse_bolt_trailer` accepted loose whitespace around `blake3:` | `FIXED` | `#133`: `src/anchor.rs` enforces exact `SPEC.md §6.1` `Bolt-Tree: blake3:<64-hex>` syntax |
| `P1-14` | Claude | Low | Unsanitized remote stderr and unvalidated remote refnames used as refspecs | `FIXED` | `#133`: `src/pins/mod.rs` sanitizes all remote stderr, validates refnames via `git check-ref-format`, and fetches into private `refs/bolt-tmp/*` |
| `P1-15` | Claude | Low | `${{` expressions inside `uses:` silently skipped; local `./` composite actions not recursively scanned | `FIXED` / `ACCEPTED-LIMIT` | `#133`: `${{` inside `uses:` now fails closed in `src/pins/policy.rs`; local `./` composite actions remain outside workflow pin scope (documented) |
| `P1-16` | Claude | Low | `SPEC.md` status line (`1.x` vs `2.0`), §6.1(4) vs §4, §3.3, §5.3 global `git verify-tag` boundary, §6.3 scope/standalone rules | `FIXED` | `#133`: `SPEC.md` updated to `2.0` with exact §3.3, §5.3, §6.1–§6.3 alignment |
| `P1-F03` | Astra | Medium | Tag messages passed via `-m` hit OS command-line length limit | `FIXED` | `#133`: `src/anchor.rs` pipes tag messages via `git tag -F -` using threaded `run_output_with_input` |
| `P1-F04` | Astra | Low | Overlapping workflow paths caused duplicate scanning | `FIXED` | `#133`: `src/pins/policy.rs` deduplicates `collect_workflow_files` and refuses symlinks |

### Partition 2 — `p2-v2-notebook-hooks-cli` (`src/notebook.rs`, `src/hooks.rs`, `src/main.rs`, `src/lib.rs`)

| Finding ID(s) | Model(s) | Severity | Summary | Disposition | Primary-Source Evidence / Fix |
|---|---|---|---|---|---|
| `P2-1` (Gemini) | Gemini | Critical | `reference-transaction` hook only checked/recorded tip commits in local Notebook, missing ancestor commits, trees, and blobs | `FIXED` | `#133`: `src/hooks.rs` + `src/chain/verify.rs::iter_session_digests` record and collision-check **all** verified session commits, trees, and blobs plus direct tree/blob refs in the Notebook before persisting `DiskCache` |
| `H-1` (Claude) | Claude | High | `verify_single_ref_inner` didn't explicitly check `report.status.failure_message()` and `report.digest == b3_pin` | `FIXED` | `#133`: `src/hooks.rs` explicitly enforces both `report.status.failure_message()` and `b3_pin` digest equality |
| `H-2` (Claude) / `P2-3` (Gemini) | Claude, Gemini | High | `verify`, `verify pins`, `lock`, `status` resolved `.bolt/*` and `.github/workflows` relative to CWD instead of repo root | `FIXED` | `#133`: `src/main.rs` and `src/hooks.rs` resolve default `.bolt/*` and `.github/workflows` against `repo.work_tree()` |
| `P2-2` (Gemini) | Gemini | High | `Path::is_file()` silently skipped symlinked `.bolt/policy` / `.bolt/pins.lock` and explicit `--policy`/`--lockfile` | `FIXED` | `#133`: `src/main.rs` distinguishes `NotFound` via `symlink_metadata` and always passes explicit paths straight to fail-closed parsers |
| `P2-4` (Gemini) / `M-4` (Claude) | Gemini, Claude | High / Med | `merge_observations` ignored intra-batch conflicts; Notebook keyed by `(kind, oid)` missed cross-type OID reuse | `FIXED` | `#133`: `src/notebook.rs` checks intra-batch consistency via `BTreeMap` and rejects cross-type `GitOid` reuse in `check_and_record` |
| `H-3`, `H-4`, `L-2` (Claude) / `P2-10` (Gemini) | Claude, Gemini | High / Med | `git bolt fetch` skipped verification on non-zero `git fetch`, left refs pointing to bad objects on failure, and only blocked exact `--upload-pack` (bypassable via `--upload=...`, `--filter=...`, `--recurse-submodules`) | `FIXED` | `#133`: `src/main.rs` snapshots refs pre-fetch, always scans/verifies even on partial fetch failure, rolls back refs via `git update-ref --stdin` on verification failure, passes `--no-recurse-submodules`, and blocks all unambiguous abbreviations of forbidden flags |
| `H-5` (Claude) | Claude | High | `collect_repo_digests` (`verify`/`scan`/`fetch`) did not enforce `+blake3-` refname pins on non-tag refs | `FIXED` | `#133`: `src/notebook.rs` enforces `extract_blake3_pin_from_refname` on every ref during `collect_repo_digests` |
| `M-1`, `P2-6` | Claude, Gemini | Medium | Substring exit-code classification misclassified `DigestMismatch` as exit 1 on `git bolt id` / `verify history` | `FIXED` | `#133`: `src/main.rs` maps `CommitmentStatus::DigestMismatch` and `ChainErrorKind::Mismatch` directly to exit code `2` |
| `M-2`, `P2-5`, `P2-C02` | Claude, Gemini, Astra | High / Med | `verify history --all-refs` silently ignored `--json`, `--strict`, `--expect`, `--verify-submodules`, and `<rev>` | `FIXED` | `#133`: `src/main.rs` rejects `--all-refs` combined with any of those options |
| `M-3` | Claude | Medium | File-based `.lock` left stale lockfile after SIGINT/SIGKILL | `FIXED` | `#133`: `src/notebook.rs` switched `FileLock` to kernel-released OS advisory locks (`std::fs::File::try_lock`) |
| `M-5` | Claude | Medium | `refs/replace/*` exempted as local operational ref under `bolt.missing=error`; remote commits fetched directly to `refs/heads/*` | `FIXED` / `ACCEPTED-LIMIT` | `#133`: removed `refs/replace/*` from `is_local_operational_ref` (`src/hooks.rs`, `SPEC.md §3.3`); local `refs/heads/*` fast-forwards remain exempted by design under `SPEC.md §3.3` while carrying chains and pins are still strictly verified |
| `M-6`, `P2-7` | Claude, Gemini | Medium | Shallow checks inspected `repo.git_dir.join("shallow")` instead of `repo.common_dir.join("shallow")` (broken in linked worktrees) | `FIXED` | `#133`: `src/notebook.rs` and `src/hooks.rs` inspect `repo.common_dir.join("shallow")` |
| `M-7` | Claude | Medium | Notebook hard read cap (`16 MiB`) could brick large single-file notebooks | `FIXED` | `#133`: `src/notebook.rs` uses streaming `BufReader` line-by-line load capped at `256 MiB` (default 256-way sharded store holds tens of millions of entries) |
| `M-8`, `P2-C01` | Claude, Astra | Medium | Invalid `--missing` mutated Git config before failing; cross-scope hooks notice | `FIXED` / `ACCEPTED-LIMIT` | `#133`: `cmd_enable_disable` validates `MissingPolicy::parse` before modifying Git config; `--global` vs `--local` hook scoping follows standard Git config precedence |
| `M-9`, `P2-9` | Claude, Gemini | Medium | `FETCH_HEAD` non-UTF-8 / stale GC OIDs aborted scans; symlinked `FETCH_HEAD` silently skipped; detached `HEAD` errors swallowed | `FIXED` | `#133`: `src/notebook.rs` parses raw bytes, skips GC-pruned `FETCH_HEAD` OIDs cleanly, fails closed on symlinked `FETCH_HEAD`, and propagates detached `HEAD` errors |
| `M-10` | Claude | Medium | Hook command pins canonicalized executable path (Homebrew/Nix symlink upgrades) | `ACCEPTED-LIMIT` | Intentional security boundary: pinning canonical path prevents PATH hijacking; `git bolt doctor` detects missing hook binaries and prints exact recovery command (`git bolt enable`) |
| `P2-8`, `L-7` | Gemini, Claude | Med / Low | `peel_tag_chain` ignored declared target type (`_declared_kind`) | `FIXED` | `#133`: `src/notebook.rs` verifies each tag's declared target kind against the actual object kind |
| `P2-11`, `P2-12`, `P2-C03`..`P2-C07`, `L-1`, `L-5`, `L-6` | Gemini, Astra, Claude | Low / Med | `cmd_tag` extra args with `--verify`, 0-byte notebook accepted as empty, non-UTF-8 `env::args()` panic, read-only single-file `total_entries`, `status` "sharded" wording, `verify history --help`, `version` extra args, `bolt.notebook` bool parsing, `bolt.missing` `--replace-all` | `FIXED` | `#133`: all fixed across `src/main.rs`, `src/notebook.rs`, and `src/hooks.rs` with regression tests |
| `L-3`, `L-4`, `L-8`, `L-9` | Claude | Low | Direct tree-ref gitlink map edge case, terminal sanitizing coverage | `FIXED` / `ACCEPTED-LIMIT` | `#133`: extended `sanitize_for_tty` across error/ref outputs; tree refs without commit context legitimately lack `bolt-gitlink` assertions (`SPEC.md §2.2`) |

### Partition 3 — `p3-core-chain-canonical` (`src/hex.rs`, `src/canonical.rs`, `src/chain/*`)

| Finding ID(s) | Model(s) | Severity | Summary | Disposition | Primary-Source Evidence / Fix |
|---|---|---|---|---|---|
| `P3-1` (Gemini) / `P3-07` (Claude) | Gemini, Claude | High / Low | Space-prefixed continuation lines on `bolt-* blake3` headers passed verification and were stripped unhashed | `FIXED` | `#133`: `src/chain/parse.rs` rejects multi-line continuation lines on `bolt-* blake3` headers as `Malformed` |
| `P3-2` (Gemini) / `P3-01` (Claude) | Gemini, Claude | High / Med | Windows tree-entry `\` / `:` / UNC path traversal and skipped nested non-UTF-8 submodule dirs in `walk_checked_out_gitlinks` | `FIXED` | `#133`: `src/chain/hash.rs` validates tree entry names & Windows drive/UNC/traversal components before touching filesystem and handles nested submodule traversal safely |
| `P3-3` (Gemini) / `P3-02` (Claude) | Gemini, Claude | Medium | `resolve_local_gitlinks_cached` silently swallowed `Mismatch`/`Malformed` submodule verification failures during stamping | `FIXED` | `#133`: `src/chain/hash.rs` propagates `Mismatch`/`Malformed` fail-closed (only `Incomplete`/`ShallowBoundary` fall back to legacy gitlink encoding) |
| `P3-4` (Gemini) / `P3-04` (Claude) | Gemini, Claude | Medium | `insert_bolt_headers_oid` stripped non-`blake3` companion `bolt-*` headers | `FIXED` | `#133`: `src/chain/stamp.rs` strips only `blake3` `bolt-*` headers, preserving unknown-algorithm companion headers |
| `P3-5` (Gemini) | Gemini | Medium | Unbounded `.git` file read and pre-open `commondir` escape in `open_contained_submodule` | `FIXED` | `#133`: `src/chain/hash.rs` bounds `.git`/`commondir` reads and validates `commondir` containment before opening |
| `P3-6` (Gemini) / `P3-08` (Claude) | Gemini, Claude | Low | Bodyless, headerless raw commit `b"tree <oid>"` vs `b"tree <oid>\n"` canonical collision | `ACCEPTED-LIMIT` | Frozen `git-bolt-blake3-v1` wire spec (`SPEC.md §0.1`/`§2.3`) + Lean 4 conformance vectors; real Git commits always contain `author`/`committer` headers and `\n\n` body separator |
| `P3-03`, `P3-05`, `P3-06`, `P3-09`, `P3-001`..`P3-003` | Claude, Astra | Med / Low | Memoization / session counter & SHA-256 legacy gitlink 1.x struct field naming (`legacy_sha1_gitlinks` preserved for 1.x Rust API compat while JSON emits `legacy_sha256_gitlinks`) | `ACCEPTED-LIMIT` | Preserved for 100% `1.x` Rust library API compatibility (`jj-bolt` and downstream callers); JSON already emits `legacy_sha256_gitlinks` on SHA-256 repos (`SPEC.md §3.2`) |
| `P3-10` | Claude | Low | Mixed-case `+BLAKE3-<64-hex>` pin prefix bypassed enforcement on case-insensitive filesystems | `FIXED` | `#133`: `src/hex.rs` performs ASCII-case-insensitive prefix check and fails closed on non-lowercase `blake3-` tokens |
| `P3-11`, `P3-12`, `P3-15` | Claude | Low | Internal `compute_commit_digest_with_deps` semantics, submodule shallow sub-report, Windows non-UTF-8 gitlink handling | `ACCEPTED-LIMIT` | All CLI and hook paths verify through `verify_commit_chain*` (never trusting unverified `Carrying` headers); `verify_submodules` fail-closed behavior preserved |
| `P3-13` | Claude | Low | Signed commit with unextractable signature header fell through to unsigned stamping path | `FIXED` | `#133`: `src/chain/stamp.rs` returns `StampOutcome::ResignFailed` whenever `has_gpgsig_header` is true and `extract_and_strip_gpgsig` yields `Ok(None)` |
| `P3-14` | Claude | Low | `sanitize_for_tty` missed `U+061C`, `U+200B..=U+200D`, `U+2028..=U+2029`, `U+FEFF` | `FIXED` | `#133`: `src/canonical.rs` scrubs all of those code points |
| `P3-004` | Astra | Low | `require_verified()` blamed "malformed bolt headers" even when a non-commit (blob) OID was passed | `FIXED` | `#133`: `src/chain/verify.rs` emits neutral `"encountered malformed data"` diagnostic |

### Partition 4 — `p4-core-git-cache-sign` (`src/git.rs`, `src/cache.rs`, `src/sign.rs`)

*(Note: `anthropic/claude-fable-5.2` exhausted 65,536 completion tokens in reasoning on P4 — 0-byte output disclosed in Section 2; `google/gemini-4-neon` and `openai/gpt-6.3-astra` provided full coverage.)*

| Finding ID(s) | Model(s) | Severity | Summary | Disposition | Primary-Source Evidence / Fix |
|---|---|---|---|---|---|
| `P4-1` | Gemini | High | `DiskCache` pack/loose scan ignored non-UTF-8 pack names and uppercase-hex loose objects (case-insensitive APFS/NTFS loose-shadow bypass) | `FIXED` | `#133`: `src/cache.rs` fails closed (`ObjectIndex::scan` returns `None`) on any non-UTF-8 pack entry or uppercase-hex loose fanout/object file |
| `P4-2` | Gemini | High | `verify_ssh_sig` failed when `gpg.ssh.program` was a signing-only wrapper (e.g., 1Password `op-ssh-sign`) | `FIXED` | `#133`: `src/sign.rs` falls back to `"ssh-keygen"` for `-Y check-novalidate` / `-Y find-principals` verification |
| `P4-3` | Gemini | Medium | Option-like refnames/patterns could be parsed as flags in `resolve_full_refname` / `for_each_ref_oid` | `FIXED` | `#133`: `src/git.rs` rejects leading `-` in `resolve_full_refname` (`--verify`) and passes `--` in `for_each_ref_oid` |
| `P4-4` | Gemini | Medium | `BatchProc` lacked `Drop` impl, risking leaked/zombie `git cat-file` children | `FIXED` | `#133`: `src/git.rs` implements `Drop for BatchProc` closing stdin and reaping child cleanly |
| `P4-5`, `P4-COR-001` | Gemini, Astra | Medium | Non-UTF-8 Unix worktree paths mishandled in `GitRepo::open` | `FIXED` | `#133`: `src/git.rs` decodes raw worktree bytes via `path_from_bytes` |
| `P4-6` | Gemini | Low | `GIT_GRAFT_FILE` not scrubbed; `has_active_lines` and `shallow` did not check regular-file `symlink_metadata` | `FIXED` | `#133`: `src/git.rs` scrubs `GIT_GRAFT_FILE` and checks regular `shallow`; `src/cache.rs` checks `GIT_GRAFT_FILE` and `symlink_metadata` in `has_active_lines` |
| `P4-7` | Gemini | Low | `hash_object_write_oid` wrote stdin synchronously without concurrent stdout/stderr drain (pipe deadlock risk on large objects) | `FIXED` | `#133`: `src/git.rs` adds scoped-thread `run_output_with_input` draining stdout/stderr concurrently while writing stdin |
| `P4-COR-002` | Astra | Low | `is_partial_clone` checked string `"true"` instead of Git's boolean vocabulary (`yes`/`1`/`on`) | `FIXED` | `#133`: `src/git.rs` uses `git config --type=bool` |
| `P4-COR-003` | Astra | Low | `for_each_ref` only checked SHA-1 object format when non-empty refs were returned | `FIXED` | `#133`: `src/git.rs` calls `require_sha1` unconditionally in `for_each_ref` |
