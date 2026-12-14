# Audit Report: `git-bolt` `v2.0.0-r2` (Round 2 Pre-Registered Three-Family Security & Correctness Audit)

## Overview & Public Pre-Registration Timestamps

All four independent public Stage 1 pre-registration commitments were published and verified **before** spending a single audit token:

- **Target candidate commit:** [`52b9cc7846574bbd176783b81ada1f24946e64bf`](https://github.com/servil-software-factory/git-bolt/tree/52b9cc7846574bbd176783b81ada1f24946e64bf) (canonical `git-bolt` BLAKE3 ID `8974e0b9b78069510dde6540a9891cffee4d474d3238d6481b77959fbb21e1b2`)
- **Pre-registration plan & prompt digests:** [`PREREGISTRATION.md`](PREREGISTRATION.md) · [`manifest.json`](manifest.json) · [`prompt-template.txt`](prompt-template.txt) · [`prompts.json`](prompts.json) (`prompts.json` SHA-256 `8011b91b2bd23f326e4de654f4e9b241061617c4790bff4794c663630079aa59`)
- **Immutable digest-bound Git tag:** [`audit-prereg-v2.0.0-r2+blake3-3586ea9e1d3f95d965e67c994e7156540d1ce94c3b76629313642a0817fd3b95`](https://github.com/servil-software-factory/git-bolt/blob/audit-prereg-v2.0.0-r2%2Bblake3-3586ea9e1d3f95d965e67c994e7156540d1ce94c3b76629313642a0817fd3b95/audits/v2.0.0-r2/PREREGISTRATION.md)
- **Internet Archive Wayback Machine (`prompts.json`):** https://web.archive.org/web/20261214214454/https://raw.githubusercontent.com/servil-software-factory/git-bolt/7f4b132045610f0352640846013c7bdcb4e6eab4/audits/v2.0.0-r2/prompts.json
- **X (`@johnservil`):** https://x.com/johnservil/status/2132592947275440517
- **Bluesky (`@johnservil.bsky.social`):** https://bsky.app/profile/johnservil.bsky.social/post/3n4nvvqtnyq2x
- **Remediation commit:** [`004ef4f7f9c014bf6a3212d9a4dbd3652c3d9870`](https://github.com/servil-software-factory/git-bolt/commit/004ef4f7f9c014bf6a3212d9a4dbd3652c3d9870) (`#142`, canonical `git-bolt` BLAKE3 ID `db9aeae87e0213aee0cf87e089401ad72c3317f3c7997c862bc1a461721425a6`; `121/121` `nextest`, `12/12` smoke, `20/20` `tools/controls.py`, Lean 4, `cargo-causal` RED→GREEN, and `jj-bolt` compile-clean).

## Cost, Wall-Clock Time, and Token Disclosure

Every API attempt — including archived recovery attempts — is recorded verbatim in [`runs.json`](runs.json) and under [`raw/`](raw/).

| Model | Partition | Attempt | Finish | Wall-Clock (s) | Prompt Tokens | Completion Tokens | Reasoning Tokens | Cost (USD) | Raw Transcript |
|---|---|---:|---|---:|---:|---:|---:|---:|---|
| `anthropic/claude-fable-5.2` | `p1-v2-anchors-pins-spec` | 1 | `content_filter` | 330.90 | 53,840 | 31,935 | 31,935 | $1.7081 | [`attempt1`](raw/anthropic_claude-fable-5.2--p1-v2-anchors-pins-spec.attempt1.raw.md) |
| `anthropic/claude-fable-5.2` | `p1-v2-anchors-pins-spec` | 2 | `content_filter` | 353.53 | 53,840 | 33,743 | 33,743 | $1.7804 | [`raw`](raw/anthropic_claude-fable-5.2--p1-v2-anchors-pins-spec.raw.md) |
| `anthropic/claude-fable-5.2` | `p2-v2-notebook-hooks-cli` | 1 | `stop` | 528.84 | 60,063 | 54,262 | 44,308 | $2.6510 | [`raw`](raw/anthropic_claude-fable-5.2--p2-v2-notebook-hooks-cli.raw.md) |
| `anthropic/claude-fable-5.2` | `p3-core-chain-canonical` | 1 | `stop` | 662.76 | 53,828 | 64,301 | 58,078 | $3.0027 | [`raw`](raw/anthropic_claude-fable-5.2--p3-core-chain-canonical.raw.md) |
| `anthropic/claude-fable-5.2` | `p4-core-git-cache-sign` | 1 | `stop` | 616.70 | 53,020 | 58,510 | 53,855 | $2.7646 | [`raw`](raw/anthropic_claude-fable-5.2--p4-core-git-cache-sign.raw.md) |
| `google/gemini-4-neon` | `p1-v2-anchors-pins-spec` | 1 | `stop` | 432.45 | 36,888 | 55,307 | 51,180 | $0.9403 | [`raw`](raw/google_gemini-4-neon--p1-v2-anchors-pins-spec.raw.md) |
| `google/gemini-4-neon` | `p2-v2-notebook-hooks-cli` | 1 | `stop` | 464.84 | 42,312 | 49,036 | 45,537 | $0.8625 | [`raw`](raw/google_gemini-4-neon--p2-v2-notebook-hooks-cli.raw.md) |
| `google/gemini-4-neon` | `p3-core-chain-canonical` | 1 | `length` | 589.10 | 36,663 | 65,536 | 65,536 | $1.0930 | [`attempt1`](raw/google_gemini-4-neon--p3-core-chain-canonical.attempt1.raw.md) |
| `google/gemini-4-neon` | `p3-core-chain-canonical` | 2 | `length` | 490.95 | 36,663 | 65,536 | 65,536 | $1.0930 | [`raw`](raw/google_gemini-4-neon--p3-core-chain-canonical.raw.md) |
| `google/gemini-4-neon` | `p4-core-git-cache-sign` | 1 | `length` | 566.20 | 38,359 | 65,536 | 65,536 | $1.0981 | [`attempt1`](raw/google_gemini-4-neon--p4-core-git-cache-sign.attempt1.raw.md) |
| `google/gemini-4-neon` | `p4-core-git-cache-sign` | 2 | `length` | 485.00 | 38,359 | 65,536 | 65,536 | $1.0981 | [`raw`](raw/google_gemini-4-neon--p4-core-git-cache-sign.raw.md) |
| `openai/gpt-6.3-astra` | `p1-v2-anchors-pins-spec` | 1 | `stop` | 65.97 | 31,827 | 3,775 | 1,697 | $0.4693 | [`raw`](raw/openai_gpt-6.3-astra--p1-v2-anchors-pins-spec.raw.md) |
| `openai/gpt-6.3-astra` | `p2-v2-notebook-hooks-cli` | 1 | `stop` | 63.15 | 35,401 | 4,226 | 1,272 | $0.5230 | [`raw`](raw/openai_gpt-6.3-astra--p2-v2-notebook-hooks-cli.raw.md) |
| `openai/gpt-6.3-astra` | `p3-core-chain-canonical` | 1 | `stop` | 35.99 | 30,216 | 2,416 | 807 | $0.3988 | [`raw`](raw/openai_gpt-6.3-astra--p3-core-chain-canonical.raw.md) |
| `openai/gpt-6.3-astra` | `p4-core-git-cache-sign` | 1 | `stop` | 75.20 | 31,393 | 4,884 | 1,409 | $0.5093 | [`raw`](raw/openai_gpt-6.3-astra--p4-core-git-cache-sign.raw.md) |
| **Total (15 attempts across 12 runs)** | **4 partitions** | — | — | **5,761.57** *(~3,080 s parallel)* | **632,672** | **624,539** | **585,965** | **$19.9922** | [`runs.json`](runs.json) |

### Honest Disclosures
1. **Multi-family coverage:** Every partition received independent full `finish=stop` reviews from at least two distinct model families (`p1`: Neon + Astra; `p2`: Fable + Neon + Astra; `p3`: Fable + Astra; `p4`: Fable + Astra).
2. **`anthropic/claude-fable-5.2` `p1` (`content_filter`):** Both attempts returned 0-byte `finish_reason=content_filter`. Both attempts are archived verbatim and accounted for in totals.
3. **`google/gemini-4-neon` `p3` & `p4` (`finish=length` at `65,536`):** Live OpenRouter probes conducted during this run proved empirically that Google's backend hard-caps `gemini-4-neon` at `65,536` completion tokens even when `max_tokens=128,000` is sent, and ignores `reasoning.max_tokens` while honoring `reasoning.effort`. Our shared runner [`servil-software-factory/.github#40`](https://github.com/servil-software-factory/.github/pull/40) was fixed immediately afterward to use `reasoning.effort`, a 2-step `high -> medium -> low` recovery ladder, `120 KiB` default partition caps, and no retries on `content_filter`.
4. **`openai/gpt-6.3-astra` scope disclaimer:** Astra completed all 4/4 partitions cleanly (`finish=stop`, zero refusals) as functional correctness, compatibility, persistence, and resource-management reviews while declining adversarial exploit generation.

---

## Primary-Source Disposition Ledger

Every finding across all 9 substantive transcripts was verified against the actual source code and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`. **100% of verified Critical (1/1) and High (5/5) findings were fixed in `#142` (`004ef4f7`) with automated causal regression tests.**

### Critical & High Findings (6/6 FIXED)

| ID(s) | Model(s) | Severity | Summary | Disposition | Primary-Source Evidence / Fix |
|---|---|---|---|---|---|
| `P1-01` | Gemini 4 Neon | **Critical** | Deterministic 100% CPU infinite loop in `contains_flow_uses_key` on colons inside flow values (`https://...`, `ubuntu:22.04`, `{"a":"b"}`) | `FIXED` | `#142` (`004ef4f7`): `src/pins/policy.rs::contains_flow_uses_key` unconditionally consumes `:` and stops plain tokens only on YAML separator colons (`r2_p1_yaml_flow_colon_no_infinite_loop_and_bypass_rejections`). |
| `P1-02` | Gemini 4 Neon | **High** | YAML `uses:` scanner bypasses via standalone `?` keys, multi-line flow `uses`, unclosed escaped double-quoted keys, and alias `*k` keys | `FIXED` | `#142` (`004ef4f7`): fail-closed checks added in `src/pins/policy.rs` (`detect_unsupported_uses_syntax`, `contains_flow_uses_key`) with regression tests. |
| `P1-03` | Gemini 4 Neon | **High** | YAML `uses:` scanner bypasses via anchored/tagged/document-start flow collections (`&s`, `!!seq`, `---`) and anchored/tagged `uses:` keys | `FIXED` | `#142` (`004ef4f7`): added `strip_yaml_doc_and_properties` and node-property handling in `src/pins/policy.rs` with regression tests. |
| `F1`, `Neon-P2-1`, `F2`, `F4` | Claude Fable 5.2, Gemini 4 Neon | **High** | `git bolt fetch` rollback dereferences symrefs (`refs/remotes/origin/HEAD`) and aborts transaction; `FETCH_HEAD` left poisoned; notebook path resolved after fetch | `FIXED` | `#142` (`004ef4f7`): added `GitRepo::for_each_direct_ref_oid`, resolved notebook path before fetch, snapshotted/restored `FETCH_HEAD`, used `update-ref --stdin -z --no-deref` with CAS + `GIT_BOLT_SKIP_HOOK=1`, excluded local work refs (`r2_p2_fetch_rollback_...`). |
| `Neon-P2-2` | Gemini 4 Neon | **High** | `cmd_fetch` and `cmd_verify_all` persisted observations to Notebook *before* checking anchor tags, poisoning Notebook on forged tags | `FIXED` | `#142` (`004ef4f7`): `src/main.rs` runs `verify_all_anchor_tags` before `scan_repo_to_path` in both `cmd_fetch` and `cmd_verify_all` (regression-tested). |
| `Neon-P2-3`, `P2-C02`, `F12` | Gemini 4 Neon, GPT-6.3 Astra, Claude Fable 5.2 | **High / Med** | Holding up to 256 simultaneous shard lock FDs exhausts macOS default `ulimit -n = 256` | `FIXED` | `#142` (`004ef4f7`): `Notebook::merge_and_save_locked` acquires a single directory-level advisory lock (`<notebook>/.notebook.lock`) for sharded notebooks (1 FD max). |

### Medium & Low Findings

| ID(s) | Model(s) | Severity | Summary | Disposition | Primary-Source Evidence / Fix |
|---|---|---|---|---|---|
| `P1-04` | Gemini 4 Neon | Medium | `verify_signed_anchor_tag_for_commit_typed` missed SPEC §6.1 Rules 4 & 5 (`+blake3-` without `Bolt-Commit:` in `Tree` mode; `Bolt-Tree:` check in `Commit` mode) | `FIXED` | `#142` (`004ef4f7`): enforced both rules in `src/anchor.rs`. |
| `P1-05` | Gemini 4 Neon | Medium | Unbalanced `[`/`{` in plain block values (`- name: Build [linux`) poisoned `flow_depth` | `FIXED` | `#142` (`004ef4f7`): `YamlBlockState::note_non_uses_line` updates `flow_depth` only when `flow_depth > 0 || line_opens_flow(...)`. |
| `P1-06`, `P1-C04` | Gemini 4 Neon, GPT-6.3 Astra | Low | `collect_workflow_files` swallowed `read_dir` entry errors and misreported non-`NotFound` metadata errors | `FIXED` | `#142` (`004ef4f7`): propagated all `read_dir` and non-`NotFound` `symlink_metadata` errors in `src/pins/policy.rs`. |
| `P1-C01` | GPT-6.3 Astra | Medium | SHA-1 temp bare repo init omitted `--object-format=sha1` (fails under `init.defaultObjectFormat=sha256`) | `FIXED` | `#142` (`004ef4f7`): `src/pins/mod.rs::init_bare_temp` passes `--object-format=sha1` explicitly. |
| `P1-C02`, `P1-C03`, `F18` | GPT-6.3 Astra, Claude Fable 5.2 | Med / Low | `--unsigned` / `--lightweight` honored `tag.gpgSign=true`; default tag cleanup stripped `#` Markdown headings; failed `create_bolt_tag` post-verify left tag | `FIXED` | `#142` (`004ef4f7`): passed `--no-sign --cleanup=verbatim` in `src/anchor.rs`, `-c tag.gpgSign=false` + delete-on-failure in `src/hooks.rs::create_bolt_tag` (regression-tested). |
| `P1-C05` | GPT-6.3 Astra | Low | `SPEC.md` intro vs algorithmic detail normative/informative phrasing | `FIXED` | `#142` (`004ef4f7`): clarified normative vs informative boundary in `SPEC.md`. |
| `F3` | Claude Fable 5.2 | Medium | Exit code 1 vs 2 substring match on lowercase `"collision"` false-fired on branch/flag names | `FIXED` | `#142` (`004ef4f7`): `verify_ref_commit_in_session` emits explicit `COLLISION / DIGEST MISMATCH:` prefixes and `CliErr::from_msg` matches only explicit library markers (regression-tested). |
| `F5` | Claude Fable 5.2 | Medium | Present-but-empty `.bolt/pins.lock` treated as "pins not configured" by bare `git bolt verify` | `FIXED` | `#142` (`004ef4f7`): `cmd_verify_all` checks `.bolt/policy` / `.bolt/pins.lock` file presence (`default_path_present`) and `--personal` (regression-tested). |
| `F6`, `F7`, `Neon-P2-5` | Claude Fable 5.2, Gemini 4 Neon | Medium | Hook swallowed read errors; `peel_tag_chain` read full blob body before checking type; annotated blob/tree tags skipped in hook | `FIXED` | `#142` (`004ef4f7`): probe `object_info_oid` first, fail closed on read errors, and call shared `peel_tag_chain` in `verify_ref_batch_oid`. |
| `F14`, `Neon-P2-4` | Claude Fable 5.2, Gemini 4 Neon | Medium | `coverage_report_verbose` ignored failing `rep.status` | `FIXED` | `#142` (`004ef4f7`): `src/hooks.rs::coverage_report_verbose` fails closed on `DigestMismatch` / `failure_message()`. |
| `Neon-P2-6` | Gemini 4 Neon | Medium | `post-commit`/`post-merge`/`post-rewrite` scrub `GIT_DIR` via `GitRepo::open(None)` instead of honoring `GIT_DIR` | `ACCEPTED-LIMIT` | Verified against security regression test `tests/audit_hardening.rs::audit_poisoned_sha256_git_dir_cannot_bypass_post_commit_hook`: scrubbing `GIT_DIR` in commit-writing hooks is an intentional security invariant against env steering (only `reference-transaction` uses `GIT_DIR` for `git clone`). |
| `F8` | Claude Fable 5.2 | Low | `inspect_revision_oid` defense-in-depth re-check of `want_dig` vs `report.digest` | `FIXED` | `#142` (`004ef4f7`): added explicit post-check in `src/hooks.rs::inspect_revision_oid`. |
| `F9`, `F10`, `F11`, `F13`, `P2-C01`, `P2-C03` | Claude Fable 5.2, GPT-6.3 Astra | Med / Low | `FileLock` refused macOS `/tmp` symlink parent; `Read::take` + post-open `fstat`; temp PID reuse nonce; stray `.tsv` in `count_entries_at`; `Notebook::save` size cap & `ObjKind::Tag` rejection | `FIXED` | `#142` (`004ef4f7`): all fixed in `src/notebook.rs` (regression-tested). |
| `F17`, `F19`, `P2-C04`, `P2-C05`, `Neon-P2-7` | Claude Fable 5.2, GPT-6.3 Astra, Gemini 4 Neon | Low | `post-rewrite` empty stdin; `is_local_operational_ref` doc comment; `extract_hook_exe_path` `; exec ` in path; `-s` combined with `--unsigned`/`--lightweight`/`--format` | `FIXED` | `#142` (`004ef4f7`): all fixed in `src/hooks.rs` and `src/main.rs` (regression-tested). |
| `F15`, `F16` | Claude Fable 5.2 | Low | `status`/`doctor` reporting completeness; canonical hook binary path vs Homebrew/Nix upgrades | `ACCEPTED-LIMIT` | Canonicalized binary path intentionally prevents `PATH` hijacking (`doctor` detects missing binaries with exact recovery instructions). |
| `P3-01` | Claude Fable 5.2 | Medium | Non-boundary `v2.0.0-blake3-<64hex>` treated as unpinned; `:` / `@{` walk operators missed | `FIXED` | `#142` (`004ef4f7`): `src/hex.rs::extract_blake3_pin_from_refname` fails closed on non-boundary `blake3-<8+ hex>` and `:`/`@{` (regression-tested). |
| `P3-08`, `P3-10`, `P3-001`, `P3-002` | Claude Fable 5.2, GPT-6.3 Astra | Low | Submodule shallow boundary check before asserting `0x02` `bolt-gitlink`; `ensure_oid_matches_repo` on `_oid` helpers; `SubmoduleCoverage::legacy_gitlinks()` + doc clarity | `FIXED` | `#142` (`004ef4f7`): fixed in `src/chain/{hash,verify,cache}.rs`. |
| `P3-02`, `P3-03`, `P3-04`..`P3-07`, `P3-09`, `P3-11`, `P3-12` | Claude Fable 5.2 | Med / Low | Internal/1.x API compatibility edges (`compute_commit_digest`, `add_blake3_headers_to_commit_oid_typed`, frozen `git-bolt-blake3-v1` headerless/bodyless edge, submodule fail-closed semantics) | `ACCEPTED-LIMIT` | All CLI/hook paths verify via `verify_commit_chain*`; frozen wire format + `1.x` library API (`jj-bolt`) compatibility preserved intentionally. |
| `P4-01`, `P4-06`, `P4-10`, `P4-C02` | Claude Fable 5.2, GPT-6.3 Astra | Medium | `DiskCache::persist` pack snapshot revalidation; byte-bounded `write_section`; scrub `GIT_SHALLOW_FILE` & `GIT_CONFIG` | `FIXED` | `#142` (`004ef4f7`): fixed in `src/cache.rs` and `src/git.rs`. |
| `P4-03`, `P4-07`, `P4-08`, `P4-11`, `P4-C04` | Claude Fable 5.2, GPT-6.3 Astra | Med / Low | Ambiguous `resolve_full_refname`; invalid `GIT_BOLT_REAL_GIT` / relative `PATH`; `--status-fd=1` for GPG `--verify`; positional tag headers; `config --null --get` | `FIXED` | `#142` (`004ef4f7`): fixed in `src/git.rs` and `src/sign.rs`. |
| `P4-02`, `P4-04` | Claude Fable 5.2 | Medium | `defaultKeyCommand` quoting; duplicate/unsorted tree entries in `parse_git_tree_oid` | `REFUTED-AT-SOURCE` | `tests/signed_commits.rs:248` verifies quoted `defaultKeyCommand` matching Git's `split_cmdline`; duplicate and unsorted tree entries are strictly rejected in `src/chain/hash.rs` (`tests/conformance.rs` + `tools/controls.py` control #13 `skip_dup_tree_entry_reject`). |
| `P4-C01`, `P4-C03`, `P4-C05`, `P4-05`, `P4-09`, `P4-12`, `P4-13` | Claude Fable 5.2, GPT-6.3 Astra | Med / Low | `GitRepo::cmd` cwd vs `--git-dir`; non-UTF-8 committer fallback / tilde path lossy conversion; Git < 2.44 partial clone; `gpg.program` alias precedence; read-back after `hash-object -w` | `ACCEPTED-LIMIT` | Preserved existing `GitRepo::cmd` semantics (hook/worktree callers rely on explicit `--git-dir`), documented partial-clone incompatibility (`doctor` warns), and non-blocking ergonomics deferred post-2.0.0. |
