# Pre-Registration: v2.0.0-r2 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v2.0.0-r2`
- **Base ref:** [`v1.3.0+blake3-eac202bc277e4893a1b4e60d2614218e7ecc7f9a89136ca967d9fc79ac178efd`](https://github.com/servil-software-factory/git-bolt/releases/tag/v1.3.0%2Bblake3-eac202bc277e4893a1b4e60d2614218e7ecc7f9a89136ca967d9fc79ac178efd)
- **Candidate commit:** [`52b9cc7846574bbd176783b81ada1f24946e64bf`](https://github.com/servil-software-factory/git-bolt/tree/52b9cc7846574bbd176783b81ada1f24946e64bf)
- **Canonical `git-bolt` BLAKE3 ID:** `8974e0b9b78069510dde6540a9891cffee4d474d3238d6481b77959fbb21e1b2`
- **Machine-readable manifest:** [`manifest.json`](manifest.json)
- **Locked prompt digests:** [`prompts.json`](prompts.json)

## Pre-Registered Models & Parameters
| Model ID | Max Tokens | Reasoning Budget / Effort | Reserved Output | Temperature |
|---|---:|---|---:|---|
| `anthropic/claude-fable-5.2` | `128,000` | `max_tokens=96,000` | `32,000` | `0.2` |
| `google/gemini-4-neon` | `128,000` | `max_tokens=96,000` | `32,000` | `0.2` |
| `openai/gpt-6.3-astra` | `128,000` | `effort=high` | `32,000` | `0.2` |

## Deterministic Prompt Partitions
| Partition | Mode | Template | Bytes | SHA-256 | BLAKE3 |
|---|---|---|---:|---|---|
| `p1-v2-anchors-pins-spec` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 127315 | `539ec5ac3471b08cb1d40094ad924dade3a45ff6c3ca4fcb8be7bba96cba5143` | `ea69f51afcbf1e790cb49cdc81ceb6b92eea072f625527612b42e786c9f3140d` |
| `p2-v2-notebook-hooks-cli` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 139955 | `811f843602c7342fa058f599a8c64ca2d1deba7618c7dbcff642efbb9810ee75` | `d2e3c3ff2ed8d0e6a4524f14503db82a1e359e2cca527d6b86124c72d4248316` |
| `p3-core-chain-canonical` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 120079 | `bae92c613bb8b0698eb70e3f2aeb627a469f2a2d2eac2a25c0e6844872ad8f0b` | `2b8786da3218deed238a71c583d40598c987eea19a6fd831361acb1713627d2e` |
| `p4-core-git-cache-sign` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 118441 | `454b2695a1e86415ea3acba0803bf0979429aa50fd2818bffa30047bd3cff802` | `06da48930d0a6b336ab9e1829d3c2caf23c6dd7cb0ac1c054df2fb8ae44f0fc4` |

## Exact Context Files per Partition
- **`p1-v2-anchors-pins-spec`** (`git-files`):
  - [`SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/SPEC.md)
  - [`src/anchor.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/anchor.rs)
  - [`src/pins/policy.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/pins/policy.rs)
  - [`src/pins/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/pins/mod.rs)
- **`p2-v2-notebook-hooks-cli`** (`git-files`):
  - [`src/lib.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/lib.rs)
  - [`src/notebook.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/notebook.rs)
  - [`src/hooks.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/hooks.rs)
  - [`src/main.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/main.rs)
- **`p3-core-chain-canonical`** (`git-files`):
  - [`src/hex.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/hex.rs)
  - [`src/canonical.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/canonical.rs)
  - [`src/chain/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/chain/mod.rs)
  - [`src/chain/parse.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/chain/parse.rs)
  - [`src/chain/hash.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/chain/hash.rs)
  - [`src/chain/verify.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/chain/verify.rs)
  - [`src/chain/stamp.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/chain/stamp.rs)
  - [`src/chain/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/chain/cache.rs)
- **`p4-core-git-cache-sign`** (`git-files`):
  - [`src/git.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/git.rs)
  - [`src/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/cache.rs)
  - [`src/sign.rs`](https://github.com/servil-software-factory/git-bolt/blob/52b9cc7846574bbd176783b81ada1f24946e64bf/src/sign.rs)

## Prompt Template(s) Verbatim
### [`prompt-template.txt`](prompt-template.txt)
```text
You are conducting a defensive pre-release code, correctness, and specification-conformance audit of `git-bolt` (`{{RELEASE}}`), an open-source Rust CLI (`#![forbid(unsafe_code)]`, zero external runtime dependencies beyond `blake3-servil-core`) that adds 256-bit BLAKE3 collision resistance to ordinary Git repositories.

Target under review:
- Repository: {{REPOSITORY}}
- Release candidate: {{RELEASE}}
- Previous release tag: {{BASE_REF}}
- Candidate commit: {{CANDIDATE_COMMIT}}
- Canonical `git-bolt` BLAKE3 ID: {{CANDIDATE_BOLT_ID}}
- Partition: {{PARTITION_NAME}}

### Defensive Design Assumptions & Properties to Review
`git-bolt` is designed so that colliding SHA-1 Git objects (including collisions that evade SHA1DC), malformed or unexpected remote Git repositories or tags, unverified pull-request changes to workflow or `.bolt/` files, and concurrent local Git operations cannot cause silent verification bypasses, wrong exit codes, or state corruption.

This candidate incorporates remediation fixes from Round 1 plus a whole-codebase simplicity refactoring and pre-release UX fixes. Audit EVERY file in this partition with fresh eyes—looking carefully for subtle regressions introduced by the refactoring or remediation, overlooked edge cases, or remaining correctness/defensive gaps across:

1. **Fail-closed verification & digest integrity:** Any path where a mismatched, malformed, truncated, duplicated, shallow, renamed, or substituted commit/tree/blob/tag/pin/notebook entry can silently pass verification, be misclassified, or exit with the wrong exit code (`0` vs `1` vs `2`).
2. **Specification conformance (`SPEC.md`):** Any discrepancy between canonical encoding/parsing/verification rules and code, including SHA-1 vs SHA-256 repos, non-UTF-8 paths/headers/refnames, bodyless commits, submodules/gitlinks, shallow grafts, and `Bolt-Tree` / `Bolt-Commit` / `+blake3-` interactions.
3. **Subprocess, filesystem, concurrency, and OS boundaries (Linux, macOS, Windows):** Safe argv/flag/config passing, `GIT_*` environment isolation, symlink and path-containment validation, filesystem race conditions, lock ordering/deadlocks/partial writes, bounded memory/CPU on oversized or malformed inputs, and Windows path/quoting behavior.
4. **CLI & compatibility correctness:** Option parsing edge cases, silent error swallowing, misleading status/error output, and regressions against `1.x` library/wire compatibility guarantees.

### Output Format
- Focus strictly on **concrete, high-signal correctness, reliability, and defensive-integrity defects** (skip purely cosmetic style nits).
- For each finding, provide:
  - **ID & Severity** (`Critical` / `High` / `Medium` / `Low`)
  - **Location** (exact file path, function/symbol, and quoting the offending code)
  - **Concrete Failure Mode** (step-by-step trigger or edge case)
  - **Minimal Defensive Fix** (exact recommended change)
- If you find zero concrete defects in this partition, state `PASS — no concrete defects found.` clearly.

=== SOURCE FILES FOR PARTITION {{PARTITION_NAME}} ===
{{CONTEXT}}
```

## Reproduce Exact Prompts
Using [`servil-software-factory/.github/tools/audit_run.py`](https://github.com/servil-software-factory/.github/blob/main/tools/audit_run.py):
```sh
python3 audit_run.py build --manifest audits/v2.0.0-r2/manifest.json --repo . --out-dir audits/v2.0.0-r2
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Explicit completion budgets (`max_tokens` + reserved output headroom above reasoning) are enforced automatically; if a run still finishes with `finish_reason=length` or 0-byte text, one pre-registered ceiling-recovery fallback runs at halved reasoning budget while archiving and accounting for **both** attempts verbatim in `runs.json` and `REPORT.md`.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.
