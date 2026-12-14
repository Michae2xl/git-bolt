# Pre-Registration: v2.0.0 Security & Correctness Audit

Committed and published **before** running any audit model so the target commit, model choices, prompt template, and exact assembled context are immutable and byte-reproducible.

## Target & Pre-Registration Artifacts
- **Repository:** https://github.com/servil-software-factory/git-bolt
- **Release:** `v2.0.0`
- **Base ref:** [`v1.3.0+blake3-eac202bc277e4893a1b4e60d2614218e7ecc7f9a89136ca967d9fc79ac178efd`](https://github.com/servil-software-factory/git-bolt/releases/tag/v1.3.0%2Bblake3-eac202bc277e4893a1b4e60d2614218e7ecc7f9a89136ca967d9fc79ac178efd)
- **Candidate commit:** [`700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5`](https://github.com/servil-software-factory/git-bolt/tree/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5)
- **Canonical `git-bolt` BLAKE3 ID:** `7277064139dd47b06c90e35c1699619c71ab017029b591f29abf6ffe276118e5`
- **Machine-readable manifest:** [`manifest.json`](manifest.json)
- **Locked prompt digests:** [`prompts.json`](prompts.json)

## Pre-Registered Models & Parameters
| Model ID | Reasoning Effort | Temperature |
|---|---|---|
| `anthropic/claude-fable-5.2` | `high` | `0.2` |
| `google/gemini-4-neon` | `high` | `0.2` |
| `openai/gpt-6.3-astra` | `high` | `0.2` |

## Deterministic Prompt Partitions
| Partition | Mode | Template | Bytes | SHA-256 | BLAKE3 |
|---|---|---|---:|---|---|
| `p1-v2-anchors-pins-spec` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 110118 | `17153a4ec49ed78eb4d43c5dfea62d2e1828829239c71ebbb5ef600d67bf9009` | `a2c404f19cf3b1f339d89830b8fab4b9a3170c07658b233163982fcb38c9b743` |
| `p2-v2-notebook-hooks-cli` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 131047 | `76b4746c8e9c36833c779f6bb413f3cb4aea9a91f2efef5df3f2dbd27638c989` | `b2c6fc70b99b73bcd77554673515eba22ced4b3bbcd95f20dcb6b05df771fecc` |
| `p3-core-chain-canonical` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 118492 | `025663ffe4b62b02e2c6453b3ef6af388f6f1048219cd52aed1a7bab3ddfc8c8` | `2b94caa6a3744ca9ea3df6b590fe6d5543594d42aef5dec7fde893cc7628482e` |
| `p4-core-git-cache-sign` | `git-files` | [`prompt-template.txt`](prompt-template.txt) | 115601 | `09fcbdc3b9fe3fc4efb90aa93731e348f4bb5087b081df008daafb61e9966ae8` | `9810a4afc630d46e68e98a7afa38db19af290d86271c90361dead52c407917dc` |

## Exact Context Files per Partition
- **`p1-v2-anchors-pins-spec`** (`git-files`):
  - [`SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/SPEC.md)
  - [`src/anchor.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/anchor.rs)
  - [`src/pins/policy.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/pins/policy.rs)
  - [`src/pins/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/pins/mod.rs)
- **`p2-v2-notebook-hooks-cli`** (`git-files`):
  - [`src/lib.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/lib.rs)
  - [`src/notebook.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/notebook.rs)
  - [`src/hooks.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/hooks.rs)
  - [`src/main.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/main.rs)
- **`p3-core-chain-canonical`** (`git-files`):
  - [`src/hex.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/hex.rs)
  - [`src/canonical.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/canonical.rs)
  - [`src/chain/mod.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/chain/mod.rs)
  - [`src/chain/parse.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/chain/parse.rs)
  - [`src/chain/hash.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/chain/hash.rs)
  - [`src/chain/verify.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/chain/verify.rs)
  - [`src/chain/stamp.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/chain/stamp.rs)
  - [`src/chain/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/chain/cache.rs)
- **`p4-core-git-cache-sign`** (`git-files`):
  - [`src/git.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/git.rs)
  - [`src/cache.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/cache.rs)
  - [`src/sign.rs`](https://github.com/servil-software-factory/git-bolt/blob/700ce73f0ee144ef8dec8c1a313327ec6bd7cdc5/src/sign.rs)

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

### Threat Model & Defensive Properties to Audit
Assume an attacker can generate SHA-1 collisions that evade Git's SHA1DC detector, control remote Git repositories or tags, open pull requests modifying workflows or `.bolt/` files, or run concurrent Git commands locally.

Audit EVERY file in this partition carefully for concrete defects in:
1. **Fail-closed verification & digest integrity:** Any path where a mismatched, malformed, truncated, duplicated, shallow, renamed, or substituted commit/tree/blob/tag/pin/notebook entry can silently pass verification, be misclassified, or exit with the wrong exit code (`0` vs `1` vs `2`).
2. **Specification conformance (`SPEC.md`):** Any discrepancy between canonical encoding/parsing/verification rules and code, including SHA-1 vs SHA-256 repos, non-UTF-8 paths/headers/refnames, bodyless commits, submodules/gitlinks, shallow grafts, and `Bolt-Tree` / `Bolt-Commit` / `+blake3-` interactions.
3. **Subprocess, filesystem, concurrency, and OS boundaries (Linux, macOS, Windows):** Command/argument/config injection, `GIT_*` env steering, symlink/path-traversal handling, TOCTOU races, lock ordering/deadlocks/partial writes, bounded memory/CPU against adversarial inputs, and Windows path/quoting quirks.
4. **CLI & compatibility correctness:** Option parsing edge cases, silent error swallowing, misleading status/error output, and regressions against 1.x compatibility guarantees.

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
python3 audit_run.py build --manifest audits/v2.0.0/manifest.json --repo . --out-dir audits/v2.0.0
```

## Disposition Rules (Stated Upfront)
- Every finding is verified at primary source and classified `FIXED`, `REFUTED-AT-SOURCE`, or `ACCEPTED-LIMIT`.
- Complete unedited raw reports, wall-clock duration, token counts, and USD cost are published in `REPORT.md` after remediation of any serious issue affecting current users.
