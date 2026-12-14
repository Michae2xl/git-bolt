# Security

> Status: **v2.0 candidate ("Anchors & Notebook")** (Servil Software Factory). `git-bolt-blake3-v1` is frozen; audited by repeated cross-family AI audit rounds (including Round 1 Security & Correctness, Round 2 Simplicity/Elegance, and pre-PR signed-tag/cache Rule 2 audits) and Lean 4 proofs of the canonical core. An independent human security review has not yet been performed. See [README.md](README.md) and [QUALITY.md](QUALITY.md).

## Reporting vulnerabilities

If you find a security issue, please open a private advisory through GitHub's security advisory form for this repository (Security tab -> Advisories -> New draft security advisory) or contact Jason Hadler directly. Confirmed vulnerabilities receive fixes, public advisories, crate yanks where unsafe, and public after-action reports for serious released defects.

## Threat model

Assume an attacker can already generate two distinct Git objects with the same SHA-1 hash that pass Git's built-in SHA1DC collision detector undetected.

### Adversaries considered

1. A compromised Git host, mirror, or upstream action repository attempting to serve a SHA-1 collision or silently alter a blob, tree, commit, or ancestor commit in history.
2. A contributor or PR attempting to sneak a SHA-1 collision, YAML parser evasion, or SSRF remote into workflow files, `.bolt/policy`, or `.bolt/pins.lock`.

### What git-bolt v2.0 stops

- **Retroactive swaps anywhere in history (zero commit editing):** Swapping any file, folder, or past commit beneath a signed `Bolt-Tree` / `Bolt-Commit` anchor tag (`git bolt tag`), a `.bolt/policy` + `.bolt/pins.lock` pin (`git bolt verify pins`), a previously recorded local Notebook entry (`git bolt enable` / `scan` / `fetch` / `verify`), or a carrying commit fails verification closed with exit code `2`.
- **Colliding trees hiding behind signed Git tags (`git tag -s`):** `git bolt tag` embeds both `Bolt-Tree: blake3:<64-hex>` and `Bolt-Commit: blake3:<64-hex>` before calling `git tag -s`. `git bolt verify tag` delegates signature verification straight to Git's native `git verify-tag` (SSH, OpenPGP, X.509; `--allow-unsigned` opt-out), verifies the signed `tag <name>` header matches the ref name (blocking tag-rename spoofing), strips post-signature armor before parsing, rejects duplicate trailers, and recomputes the BLAKE3 digest (`--tree-only` supported on `--depth=1` shallow clones).
- **Swapped upstream GitHub Actions (`uses: owner/repo@<sha>`) and `.bolt/pins.lock` pins:** `git bolt verify pins` verifies pins in `permissions: contents: read` CI without touching workflow YAML — either against publisher-signed `Bolt-Tree`/`Bolt-Commit` tags (`signed-tag <owner/repo>`) or `.bolt/pins.lock` entries (`git bolt lock`, which refuses to overwrite a differing digest for an existing SHA). Default `--depth=1` ephemeral temp-repo verification eliminates persistent bare-mirror cache-poisoning attack surfaces entirely.
- **Local cross-repo collision detection (`Notebook`):** `~/.local/share/git-bolt/notebook/<00..ff>.tsv` (256-way sharded) records `(kind, git_oid) -> blake3` automatically for commits on every `git fetch`/`pull`/`clone` under read-only `git bolt enable`, and for every reachable commit, tree, blob, `.git/FETCH_HEAD`, and direct blob/tree ref under `scan`/`fetch`/`verify`. Concurrent writers lock touched shards in ascending byte order and verify every shard before writing any shard, refusing symlink targets.
- **Explicit refname pins (`+blake3-<64-hex>`) and optional `--stamp-commits` chains:** enforced unconditionally on `git fetch` (`reference-transaction`), `git bolt verify history` / `check`, and `git bolt fsck`.

### What git-bolt does NOT stop

- **Day-0 simultaneous split-view with zero shared BLAKE3 anchor:** `git-bolt` intentionally uses no remote transparency server, witness, or quorum. If an attacker prepares colliding objects A and B upfront, serves A to Alice and B to Bob simultaneously, and *no* BLAKE3 anchor (signed tag, `.bolt/pins.lock` entry, or shared `git bolt id`) ever crosses between them, Bob's machine cannot know what Alice saw until an anchor crosses.
- **Reusable workflows & malicious hosted CI backends:** For job-level reusable workflows (`uses: org/repo/.github/workflows/ci.yml@<sha>`), GitHub does not check the workflow out under `_actions/`, so `git bolt verify pins` verifies a separate fetch of that SHA (catching upstream/mirror/collision swaps) rather than inspecting internal bytes executed by GitHub's runner. If a hosted CI provider's own backend is malicious, it already controls runner execution without needing a SHA-1 collision.
- **Key custody and signer authorization:** `git-bolt` keeps no signing keys and manages no key files; tag signature checks delegate directly to Git's `git verify-tag` using whatever SSH `allowedSignersFile`, OpenPGP keyring, or X.509 configuration the user or CI environment maintains.
- **Unpinned tips and unauthenticated `bolt-*` headers:** Without a signed anchor tag, out-of-band BLAKE3 pin, or previously seen local notebook entry / honest carrying descendant, `bolt-*` headers alone are unauthenticated (`bolt.missing = error` is a coverage policy, not an authentication boundary).
- **Fetch blocking via broken `bolt-*` headers (optional `--stamp-commits` mode):** Any pusher or history-rewriting UI button (such as GitHub's "Rebase and merge" on a multi-commit carrying PR) can introduce a commit whose `bolt-*` headers disagree with its parents; plain `git-bolt v2.0` mode is unaffected because commits stay plain.
- **Unmigrated submodules:** Gitlinks without a locally checked-out, verified BLAKE3 submodule commit embed a legacy 20-byte SHA-1 commit ID (`0x01`) in SHA-1 repos.
- **Compromised local host, `GIT_BOLT_SKIP_HOOK=1`, malicious `.git/config` hooks, or compromised `git` binary.**

## Hardening in Git subprocess calls, pins, and caches

- **Subprocess isolation:** Every stock `git` command launched by `git-bolt` scrubs inherited `GIT_*` steering variables (`scrubbed_git_cmd`) and sets `--no-replace-objects`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1`. `git bolt fetch` additionally rejects repo-redirecting and unsafe flags (`-C`, `-c`, `--git-dir`, `--work-tree`, `--config-env`, `--upload-pack`, `--exec-path`) and opens the target `cwd` repository before fetching.
- **`.bolt/policy` & `.bolt/pins.lock` SSRF restriction & fail-closed YAML parsing (`src/pins/`):** Policy and lockfiles accept only `owner/repo` slugs (resolved via `--github-base` or operator CLI `--map`) by default; raw URL remotes (`https://`, `http://`, `file://`, `ssh://`) require explicit `--allow-custom-remotes` or CLI `--map`, and empty files, symlinks, and non-regular files are rejected. Workflow YAML parsing tracks non-`uses:` block scalars (`run: |`) cleanly while failing closed on unsupported `uses:` forms (flow mappings `{ uses: ... }`, quoted `"uses":`/`'uses':`, block scalars `|`/`>`, empty multi-line `uses:`, and YAML anchors/aliases).
- **Ephemeral `--depth=1` pin fetches (zero persistent mirror cache):** `git bolt verify pins` and `git bolt lock` fetch each remote commit/tag into a fresh RAII temporary bare repository (`TempDirGuard`, deleted automatically on drop) with `git ls-remote --tags` + `--depth=1` (or full depth for `commit` / `--full-history`). Removing persistent bare-mirror caches eliminates cache-poisoning attack surface completely while keeping typical CI checks under a second.
- **Memory-only explicit checks & bounded reads:** Explicit verification commands (`verify`, `verify pins`, `verify tag`, `verify history`, `check`, `fsck`, `id`, `coverage`, `scan`) compute digests from raw objects in memory. Optional hook paths (`enable` / `enable --stamp-commits`) use a strictly local BLAKE3-checksummed `<common_dir>/bolt-cache` bound to immutable packfile hashes and file fingerprints (`GIT_BOLT_NO_CACHE=1` disables it). Metadata reads (`tree`, `commit`, `tag`, `FETCH_HEAD`) and hook stdin are capped at 64 MiB.

## Clearing objects from a rejected fetch

Stock `git fetch` writes received objects (loose or packed) into `.git/objects` before the `reference-transaction` hook aborts the ref update. Because `git fetch` has no object quarantine, rejected objects stay dangling in `.git/objects` even though no ref moved.

In a collision scenario — where a malicious mirror served a colliding object under an honest SHA-1 that you did not yet hold locally — a subsequent `git fetch` from an honest remote would reuse that dangling local object and continue to fail verification until the local object store is cleared.

To purge unreachable loose and packed objects left behind by a rejected fetch:

```sh
git gc --prune=now --no-cruft
```

If the repository has `.keep` packs or you are uncertain whether any local ref or reflog already reaches the rejected objects, discard the clone and re-clone from an honest remote.

## Commitment scope and reliance boundaries

Before relying on a verified `b3_commit` digest in a release pipeline or policy gate, note what `git-bolt` binds and what requires separate authenticated evidence (normative details in [SPEC.md §5](SPEC.md#5-what-a-git-bolt-commitment-binds-and-reliance-boundaries)):

- **What `b3_commit` binds:** blob contents (`CTX_FILE`), canonical sorted trees (`CTX_DIR`), ordered parent `b3_commit` chains down to roots (unless stopped at `.git/shallow` under `allow_shallow = true`), non-stripped headers (`author`, `committer`, `encoding`, `change-id`, `mergetag`, custom headers), and exact commit message bytes. Submodule gitlinks bind an asserted `0x02 || sub_b3` (when `bolt-gitlink` is present, without verifying the submodule's own objects) or legacy `0x01 || sub_sha1` otherwise.
- **What `b3_commit` does NOT bind:** raw SHA-1 `tree`/`parent` IDs, `bolt-*` / `signet-*` headers, `gpgsig` / `gpgsig-sha256` signatures, annotated tag objects (peeled to the target commit), repository identity, branch identity, release-tag identity, or ordered-stack/review approvals.
- **Tying signatures/approvals to the verified commit:** Prefer signing an explicit attestation directly over `b3_commit` plus policy claims (repository, branch/tag, signer/key ID). If relying on legacy `gpgsig` on a Git commit, verify `gpgsig` and compute `b3_commit` from the **exact same raw commit object** read once by immutable OID, and note that a signature made before `bolt-*` headers existed directly covers SHA-1 `tree`/`parent` IDs.
- **Local inspection vs. host claims:** Verification describes only the local objects inspected during that run — never what a remote host serves to other clients or at other times. Claims about host behavior require host-authenticated evidence or independent transparency logs.
- **Recommended release pinning — digest-bound tags (`<tag>+blake3-<64-hex>`):** Pinning releases with tags like `v1.2.3+blake3-<64-hex>` ([ADVANCED.md](ADVANCED.md#digest-bound-ref-names-blake3-64-hex)) is valid Git + SemVer syntax and is enforced unconditionally on `git fetch`, `git bolt check`, and `git bolt fsck` even under default `bolt.missing = ignore`. Deliver the full `<tag>+blake3-<64-hex>` string over an authenticated channel (signed announcement, attestation, or pinned manifest) so both the human release label and the 256-bit BLAKE3 commitment are bound.

## Hash integrity vs. author authentication

git-bolt provides collision-resistant content integrity (BLAKE3), not author signatures:

- Knowing a commit's BLAKE3 ID guarantees that nobody can substitute different files or history under that ID. It does not prove who wrote the commit.
- For post-quantum or classical author signing alongside BLAKE3 integrity, use an external signing tool (such as GPG, SSH commit signing, or [git-signet](https://github.com/servil-software-factory/git-signet)); see [ADVANCED.md](ADVANCED.md) and those tools' documentation for details.
