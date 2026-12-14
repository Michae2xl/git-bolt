# git-bolt

**git-bolt 2.0 — Anchors & Notebook**

**git-bolt** adds 256-bit BLAKE3 integrity protection to ordinary Git repositories without rewriting a single commit, upgrading Git, or running an external server. In its default mode it also leaves `.git/config`, hooks, and `.git/objects` alone.

## Why this exists

Git can sign tags. CI can pin GitHub Actions by commit. `git clone` and `git fetch` can move exact object IDs around. In most repositories, those IDs are still SHA-1.

SHA-1 is broken. Git ships SHA1DC, which blocks *known* collision techniques. If someone finds a collision method that slips past SHA1DC, familiar safety habits can fail quietly:

- `git commit -S` and `git tag -s` still point at commits named by SHA-1.
- `uses: owner/repo@<sha1>` is still a SHA-1 pin.
- ordinary clones and fetches still accept SHA-1 objects.

If two different Git objects can share the same SHA-1 and pass SHA1DC, the 40-hex name can stay the same while the content changes.

Git's native SHA-256 format is the long-term fix, and you should migrate when you can. Until then — and right alongside SHA-256 after you migrate — `git-bolt` gives you a SHA-1-free 256-bit BLAKE3 ID for the same history in plain Git repos.

The design is simple: keep Git history untouched, put the BLAKE3 ID in places you already sign or commit, and keep a local append-only record of what your machine has seen.

## Quickstart (30 seconds, any Git version, zero commit editing)

No Rust toolchain is required. Standalone prebuilt binaries are published on the [Releases page](https://github.com/servil-software-factory/git-bolt/releases), or Rust users can run `cargo install git-bolt --locked`.

Once `git-bolt` is on your `PATH`, Git discovers it automatically as `git bolt`. Run it in any ordinary Git repository — Ubuntu 24.04's Git 2.43, stock macOS Apple Git, Windows, or any IDE:

```sh
# 1. Audit commits, trees, blobs, anchored tags, and workflow pins
git bolt audit

# 2. Fetch safely and verify every fetched object immediately (works on any Git version)
git bolt fetch origin

# 3. Cut a signed release or checkpoint tag anchored with a 256-bit BLAKE3 hash
git bolt tag -s v1.4.0 -m "Release v1.4.0"

# 4. Pin GitHub Actions `uses: owner/repo@<sha>` lines with `# blake3:<64-hex>` and verify them in CI
git bolt pin-workflows --write
git bolt check-pins
```

In this default mode, nothing in your commit history changed. Commit hashes stayed identical. No hook settings were written to `.git/config`. Uninstalling `git-bolt` leaves Git untouched.

One engineer can start using it today; everyone else can keep using plain Git. The shared protection appears when a BLAKE3 anchor crosses a boundary: a signed tag, a workflow pin, a `.bolt.lock` entry, or a shared `git bolt id`.

## How it works: Anchors & Notebook

`git-bolt` computes a pure 256-bit BLAKE3 Merkle hash (`git-bolt-blake3-v1`) from the repository content itself, leaving SHA-1 out completely:

1. **Every file:** BLAKE3 of the file's raw bytes.
2. **Every folder:** BLAKE3 of the sorted entries in that folder — mode, name, and each child's **BLAKE3 hash** (never its SHA-1).
3. **Every commit:** BLAKE3 of the root folder's BLAKE3 hash, each parent commit's BLAKE3 hash (recursively all the way back to the root commit), and the commit's author, committer, timestamps, headers, and message.

Change one byte in one file from five years ago and the BLAKE3 commit ID changes all the way up to `HEAD` — even if a crafted SHA-1 collision leaves the Git object name unchanged. Convert a repository from SHA-1 to SHA-256 with `git fast-export --all | git fast-import`, and you get the **exact same** 64-character BLAKE3 commit ID.

Run `git bolt id` to print that canonical 64-hex BLAKE3 commit ID for any revision.

That one 64-character BLAKE3 hash binds the entire history beneath it. `git-bolt v2.0` uses it in two ways:

### 1. Anchors — BLAKE3 IDs that leave your machine

Anchors are the part other people or systems can verify later.

- **Signed BLAKE3 tags (`git bolt tag -s <name> [<rev>]`):** `git-bolt` computes the canonical BLAKE3 hash of the plain commit history and writes `Bolt-Commit: blake3:<64-hex>` into the tag message *before* invoking stock `git tag -s`. Your SSH, GPG, or YubiKey signs the tag name, message, and BLAKE3 hash in one tap. Plain SemVer tag names like `v1.4.0` keep working with Go modules, GitHub Actions, and package managers. Pass `--digest-name` if you also want `v1.4.0+blake3-<64-hex>`. One signed tag protects every plain commit beneath it — whether created locally, via GitHub Squash, Merge, Rebase-and-merge, Merge Queues, bots, or cloud coding agents. Verify with `git bolt tag --verify v1.4.0 --verify-sig`.
- **Publisher-signed tags, `.bolt.lock`, and inline `# blake3:<64-hex>` pin checks (`git bolt check-pins`):** Teams already paste 40-character SHA-1 pins into `.github/workflows/*.yml` (`uses: owner/repo@<sha>`) and dependency manifests. Two verification modes work side by side under **`permissions: contents: read` only**:
  - **Publisher-signed tags (zero TOFU, Dependabot-safe):** If an upstream repo signs releases with `git bolt tag -s`, pass `--signed-tag-repo <owner/repo>[=<allowed_signers>]` (or `--verify-tags` for all pins; add `--only-signed-tag-repos` to enforce only listed publishers without touching third-party pins). `git bolt check-pins` resolves the signed `Bolt-Commit: blake3:<64-hex>` tag pointing at the pinned SHA, checks its cryptographic signature against that publisher's signers file, and recomputes `b3_commit` — so Dependabot SHA bumps verify automatically with no comment edits. *(Note: GitHub Dependabot holds new releases back 3 days by default unless `cooldown` is configured.)*
  - **`.bolt.lock` (recommended for third-party actions with Dependabot) & inline `# blake3:<64-hex>`:** Putting `# blake3:` inline on a third-party `uses:` line breaks Dependabot's version-comment updater. Prefer `git bolt pin-workflows --lockfile .bolt.lock --write`, which keeps workflow YAML comments clean (`# v4.2.2`), omits `--signed-tag-repo` entries, and keys third-party digests by `(repo, sha)` in `.bolt.lock` — so routine Dependabot SHA bumps report `MISSING PIN` rather than a false collision alarm.
  - **CI mirror caching (`--cache-dir <dir>` / `$GIT_BOLT_PIN_CACHE`):** Reuses bare Git mirrors across runs to avoid redundant full clones while still refreshing and pruning `refs/tags/*` on every signed-tag check and recomputing canonical BLAKE3 digests and signatures from raw objects.
- **Shared BLAKE3 IDs (`git bolt id`):** For ad hoc comparison between two clones, two mirrors, or a SHA-1 repo and its SHA-256 conversion, `git bolt id` gives you the same canonical BLAKE3 commit ID without creating a tag.

### 2. Notebook — an append-only memory on your machine

The notebook is local memory, not repository state.

- **Local notebook (`git bolt scan`, `git bolt fetch`, `git bolt watch`):** Records every `(object-kind, git-oid) -> blake3` mapping you have ever written or fetched in `~/.local/share/git-bolt/notebook.tsv` (protected by an exclusive file lock and atomic writes).
- **Read-only toward Git:** Never edits commits, `.git/objects`, or `.git/config`, and leaves zero traces in client or open-source repositories you do not own.
- **Collision detector:** Never overwrites an existing entry. If any commit, tree, or blob SHA-1 you saw before — in the same repository or across different repositories — ever reappears with a different BLAKE3 digest, `git-bolt` stops and raises a collision alarm.
- **Background alerting:** `git bolt watch` logs alerts to `~/.local/share/git-bolt/ALERTS.log`.

## Story: Maya, Sam, and Dana

Suppose three engineers share a GitHub repository.

- **Monday:** Maya installs `git-bolt` and runs `git bolt watch ~/src/app` in the background, or just uses `git bolt fetch` and `git bolt audit`. She never touches `.git/config`, never changes a commit SHA, and works across client repositories on Git 2.43 without asking anyone's permission.
- **Tuesday:** Sam opens a pull request. GitHub's Merge Queue squashes and merges it, and a bot bumps a workflow action. Sam has never heard of `git-bolt`. Nothing breaks.
- **Wednesday:** Dana cuts `v1.4.0` with `git bolt tag -s v1.4.0 -m "Release v1.4.0"` — one YubiKey tap — and runs `git bolt pin-workflows --write` on `.github/workflows/ci.yml`. Their CI runs `git bolt audit --read-only` with `permissions: contents: read`.
- **Months later:** Investigators announce that SHA1DC-evading SHA-1 collisions have been exploited in the wild. Maya, Dana, and every downstream consumer already have signed BLAKE3 release tags, BLAKE3-pinned workflow dependencies, and local append-only notebooks recording every commit, tree, and blob they ever touched. Any retroactive file, tree, or commit swap beneath those anchors fails closed immediately.

That is the point of v2.0: one person can start early, the repository stays plain Git, and later anchors make the protection portable.

## Read-only CI (`permissions: contents: read`)

Add a read-only check to GitHub Actions — zero `contents: write`, zero `issue_comment` triggers, compatible with GitHub Merge Queues and every merge strategy:

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@<pinned-sha> # blake3:<64-hex>
    with:
      fetch-depth: 0
  # Install and verify the git-bolt binary's SHA-256 digest from Releases, then:
  - run: git bolt audit --read-only
```

To verify only workflow and `.bolt.lock` pins without scanning full repo history, run `git bolt check-pins`. To also check cryptographic signatures on anchored tags in CI, configure your `allowed_signers` / GPG keyring and pass `--verify-sig`.

## Install

### Option A: Prebuilt standalone binary (no Rust required)

Download the reproducible standalone binary and its `.sha256` / `.b3` sidecar for your platform (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, or `x86_64-pc-windows-gnu.exe`) from the [GitHub Releases page](https://github.com/servil-software-factory/git-bolt/releases), verify the digest, and put `git-bolt` (or `git-bolt.exe`) on your `PATH`.

*(Prebuilt binaries are not Authenticode- or codesign-signed; always verify the published SHA-256 or BLAKE3 digest before running them.)*

### Option B: Build from source (Rust stable, edition 2024)

```sh
cargo install git-bolt --locked
```

Or from a local checkout:

```sh
cargo install --path . --locked
```

If something looks odd, run `git bolt doctor` to inspect Git version, hooks, policy, and repo state.

## Everyday commands

```sh
git bolt audit [--read-only] [--verify-sig] [--skip-pins]         # run notebook scan + anchor tags + pin checks
git bolt scan [--notebook <path>] [--no-shallow] [--read-only]    # read-only notebook scan of all refs & FETCH_HEAD
git bolt fetch [--read-only] [--verify-sig] [--] <git-fetch-args> # stock git fetch + immediate verification
git bolt watch [<repo>...] [--interval <secs>] [--once]           # read-only background ref watcher -> ALERTS.log
git bolt tag -s <name> [<rev>] [-m <msg>] [--digest-name]         # create signed BLAKE3 anchor tag
git bolt tag --verify <tag> [--verify-sig] [--strict]             # verify an anchor or digest-bound tag
git bolt tag --verify-all [--only-digest-bound] [--verify-sig]    # verify all BLAKE3 tags in the repo
git bolt pin-workflows [<path>...] [--write] [--update]           # compute/write `# blake3:` workflow pins
git bolt check-pins [<path>...] [--lockfile <path>] [--verify-tags] [--signed-tag-repo <owner/repo>] [--allowed-signers <path>] [--cache-dir <dir>]  # verify workflow & `.bolt.lock` BLAKE3 pins
git bolt id [<rev>]                                               # print canonical 64-hex BLAKE3 commit ID
git bolt doctor                                                   # inspect Git version, hooks, policy, repo state
```

Run `git bolt <command> --help` for every option.

## Optional hooks & advanced per-commit stamping (OFF by default)

You do not need hooks to use `git-bolt v2.0`. If you run **Git 2.56 or newer** and want automatic checks on every stock `git fetch`, you can opt in.

- **Read-only fetch hook (`git bolt enable`):** Installs a single native Git 2.56+ `reference-transaction` hook (`hook.bolt-ref-tx`). It verifies incoming anchored tags and carrying chains automatically on `git fetch`, **never rewrites any commit**, and leaves `core.hooksPath`, Husky, and `pre-commit` untouched.
- **Per-commit `bolt-*` header stamping (`git bolt enable --stamp-commits`):** Enables the classic `1.x` mode that attaches `bolt-tree` and `bolt-parent` headers to every commit you create. It uses the exact same frozen `git-bolt-blake3-v1` canonical format and remains 100% supported for teams that own their repositories and want carrying headers on every commit. See [ADVANCED.md](ADVANCED.md) for trade-offs (Git 2.56+ requirement, post-commit SHA update, hardware-key double touch when re-signing, fast-forward merge discipline, and strict `bolt.missing = error` policy).
- **Disable cleanly (`git bolt disable`):** Removes all `hook.bolt-*` config entries.

## Threat model and honest limits

Assume an attacker can already generate two distinct Git objects with the same SHA-1 hash that pass SHA1DC undetected.

### What git-bolt catches

- **Retroactive swaps anywhere in history:** Swapping any file, folder, or past commit beneath a signed BLAKE3 anchor tag, `# blake3:` pin, `.bolt.lock` entry, carrying commit, or previously recorded local notebook entry fails verification closed.
- **Colliding trees hiding behind signed Git tags (`git tag -s`):** Caught because the signature covers `Bolt-Commit: blake3:<64-hex>` over the entire plain-commit history.
- **Swapped upstream GitHub Actions (`uses: ...@<sha1>`) or submodule pins:** Caught by `git bolt check-pins` against `# blake3:<64-hex>` and `.bolt.lock`.
- **Split-view attacks between reviewers and consumers** as soon as *any* BLAKE3 anchor (signed tag, `# blake3:` pin, `.bolt.lock` update, or shared `git bolt id`) passes from one side to the other.

### What remains outside it

- **Day-0 simultaneous split-view with no shared BLAKE3 anchor:** `git-bolt` intentionally uses no remote transparency server, witness, or quorum. If an attacker prepares colliding objects A and B upfront, serves A to Alice and B to Bob simultaneously, and *no* BLAKE3 anchor ever crosses between them, Bob's machine cannot know what Alice saw until an anchor does cross.
- **Reusable workflows & GitHub-hosted CI backends:** For job-level reusable workflows (`uses: org/repo/.github/workflows/ci.yml@<sha>`), GitHub does not check the reusable workflow out under `_actions/`, so `git bolt check-pins` verifies a separate fetch of the repository at that SHA (catching upstream, mirror, and collision swaps) rather than inspecting the internal bytes executed by GitHub's runner. If a hosted CI provider's own backend is malicious, it already controls runner execution without needing a SHA-1 collision.
- **Partial clones and shallow grafts:** Partial clones (`--filter=...`) are refused (`GIT_NO_LAZY_FETCH=1`); shallow clones cannot verify ancestry past `.git/shallow` grafts (pass `--no-shallow` to require full history).
- **Independent human security review:** `git-bolt` was written mostly by AI agents under human direction, verified with machine-checked Lean 4 proofs of the canonical core, planted-fault self-tests, and repeated cross-family AI audits. An independent human security review has not yet been performed (see [QUALITY.md](QUALITY.md)).

## Documentation

- [ANCHOR-AND-NOTEBOOK.md](ANCHOR-AND-NOTEBOOK.md) — design rationale for v2.0 zero-mutation defaults and how each v1.x friction point was resolved.
- [ADVANCED.md](ADVANCED.md) — optional per-commit stamping (`--stamp-commits`), `bolt.missing` enforcement, digest-bound (`+blake3-`) and signet-bound (`.blincs-`) identifiers, and moving to a pure-BLAKE3 store.
- [DESIGN.md](DESIGN.md) — problem statement, why transparent adoption matters, and the SHA-1-free canonical object model.
- [SPEC.md](SPEC.md) — normative byte formats, context strings, headers, verification rules, and reliance boundaries.
- [SECURITY.md](SECURITY.md) — full threat model and vulnerability reporting.
- [QUALITY.md](QUALITY.md) — dependencies, compiler checks, causal testing, planted-fault controls, and verification status.
- [CONTRIBUTING.md](CONTRIBUTING.md) — prerequisites, development workflow, and required checks.

## License

Dual-/multi-licensed under your choice of [MIT](LICENSE-MIT), [Apache-2.0](LICENSE-APACHE), [TGPPL-1.0](LICENSE-TGPPL), or [BOSL-1.0](LICENSE-BOSL.txt).
