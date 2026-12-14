# Proposal: Zero-Mutation `git-bolt` ("Anchors & Notebook")

> **Status: Implemented as the `git-bolt v2.0` default on `main`.**
> We wrote this design after listening closely to everyone who considered `git-bolt 1.x` and decided not to install it yet. Feedback and edge-case reports remain welcome on [`#113`](https://github.com/servil-software-factory/git-bolt/issues/113) or new issues.

## The Headline Change

**In this new design, inserting BLAKE3 hashes into commits (`git bolt enable`) is OFF by default and becomes an optional *advanced* feature.**

Out of the box, `git-bolt` will:
- **Never edit a commit** (commit IDs never change after `git commit`),
- **Never install write hooks into Git** (uninstalling or disabling breaks nothing),
- **Never require Git 2.56+** (works on Ubuntu 24.04's Git 2.43, stock macOS Apple Git 2.54, Windows, and IDEs hardcoding `/usr/bin/git`),
- **Never touch your signing key or ask for a second YubiKey tap**,
- **Never inject foreign headers into client repositories you don't own**,
- **Never require `issue_comment` + `contents: write` in CI** (runs with `permissions: contents: read` only, compatible with GitHub Merge, Squash, Rebase-and-merge, Merge Queues, bots, and cloud coding agents), and
- **Never rely on any new remote service, server, witness, quorum, or committee** (pure Git + local/CI math).

And it still protects you even if **attackers already know how to generate SHA-1 collisions that evade Git's built-in SHA1DC collision detector**.

---

## 1. Why People Held Back on `git-bolt 1.x`

Every major piece of non-adopter feedback traced back to one design choice in `git-bolt 1.0`–`1.3`: **editing every commit in-place right after `git commit` to insert `bolt-tree` and `bolt-parent` headers.**

That single choice created almost all of the real-world friction:

1. **Required Git ≥ 2.56** (blocking Ubuntu 24.04's Git 2.43, stock macOS Git 2.54, and IDEs hardcoding `/usr/bin/git`).
2. **Changed the commit ID right after `git commit`**, breaking scripts and coding agents that read `git commit`'s stdout and confusing first-time users.
3. **Invalidated commit signatures**, forcing `git-bolt` to re-sign commits with the user's signing key (privileged access + two physical hardware-key taps per commit).
4. **Injected extra headers into client repos** that consultants and contractors don't own.
5. **Broke on GitHub's "Rebase and merge"** (`#36`), which rewrites committer timestamps and invalidates child `bolt-parent` headers.
6. **Missed GitHub UI merges, bots, cloud coding agents, and Merge Queues**, forcing a `/bolt-merge` workflow with `issue_comment` + `contents: write` that strict CI policies reject.
7. **Sat in the write path of every ref update**, turning any bug or forgotten uninstall into workflow breakage across every repo (`#108`).
8. **Left GitHub Actions `uses: org/repo/...@<sha1>` pins uncovered** — often the exact place multi-repo teams rely most heavily on SHA-1.

---

## 2. The Core Realization: You Don't Need to Edit Commits to Hash the Whole History in BLAKE3

Even on a completely plain, untouched Git repository that has never heard of `git-bolt`, `git-bolt`'s canonical hash (`git-bolt-blake3-v1`, specified in [`SPEC.md`](SPEC.md)) computes a pure 256-bit BLAKE3 fingerprint from the bottom up with **SHA-1 completely left out**:

1. **Every file (`b3_file`):** BLAKE3 of the raw bytes of that file.
2. **Every folder (`b3_folder`):** BLAKE3 of the sorted list of items in that folder — each item's type/permissions, filename, and its **`b3_file` or `b3_folder` BLAKE3 hash** (never its SHA-1). Subfolders roll up into parent folders all the way to the top folder.
3. **Every commit (`b3_commit`):** BLAKE3 of the top folder's `b3_folder`, the previous commit's `b3_commit` (which recursively rolls up every earlier commit back to commit #1), and the commit's author, committer, timestamps, headers, and message.

Because it is a pure-BLAKE3 Merkle root over every file, folder, and past commit, swapping **even one byte of one file from years ago** (even with an identical SHA-1 that evades SHA1DC) changes `b3_commit` all the way up to the latest commit.

That means **one 64-character BLAKE3 hash recorded at a boundary you already sign or commit** protects every plain commit below it — with zero commit editing and zero external servers.

---

## 3. The New Default Design: Anchors & Notebook

### Part A — Anchors (put the BLAKE3 hash in places you already sign or commit)

#### 1. Signed BLAKE3 Tags (`git bolt tag -s`) — for your own repo's releases & checkpoints
Today, `git commit -S` and `git tag -s` only sign a 40-character SHA-1 pointer. If an attacker can produce a SHA1DC-evading file or folder collision, **a forged tree silently passes `git verify-commit` and `git tag -v`**.

With `git bolt tag -s v1.4.0`:
- `git-bolt` computes the 64-character `b3_commit` over the plain commit history and writes it into the tag message **before** calling stock `git tag -s`:
  ```text
  Release v1.4.0

  Bolt-Commit: blake3:<64-hex>
  ```
  *(Optionally also in the tag name as `v1.4.0+blake3-<64-hex>` via `--digest-name`; plain SemVer/Go/Actions tag names like `v1.4.0` keep working everywhere.)*
- Your GPG, SSH, or YubiKey signs the tag object (name + message + `Bolt-Commit`) in **one tap**.
- **One signed tag protects every plain commit below it** — whether created on GitHub's web UI, Squash, Rebase-and-merge, Merge Queue, bots, cloud coding agents, or old Git.
- Verifying with `git bolt tag --verify v1.4.0 --verify-sig` checks the cryptographic tag signature, confirms the tag ref name matches the signed `tag` line inside the tag object, and recomputes `b3_commit` over every file, folder, and ancestor commit back to root.

#### 2. Publisher-signed tag pins, `.bolt.lock`, & inline `# blake3:<64-hex>` (`git bolt check-pins`) — for GitHub Actions `uses:` pins, submodules & external repos
Teams already paste 40-character SHA-1 pins into `.github/workflows/*.yml`, `.gitmodules`, and manifests. `git bolt check-pins` verifies them under **`permissions: contents: read` only** using three composable options:

- **Publisher-signed tags (`--signed-tag-repo <owner/repo>[=<allowed_signers>]`, `--only-signed-tag-repos`, `--verify-tags`, `--allowed-signers <path>`):** Resolves the publisher's signed `Bolt-Commit: blake3:<64-hex>` tag pointing at the pinned SHA and verifies its signature + full `b3_commit` — zero consumer-side TOFU and 100% compatible with automatic Dependabot SHA bumps.
- **Dependabot-safe `.bolt.lock` (`git bolt pin-workflows --lockfile .bolt.lock --write`):** Keeps workflow YAML `# v4.2.2` comments untouched for Dependabot and stores third-party `(repo, sha) -> blake3` digests in `.bolt.lock` (so routine Dependabot bumps report `MISSING PIN` instead of a false collision alarm).
- **Bare-mirror CI cache (`--cache-dir <dir>` / `$GIT_BOLT_PIN_CACHE`):** Avoids redundant full clones across CI runs while refreshing/pruning `refs/tags/*` and recomputing BLAKE3 digests from raw objects on every check.

---

### Part B — Notebook (`git bolt scan` / `~/.local/share/git-bolt/notebook`)

For developers working across client repositories they don't control (on GitHub, Azure DevOps, GitLab, etc.) — or anyone who refuses to put write hooks into Git — `git-bolt` maintains a simple, local, **append-only key-value notebook** on your own computer:

- **Key:** `(kind, git_hash)` — e.g. `commit:<sha1-or-sha256>`, `tree:<sha1-or-sha256>`, `blob:<sha1-or-sha256>`
- **Value:** the canonical 256-bit BLAKE3 hash of that exact object (`b3_commit`, `b3_tree`, `b3_blob`)

Properties:
- **100% read-only toward Git:** never modifies `.git/objects`, `.git/config`, any commit, or any remote repo.
- **Zero hooks, zero Git 2.56 requirement, zero signing-key access, zero uninstall risk.** Works on Ubuntu 24.04 Git 2.43, stock macOS Apple Git 2.54, Windows, and VS Code `/usr/bin/git`.
- **Append-only collision detector:** never overwrites an existing key. If any commit, folder, or file SHA-1 you have ever written or fetched — in the same repo or across different client repos — ever reappears with a different BLAKE3 hash, `git-bolt` immediately raises a hard cryptographic collision alarm.
- **Compact:** ~60 bytes per entry (~6 MB for 100,000 objects).

---

### Part C — Per-Commit Headers (`git bolt enable`): Optional Advanced Mode (OFF by Default)

The existing `git-bolt 1.x` mode — installing Git 2.56+ native `[hook]` entries that stamp `bolt-tree` and `bolt-parent` headers into every commit — remains **100% supported and wire-compatible** (it computes the exact same frozen `git-bolt-blake3-v1` canonical hash).

The difference is positioning and defaults:
- **Default (`Anchors & Notebook`):** zero commit editing, zero write hooks, works on any Git version and any repo on Earth.
- **Advanced opt-in (`git bolt enable`):** for teams that own their repos, want per-commit carrying headers on every push, and accept the Git 2.56+ hook and fast-forward merge discipline documented in [`README.md`](README.md) and [`ADVANCED.md`](ADVANCED.md).

---

## 4. How This Maps to the Feedback We Received

| Friction point reported | `git-bolt 1.x` default (commit-mutating hooks) | Proposed default (Anchors & Notebook) |
|---|---|---|
| Ubuntu 24.04 Git 2.43 / macOS Git 2.54 / IDE `/usr/bin/git` | Blocked (requires Git ≥ 2.56) | **Works on Git 2.0+ and any IDE** |
| Post-commit SHA-1 rewrite breaking agents & stdout scrapers | Rewrites `HEAD` after `git commit` | **Commits are never edited; IDs never change** |
| Hardware-key double touch & touching signing keys | Required `bolt.resign` | **1 tap on `git bolt tag -s`; never touches keys on commits** |
| Foreign headers in client repos you don't own | Blocked (`--global` stamps all repos) | **Notebook is 100% local & read-only; zero remote traces** |
| GitHub "Rebase and merge" breaking chains (`#36`) | Broke multi-commit PR chains | **Unaffected — commits stay plain; tags anchor the merged result** |
| GitHub UI merges, bots, cloud agents, Merge Queues, no `contents: write` | Needed `/bolt-merge` (`contents: write`) | **Covered from the next signed checkpoint tag down (`contents: read` CI); commits after the latest tag anchor on the next tag or scan** |
| GitHub Actions `uses: org/repo/...@<sha1>` pins | Uncovered | **Covered by `git bolt check-pins` + `# blake3:<64-hex>`** |
| Uninstall or bug breaking Git across repos (`#108`) | Write hooks ran on every ref update | **No write hooks by default; uninstall leaves Git untouched** |
| Installing Rust (`rustc` / `cargo`) | Fixed in `#112` (prebuilt binaries) | **Standalone prebuilt binaries + pure-CI read-only check** |
| Reliance on a new remote server / witness / quorum | None | **None — 100% local & Git-native** |

---

## 5. Threat Model & Honest Limits (Assuming Live SHA1DC-Evading Collisions)

Assume an attacker can already generate two distinct Git objects $A \neq B$ with $\text{SHA1}(A) = \text{SHA1}(B)$ that pass Git's SHA1DC detector undetected.

### What Anchors & Notebook catches
- **Retroactive swaps anywhere in history:** swapping any file, folder, or past commit under a SHA-1 collision below a signed BLAKE3 tag, `# blake3:` pin, `.bolt.lock` checkpoint, or previously recorded notebook entry fails verification closed.
- **SHA1DC collisions fooling signed tags (`git tag -s`):** closed completely because the tag signature covers `Bolt-Commit: blake3:<64-hex>` over the entire plain-commit history.
- **Upstream/maintainer/mirror swaps of pinned GitHub Actions (`uses: ...@<sha1>`) or submodules:** caught by `git bolt check-pins` against `# blake3:<64-hex>` / `.bolt.lock`.
- **Split-view attacks across reviewers and consumers** whenever *any* BLAKE3 anchor (a signed tag, a `# blake3:` pin, a `.bolt.lock` update, or a reviewer's `git bolt id`) passes from the reviewed copy to the consumer through Git/GitHub.

### What remains outside it (honest boundaries)
- **Simultaneous Day-0 split-view with zero shared BLAKE3 hash:** because there is intentionally no remote transparency server or witness quorum, if an attacker crafts colliding $(A, B)$ upfront, serves benign $A$ to Alice and malicious $B$ to Bob at the same time, and **no** BLAKE3 anchor (signed tag, `# blake3:` pin, `.bolt.lock`, or shared `git bolt id`) ever passes from Alice's side to Bob's side, Bob's machine has no way to know what Alice saw. The instant any BLAKE3 anchor crosses from Alice to Bob through Git/GitHub, the split-view is caught.
- **Reusable workflows & host-side execution on GitHub-hosted runners:** For job-level reusable workflows (`uses: org/repo/.github/workflows/ci.yml@<sha>`), GitHub fetches the workflow directly without placing it under `_actions/`, so `git bolt check-pins` verifies a separate fetch of the repository at that SHA rather than inspecting the exact bytes the runner executed internally. If GitHub's own backend is actively malicious and runs a targeted single-runner split-view on GitHub-hosted runners, GitHub already controls runner execution without needing a SHA-1 collision (self-hosted runners + `check-pins` narrow that further).
- **Human security audit:** `git-bolt` is still young and has not yet undergone an independent human security audit (see [`QUALITY.md`](QUALITY.md)).

---

## 6. Feedback Wanted

If you looked at `git-bolt` earlier and passed on it:
1. Would **Anchors (`tag -s`, `check-pins`) + read-only Notebook**, with commit-mutating hooks **off by default**, actually fit your workflow?
2. Which of the three pieces (`git bolt tag -s`, `git bolt check-pins` for Actions/submodules, or the read-only local `notebook`) would be most useful to you first?
3. What friction, edge case, or threat-model gap still stops you?
