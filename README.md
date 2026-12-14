# git-bolt v2

A file can keep its name and change its contents. A SHA-1 collision lets it keep its Git object ID, too.

`git-bolt` remembers a second number: the 256-bit BLAKE3 digest of what you saw.

## Protect yourself in 30 seconds

On **Git 2.56 or later**, run these two commands once:

```sh
cargo install git-bolt --locked
git bolt enable
```

Every ordinary `git fetch`, `git pull`, and `git clone` now checks the commits that arrive. If one has changed under an object ID you've seen before, `git-bolt` aborts the reference update.

The setting is global. No commit changes. No signature breaks. Nobody else on your team has to install a thing.

**On older Git**, install as above, then run this in a repository you use:

```sh
git bolt scan
```

That records what you have today. From now on, use `git bolt fetch` in place of `git fetch`. It runs the ordinary Git fetch and checks the result immediately afterward. No hooks required.

Prefer a binary? [GitHub Releases](https://github.com/servil-software-factory/git-bolt/releases) has reproducible builds for Linux, macOS, and Windows.

**That's enough. You can stop reading here and get back to work.** The rest of this page is for the day you publish a release or pin an action.

## Tomorrow morning

Suppose you wake up to this headline:

> Attackers slip malware into Git repositories worldwide. New SHA-1 collisions evade SHA1DC.

Yesterday you ran `git bolt scan` and recorded every commit, tree, and blob in your repository. You also signed a release with `git bolt tag`. A thousand people took a copy.

This morning someone offers you a different blob under yesterday's SHA-1. Your Notebook says it isn't the same blob. `git bolt verify` fails before you build a thing.

What about the thousand people? They don't need your local record. Your signature covers a BLAKE3 digest of the entire release tree. Even a newcomer with a shallow clone can check every file against it.

**You can recognize a substitution because you saw the original. Your readers can recognize it because you signed the original.**

Neither of you has to wait for a list of affected repositories.

## What your machine remembers

The local record is called the **Notebook**. It's append-only, split into 256 files:

```text
~/.local/share/git-bolt/notebook/<00..ff>.tsv
```

The Notebook holds BLAKE3 digests for commits, trees, and blobs. A tag is never a Notebook key; a tag is checked through the anchors it carries.

`git bolt enable` installs a read-only `reference-transaction` hook. It leaves `core.hooksPath` alone and never rewrites a commit.

The hook does three things as Git updates references:

- **Commits.** It records each arriving commit in the Notebook and checks it against any earlier record. Has a commit changed under an old object ID?
- **Anchored tags.** Does the release still match the BLAKE3 digests in its tag?
- **Carrying chains.** Where commits carry BLAKE3 headers, do their trees and parents still match?

Three commands go further. `git bolt scan`, `git bolt fetch`, and `git bolt verify` also record every reachable tree and blob. Run `git bolt scan` once in each checkout you care about.

To check the Notebook, anchored tags, and workflow pins in one pass, run:

```sh
git bolt verify
```

The first time you see an object, the Notebook has nothing to compare it with. If that first copy already contains malware, recording it won't tell you so. A signed release gives you an independent point of comparison.

See [The Anchor and the Notebook](ANCHOR-AND-NOTEBOOK.md) for how the two work together.

## Publish a release

One command per release:

```sh
git bolt tag v1.4.0
```

By default, `git-bolt` calls `git tag -s`. The tag name is plain SemVer. The signature covers two trailers in the tag body:

```text
Bolt-Tree: blake3:<64-hex>
Bolt-Commit: blake3:<64-hex>
```

**`Bolt-Tree`** covers the exact checkout tree. A reader with a `--depth=1` clone can check it in milliseconds.

**`Bolt-Commit`** covers the commit and its entire ancestry. It's a Merkle root that reaches back to every root commit in the repository.

Both digests go in the tag. Neither goes in a commit. Keep using GitHub's merge button, Squash, Rebase and merge, Merge Queues, and Dependabot. Your colleagues keep working as before.

Use `--digest-name` if you want the digest in the tag name, or `--unsigned` to make an unsigned tag.

### Check a release

```sh
git bolt verify tag v1.4.0               # with the full history
git bolt verify tag v1.4.0 --tree-only   # with a shallow clone
```

Both commands hand the signature to Git's own `git verify-tag`, then check the BLAKE3 digests in scope. `--tree-only` leaves ancestry unchecked. It still checks the signature.

For an unsigned tag, add `--allow-unsigned` to check the digests alone. That tells you whether the contents match the tag, not who made the tag.

## Protect GitHub Actions pins

You pin an action to a full Git SHA so tomorrow's build will run today's code. A collision can defeat that precaution without changing a single line of YAML.

`git-bolt` keeps the second digest beside the workflows, in two files:

| File | Who writes it | What it holds |
| --- | --- | --- |
| `.bolt/policy` | You | Which actions to check and how |
| `.bolt/pins.lock` | `git bolt lock` | The BLAKE3 digest for each pinned SHA |

Your `.github/workflows/*.yml` files stay untouched. No inline `# blake3:` comments for Dependabot to work around.

### 1. Write the policy

Here's a `.bolt/policy` for a project that pins `actions/checkout` and requires signed release tags for an in-house action:

```text
# git-bolt-policy-v2
unlisted = error
pin actions/checkout tree
signed-tag example/build-action tree
```

Replace `example/build-action` with your own action, or omit that line.

| Rule | Meaning |
| --- | --- |
| `unlisted = error` | Report an action with no rule. |
| `unlisted = ignore` | Skip actions with no rule. |
| `pin <owner/repo> [tree\|commit]` | Check the workflow SHA against its locked digest. |
| `signed-tag <owner/repo> [tree\|commit]` | Require a signed tag and check its BLAKE3 anchor. |

`tree` is the default. Choose `commit` to check the full history.

### 2. Record the pins

```sh
git bolt lock
```

Review and commit `.bolt/policy` and `.bolt/pins.lock`. The lockfile begins with `# git-bolt-pins-v2`. Each record has three tab-separated fields:

```text
<owner/repo>	<sha>	(tree|commit):blake3:<64-hex>
```

`git bolt lock` adds new workflow SHAs and prunes those no longer in use. It **refuses to overwrite a different digest for an existing SHA** and exits with code `2`.

### 3. Check the pins in CI

Run this before the build uses the actions:

```sh
git bolt verify pins
```

By default, `git-bolt` looks up tags with `git ls-remote --tags` and fetches at `--depth=1` into a temporary directory. It checks `Bolt-Tree` without keeping a mirror or fetching years of history.

Use `--full-history` to check `Bolt-Commit` instead, or select `commit` for individual actions in the policy. Use `--personal` to add rules from `.git/bolt/policy` and `~/.config/git-bolt/policy` to the project's rules.

### When Dependabot opens a pull request

| Exit | Meaning | What to do |
| --- | --- | --- |
| `0` | Verified | Proceed. |
| `1` | Missing pin, unlisted action, or unpinned ref | Review the change. For a routine SHA bump, run `git bolt lock` and commit the updated lockfile. |
| `2` | **Collision or digest mismatch** | Stop the build. Investigate before accepting the object. |

A new SHA needs a new entry. An old SHA with new contents needs an explanation.

## Scope and limits

`git-bolt` adds 256-bit BLAKE3 collision resistance to ordinary Git repositories. It works with both SHA-1 and native SHA-256 repositories.

It detects substitutions in commits, trees, blobs, anchored tags, and CI workflow pins, including SHA-1 collisions that evade SHA1DC, wherever it has a prior digest or an anchor to check.

It can't tell you whether the original code was sound or whether a signer was authorized to publish it. You decide whose signatures to accept. Git handles SSH, OpenPGP, and X.509 authentication. `git-bolt` keeps no signing keys and manages no key files.

There's no `git-bolt` server and no transparency log. Your Notebook stays on your machine.

The Rust CLI uses `#![forbid(unsafe_code)]` and has no external runtime dependencies beyond `blake3-servil-core`.

## Command reference

| Command | Purpose |
| --- | --- |
| `git bolt enable` | Enable automatic checks globally on Git 2.56+. |
| `git bolt disable` | Turn off automatic checks. |
| `git bolt verify` | Check the Notebook, anchored tags, and workflow pins. Use `verify pins`, `verify tag <name>`, or `verify history` for a narrower check. |
| `git bolt tag <name>` | Create a release tag with tree and commit anchors. |
| `git bolt lock` | Update `.bolt/pins.lock` from the workflows. |
| `git bolt scan` | Record a repository's commits, trees, and blobs in the Notebook. |
| `git bolt fetch` | Run `git fetch`, then verify the result. |
| `git bolt id` | Print a BLAKE3 digest: `--commit` (default) or `--tree`. |
| `git bolt status` | Show the current `git-bolt` status. |
| `git bolt doctor` | Diagnose setup problems. |

The 1.x aliases `check`, `fsck`, `policy`, and `coverage` still work.

For repositories that require every new commit to carry its own evidence, `git bolt enable --stamp-commits` adds `bolt-tree` and `bolt-parent` headers to each commit. This is **off by default**. See [Advanced use and organization rulesets](ADVANCED.md).

## Further reading

- [The Anchor and the Notebook](ANCHOR-AND-NOTEBOOK.md)
- [Specification](SPEC.md)
- [Security](SECURITY.md)
- [Quality and testing](QUALITY.md)
- [Advanced use](ADVANCED.md)
- [Changelog](CHANGELOG.md)
- [jj-bolt for Jujutsu users](https://github.com/servil-software-factory/jj-bolt)
