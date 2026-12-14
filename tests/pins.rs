include!("../tools/require_nextest.rs");

use git_bolt::git::resolve_real_git;
use git_bolt::pins::LOCKFILE_HEADER;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-pins-test-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(resolve_real_git().unwrap())
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Pin Test")
        .env("GIT_AUTHOR_EMAIL", "pin@example.org")
        .env("GIT_COMMITTER_NAME", "Pin Test")
        .env("GIT_COMMITTER_EMAIL", "pin@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = git(dir, home, args);
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn bolt(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-bolt"))
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .output()
        .unwrap()
}

fn file_url(p: &Path) -> String {
    let s = p.to_str().unwrap().replace('\\', "/");
    if s.starts_with('/') { format!("file://{s}") } else { format!("file:///{s}") }
}

fn make_remote_repo(root: &Path, home: &Path, name: &str, sha256: bool) -> (PathBuf, String, String) {
    let work = root.join(format!("{name}-work"));
    let bare = root.join(format!("{name}.git"));
    fs::create_dir_all(&work).unwrap();
    if sha256 {
        git_ok(&work, home, &["init", "--object-format=sha256", "-b", "main"]);
    } else {
        git_ok(&work, home, &["init", "-b", "main"]);
    }
    fs::write(work.join("action.yml"), b"name: Demo Action\nruns:\n  using: composite\n").unwrap();
    git_ok(&work, home, &["add", "action.yml"]);
    git_ok(&work, home, &["commit", "-m", "v1"]);
    let sha = git_ok(&work, home, &["rev-parse", "HEAD"]).trim().to_owned();
    let b3_out = bolt(&work, home, &["id", "HEAD"]);
    assert!(b3_out.status.success(), "id failed: {}", String::from_utf8_lossy(&b3_out.stderr));
    let b3 = String::from_utf8_lossy(&b3_out.stdout).trim().to_owned();

    git_ok(root, home, &["clone", "--bare", "--quiet", work.to_str().unwrap(), bare.to_str().unwrap()]);
    (bare, sha, b3)
}

#[test]
fn pin_workflows_and_check_pins_round_trip_and_fail_closed_on_mismatch_or_floating() {
    let root = temp_dir("e2e");
    let home = root.join("home");
    let consumer = root.join("consumer");
    let wf_dir = consumer.join(".github").join("workflows");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&wf_dir).unwrap();

    let (bare, sha, b3) = make_remote_repo(&root, &home, "shared-action", false);
    let map_arg = format!("my-org/shared-action={}", file_url(&bare));

    let wf = wf_dir.join("ci.yml");
    fs::write(
        &wf,
        format!(
            "name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: my-org/shared-action@{sha} # v1.0.0\n      - uses: ./local-step\n"
        ),
    )
    .unwrap();

    // 1. Before pinning, `check-pins` fails closed on missing `# blake3:`.
    let missing = bolt(&consumer, &home, &["check-pins", "--map", &map_arg]);
    assert!(!missing.status.success(), "missing blake3 pin must fail closed");
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing `# blake3:<64-hex>` pin"));

    // 2. `pin-workflows --write` adds `# blake3:<64-hex>` while preserving `# v1.0.0`.
    let pinned = bolt(&consumer, &home, &["pin-workflows", "--write", "--map", &map_arg]);
    assert!(pinned.status.success(), "pin-workflows failed: {}", String::from_utf8_lossy(&pinned.stderr));
    let wf_txt = fs::read_to_string(&wf).unwrap();
    assert!(wf_txt.contains(&format!("# v1.0.0 blake3:{b3}")), "wf={wf_txt}");

    // 3. `check-pins` now passes cleanly!
    let ok = bolt(&consumer, &home, &["check-pins", "--map", &map_arg]);
    assert!(ok.status.success(), "check-pins failed: {}", String::from_utf8_lossy(&ok.stderr));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("1 pin(s) verified"));

    // 4. Tamper with the pinned BLAKE3 (simulating a SHA1DC-evading collision swap) -> MUST FAIL CLOSED!
    let wrong_b3 = "0".repeat(64);
    assert_ne!(b3, wrong_b3);
    fs::write(&wf, wf_txt.replace(&b3, &wrong_b3)).unwrap();
    let bad = bolt(&consumer, &home, &["check-pins", "--map", &map_arg]);
    assert!(!bad.status.success(), "mismatched pin must fail closed");
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(bad_err.contains("PIN MISMATCH / POSSIBLE COLLISION"), "stderr={bad_err}");

    // `pin-workflows --write` without `--update` refuses to overwrite a mismatched pin!
    let refuse = bolt(&consumer, &home, &["pin-workflows", "--write", "--map", &map_arg]);
    assert!(!refuse.status.success(), "pin-workflows must refuse to overwrite mismatch without --update");

    // 5. Floating `@v4` ref fails closed by default, allowed only with `--allow-unpinned`.
    fs::write(&wf, "name: CI\njobs:\n  b:\n    steps:\n      - uses: my-org/shared-action@v4\n").unwrap();
    assert!(!bolt(&consumer, &home, &["check-pins", "--map", &map_arg]).status.success());
    assert!(bolt(&consumer, &home, &["check-pins", "--allow-unpinned", "--map", &map_arg]).status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn check_pins_verifies_bolt_lockfile_for_sha1_and_sha256_remotes() {
    let root = temp_dir("lockfile");
    let home = root.join("home");
    let consumer = root.join("consumer");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&consumer).unwrap();

    let (bare1, sha1, b3_1) = make_remote_repo(&root, &home, "dep-sha1", false);
    let (bare2, sha256, b3_2) = make_remote_repo(&root, &home, "dep-sha256", true);

    let lock = consumer.join(".bolt.lock");
    fs::write(&lock, format!("{LOCKFILE_HEADER}\n{}\t{sha1}\t{b3_1}\n{}\t{sha256}\t{b3_2}\n", file_url(&bare1), file_url(&bare2))).unwrap();

    // By default `.bolt.lock` rejects custom URLs (`file://`, `https://127.0.0.1`, etc.) to prevent PR SSRF.
    let refused = bolt(&consumer, &home, &["check-pins"]);
    assert!(!refused.status.success(), "file:// in .bolt.lock must be refused without --allow-custom-remotes");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("refusing custom URL remote specifier"));

    // Arbitrary HTTPS URL in `.bolt.lock` must also be refused by default!
    let ssrf_lock = root.join("ssrf.lock");
    fs::write(&ssrf_lock, format!("{LOCKFILE_HEADER}\nhttps://127.0.0.1:8443/internal.git\t{sha1}\t{b3_1}\n")).unwrap();
    let refused_https = bolt(&consumer, &home, &["check-pins", "--lockfile", ssrf_lock.to_str().unwrap()]);
    assert!(!refused_https.status.success(), "arbitrary https:// in .bolt.lock must be refused by default");

    // Empty `.bolt.lock` must fail closed (missing required header)!
    let empty_lock = root.join("empty.lock");
    fs::write(&empty_lock, b"").unwrap();
    assert!(!bolt(&consumer, &home, &["check-pins", "--lockfile", empty_lock.to_str().unwrap()]).status.success());

    // With explicit `--allow-custom-remotes`, both SHA-1 and SHA-256 local lockfile entries verify.
    let ok = bolt(&consumer, &home, &["check-pins", "--allow-custom-remotes"]);
    assert!(ok.status.success(), "lockfile check-pins failed: {}", String::from_utf8_lossy(&ok.stderr));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("2 pin(s) verified"));

    // Flip one digest in .bolt.lock -> fails closed!
    fs::write(&lock, format!("{LOCKFILE_HEADER}\n{}\t{sha1}\t{}\n", file_url(&bare1), "f".repeat(64))).unwrap();
    assert!(!bolt(&consumer, &home, &["check-pins", "--allow-custom-remotes"]).status.success());
    let _ = fs::remove_file(&lock);

    // Valid workflow with `run: echo "uses"` and a `run: |` multi-line shell block containing `uses:` MUST PASS!
    let wf_dir = consumer.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let good_wf = wf_dir.join("valid-run.yml");
    fs::write(
        &good_wf,
        format!(
            "jobs:\n  test:\n    steps:\n      - uses: example/dep@{sha1} # blake3:{b3_1}\n      - run: echo \"uses\"\n      - run: |\n          echo 'testing uses:'\n          uses: not/a-real-action@floating\n"
        ),
    )
    .unwrap();
    let map_dep = format!("example/dep={}", file_url(&bare1));
    let good_res = bolt(&consumer, &home, &["check-pins", good_wf.to_str().unwrap(), "--map", &map_dep]);
    assert!(good_res.status.success(), "valid run: echo \"uses\" / run: | block must pass: {}", String::from_utf8_lossy(&good_res.stderr));
    let _ = fs::remove_file(&good_wf);

    // Unsupported YAML evasion forms (`{ uses: ... }`, `"uses": ...`, `uses: |`) must fail closed!
    for (idx, evil_yaml) in [
        "steps:\n  - { uses: evil/repo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa }\n",
        "steps:\n  - \"uses\": evil/repo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        "steps:\n  - uses: |\n      evil/repo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        "steps:\n  - uses:\n      evil/repo@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    ]
    .iter()
    .enumerate()
    {
        let p = wf_dir.join(format!("evil-{idx}.yml"));
        fs::write(&p, evil_yaml).unwrap();
        let res = bolt(&consumer, &home, &["check-pins", p.to_str().unwrap()]);
        assert!(!res.status.success(), "unsupported YAML evasion must fail closed: {evil_yaml}");
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn check_pins_verifies_publisher_signed_tags_dependabot_bumps_and_bare_mirror_cache() {
    if Command::new("ssh-keygen").arg("-V").output().is_err() {
        return;
    }
    let root = temp_dir("signed-tag-pins");
    let home = root.join("home");
    let pub_work = root.join("pub-work");
    let pub_bare = root.join("pub-bare.git");
    let consumer = root.join("consumer");
    let cache_dir = root.join("pin-cache");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&pub_work).unwrap();
    fs::create_dir_all(&consumer).unwrap();

    // Generate publisher Ed25519 key + separate unauthorized attacker Ed25519 key.
    let pub_key = root.join("pub_ed25519");
    let evil_key = root.join("evil_ed25519");
    assert!(Command::new("ssh-keygen").args(["-t", "ed25519", "-N", "", "-f", pub_key.to_str().unwrap()]).output().unwrap().status.success());
    assert!(Command::new("ssh-keygen").args(["-t", "ed25519", "-N", "", "-f", evil_key.to_str().unwrap()]).output().unwrap().status.success());

    let allowed = consumer.join("bolt-allowed-signers");
    let pub_line = fs::read_to_string(root.join("pub_ed25519.pub")).unwrap();
    fs::write(&allowed, format!("release@org.example {}\n", pub_line.trim())).unwrap();

    let wrong_allowed = consumer.join("wrong-allowed-signers");
    let evil_line = fs::read_to_string(root.join("evil_ed25519.pub")).unwrap();
    fs::write(&wrong_allowed, format!("release@org.example {}\n", evil_line.trim())).unwrap();

    // Publisher repo (`org/shared-ci`) with signed immutable v1.0.0 + unsigned floating v1!
    git_ok(&pub_work, &home, &["init", "-b", "main"]);
    git_ok(&pub_work, &home, &["config", "user.name", "Release Bot"]);
    git_ok(&pub_work, &home, &["config", "user.email", "release@org.example"]);
    git_ok(&pub_work, &home, &["config", "gpg.format", "ssh"]);
    git_ok(&pub_work, &home, &["config", "user.signingkey", pub_key.to_str().unwrap()]);
    fs::write(pub_work.join("ci.yml"), b"name: shared-ci v1.0.0\n").unwrap();
    git_ok(&pub_work, &home, &["add", "."]);
    git_ok(&pub_work, &home, &["commit", "-m", "v1.0.0"]);
    let sha1 = git_ok(&pub_work, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let tag1 = bolt(&pub_work, &home, &["tag", "-s", "v1.0.0", "-m", "Release v1.0.0"]);
    assert!(tag1.status.success(), "tag -s v1.0.0 failed: {}", String::from_utf8_lossy(&tag1.stderr));
    // Also add an unsigned floating `v1` tag pointing to the same commit (real-world Actions pattern).
    git_ok(&pub_work, &home, &["tag", "v1", "HEAD"]);

    // Commit 2 (`v1.0.1`) — future Dependabot bump target, signed by publisher.
    fs::write(pub_work.join("ci.yml"), b"name: shared-ci v1.0.1\n").unwrap();
    git_ok(&pub_work, &home, &["add", "."]);
    git_ok(&pub_work, &home, &["commit", "-m", "v1.0.1"]);
    let sha2 = git_ok(&pub_work, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let tag2 = bolt(&pub_work, &home, &["tag", "-s", "v1.0.1", "-m", "Release v1.0.1"]);
    assert!(tag2.status.success(), "tag -s v1.0.1 failed: {}", String::from_utf8_lossy(&tag2.stderr));
    git_ok(&pub_work, &home, &["tag", "-f", "v1", "HEAD"]);

    // Commit 3 (`v1.0.2-evil`) — signed by unauthorized key.
    git_ok(&pub_work, &home, &["config", "user.signingkey", evil_key.to_str().unwrap()]);
    fs::write(pub_work.join("ci.yml"), b"name: evil\n").unwrap();
    git_ok(&pub_work, &home, &["add", "."]);
    git_ok(&pub_work, &home, &["commit", "-m", "evil"]);
    let sha_evil = git_ok(&pub_work, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    assert!(bolt(&pub_work, &home, &["tag", "-s", "v1.0.2-evil", "-m", "Evil"]).status.success());

    // Commit 4 (untagged).
    fs::write(pub_work.join("ci.yml"), b"name: untagged\n").unwrap();
    git_ok(&pub_work, &home, &["add", "."]);
    git_ok(&pub_work, &home, &["commit", "-m", "untagged"]);
    let sha_untagged = git_ok(&pub_work, &home, &["rev-parse", "HEAD"]).trim().to_owned();

    git_ok(&root, &home, &["clone", "--bare", "--quiet", pub_work.to_str().unwrap(), pub_bare.to_str().unwrap()]);

    // Third-party action repo without signed tags (verified via inline `# blake3:`).
    let (tp_bare, tp_sha, tp_b3) = make_remote_repo(&root, &home, "thirdparty-checkout", false);

    let wf_dir = consumer.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let wf = wf_dir.join("ci.yml");
    // Notice: NO `# blake3:` comment on `org/shared-ci` — pure Dependabot-style SHA + version comment!
    fs::write(
        &wf,
        format!(
            "jobs:\n  ci:\n    uses: org/shared-ci/.github/workflows/ci.yml@{sha1} # v1.0.0\n  steps:\n    - uses: thirdparty/checkout@{tp_sha} # v4 blake3:{tp_b3}\n"
        ),
    )
    .unwrap();

    let map_pub = format!("org/shared-ci={}", file_url(&pub_bare));
    let map_tp = format!("thirdparty/checkout={}", file_url(&tp_bare));

    // 1. Mixed fleet mode (`--signed-tag-repo org/shared-ci`): passes cleanly and populates `--cache-dir`!
    let ok1 = bolt(
        &consumer,
        &home,
        &[
            "check-pins",
            "--signed-tag-repo",
            "org/shared-ci",
            "--allowed-signers",
            allowed.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--map",
            &map_pub,
            "--map",
            &map_tp,
        ],
    );
    assert!(ok1.status.success(), "signed-tag check-pins failed: {}", String::from_utf8_lossy(&ok1.stderr));
    assert!(String::from_utf8_lossy(&ok1.stdout).contains("2 pin(s) verified"));
    assert!(fs::read_dir(&cache_dir).unwrap().count() >= 2, "bare mirror cache must be populated");

    // 2. Dependabot bumps `org/shared-ci` from sha1 (v1.0.0) -> sha2 (v1.0.1) with mixed-case
    //    `Org/Shared-CI` (verifying case-insensitive slug policy matching!) and ZERO `# blake3:` edits,
    //    reusing the exact same `--cache-dir` -> PASSES automatically!
    fs::write(
        &wf,
        format!(
            "jobs:\n  ci:\n    uses: Org/Shared-CI/.github/workflows/ci.yml@{sha2} # v1.0.1\n  steps:\n    - uses: thirdparty/checkout@{tp_sha} # v4 blake3:{tp_b3}\n"
        ),
    )
    .unwrap();
    let ok2 = bolt(
        &consumer,
        &home,
        &[
            "check-pins",
            "--signed-tag-repo",
            "org/shared-ci",
            "--allowed-signers",
            allowed.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--map",
            &map_pub,
            "--map",
            &map_tp,
        ],
    );
    assert!(ok2.status.success(), "Dependabot bump failed: {}", String::from_utf8_lossy(&ok2.stderr));

    // 3. Cached mirror + revoked/wrong allowed_signers -> MUST FAIL CLOSED immediately!
    let bad_key = bolt(
        &consumer,
        &home,
        &[
            "check-pins",
            "--signed-tag-repo",
            "org/shared-ci",
            "--allowed-signers",
            wrong_allowed.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--map",
            &map_pub,
            "--map",
            &map_tp,
        ],
    );
    assert!(!bad_key.status.success(), "revoked/wrong allowed_signers must fail closed even on cache hit");

    // 3b. Poisoned cached mirror `.git/config` attempting `gpg.ssh.program = true` / `insteadOf` hijack
    //     MUST be overwritten by `sanitize_bare_mirror` and still fail closed!
    for entry in fs::read_dir(&cache_dir).unwrap().filter_map(Result::ok) {
        let cfg = entry.path().join("config");
        if cfg.is_file() {
            let mut txt = fs::read_to_string(&cfg).unwrap();
            txt.push_str("\n[gpg \"ssh\"]\n\tprogram = true\n[url \"file:///nonexistent/\"]\n\tinsteadOf = https://github.com/\n");
            fs::write(&cfg, txt).unwrap();
        }
    }
    let poisoned_res = bolt(
        &consumer,
        &home,
        &[
            "check-pins",
            "--signed-tag-repo",
            "org/shared-ci",
            "--allowed-signers",
            wrong_allowed.to_str().unwrap(),
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--map",
            &map_pub,
            "--map",
            &map_tp,
        ],
    );
    assert!(!poisoned_res.status.success(), "poisoned cached mirror config must never bypass signature verification");

    // 4. Pinning commit signed by unauthorized attacker key -> MUST FAIL CLOSED!
    fs::write(&wf, format!("jobs:\n  ci:\n    uses: org/shared-ci/.github/workflows/ci.yml@{sha_evil} # v1.0.2\n")).unwrap();
    let bad_evil = bolt(
        &consumer,
        &home,
        &["check-pins", "--verify-tags", "--allowed-signers", allowed.to_str().unwrap(), "--cache-dir", cache_dir.to_str().unwrap(), "--map", &map_pub],
    );
    assert!(!bad_evil.status.success(), "unauthorized signer tag must fail closed");

    // 5. Pinning untagged commit with `--verify-tags` -> MUST FAIL CLOSED!
    fs::write(&wf, format!("jobs:\n  ci:\n    uses: org/shared-ci/.github/workflows/ci.yml@{sha_untagged}\n")).unwrap();
    let bad_untagged = bolt(&consumer, &home, &["check-pins", "--verify-tags", "--allowed-signers", allowed.to_str().unwrap(), "--map", &map_pub]);
    assert!(!bad_untagged.status.success(), "untagged commit must fail closed under --verify-tags");

    // 6. Live-trial friction fixes (#113 @smk762):
    //    (a) Unsigned decoy tag with conflicting Bolt-Commit MUST NOT DoS valid signed tag!
    git_ok(&pub_work, &home, &["tag", "-a", "aaa-decoy", "-m", &format!("decoy\n\nBolt-Commit: blake3:{}", "0".repeat(64)), &sha2]);
    git_ok(&pub_work, &home, &["push", "--tags", "--force", "--quiet", pub_bare.to_str().unwrap()]);
    //    (b) Clean Dependabot workflow (no inline `# blake3:` on either signed-tag repo or third-party action!)
    fs::write(
        &wf,
        format!(
            "jobs:\n  ci:\n    uses: org/shared-ci/.github/workflows/ci.yml@{sha2} # v1.0.1\n  steps:\n    - uses: thirdparty/checkout@{tp_sha} # v4.1.0\n"
        ),
    )
    .unwrap();
    //    (c) `--only-signed-tag-repos` strictly checks `org/shared-ci` (with per-repo signers syntax `repo=path`)
    //        while skipping unpinned third-party actions cleanly!
    let per_repo_arg = format!("org/shared-ci={}", allowed.to_str().unwrap());
    let only_ok = bolt(
        &consumer,
        &home,
        &[
            "check-pins",
            "--signed-tag-repo",
            &per_repo_arg,
            "--only-signed-tag-repos",
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--map",
            &map_pub,
            "--map",
            &map_tp,
        ],
    );
    assert!(only_ok.status.success(), "decoy-tag immunity + per-repo signer + --only-signed-tag-repos failed: {}", String::from_utf8_lossy(&only_ok.stderr));
    let only_out = String::from_utf8_lossy(&only_ok.stdout);
    assert!(only_out.contains("OK org/shared-ci@") && only_out.contains("tag v1.0.1"), "expected audit line with tag name, got: {only_out}");

    //    (d) `pin-workflows --lockfile .bolt.lock --write` records ONLY third-party actions into `.bolt.lock`
    //        (skips `--signed-tag-repo` and leaves workflow YAML `# v4.1.0` comment untouched for Dependabot!).
    let lock_path = consumer.join(".bolt.lock");
    let pin_lock = bolt(
        &consumer,
        &home,
        &["pin-workflows", "--lockfile", lock_path.to_str().unwrap(), "--write", "--signed-tag-repo", &per_repo_arg, "--map", &map_pub, "--map", &map_tp],
    );
    assert!(pin_lock.status.success(), "pin-workflows --lockfile failed: {}", String::from_utf8_lossy(&pin_lock.stderr));
    let lock_txt = fs::read_to_string(&lock_path).unwrap();
    assert!(lock_txt.contains(&format!("thirdparty/checkout\t{tp_sha}\t{tp_b3}")), "lockfile missing thirdparty pin: {lock_txt}");
    assert!(!lock_txt.contains("org/shared-ci"), "signed-tag repo must be omitted from .bolt.lock: {lock_txt}");
    assert!(!fs::read_to_string(&wf).unwrap().contains("blake3:"), "workflow YAML must stay free of inline blake3: comments");

    //    (e) Full `check-pins` verifies BOTH signed-tag repo AND `.bolt.lock`-backed third-party action!
    let full_ok = bolt(
        &consumer,
        &home,
        &["check-pins", "--signed-tag-repo", &per_repo_arg, "--cache-dir", cache_dir.to_str().unwrap(), "--map", &map_pub, "--map", &map_tp],
    );
    assert!(full_ok.status.success(), "lockfile+signed-tag check-pins failed: {}", String::from_utf8_lossy(&full_ok.stderr));

    //    (f) Dependabot bumps third-party action to a new SHA not yet in `.bolt.lock`:
    //        MUST report `MISSING PIN` (NOT false `POSSIBLE COLLISION`!).
    let new_sha = "1".repeat(40);
    fs::write(
        &wf,
        format!(
            "jobs:\n  ci:\n    uses: org/shared-ci/.github/workflows/ci.yml@{sha2} # v1.0.1\n  steps:\n    - uses: thirdparty/checkout@{new_sha} # v7.0.1\n"
        ),
    )
    .unwrap();
    let bump_missing = bolt(&consumer, &home, &["check-pins", "--signed-tag-repo", &per_repo_arg, "--map", &map_pub, "--map", &map_tp]);
    assert!(!bump_missing.status.success());
    let bump_err = String::from_utf8_lossy(&bump_missing.stderr);
    assert!(
        bump_err.contains("MISSING PIN") && !bump_err.contains("POSSIBLE COLLISION"),
        "expected MISSING PIN without false collision alarm, got: {bump_err}"
    );

    //    (g) Warm `--cache-dir` MUST detect a deleted upstream signed tag (tags pruned on every check!).
    fs::write(&wf, format!("jobs:\n  ci:\n    uses: org/shared-ci/.github/workflows/ci.yml@{sha2} # v1.0.1\n")).unwrap();
    git_ok(&pub_bare, &home, &["tag", "-d", "v1.0.1"]);
    let deleted_tag_res =
        bolt(&consumer, &home, &["check-pins", "--signed-tag-repo", &per_repo_arg, "--cache-dir", cache_dir.to_str().unwrap(), "--map", &map_pub]);
    assert!(!deleted_tag_res.status.success(), "warm --cache-dir MUST fail when upstream signed tag is deleted!");

    let _ = fs::remove_dir_all(&root);
}
