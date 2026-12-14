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

    // By default `.bolt.lock` rejects non-HTTPS (`file://`) URLs to prevent PR SSRF.
    let refused = bolt(&consumer, &home, &["check-pins"]);
    assert!(!refused.status.success(), "file:// in .bolt.lock must be refused without --allow-non-https-remotes");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("refusing non-HTTPS remote specifier"));

    // With explicit `--allow-non-https-remotes`, both SHA-1 and SHA-256 local lockfile entries verify.
    let ok = bolt(&consumer, &home, &["check-pins", "--allow-non-https-remotes"]);
    assert!(ok.status.success(), "lockfile check-pins failed: {}", String::from_utf8_lossy(&ok.stderr));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("2 pin(s) verified"));

    // Flip one digest in .bolt.lock -> fails closed!
    fs::write(&lock, format!("{LOCKFILE_HEADER}\n{}\t{sha1}\t{}\n", file_url(&bare1), "f".repeat(64))).unwrap();
    assert!(!bolt(&consumer, &home, &["check-pins", "--allow-non-https-remotes"]).status.success());

    // Unsupported YAML evasion forms (`{ uses: ... }`, `"uses": ...`, `uses: |`) must fail closed!
    let wf_dir = consumer.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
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
