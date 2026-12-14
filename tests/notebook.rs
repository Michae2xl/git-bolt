include!("../tools/require_nextest.rs");

use git_bolt::git::resolve_real_git;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-notebook-{label}-{}-{n}", std::process::id()));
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
        .env("GIT_AUTHOR_NAME", "Notebook User")
        .env("GIT_AUTHOR_EMAIL", "nb@example.org")
        .env("GIT_COMMITTER_NAME", "Notebook User")
        .env("GIT_COMMITTER_EMAIL", "nb@example.org")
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

#[test]
fn scan_records_plain_repo_without_mutating_git_and_catches_simulated_collision() {
    let root = temp_dir("collision");
    let home = root.join("home");
    let repo = root.join("repo");
    let nb_path = root.join("notebook.tsv");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    // Plain repo with ZERO git-bolt hooks enabled (works on any Git version!).
    git_ok(&repo, &home, &["init", "-b", "main"]);
    fs::write(repo.join("hello.txt"), b"honest content\n").unwrap();
    git_ok(&repo, &home, &["add", "hello.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "initial"]);
    let head_before = git_ok(&repo, &home, &["rev-parse", "HEAD"]);
    let raw_before = git_ok(&repo, &home, &["cat-file", "commit", "HEAD"]);
    assert!(!raw_before.contains("bolt-tree"), "repo must stay plain");

    // 1. `--help` works on scan.
    let help = bolt(&repo, &home, &["scan", "--help"]);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("usage: git bolt scan"));

    // 2. `--read-only` checks without creating/writing the notebook file.
    let ro = bolt(&repo, &home, &["scan", "--notebook", nb_path.to_str().unwrap(), "--read-only"]);
    assert!(ro.status.success(), "read-only scan failed: {}", String::from_utf8_lossy(&ro.stderr));
    assert!(!nb_path.exists(), "--read-only must not write notebook file");

    // 3. First real scan records commit, tree, and blob without touching .git.
    let first = bolt(&repo, &home, &["scan", "--notebook", nb_path.to_str().unwrap()]);
    let first_out = String::from_utf8_lossy(&first.stdout);
    assert!(first.status.success(), "first scan failed: {}", String::from_utf8_lossy(&first.stderr));
    assert!(first_out.contains("1 commit(s), 1 tree(s), 1 blob(s) checked (+3 new, 0 matched"), "stdout={first_out}");
    assert_eq!(git_ok(&repo, &home, &["rev-parse", "HEAD"]), head_before, "scan must never mutate HEAD");
    assert_eq!(git_ok(&repo, &home, &["cat-file", "commit", "HEAD"]), raw_before, "scan must never mutate commit");

    // 4. Second scan matches all 3 recorded entries cleanly (+0 new, 3 matched).
    let second = bolt(&repo, &home, &["scan", "--notebook", nb_path.to_str().unwrap()]);
    let second_out = String::from_utf8_lossy(&second.stdout);
    assert!(second.status.success(), "second scan failed: {}", String::from_utf8_lossy(&second.stderr));
    assert!(second_out.contains("(+0 new, 3 matched"), "stdout={second_out}");

    // 5. Simulate a SHA1DC-evading collision on the blob: flip the recorded BLAKE3
    //    digest for the blob OID in the notebook so the repo's blob now yields a
    //    different BLAKE3 digest under the exact same SHA-1 OID.
    let orig_nb = fs::read_to_string(&nb_path).unwrap();
    let mut tampered = String::new();
    let mut forged_line = None;
    for line in orig_nb.lines() {
        if line.starts_with("blob\t") {
            let parts: Vec<&str> = line.split('\t').collect();
            let fake_b3 = "0".repeat(64);
            assert_ne!(parts[2], fake_b3);
            let new_line = format!("blob\t{}\t{fake_b3}", parts[1]);
            forged_line = Some(new_line.clone());
            tampered.push_str(&new_line);
            tampered.push('\n');
        } else {
            tampered.push_str(line);
            tampered.push('\n');
        }
    }
    fs::write(&nb_path, &tampered).unwrap();

    // Add a second commit too so we also verify no partial entries are saved on collision.
    fs::write(repo.join("second.txt"), b"extra file\n").unwrap();
    git_ok(&repo, &home, &["add", "second.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "second"]);

    let alarm = bolt(&repo, &home, &["scan", "--notebook", nb_path.to_str().unwrap()]);
    let alarm_err = String::from_utf8_lossy(&alarm.stderr);
    assert!(!alarm.status.success(), "scan MUST fail closed on collision");
    assert!(alarm_err.contains("COLLISION DETECTED on blob"), "stderr={alarm_err}");
    assert!(alarm_err.contains(&"0".repeat(64)), "stderr must include recorded blake3: {alarm_err}");
    // Notebook on disk must remain untouched (still holding the original recorded line, no partial new commits).
    let after_nb = fs::read_to_string(&nb_path).unwrap();
    assert_eq!(after_nb, tampered, "collision must not overwrite or partially mutate notebook");
    assert!(after_nb.contains(forged_line.as_deref().unwrap()));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn scan_works_on_native_sha256_repo() {
    let root = temp_dir("sha256");
    let home = root.join("home");
    let repo = root.join("repo");
    let nb_path = root.join("notebook.tsv");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    git_ok(&repo, &home, &["init", "--object-format=sha256", "-b", "main"]);
    fs::write(repo.join("f.txt"), b"sha256 repo\n").unwrap();
    git_ok(&repo, &home, &["add", "f.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "init sha256"]);

    let res = bolt(&repo, &home, &["scan", "--notebook", nb_path.to_str().unwrap()]);
    assert!(res.status.success(), "sha256 scan failed: {}", String::from_utf8_lossy(&res.stderr));
    let nb_txt = fs::read_to_string(&nb_path).unwrap();
    assert!(nb_txt.lines().any(|l| l.starts_with("commit\t") && l.split('\t').nth(1).unwrap().len() == 64));

    let _ = fs::remove_dir_all(&root);
}
