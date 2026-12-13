//! End-to-end regression tests for security & correctness audit findings:
//! 1. Local operational ref updates under `bolt.missing=ignore` must NOT fast-skip
//!    chain verification when a plain tip hides a tampered carrying ancestor.
//! 2. Stamping a commit must verify carrying parents instead of trusting
//!    unverified declared `bolt-*` headers and propagating forged `bolt-parent`.
//! 3. Non-UTF-8 checked-out submodule paths on Unix must be resolved instead of
//!    silently skipped.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_os = "linux")]
use git_bolt::canonical::ContextKeys;
#[cfg(target_os = "linux")]
use git_bolt::chain::{CommitClassOid, parse_commit_oid, verify_commit_chain_oid};
#[cfg(target_os = "linux")]
use git_bolt::git::ObjKind;
use git_bolt::git::{GitOid, GitRepo};
use git_bolt::hooks::{RefTarget, RefUpdate, verify_ref_batch};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn bolt_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_git-bolt"))
}

fn temp_dir(label: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-audit-{}-{}-{n}", std::process::id(), label));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed:\nstdout: {}\nstderr: {}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn run_bolt(dir: &Path, args: &[&str]) -> Output {
    Command::new(bolt_bin()).current_dir(dir).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").args(args).output().unwrap()
}

fn git_raw_stdin(dir: &Path, args: &[&str], stdin_bytes: &[u8]) -> String {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(stdin_bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo(dir: &Path) {
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["config", "bolt.missing", "ignore"]);
}

#[test]
fn plain_tip_over_tampered_carrying_ancestor_is_rejected_on_local_branch() {
    let dir = temp_dir("plain-over-forged");
    init_repo(&dir);

    fs::write(dir.join("a.txt"), "hello\n").unwrap();
    git(&dir, &["add", "a.txt"]);
    git(&dir, &["commit", "-q", "-m", "root"]);
    let root_hex = git(&dir, &["rev-parse", "HEAD"]);
    let tree_hex = git(&dir, &["rev-parse", "HEAD^{tree}"]);

    let forged_raw = format!(
        "tree {tree_hex}\n\
         author Test <test@example.com> 1700000000 +0000\n\
         committer Test <test@example.com> 1700000000 +0000\n\
         bolt-tree blake3 {tree_hex} 0000000000000000000000000000000000000000000000000000000000000000\n\
         \n\
         forged carrying root\n"
    );
    let forged_a = git_raw_stdin(&dir, &["hash-object", "-w", "-t", "commit", "--stdin"], forged_raw.as_bytes());
    assert_ne!(forged_a, root_hex);

    let plain_b_raw = format!(
        "tree {tree_hex}\n\
         parent {forged_a}\n\
         author Test <test@example.com> 1700000001 +0000\n\
         committer Test <test@example.com> 1700000001 +0000\n\
         \n\
         plain tip hiding forged parent\n"
    );
    let plain_b = git_raw_stdin(&dir, &["hash-object", "-w", "-t", "commit", "--stdin"], plain_b_raw.as_bytes());

    let mut repo = GitRepo::open(Some(&dir)).unwrap();
    let plain_b_oid = GitOid::from_hex(&plain_b, repo.object_format).unwrap().as_sha1().unwrap();
    let updates = [RefUpdate { refname: "refs/heads/smuggled".into(), target: RefTarget::Object(plain_b_oid) }];

    let err = verify_ref_batch(&mut repo, &updates).expect_err("plain tip over forged carrying ancestor MUST be rejected on local branch");
    assert!(err.contains("mismatch") || err.contains("bolt-tree") || err.contains("digest"), "expected BLAKE3 mismatch error, got: {err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stamping_refuses_forged_carrying_parent() {
    let dir = temp_dir("stamp-forged-parent");
    init_repo(&dir);

    fs::write(dir.join("a.txt"), "hello\n").unwrap();
    git(&dir, &["add", "a.txt"]);
    git(&dir, &["commit", "-q", "-m", "root"]);
    let tree_hex = git(&dir, &["rev-parse", "HEAD^{tree}"]);

    let forged_raw = format!(
        "tree {tree_hex}\n\
         author Test <test@example.com> 1700000000 +0000\n\
         committer Test <test@example.com> 1700000000 +0000\n\
         bolt-tree blake3 {tree_hex} ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\n\
         \n\
         forged parent\n"
    );
    let forged_parent = git_raw_stdin(&dir, &["hash-object", "-w", "-t", "commit", "--stdin"], forged_raw.as_bytes());

    let child_raw = format!(
        "tree {tree_hex}\n\
         parent {forged_parent}\n\
         author Test <test@example.com> 1700000002 +0000\n\
         committer Test <test@example.com> 1700000002 +0000\n\
         \n\
         child commit\n"
    );
    let child_hex = git_raw_stdin(&dir, &["hash-object", "-w", "-t", "commit", "--stdin"], child_raw.as_bytes());
    git(&dir, &["update-ref", "refs/heads/main", &child_hex]);

    let out = run_bolt(&dir, &["__hook-post-commit"]);
    assert!(!out.status.success(), "stamping MUST refuse a forged carrying parent; stderr={}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("mismatch") || stderr.contains("bolt-tree") || stderr.contains("digest"),
        "expected mismatch error when stamping over forged parent, got: {stderr}"
    );
    // HEAD must remain unchanged (not rewritten with a forged bolt-parent).
    assert_eq!(git(&dir, &["rev-parse", "HEAD"]), child_hex);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_checked_out_submodule_path_is_resolved_on_unix() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let root = temp_dir("non-utf8-sub");
    let sub_name: &[u8] = b"sub-\xff-mod";
    let sub_dir = root.join(OsStr::from_bytes(sub_name));
    fs::create_dir_all(&sub_dir).unwrap();

    // Initialize and stamp a valid carrying submodule at a non-UTF-8 path inside `root`.
    init_repo(&sub_dir);
    fs::write(sub_dir.join("s.txt"), "sub\n").unwrap();
    git(&sub_dir, &["add", "s.txt"]);
    git(&sub_dir, &["commit", "-q", "-m", "sub commit"]);
    let sub_stamp = run_bolt(&sub_dir, &["__hook-post-commit"]);
    assert!(sub_stamp.status.success(), "stamp sub failed: {}", String::from_utf8_lossy(&sub_stamp.stderr));
    let sub_head_hex = git(&sub_dir, &["rev-parse", "HEAD"]);
    let sub_repo = GitRepo::open(Some(&sub_dir)).unwrap();
    let sub_oid = GitOid::from_hex(&sub_head_hex, sub_repo.object_format).unwrap();

    // Initialize superproject with a gitlink entry whose name is raw `sub-\xff-mod`.
    init_repo(&root);
    let mut tree_entry = Vec::new();
    tree_entry.extend_from_slice(b"160000 ");
    tree_entry.extend_from_slice(sub_name);
    tree_entry.push(0);
    tree_entry.extend_from_slice(sub_oid.as_bytes());
    let tree_hex = git_raw_stdin(&root, &["hash-object", "-w", "-t", "tree", "--stdin"], &tree_entry);
    let super_raw = format!(
        "tree {tree_hex}\n\
         author Test <test@example.com> 1700000010 +0000\n\
         committer Test <test@example.com> 1700000010 +0000\n\
         \n\
         super with non-utf8 submodule\n"
    );
    let super_hex = git_raw_stdin(&root, &["hash-object", "-w", "-t", "commit", "--stdin"], super_raw.as_bytes());
    git(&root, &["update-ref", "refs/heads/main", &super_hex]);

    let stamp_out = run_bolt(&root, &["__hook-post-commit"]);
    assert!(stamp_out.status.success(), "stamp super failed: {}", String::from_utf8_lossy(&stamp_out.stderr));
    let stamped_hex = git(&root, &["rev-parse", "HEAD"]);
    assert_ne!(stamped_hex, super_hex);

    let mut super_repo = GitRepo::open(Some(&root)).unwrap();
    let stamped_oid = GitOid::from_hex(&stamped_hex, super_repo.object_format).unwrap();
    let (kind, raw) = super_repo.read_object_oid(&stamped_oid).unwrap();
    assert_eq!(kind, ObjKind::Commit);
    let parsed = parse_commit_oid(raw, super_repo.object_format).unwrap();
    match parsed.class {
        CommitClassOid::Carrying { gitlinks, .. } => {
            assert!(gitlinks.contains_key(&sub_oid), "non-UTF-8 checked-out submodule must be bound via bolt-gitlink");
        }
        other => panic!("expected Carrying commit, got {other:?}"),
    }
    let ctx = ContextKeys::new();
    let rep = verify_commit_chain_oid(&mut super_repo, &ctx, &stamped_oid, None, false, true).unwrap();
    assert_eq!(rep.submodules.asserted_blake3_gitlinks, 1);
    let _ = fs::remove_dir_all(&root);
}
