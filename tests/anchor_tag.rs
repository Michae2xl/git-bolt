include!("../tools/require_nextest.rs");

use git_bolt::anchor::{AnchorTagOptions, create_anchor_tag, verify_anchor_tag};
use git_bolt::git::{GitRepo, resolve_real_git};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-anchor-tag-{label}-{}-{n}", std::process::id()));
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
        .env("GIT_AUTHOR_NAME", "Anchor User")
        .env("GIT_AUTHOR_EMAIL", "anchor@example.org")
        .env("GIT_COMMITTER_NAME", "Anchor User")
        .env("GIT_COMMITTER_EMAIL", "anchor@example.org")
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
        .env("GIT_AUTHOR_NAME", "Anchor User")
        .env("GIT_AUTHOR_EMAIL", "anchor@example.org")
        .env("GIT_COMMITTER_NAME", "Anchor User")
        .env("GIT_COMMITTER_EMAIL", "anchor@example.org")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn plain_repo_anchor_tag_create_verify_rename_rejection_and_conflict_rejection() {
    let root = temp_dir("plain");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // 100% PLAIN Git repo (zero hooks, zero bolt-* commit headers, works on Git < 2.56!).
    git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    git_ok(&repo_dir, &home, &["config", "user.name", "Anchor User"]);
    git_ok(&repo_dir, &home, &["config", "user.email", "anchor@example.org"]);
    fs::write(repo_dir.join("a.txt"), b"first file\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "a.txt"]);
    git_ok(&repo_dir, &home, &["commit", "-m", "commit 1"]);
    fs::write(repo_dir.join("b.txt"), b"second file\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "b.txt"]);
    git_ok(&repo_dir, &home, &["commit", "-m", "commit 2"]);
    let head_oid = git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]);
    assert!(!git_ok(&repo_dir, &home, &["cat-file", "commit", "HEAD"]).contains("bolt-tree"));

    // 1. Create plain-named annotated anchor tag via CLI (`--anchor`) — leaves commits untouched.
    let mk = bolt(&repo_dir, &home, &["tag", "--anchor", "v1.4.0", "-m", "Release v1.4.0"]);
    assert!(mk.status.success(), "stderr={}", String::from_utf8_lossy(&mk.stderr));
    assert_eq!(String::from_utf8_lossy(&mk.stdout).trim(), "v1.4.0");
    assert_eq!(git_ok(&repo_dir, &home, &["rev-parse", "HEAD"]), head_oid, "commit must not be rewritten");

    let raw_tag = git_ok(&repo_dir, &home, &["cat-file", "tag", "v1.4.0"]);
    assert!(raw_tag.contains("Bolt-Commit: blake3:"), "tag={raw_tag}");

    // 2. Verify plain-named anchor tag succeeds on plain repo, while `--strict` requires carrying commits.
    let ok = bolt(&repo_dir, &home, &["tag", "--verify", "v1.4.0"]);
    assert!(ok.status.success(), "stderr={}", String::from_utf8_lossy(&ok.stderr));
    let strict_plain = bolt(&repo_dir, &home, &["tag", "--verify", "v1.4.0", "--strict"]);
    assert!(!strict_plain.status.success(), "--strict must reject plain commits");

    // 3. Tag-rename attack: point `refs/tags/v1.4.1` at `v1.4.0`'s tag object -> MUST FAIL CLOSED!
    let tag_obj_oid = git_ok(&repo_dir, &home, &["rev-parse", "refs/tags/v1.4.0"]).trim().to_owned();
    git_ok(&repo_dir, &home, &["update-ref", "refs/tags/v1.4.1", &tag_obj_oid]);
    let renamed = bolt(&repo_dir, &home, &["tag", "--verify", "v1.4.1"]);
    assert!(!renamed.status.success(), "renamed tag ref must fail closed");
    assert!(String::from_utf8_lossy(&renamed.stderr).contains("tag rename mismatch"));
    git_ok(&repo_dir, &home, &["tag", "-d", "v1.4.1"]);

    // 4. Forged Bolt-Commit trailer pointing at wrong BLAKE3 digest -> MUST FAIL CLOSED!
    let wrong = "0".repeat(64);
    git_ok(&repo_dir, &home, &["tag", "-a", "v-forged", "-m", &format!("forged\n\nBolt-Commit: blake3:{wrong}"), "HEAD"]);
    let bad = bolt(&repo_dir, &home, &["tag", "--verify", "v-forged"]);
    assert!(!bad.status.success(), "forged Bolt-Commit must fail closed");
    git_ok(&repo_dir, &home, &["tag", "-d", "v-forged"]);

    // 5. Conflicting +blake3- suffix vs Bolt-Commit body -> MUST FAIL CLOSED!
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let verified = verify_anchor_tag(&mut repo, "v1.4.0", false, false, false).unwrap();
    let conflict_name = format!("v-conflict+blake3-{}", git_bolt::hex::to_hex(&verified.digest));
    git_ok(&repo_dir, &home, &["tag", "-a", &conflict_name, "-m", &format!("bad\n\nBolt-Commit: blake3:{wrong}"), "HEAD"]);
    assert!(verify_anchor_tag(&mut repo, &conflict_name, false, false, false).is_err());
    git_ok(&repo_dir, &home, &["tag", "-d", &conflict_name]);

    // 6. Unsigned annotated tag rejected by `--verify-sig`, and lightweight tag rejected by `--verify-sig`.
    assert!(!bolt(&repo_dir, &home, &["tag", "--verify", "v1.4.0", "--verify-sig"]).status.success());
    let lw_name = format!("v-lw+blake3-{}", git_bolt::hex::to_hex(&verified.digest));
    git_ok(&repo_dir, &home, &["tag", &lw_name, "HEAD"]);
    assert!(!bolt(&repo_dir, &home, &["tag", "--verify", &lw_name, "--verify-sig"]).status.success());

    // 7. Reserved lines (`-----BEGIN `, `Bolt-Commit:`) in `-m` rejected BEFORE leaving any orphan tag ref!
    assert!(!bolt(&repo_dir, &home, &["tag", "--anchor", "v-bad-msg", "-m", "hello\n-----BEGIN FAKE-----"]).status.success());
    assert!(!bolt(&repo_dir, &home, &["tag", "--anchor", "v-bad-msg", "-m", "Bolt-Commit: blake3:00"]).status.success());
    let check_orphan =
        Command::new(resolve_real_git().unwrap()).current_dir(&repo_dir).args(["rev-parse", "--verify", "--quiet", "refs/tags/v-bad-msg"]).output().unwrap();
    assert!(!check_orphan.status.success(), "failed tag creation must not leave orphan ref behind");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn signed_ssh_anchor_tag_end_to_end_on_plain_repo() {
    if Command::new("ssh-keygen").arg("-V").output().is_err() {
        return;
    }
    let root = temp_dir("ssh-signed");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let key = root.join("id_ed25519");
    let kg = Command::new("ssh-keygen").args(["-t", "ed25519", "-N", "", "-f", key.to_str().unwrap()]).output().unwrap();
    assert!(kg.status.success(), "ssh-keygen failed: {}", String::from_utf8_lossy(&kg.stderr));
    let pub_key = fs::read_to_string(root.join("id_ed25519.pub")).unwrap();
    let allowed = root.join("allowed_signers");
    fs::write(&allowed, format!("anchor@example.org {}\n", pub_key.trim())).unwrap();

    git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    git_ok(&repo_dir, &home, &["config", "user.name", "Anchor User"]);
    git_ok(&repo_dir, &home, &["config", "user.email", "anchor@example.org"]);
    git_ok(&repo_dir, &home, &["config", "gpg.format", "ssh"]);
    git_ok(&repo_dir, &home, &["config", "user.signingkey", key.to_str().unwrap()]);
    git_ok(&repo_dir, &home, &["config", "gpg.ssh.allowedSignersFile", allowed.to_str().unwrap()]);

    fs::write(repo_dir.join("app.rs"), b"fn main() {}\n").unwrap();
    git_ok(&repo_dir, &home, &["add", "app.rs"]);
    git_ok(&repo_dir, &home, &["commit", "-m", "plain commit"]);

    // Sign a plain-named BLAKE3 anchor tag via `git bolt tag -s v2.0.0` (ONE signing operation!).
    let signed = bolt(&repo_dir, &home, &["tag", "-s", "v2.0.0", "-m", "Signed v2.0.0"]);
    assert!(signed.status.success(), "stderr={}", String::from_utf8_lossy(&signed.stderr));
    assert_eq!(String::from_utf8_lossy(&signed.stdout).trim(), "v2.0.0");

    // Verify signature + inner tag header + full pure-BLAKE3 Merkle root!
    let ver = bolt(&repo_dir, &home, &["tag", "--verify", "v2.0.0", "--verify-sig"]);
    assert!(ver.status.success(), "stderr={}", String::from_utf8_lossy(&ver.stderr));
    let out = String::from_utf8_lossy(&ver.stdout);
    assert!(out.contains("OK v2.0.0") && out.contains("sig verified"), "stdout={out}");

    // Also test `--digest-name` signed tag (`v2.0.1+blake3-...`).
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let dtag = create_anchor_tag(
        &mut repo,
        "v2.0.1",
        "HEAD",
        &AnchorTagOptions { sign: true, digest_name: true, message: Some("Digest-named signed".into()), allow_shallow: false },
    )
    .unwrap();
    assert!(dtag.starts_with("v2.0.1+blake3-"));
    let v2 = verify_anchor_tag(&mut repo, &dtag, true, false, false).unwrap();
    assert!(v2.signature_verified);

    // `--verify-all --verify-sig` verifies both signed anchor tags cleanly.
    let all = bolt(&repo_dir, &home, &["tag", "--verify-all", "--verify-sig"]);
    assert!(all.status.success(), "stderr={}", String::from_utf8_lossy(&all.stderr));

    let _ = fs::remove_dir_all(&root);
}
