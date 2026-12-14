include!("../tools/require_nextest.rs");

use git_bolt::git::{GitRepo, resolve_real_git};
use git_bolt::hex::to_hex;
use git_bolt::hooks::{create_bolt_tag, format_bolt_tag, parse_digest_bound_tag_name, validate_tag_prefix, verify_all_bolt_tags, verify_bolt_tag};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-tag-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn run_git(dir: &Path, home: &Path, args: &[&str]) -> Output {
    let git = resolve_real_git().unwrap();
    Command::new(git)
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_AUTHOR_NAME", "Tag Test")
        .env("GIT_AUTHOR_EMAIL", "tag@example.org")
        .env("GIT_COMMITTER_NAME", "Tag Test")
        .env("GIT_COMMITTER_EMAIL", "tag@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn run_git_ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = run_git(dir, home, args);
    assert!(out.status.success(), "git {:?} failed:\nstdout: {}\nstderr: {}", args, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_repo(label: &str, sha256: bool) -> (PathBuf, PathBuf, PathBuf) {
    let root = temp_dir(label);
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    if sha256 {
        run_git_ok(&repo_dir, &home, &["init", "--object-format=sha256", "-b", "main"]);
    } else {
        run_git_ok(&repo_dir, &home, &["init", "-b", "main"]);
    }
    run_git_ok(&repo_dir, &home, &["config", "user.name", "Tag Test"]);
    run_git_ok(&repo_dir, &home, &["config", "user.email", "tag@example.org"]);
    fs::write(repo_dir.join("hello.txt"), b"hello tag\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "initial"]);

    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let head = repo.rev_parse_oid("HEAD").unwrap();
    let s1 = git_bolt::chain::add_blake3_headers_to_commit_oid(&mut repo, &head).unwrap();
    run_git_ok(&repo_dir, &home, &["update-ref", "refs/heads/main", &s1.to_hex()]);
    (root, home, repo_dir)
}

#[test]
fn prefix_validation_rejects_malformed_and_accepts_normal_prefixes() {
    for good in ["v1.3.0", "release/v1.3.0", "spec-2026-12", "audit_base-1"] {
        assert!(validate_tag_prefix(good).is_ok(), "prefix {good:?} should be valid");
    }
    for bad in [
        "",
        "-v1.0.0",
        "/v1.0.0",
        "v1.0.0/",
        "v1.0.0.",
        "v1.0.0.lock",
        "a//b",
        "a..b",
        "a@{b}",
        "v1.0.0+blake3-deadbeef",
        "v1 0",
        "v1\n0",
        "v1~1",
        "v1^1",
        "v1:2",
        "v1*2",
        "v1?2",
        "v1[2",
        "v1\\2",
        "dir/.hidden",
        "dir/sub.lock/x",
    ] {
        assert!(validate_tag_prefix(bad).is_err(), "prefix {bad:?} must fail closed");
    }
    assert!(parse_digest_bound_tag_name("v1.0.0").is_err());
    assert!(parse_digest_bound_tag_name("v1.0.0+blake3-not64hex").is_err());
    assert!(parse_digest_bound_tag_name(&format!("+blake3-{}", "a".repeat(64))).is_err());
    assert!(parse_digest_bound_tag_name(&format!("v1.0.0+blake3-{}", "A".repeat(64))).is_err());
    let full = format!("refs/tags/v1.3.0+blake3-{}", "a".repeat(64));
    let (pfx, dig) = parse_digest_bound_tag_name(&full).unwrap();
    assert_eq!(pfx, "v1.3.0");
    assert_eq!(dig, [0xaa; 32]);
}

#[test]
fn create_format_verify_and_verify_all_tags_fail_closed() {
    let (root, home, repo_dir) = init_repo("full", false);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();

    // 1. Format without creating a ref.
    let (fmt_tag, commit_oid, dig) = format_bolt_tag(&mut repo, "v1.3.0", "HEAD").unwrap();
    assert_eq!(fmt_tag, format!("v1.3.0+blake3-{}", to_hex(&dig)));
    assert!(verify_bolt_tag(&mut repo, &fmt_tag).is_err(), "format_bolt_tag must not create ref");

    // 2. Create annotated tag (default) and check type = tag, idempotency, and verification.
    let created = create_bolt_tag(&mut repo, "v1.3.0", "HEAD", Some("Release 1.3.0"), false).unwrap();
    assert_eq!(created, fmt_tag);
    assert_eq!(run_git_ok(&repo_dir, &home, &["cat-file", "-t", &created]).trim(), "tag");
    assert_eq!(verify_bolt_tag(&mut repo, &created).unwrap(), dig);
    assert_eq!(verify_bolt_tag(&mut repo, &format!("refs/tags/{created}")).unwrap(), dig);
    // Idempotent re-creation on the exact same commit succeeds.
    assert_eq!(create_bolt_tag(&mut repo, "v1.3.0", &commit_oid.to_hex(), None, false).unwrap(), created);

    // 3. Create lightweight tag on same commit under a different prefix.
    let lw = create_bolt_tag(&mut repo, "rc1", "HEAD", None, true).unwrap();
    assert_eq!(run_git_ok(&repo_dir, &home, &["cat-file", "-t", &lw]).trim(), "commit");
    assert_eq!(verify_bolt_tag(&mut repo, &lw).unwrap(), dig);
    assert_eq!(verify_all_bolt_tags(&mut repo, false).unwrap(), 2);

    // 4. Bare non-digest-bound tag fails verify_all(false) but is skipped by verify_all(true).
    run_git_ok(&repo_dir, &home, &["tag", "legacy-v0", "HEAD"]);
    assert!(verify_all_bolt_tags(&mut repo, false).is_err());
    assert_eq!(verify_all_bolt_tags(&mut repo, true).unwrap(), 2);
    run_git_ok(&repo_dir, &home, &["tag", "-d", "legacy-v0"]);

    // 5. Forged digest-bound tag pointing at wrong commit fails verify_bolt_tag & verify_all!
    let mut wrong = dig;
    wrong[0] ^= 0xff;
    let forged = format!("forged+blake3-{}", to_hex(&wrong));
    run_git_ok(&repo_dir, &home, &["tag", &forged, "HEAD"]);
    assert!(verify_bolt_tag(&mut repo, &forged).is_err());
    assert!(verify_all_bolt_tags(&mut repo, true).is_err());
    run_git_ok(&repo_dir, &home, &["tag", "-d", &forged]);

    // 6. Full refname prefixes like `refs/tags/...` are rejected fail-closed without creating nested refs.
    assert!(validate_tag_prefix("refs/tags/v1.3.0").is_err(), "refs/ prefix must be rejected");
    assert!(create_bolt_tag(&mut repo, "refs/tags/v1.3.0", "HEAD", None, true).is_err());
    let stray = run_git_ok(&repo_dir, &home, &["for-each-ref", "refs/tags/refs/"]);
    assert!(stray.trim().is_empty(), "must not create stray nested refs/tags/refs/ ref");

    // 7. Plain (non-carrying) commit is rejected fail-closed by format_bolt_tag & create_bolt_tag.
    fs::write(repo_dir.join("plain.txt"), b"unstamped\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "-m", "plain commit"]);
    let mut repo2 = GitRepo::open(Some(&repo_dir)).unwrap();
    assert!(format_bolt_tag(&mut repo2, "v1.4.0", "HEAD").is_err(), "plain commit must fail closed");
    assert!(create_bolt_tag(&mut repo2, "v1.4.0", "HEAD", None, true).is_err(), "plain commit must fail closed");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_bolt_tag_subcommand_end_to_end() {
    let (root, home, repo_dir) = init_repo("cli", false);
    let bin = env!("CARGO_BIN_EXE_git-bolt");

    let run_bolt = |args: &[&str]| -> Output {
        Command::new(bin)
            .current_dir(&repo_dir)
            .env("HOME", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tag Test")
            .env("GIT_AUTHOR_EMAIL", "tag@example.org")
            .env("GIT_COMMITTER_NAME", "Tag Test")
            .env("GIT_COMMITTER_EMAIL", "tag@example.org")
            .args(args)
            .output()
            .unwrap()
    };

    let fmt = run_bolt(&["tag", "v2.0.0", "--format"]);
    assert!(fmt.status.success(), "stderr: {}", String::from_utf8_lossy(&fmt.stderr));
    let expected_tag = String::from_utf8_lossy(&fmt.stdout).trim().to_owned();
    assert!(expected_tag.starts_with("v2.0.0+blake3-"));

    // Conflicting flags must fail closed.
    assert!(!run_bolt(&["tag", "v2.0.0", "--lightweight", "-m", "bad"]).status.success());
    assert!(!run_bolt(&["tag", "v2.0.0", "--format", "--lightweight"]).status.success());
    assert!(!run_bolt(&["tag", "--verify", &expected_tag, "--verify-all"]).status.success());
    assert!(!run_bolt(&["tag", "--only-digest-bound"]).status.success());

    let mk = run_bolt(&["tag", "v2.0.0", "--unsigned", "--digest-name", "-m", "Release v2.0.0"]);
    assert!(mk.status.success(), "stderr: {}", String::from_utf8_lossy(&mk.stderr));
    assert_eq!(String::from_utf8_lossy(&mk.stdout).trim(), expected_tag);

    let ver = run_bolt(&["verify", "tag", &expected_tag, "--allow-unsigned"]);
    assert!(ver.status.success(), "stderr: {}", String::from_utf8_lossy(&ver.stderr));
    assert!(String::from_utf8_lossy(&ver.stdout).contains(&expected_tag));

    let all = run_bolt(&["tag", "--verify-all"]);
    assert!(all.status.success(), "stderr: {}", String::from_utf8_lossy(&all.stderr));
    assert!(String::from_utf8_lossy(&all.stdout).contains("verified 1 anchored tag(s)"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn native_sha256_repo_bolt_tag_create_and_verify() {
    let (root, _home, repo_dir) = init_repo("sha256", true);
    let mut repo = GitRepo::open(Some(&repo_dir)).unwrap();
    let tag = create_bolt_tag(&mut repo, "v1.3.0", "HEAD", Some("SHA-256 release"), false).unwrap();
    assert!(tag.starts_with("v1.3.0+blake3-"));
    assert!(verify_bolt_tag(&mut repo, &tag).is_ok());
    assert_eq!(verify_all_bolt_tags(&mut repo, false).unwrap(), 1);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn plain_repo_tag_format_works_without_stamping_and_strict_fails_closed() {
    let root = temp_dir("plain-format");
    let home = root.join("home");
    let repo_dir = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    run_git_ok(&repo_dir, &home, &["init", "--quiet", "-b", "main"]);
    fs::write(repo_dir.join("a.txt"), "plain v2 repo\n").unwrap();
    run_git_ok(&repo_dir, &home, &["add", "."]);
    run_git_ok(&repo_dir, &home, &["commit", "--quiet", "-m", "plain init"]);

    let run_bolt = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_git-bolt"))
            .current_dir(&repo_dir)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Tag Test")
            .env("GIT_AUTHOR_EMAIL", "tag@example.org")
            .env("GIT_COMMITTER_NAME", "Tag Test")
            .env("GIT_COMMITTER_EMAIL", "tag@example.org")
            .args(args)
            .output()
            .unwrap()
    };

    // Plain repo: `git bolt tag v2.0.0 --format` must succeed and match `--digest-name`!
    let fmt = run_bolt(&["tag", "v2.0.0", "--format"]);
    assert!(fmt.status.success(), "plain repo --format failed: {}", String::from_utf8_lossy(&fmt.stderr));
    let expected = String::from_utf8_lossy(&fmt.stdout).trim().to_owned();
    assert!(expected.starts_with("v2.0.0+blake3-"), "unexpected tag: {expected}");

    let mk = run_bolt(&["tag", "v2.0.0", "--unsigned", "--digest-name"]);
    assert!(mk.status.success(), "plain repo --digest-name failed: {}", String::from_utf8_lossy(&mk.stderr));
    assert_eq!(String::from_utf8_lossy(&mk.stdout).trim(), expected);

    // `--format --strict` must still fail closed on a plain (non-carrying) commit!
    let strict_fmt = run_bolt(&["tag", "v2.0.0", "--format", "--strict"]);
    assert!(!strict_fmt.status.success(), "--format --strict must reject plain commit");

    let _ = fs::remove_dir_all(&root);
}
