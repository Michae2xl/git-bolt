include!("../tools/require_nextest.rs");

use git_bolt::git::resolve_real_git;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("git-bolt-v2-{label}-{}-{n}", std::process::id()));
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
        .env("GIT_AUTHOR_NAME", "V2 User")
        .env("GIT_AUTHOR_EMAIL", "v2@example.org")
        .env("GIT_COMMITTER_NAME", "V2 User")
        .env("GIT_COMMITTER_EMAIL", "v2@example.org")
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
        .env("GIT_AUTHOR_NAME", "V2 User")
        .env("GIT_AUTHOR_EMAIL", "v2@example.org")
        .env("GIT_COMMITTER_NAME", "V2 User")
        .env("GIT_COMMITTER_EMAIL", "v2@example.org")
        .args(args)
        .output()
        .unwrap()
}

fn file_url(p: &Path) -> String {
    let s = p.to_str().unwrap().replace('\\', "/");
    if s.starts_with('/') { format!("file://{s}") } else { format!("file:///{s}") }
}

#[test]
fn v2_audit_fetch_and_watch_protect_plain_repos_end_to_end() {
    let root = temp_dir("e2e");
    let home = root.join("home");
    let upstream_work = root.join("up-work");
    let upstream_bare = root.join("up.git");
    let action_work = root.join("act-work");
    let action_bare = root.join("act.git");
    let local = root.join("local");
    let nb = root.join("notebook.tsv");
    let alerts = root.join("ALERTS.log");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&upstream_work).unwrap();
    fs::create_dir_all(&action_work).unwrap();

    // Build an external action bare repo.
    git_ok(&action_work, &home, &["init", "-b", "main"]);
    fs::write(action_work.join("action.yml"), b"name: Demo\n").unwrap();
    git_ok(&action_work, &home, &["add", "."]);
    git_ok(&action_work, &home, &["commit", "-m", "action v1"]);
    let act_sha = git_ok(&action_work, &home, &["rev-parse", "HEAD"]).trim().to_owned();
    let act_b3 = String::from_utf8_lossy(&bolt(&action_work, &home, &["id", "HEAD"]).stdout).trim().to_owned();
    git_ok(&root, &home, &["clone", "--bare", "--quiet", action_work.to_str().unwrap(), action_bare.to_str().unwrap()]);
    let map_arg = format!("acme/demo-action={}", file_url(&action_bare));

    // Build a 100% plain upstream repo with a pinned workflow + BLAKE3 anchor tag.
    git_ok(&upstream_work, &home, &["init", "-b", "main"]);
    let wf_dir = upstream_work.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(wf_dir.join("ci.yml"), format!("jobs:\n  t:\n    steps:\n      - uses: acme/demo-action@{act_sha} # blake3:{act_b3}\n")).unwrap();
    git_ok(&upstream_work, &home, &["add", "."]);
    git_ok(&upstream_work, &home, &["commit", "-m", "plain commit with pinned workflow"]);
    let mk_tag = bolt(&upstream_work, &home, &["tag", "--anchor", "v2.0.0", "-m", "Release 2.0.0"]);
    assert!(mk_tag.status.success(), "anchor tag failed: {}", String::from_utf8_lossy(&mk_tag.stderr));
    git_ok(&root, &home, &["clone", "--bare", "--quiet", upstream_work.to_str().unwrap(), upstream_bare.to_str().unwrap()]);

    // Clone locally (plain repo, zero Git hooks!).
    git_ok(&root, &home, &["clone", "--quiet", &file_url(&upstream_bare), local.to_str().unwrap()]);

    // 1. Unified `git bolt audit` checks notebook + anchor tags + workflow pins in one pass!
    let aud = bolt(&local, &home, &["audit", "--notebook", nb.to_str().unwrap(), "--map", &map_arg]);
    let aud_out = String::from_utf8_lossy(&aud.stdout);
    assert!(aud.status.success(), "audit failed: {}", String::from_utf8_lossy(&aud.stderr));
    assert!(aud_out.contains("1 anchored tag(s); 1 pin(s) verified"), "stdout={aud_out}");

    // 2. Zero-hook `git bolt fetch` works on any Git version and verifies against notebook + anchor tags.
    let f_ok = bolt(&local, &home, &["fetch", "--notebook", nb.to_str().unwrap(), "origin"]);
    assert!(f_ok.status.success(), "fetch failed: {}", String::from_utf8_lossy(&f_ok.stderr));

    // 3. `git bolt watch --once` passes cleanly, then catches a simulated collision & writes ALERTS.log!
    let w_ok = bolt(&local, &home, &["watch", "--once", "--notebook", nb.to_str().unwrap(), "--alert-log", alerts.to_str().unwrap(), local.to_str().unwrap()]);
    assert!(w_ok.status.success(), "watch --once failed: {}", String::from_utf8_lossy(&w_ok.stderr));
    assert!(!alerts.exists(), "clean watch must not create ALERTS.log");

    // Corrupt a recorded blob BLAKE3 in notebook to simulate a SHA-1 collision.
    let orig_nb = fs::read_to_string(&nb).unwrap();
    let bad_nb: String = orig_nb
        .lines()
        .map(|l| {
            if let Some(rest) = l.strip_prefix("blob\t") {
                let oid = rest.split('\t').next().unwrap();
                format!("blob\t{oid}\t{}", "0".repeat(64))
            } else {
                l.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&nb, &bad_nb).unwrap();

    let w_bad = bolt(&local, &home, &["watch", "--once", "--notebook", nb.to_str().unwrap(), "--alert-log", alerts.to_str().unwrap(), local.to_str().unwrap()]);
    assert!(!w_bad.status.success(), "watch --once must fail on collision");
    assert!(alerts.is_file(), "collision must be recorded in ALERTS.log");
    let alert_txt = fs::read_to_string(&alerts).unwrap();
    assert!(alert_txt.contains("COLLISION DETECTED"), "alerts={alert_txt}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v2_default_enable_is_read_only_and_never_rewrites_commits() {
    let root = temp_dir("enable-ro");
    let home = root.join("home");
    let repo = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, &home, &["init", "-b", "main"]);

    // On Git < 2.56 `enable` declines cleanly (covered elsewhere); on Git 2.56+ default
    // `git bolt enable --local` installs ONLY `reference-transaction` and leaves commits plain!
    let en = bolt(&repo, &home, &["enable", "--local"]);
    if !en.status.success() {
        let _ = fs::remove_dir_all(&root);
        return;
    }
    let out = String::from_utf8_lossy(&en.stdout);
    assert!(out.contains("read-only verification hook"), "stdout={out}");

    fs::write(repo.join("f.txt"), b"hello\n").unwrap();
    git_ok(&repo, &home, &["add", "f.txt"]);
    git_ok(&repo, &home, &["commit", "-m", "plain commit under default v2 enable"]);
    let raw = git_ok(&repo, &home, &["cat-file", "commit", "HEAD"]);
    assert!(!raw.contains("bolt-tree"), "v2 default enable must NOT rewrite commits: {raw}");

    let doc = bolt(&repo, &home, &["doctor"]);
    assert!(doc.status.success(), "doctor failed: {}", String::from_utf8_lossy(&doc.stdout));
    assert!(String::from_utf8_lossy(&doc.stdout).contains("PASS hooks: read-only verification mode"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn security_hardening_fetch_head_non_commit_refs_and_fetch_flag_rejection() {
    let root = temp_dir("sec-harden");
    let home = root.join("home");
    let up = root.join("up");
    let local = root.join("local");
    let nb = root.join("notebook.tsv");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&up).unwrap();

    // 1. Upstream repo with a commit AND a direct non-commit blob tag `refs/tags/raw-blob`.
    git_ok(&up, &home, &["init", "-b", "main"]);
    fs::write(up.join("f.txt"), b"v1\n").unwrap();
    git_ok(&up, &home, &["add", "."]);
    git_ok(&up, &home, &["commit", "-m", "c1"]);
    let blob_oid = {
        let mut child = Command::new(resolve_real_git().unwrap())
            .current_dir(&up)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child.stdin.as_mut().unwrap().write_all(b"direct-blob-ref-payload\n").unwrap();
        let out = child.wait_with_output().unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    git_ok(&up, &home, &["update-ref", "refs/tags/raw-blob", &blob_oid]);

    // Clone locally, scan, and verify the non-commit blob ref WAS recorded in the notebook!
    git_ok(&root, &home, &["clone", "--quiet", &file_url(&up), local.to_str().unwrap()]);
    let sc = bolt(&local, &home, &["scan", "--notebook", nb.to_str().unwrap()]);
    assert!(sc.status.success(), "scan failed: {}", String::from_utf8_lossy(&sc.stderr));
    let nb_txt = fs::read_to_string(&nb).unwrap();
    assert!(nb_txt.contains(&format!("blob\t{blob_oid}\t")), "non-commit blob ref must be recorded in notebook: {nb_txt}");

    // 2. Push a new commit on an unref'd branch in `up`, fetch ONLY into FETCH_HEAD by raw refspec,
    //    and prove `git bolt fetch` scans FETCH_HEAD and records the fetched commit!
    git_ok(&up, &home, &["checkout", "-b", "secret-pr"]);
    fs::write(up.join("pr.txt"), b"from fetch_head\n").unwrap();
    git_ok(&up, &home, &["add", "pr.txt"]);
    git_ok(&up, &home, &["commit", "-m", "pr commit"]);
    let pr_sha = git_ok(&up, &home, &["rev-parse", "HEAD"]).trim().to_owned();

    let fh_fetch = bolt(&local, &home, &["fetch", "--notebook", nb.to_str().unwrap(), "origin", "secret-pr"]);
    assert!(fh_fetch.status.success(), "FETCH_HEAD fetch failed: {}", String::from_utf8_lossy(&fh_fetch.stderr));
    let nb_after = fs::read_to_string(&nb).unwrap();
    assert!(nb_after.contains(&format!("commit\t{pr_sha}\t")), "FETCH_HEAD commit must be recorded: {nb_after}");

    // 3. `git bolt fetch -C ../other` and `--upload-pack=...` must fail closed!
    assert!(!bolt(&local, &home, &["fetch", "-C", up.to_str().unwrap(), "origin"]).status.success());
    assert!(!bolt(&local, &home, &["fetch", "--upload-pack=evil", "origin"]).status.success());

    let _ = fs::remove_dir_all(&root);
}
