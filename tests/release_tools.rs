include!("../tools/require_nextest.rs");

use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn release_toolchain_and_script_reject_invalid_targets_and_options() {
    let root = repo_root();
    let tc = fs::read_to_string(root.join("tools/git-bolt-release.toolchain")).expect("read release toolchain");
    assert!(tc.lines().any(|l| l.starts_with("rustc ")), "toolchain must pin rustc");
    assert!(tc.lines().any(|l| l.starts_with("libc6-dev ")), "toolchain must pin libc6-dev");
    assert!(tc.lines().any(|l| l.starts_with("apt-snapshot ")), "toolchain must pin apt-snapshot");
    assert!(tc.lines().any(|l| l.starts_with("image ubuntu:26.04@sha256:")), "toolchain must pin container image by sha256 digest");

    let script_txt = fs::read_to_string(root.join("tools/git-bolt-release.sh")).expect("read release script");
    assert!(script_txt.contains("bcryptprimitives"), "Windows OS DLL allowlist must allow bcryptprimitives.dll (Rust std ProcessPrng)");

    assert!(!root.join("tools/release.toolchain").exists(), "duplicate tools/release.toolchain must stay removed in favor of tools/git-bolt-release.toolchain");
    assert!(!root.join("tools/counts.py").exists(), "Goodhart-prone tools/counts.py must stay retired");
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(manifest.contains("unsafe_code = \"forbid\""), "Cargo.toml must forbid unsafe_code");
    assert!(manifest.contains("correctness = \"deny\""), "Cargo.toml must deny clippy::correctness");
    assert!(root.join("tools/blake3_ref.py").is_file(), "tools/blake3_ref.py must exist");
    let crates_rel = fs::read_to_string(root.join("tools/crates-release.sh")).expect("read crates-release.sh");
    assert!(crates_rel.contains("tools/git-bolt-release.toolchain"), "crates-release.sh must read tools/git-bolt-release.toolchain");
    assert!(crates_rel.contains("blake3_ref"), "crates-release.sh must import blake3_ref");

    #[cfg(unix)]
    {
        use std::process::Command;
        for script in ["tools/git-bolt-release.sh", "tools/git-bolt-release-container.sh", "tools/crates-release.sh", "tools/ci-tools.sh"] {
            let st = Command::new("sh").arg("-n").arg(root.join(script)).status().expect("sh -n");
            assert!(st.success(), "{script} failed POSIX sh -n syntax check");
        }
        let bad_flag = Command::new("sh").arg(root.join("tools/git-bolt-release.sh")).arg("--bogus-flag").output().expect("run release script");
        assert!(!bad_flag.status.success(), "release script must reject unknown flags");
        let bad_target =
            Command::new("sh").arg(root.join("tools/git-bolt-release.sh")).args(["--target", "sparc64-unknown-invalid"]).output().expect("run release script");
        assert!(!bad_target.status.success(), "release script must reject unsupported targets");
    }
}

#[test]
fn subcommands_accept_help_flags_and_help_subcommand() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_git-bolt");
    for sub in ["enable", "disable", "verify", "tag", "lock", "scan", "fetch", "id", "status", "doctor", "check", "fsck", "policy", "coverage", "version"] {
        for args in [&[sub, "--help"][..], &[sub, "-h"][..], &["help", sub][..]] {
            let out = Command::new(bin).args(args).output().expect("run git-bolt");
            assert!(out.status.success(), "git-bolt {args:?} should exit 0, got {:?}: stderr={}", out.status.code(), String::from_utf8_lossy(&out.stderr));
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("usage:"), "git-bolt {args:?} missing usage text: {stdout:?}");
        }
    }

    let bad = Command::new(bin).args(["help", "nonexistent"]).output().expect("run git-bolt");
    assert_eq!(bad.status.code(), Some(1), "git-bolt help nonexistent must exit 1");

    // R2-01 regression: unknown subcommand must exit 1 (usage error), NEVER exit 2 (collision),
    // even though USAGE text mentions `2 = COLLISION / DIGEST MISMATCH`!
    let typo = Command::new(bin).args(["nonexistent-subcmd"]).output().expect("run git-bolt");
    assert_eq!(typo.status.code(), Some(1), "unknown subcommand must exit 1, not 2");
}
