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

    #[cfg(unix)]
    {
        use std::process::Command;
        for script in ["tools/git-bolt-release.sh", "tools/git-bolt-release-container.sh"] {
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
