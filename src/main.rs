use git_bolt::anchor::{AnchorTagOptions, create_anchor_tag, verify_all_anchor_tags, verify_anchor_tag_with_options};
use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{ChainError, ChainErrorKind, CommitmentStatus, compute_commit_tree_digest_oid, peel_to_commit_oid, verify_commit_chain_oid};
use git_bolt::git::{GitOid, GitRepo, resolve_real_git, scrubbed_git_cmd};
use git_bolt::hex::{decode_lower_hex, to_hex};
use git_bolt::hooks::{
    MissingPolicy, coverage_report_verbose, create_bolt_tag, disable_bolt, doctor_report, enable_bolt, enable_bolt_read_only, format_bolt_tag,
    format_verify_report_oid_human, format_verify_report_oid_json, fsck_repo_with_options, inspect_revision_oid, run_post_commit_hook, run_post_merge_hook,
    run_post_rewrite_hook, run_reference_transaction_hook, set_missing_policy, status_report,
};
use git_bolt::notebook::{Notebook, scan_repo_to_path};
use git_bolt::pins::{
    DEFAULT_LOCKFILE_REL, DEFAULT_POLICY_REL, LockEntry, PinError, PinFailureKind, PinOptions, PinVerifyReport, PolicyLayer, UnlistedPolicy,
    collect_workflow_files, default_user_policy_path, lock_pins, parse_lockfile, parse_policy_file, verify_pins,
};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
git-bolt — zero-mutation BLAKE3 integrity for Git

Commands:
  git bolt enable [options]             install read-only fetch verification + local notebook
  git bolt disable [--global|--local]   remove git-bolt hooks (default: --global)
  git bolt verify [pins|tag|history]    verify notebook, tags, workflow pins, or commit history
  git bolt tag <name> [<rev>] [opts]    create a signed BLAKE3 anchor tag (`Bolt-Tree` + `Bolt-Commit`)
  git bolt lock [options]               update `.bolt/pins.lock` for workflow SHA pins (Dependabot-safe)
  git bolt scan [options]               read-only scan & verify against your local BLAKE3 notebook
  git bolt fetch [options] [-- ...]     zero-hook `git fetch` + immediate notebook & tag verification
  git bolt id [<rev>] [--tree|--commit] print a commit's 64-hex BLAKE3 digest (default: --commit)
  git bolt status                       show active hooks, notebook, policy, and lockfile summary
  git bolt doctor                       diagnose Git version, hooks, policy, and repo compatibility

Exit codes: 0 = verified, 1 = missing pin / policy / usage error, 2 = COLLISION / DIGEST MISMATCH.
Run `git bolt help <command>` (or `git bolt <command> --help`) for options.
";

struct CliErr {
    code: u8,
    msg: String,
}

impl CliErr {
    fn from_msg(msg: impl Into<String>) -> Self {
        let msg = msg.into();
        // Match explicit uppercase cryptographic-collision markers emitted by library verifiers
        // (never arbitrary lowercase refnames or directory paths containing the word "collision").
        let code = if msg.contains("COLLISION DETECTED")
            || msg.contains("COLLISION / DIGEST MISMATCH")
            || msg.contains("DIGEST MISMATCH")
            || msg.contains("BLAKE3 digest mismatch")
            || msg.contains("BLAKE3 MISMATCH")
            || msg.contains("blake3 mismatch")
        {
            2
        } else {
            1
        };
        Self { code, msg }
    }

    fn from_pin(err: PinError) -> Self {
        let code = match err.kind {
            PinFailureKind::Collision => 2,
            PinFailureKind::PolicyOrMissing => 1,
        };
        Self { code, msg: err.message }
    }
}

impl From<String> for CliErr {
    fn from(s: String) -> Self {
        Self::from_msg(s)
    }
}

impl From<&str> for CliErr {
    fn from(s: &str) -> Self {
        Self::from_msg(s)
    }
}

impl From<ChainError> for CliErr {
    fn from(e: ChainError) -> Self {
        let code = if e.kind == ChainErrorKind::Mismatch { 2 } else { 1 };
        Self { code, msg: e.message }
    }
}

type CliResult = Result<(), CliErr>;

fn subcommand_help(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "enable" => {
            "usage: git bolt enable [--global | --local] [--missing ignore|warn|error] [--stamp-commits]\n\nInstall Git 2.56+ read-only `reference-transaction` verification + sharded local notebook (commits are never rewritten). Pass `--stamp-commits` for optional per-commit `bolt-*` headers.\n"
        }
        "disable" => "usage: git bolt disable [--global | --local]\n\nRemove `hook.bolt-*` and `bolt.notebook` config entries (default: --global).\n",
        "verify" => {
            "usage:\n  git bolt verify [--personal] [--full-history] [--notebook <path>] [--read-only] [--no-shallow] [--skip-pins] [--verify-sig]\n  git bolt verify pins [<path>...] [--policy <path>] [--lockfile <path>] [--personal] [--full-history] [--unlisted error|ignore] [--github-base <url>] [--map <slug>=<url>] [--allow-custom-remotes]\n  git bolt verify tag <name> [--allow-unsigned] [--tree-only] [--strict] [--no-shallow]\n  git bolt verify history [<rev>] [--expect <64-hex>] [--strict] [--no-shallow] [--verify-submodules] [--all-refs] [--json]\n"
        }
        "tag" => {
            "usage:\n  git bolt tag <name> [<rev>] [-m <msg>] [--unsigned] [--digest-name]\n  git bolt tag <prefix> [<rev>] --format [--strict]\n  git bolt tag --verify <tag> [--verify-sig] [--strict]\n  git bolt tag --verify-all [--only-digest-bound] [--verify-sig] [--strict]\n\nCreate a signed (`-s`, default) or annotated (`--unsigned`) BLAKE3 anchor tag embedding both `Bolt-Tree:` and `Bolt-Commit:`. Pass `--digest-name` to append `+blake3-<64-hex>` to the tag name.\n"
        }
        "lock" => {
            "usage: git bolt lock [<path>...] [--policy <path>] [--lockfile <path>] [--check] [--full-history] [--github-base <url>] [--map <slug>=<url>] [--allow-custom-remotes]\n\nCompute and atomically update `.bolt/pins.lock` for workflow SHA pins without modifying workflow YAML files.\n"
        }
        "scan" => {
            "usage: git bolt scan [--notebook <path>] [--no-shallow] [--read-only]\n\nRead-only scan of reachable commits, trees, and blobs against your local BLAKE3 notebook.\n"
        }
        "fetch" => {
            "usage: git bolt fetch [--notebook <path>] [--read-only] [--verify-sig] [--] [<git-fetch-args>...]\n\nRun stock `git fetch` (works on any Git version) and immediately verify fetched refs against your notebook and anchored tags.\n"
        }
        "id" => {
            "usage: git bolt id [<rev>] [--commit | --tree]\n\nPrint a commit's canonical 64-hex BLAKE3 commit digest (default: --commit) or shallow-friendly tree digest (--tree).\n"
        }
        "status" => "usage: git bolt status\n\nPrint a concise summary of active hooks, local notebook, policy, lockfile, and current repository.\n",
        "doctor" => "usage: git bolt doctor\n\nRead-only check of Git 2.56+ availability, hook setup, policy, and repository compatibility.\n",
        "check" => "usage: git bolt check [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--json]\n",
        "verify history" => {
            "usage: git bolt verify history [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--all-refs] [--json]\n"
        }
        "fsck" => "usage: git bolt fsck [--no-shallow]\n",
        "policy" => "usage: git bolt policy --missing ignore|warn|error [--global | --local]\n",
        "coverage" => "usage: git bolt coverage [-v | --verbose]\n",
        "version" => "usage: git bolt version\n",
        _ => return None,
    })
}

fn main() -> ExitCode {
    let mut args: Vec<String> = Vec::new();
    for raw in env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                eprintln!("git-bolt: error: non-UTF-8 command-line argument");
                return ExitCode::from(1);
            }
        }
    }
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args[0] == "help" {
        if let Some(sub) = args.get(1) {
            if let Some(help) = subcommand_help(sub) {
                print!("{help}");
                return ExitCode::SUCCESS;
            }
            eprintln!("git-bolt: error: unknown subcommand {sub:?}\n\n{USAGE}");
            return ExitCode::from(1);
        }
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let res: CliResult = match args[0].as_str() {
        "__hook-post-commit" => run_post_commit_hook().map_err(CliErr::from),
        "__hook-post-merge" => run_post_merge_hook().map_err(CliErr::from),
        "__hook-post-rewrite" => run_post_rewrite_hook().map_err(CliErr::from),
        "__hook-reference-transaction" => run_reference_transaction_hook(args.get(1).map_or("", String::as_str)).map_err(CliErr::from),
        "enable" => cmd_enable_disable(&args[1..], true),
        "disable" => cmd_enable_disable(&args[1..], false),
        "verify" => cmd_verify(&args[1..]),
        "tag" => cmd_tag(&args[1..]),
        "lock" => cmd_lock(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "fetch" => cmd_fetch(&args[1..]),
        "id" => cmd_id(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "check" => cmd_verify_history(&args[1..], "check"),
        "fsck" => cmd_fsck(&args[1..]),
        "policy" => cmd_policy(&args[1..]),
        "coverage" => cmd_coverage(&args[1..]),
        "-V" | "--version" | "version" => expect_no_args(&args[1..], "version").map(|helped| {
            if !helped {
                println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
            }
        }),
        other => Err(CliErr { code: 1, msg: format!("unknown subcommand {other:?}\n\n{USAGE}") }),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("git-bolt: error: {}", err.msg);
            ExitCode::from(err.code)
        }
    }
}

#[derive(Default)]
struct ScopeFlags {
    global: bool,
    local: bool,
}

impl ScopeFlags {
    fn take(&mut self, arg: &str) -> bool {
        match arg {
            "--global" => {
                self.global = true;
                true
            }
            "--local" => {
                self.local = true;
                true
            }
            _ => false,
        }
    }

    fn resolve(self, default_global: bool) -> Result<bool, String> {
        if self.global && self.local {
            return Err("cannot pass both --global and --local".into());
        }
        Ok(if default_global { !self.local } else { self.global })
    }
}

fn resolve_notebook_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit {
        Some(p) => Ok(p),
        None => Notebook::default_path(),
    }
}

fn parse_remote_map_arg(raw: &str) -> Result<(String, String), String> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(format!("--map requires `<slug>=<url>`, got {raw:?}"));
    };
    if k.is_empty() || v.is_empty() {
        return Err(format!("--map requires non-empty `<slug>=<url>`, got {raw:?}"));
    }
    Ok((k.to_owned(), v.to_owned()))
}

fn expect_no_args(args: &[String], cmd: &str) -> Result<bool, CliErr> {
    match args {
        [] => Ok(false),
        [a] if matches!(a.as_str(), "-h" | "--help") => {
            print!("{}", subcommand_help(cmd).unwrap());
            Ok(true)
        }
        [other, ..] => Err(CliErr { code: 1, msg: format!("unknown option for {cmd}: {other}") }),
    }
}

fn check_commitment_status(status: &CommitmentStatus) -> CliResult {
    match status {
        CommitmentStatus::DigestMismatch { message } => Err(CliErr { code: 2, msg: message.clone() }),
        other => match other.failure_message() {
            Some(msg) => Err(CliErr { code: 1, msg: msg.to_owned() }),
            None => Ok(()),
        },
    }
}

#[derive(Default)]
struct PinCliArgs {
    policy: Option<PathBuf>,
    lockfile: Option<PathBuf>,
    personal: bool,
    opts: PinOptions,
}

impl PinCliArgs {
    fn take(&mut self, arg: &str, it: &mut std::slice::Iter<'_, String>, allow_personal: bool) -> Result<bool, String> {
        match arg {
            "--policy" => self.policy = Some(PathBuf::from(it.next().ok_or("--policy requires a path")?)),
            "--lockfile" => self.lockfile = Some(PathBuf::from(it.next().ok_or("--lockfile requires a path")?)),
            "--personal" if allow_personal => self.personal = true,
            "--full-history" => self.opts.full_history = true,
            "--allow-custom-remotes" => self.opts.allow_custom_remotes = true,
            "--github-base" => self.opts.github_base = it.next().ok_or("--github-base requires a URL")?.clone(),
            "--map" => {
                let (k, v) = parse_remote_map_arg(it.next().ok_or("--map requires `<slug>=<url>`")?)?;
                self.opts.remote_map.insert(k, v);
            }
            "--unlisted" => {
                let raw = it.next().ok_or("--unlisted requires `error` or `ignore`")?;
                self.opts.unlisted_override = Some(UnlistedPolicy::parse(raw)?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn load_policy(&self, root: &Path) -> Result<Vec<PolicyLayer>, String> {
        load_policy_layers(root, self.policy.as_deref(), self.personal)
    }

    fn load_lockfile(&self, root: &Path) -> Result<BTreeMap<(String, GitOid), LockEntry>, String> {
        match &self.lockfile {
            Some(p) => parse_lockfile(p),
            None => {
                let def = root.join(DEFAULT_LOCKFILE_REL);
                if default_path_present(&def)? { parse_lockfile(&def) } else { Ok(BTreeMap::new()) }
            }
        }
    }

    fn explicitly_configured(&self) -> bool {
        self.policy.is_some() || self.lockfile.is_some() || self.opts.unlisted_override.is_some()
    }

    fn verify_and_print(&self, wf: &[PathBuf], layers: &[PolicyLayer], locks: &BTreeMap<(String, GitOid), LockEntry>) -> Result<PinVerifyReport, CliErr> {
        let report = verify_pins(wf, layers, locks, &self.opts).map_err(CliErr::from_pin)?;
        for line in &report.verified_lines {
            println!("{line}");
        }
        Ok(report)
    }
}

/// Resolve the repository worktree root (when inside a non-bare Git repo), else `.`.
fn repo_worktree_root() -> PathBuf {
    GitRepo::open(None).ok().and_then(|r| r.work_tree()).unwrap_or_else(|| PathBuf::from("."))
}

/// Distinguish genuinely absent (`NotFound` -> `Ok(false)`) from symlinks, directories,
/// permission errors, or regular files (`Ok(true)` so strict parsers fail closed on bad types).
fn default_path_present(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("stat {}: {e}", path.display())),
    }
}

fn load_policy_layers(root: &Path, explicit_policy: Option<&Path>, include_personal: bool) -> Result<Vec<PolicyLayer>, String> {
    let mut layers = Vec::new();
    if let Some(p) = explicit_policy {
        layers.push(parse_policy_file(p, "policy")?);
    } else {
        let def = root.join(DEFAULT_POLICY_REL);
        if default_path_present(&def)? {
            layers.push(parse_policy_file(&def, "repo")?);
        }
    }
    if include_personal {
        if let Ok(repo) = GitRepo::open(None) {
            let local_pol = repo.git_dir.join("bolt").join("policy");
            if default_path_present(&local_pol)? {
                layers.push(parse_policy_file(&local_pol, "local-personal")?);
            }
        }
        if let Some(user_pol) = default_user_policy_path() {
            if default_path_present(&user_pol)? {
                layers.push(parse_policy_file(&user_pol, "user-personal")?);
            }
        }
    }
    Ok(layers)
}

fn discover_workflows(root: &Path, explicit_paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut paths = explicit_paths.to_vec();
    if paths.is_empty() {
        let def_wf = root.join(".github").join("workflows");
        if default_path_present(&def_wf)? {
            paths.push(def_wf);
        }
    }
    collect_workflow_files(&paths)
}

fn cmd_enable_disable(args: &[String], enable: bool) -> CliResult {
    let cmd = if enable { "enable" } else { "disable" };
    let mut scope = ScopeFlags::default();
    let mut stamp_commits = false;
    let mut missing: Option<MissingPolicy> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if matches!(a.as_str(), "-h" | "--help") {
            print!("{}", subcommand_help(cmd).unwrap());
            return Ok(());
        }
        if enable && a == "--stamp-commits" {
            stamp_commits = true;
            continue;
        }
        if enable && a == "--missing" {
            let raw = it.next().ok_or("--missing requires ignore, warn, or error")?;
            missing = Some(MissingPolicy::parse(raw)?);
            continue;
        }
        if !scope.take(a) {
            return Err(format!("unknown option: {a}").into());
        }
    }
    let global = scope.resolve(true)?;
    let label = if global { "global" } else { "local" };
    if enable {
        if stamp_commits {
            enable_bolt(global)?;
            println!("Enabled git-bolt ({label} per-commit stamping `hook.bolt-*` + local notebook; `core.hooksPath` untouched).");
        } else {
            enable_bolt_read_only(global)?;
            println!("Enabled git-bolt ({label} read-only verification + local notebook; commits are never rewritten).");
        }
        if let Some(pol) = missing {
            set_missing_policy(global, pol.as_str())?;
            println!("Set bolt.missing = {} ({label}).", pol.as_str());
        }
    } else {
        disable_bolt(global)?;
        println!("Disabled git-bolt ({label}).");
    }
    Ok(())
}

fn cmd_policy(args: &[String]) -> CliResult {
    let mut missing: Option<&str> = None;
    let mut scope = ScopeFlags::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if matches!(arg.as_str(), "-h" | "--help") {
            print!("{}", subcommand_help("policy").unwrap());
            return Ok(());
        }
        if scope.take(arg) {
            continue;
        }
        match arg.as_str() {
            "--missing" => missing = Some(it.next().ok_or("--missing requires ignore, warn, or error")?.as_str()),
            other => return Err(format!("unknown option for policy: {other}").into()),
        }
    }
    let global = scope.resolve(false)?;
    let pol = missing.ok_or("usage: git bolt policy --missing ignore|warn|error [--global | --local]")?;
    set_missing_policy(global, pol)?;
    println!("Set bolt.missing = {pol} ({}).", if global { "global" } else { "local" });
    Ok(())
}

fn cmd_coverage(args: &[String]) -> CliResult {
    let mut verbose = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("coverage").unwrap());
                return Ok(());
            }
            "-v" | "--verbose" => verbose = true,
            other => return Err(format!("unknown option for coverage: {other}").into()),
        }
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", coverage_report_verbose(&mut repo, verbose)?);
    Ok(())
}

fn cmd_id(args: &[String]) -> CliResult {
    let mut rev: Option<&str> = None;
    let mut tree_mode = false;
    let mut commit_mode = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("id").unwrap());
                return Ok(());
            }
            "--tree" => tree_mode = true,
            "--commit" => commit_mode = true,
            other if other.starts_with('-') => return Err(format!("unknown option for id: {other}").into()),
            other => {
                if rev.is_some() {
                    return Err("usage: git bolt id [<rev>] [--commit | --tree]".into());
                }
                rev = Some(other);
            }
        }
    }
    if tree_mode && commit_mode {
        return Err("cannot pass both --tree and --commit".into());
    }
    let target = rev.unwrap_or("HEAD");
    let mut repo = GitRepo::open(None)?;
    let oid = repo.rev_parse_oid(target)?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
    let ctx = ContextKeys::new();
    if tree_mode {
        let dig = compute_commit_tree_digest_oid(&mut repo, &ctx, &commit_oid)?;
        println!("{}", to_hex(&dig));
    } else {
        let report = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, true, true)?;
        check_commitment_status(&report.status)?;
        let dig = report.digest.ok_or_else(|| "missing computed tip digest".to_string())?;
        println!("{}", to_hex(&dig));
    }
    Ok(())
}

fn cmd_verify(args: &[String]) -> CliResult {
    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "-h" | "--help" => {
                print!("{}", subcommand_help("verify").unwrap());
                return Ok(());
            }
            "pins" => return cmd_verify_pins(&args[1..]),
            "tag" => return cmd_verify_tag(&args[1..]),
            "history" => return cmd_verify_history(&args[1..], "verify history"),
            _ => {}
        }
    }
    // 1.x compatibility: route to `cmd_verify_history` if any history-specific flag or
    // positional revision appears anywhere (e.g. `git bolt verify --no-shallow HEAD`).
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--expect" | "--strict" | "--verify-submodules" | "--json" | "--all-refs" => {
                return cmd_verify_history(args, "verify history");
            }
            "--notebook" | "--policy" | "--lockfile" | "--github-base" | "--map" | "--unlisted" => {
                i += 2;
            }
            other if !other.starts_with('-') => return cmd_verify_history(args, "verify history"),
            _ => i += 1,
        }
    }
    cmd_verify_all(args)
}

fn cmd_verify_all(args: &[String]) -> CliResult {
    let mut nb_path: Option<PathBuf> = None;
    let mut no_shallow = false;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut skip_pins = false;
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("verify").unwrap());
                return Ok(());
            }
            "--notebook" => nb_path = Some(PathBuf::from(it.next().ok_or("--notebook requires a path")?)),
            "--no-shallow" => no_shallow = true,
            "--read-only" => read_only = true,
            "--verify-sig" => verify_sig = true,
            "--skip-pins" => skip_pins = true,
            other if pin_args.take(other, &mut it, true)? => {}
            other => return Err(format!("unknown option for verify: {other}").into()),
        }
    }

    let path = resolve_notebook_path(nb_path)?;
    let mut repo = GitRepo::open(None)?;
    let root = repo.work_tree().unwrap_or_else(|| PathBuf::from("."));
    // Verify anchor tags BEFORE recording new observations in the notebook so objects
    // rejected by a signed anchor tag never poison the local notebook.
    let tags = verify_all_anchor_tags(&mut repo, true, verify_sig, false, !no_shallow)?;
    let scan = scan_repo_to_path(&mut repo, &path, !no_shallow, read_only)?;

    let pin_summary = if skip_pins {
        "pins skipped".to_owned()
    } else {
        let wf_files = discover_workflows(&root, &[])?;
        let layers = pin_args.load_policy(&root)?;
        let locks = pin_args.load_lockfile(&root)?;
        let has_repo_pin_files = default_path_present(&root.join(DEFAULT_POLICY_REL))? || default_path_present(&root.join(DEFAULT_LOCKFILE_REL))?;
        if !has_repo_pin_files && layers.is_empty() && locks.is_empty() && !pin_args.explicitly_configured() && !pin_args.personal {
            if wf_files.is_empty() { "0 pin files".to_owned() } else { "pins not configured (no .bolt/policy or .bolt/pins.lock)".to_owned() }
        } else {
            let pr = pin_args.verify_and_print(&wf_files, &layers, &locks)?;
            format!("{} pin(s) verified", pr.pins_verified)
        }
    };

    println!(
        "git-bolt verify: OK ({} commit(s), {} tree(s), {} blob(s) [+{} new, {} matched]; {} anchored tag(s); {pin_summary})",
        scan.commits_checked, scan.trees_checked, scan.blobs_checked, scan.added, scan.matched, tags
    );
    Ok(())
}

fn cmd_verify_pins(args: &[String]) -> CliResult {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("verify").unwrap());
                return Ok(());
            }
            other if pin_args.take(other, &mut it, true)? => {}
            other if other.starts_with('-') => return Err(format!("unknown option for verify pins: {other}").into()),
            other => paths.push(PathBuf::from(other)),
        }
    }
    let root = repo_worktree_root();
    let wf_files = discover_workflows(&root, &paths)?;
    let layers = pin_args.load_policy(&root)?;
    let locks = pin_args.load_lockfile(&root)?;
    if wf_files.is_empty() && locks.is_empty() {
        return Err("no workflow files or `.bolt/pins.lock` found".into());
    }
    let report = pin_args.verify_and_print(&wf_files, &layers, &locks)?;
    println!(
        "git-bolt verify pins: {} file(s) scanned, {} pin(s) verified ({} skipped unlisted, {} unique remote commit(s) checked)",
        report.files_scanned, report.pins_verified, report.pins_skipped_unlisted, report.unique_commits_checked
    );
    Ok(())
}

fn cmd_verify_tag(args: &[String]) -> CliResult {
    let mut tag: Option<String> = None;
    let mut allow_unsigned = false;
    let mut tree_only = false;
    let mut strict = false;
    let mut no_shallow = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("verify").unwrap());
                return Ok(());
            }
            "--allow-unsigned" => allow_unsigned = true,
            "--tree-only" => tree_only = true,
            "--strict" => strict = true,
            "--no-shallow" => no_shallow = true,
            other if other.starts_with('-') => return Err(format!("unknown option for verify tag: {other}").into()),
            other => {
                if tag.is_some() {
                    return Err("usage: git bolt verify tag <name> [--allow-unsigned] [--tree-only] [--strict] [--no-shallow]".into());
                }
                tag = Some(other.to_owned());
            }
        }
    }
    let name = tag.ok_or("usage: git bolt verify tag <name> [--allow-unsigned] [--tree-only] [--strict] [--no-shallow]")?;
    let mut repo = GitRepo::open(None)?;
    let v = verify_anchor_tag_with_options(&mut repo, &name, !allow_unsigned, tree_only, strict, !no_shallow)?;
    let sig_note = match (&v.signer, v.signature_verified) {
        (Some(s), true) => format!(", sig verified: {s}"),
        (None, true) => ", sig verified".to_owned(),
        (_, false) => ", unsigned allowed".to_owned(),
    };
    let mode_note = if tree_only { "tree" } else { "commit" };
    println!("OK {} ({mode_note}:blake3:{}{sig_note})", v.tag, to_hex(&v.digest));
    Ok(())
}

fn cmd_verify_history(args: &[String], help_key: &str) -> CliResult {
    let mut rev: Option<&str> = None;
    let mut expected: Option<[u8; 32]> = None;
    let (mut no_shallow, mut strict, mut verify_submodules, mut all_refs, mut json) = (false, false, false, false, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help(help_key).unwrap());
                return Ok(());
            }
            "--expect" => {
                let h = it.next().ok_or("--expect requires 64-hex BLAKE3 digest")?;
                let dig = decode_lower_hex::<32>(h)?;
                expected = git_bolt::hex::agree(expected, Some(dig), |a, b| format!("conflicting --expect digests: {} vs {}", to_hex(a), to_hex(b)))?;
            }
            "--no-shallow" => no_shallow = true,
            "--strict" => strict = true,
            "--verify-submodules" => verify_submodules = true,
            "--all-refs" => all_refs = true,
            "--json" => json = true,
            other if other.starts_with('-') => return Err(format!("unknown option for verify history: {other}").into()),
            other => {
                if rev.is_some() {
                    return Err(
                        "usage: git bolt verify history [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--all-refs] [--json]"
                            .into(),
                    );
                }
                rev = Some(other);
            }
        }
    }
    if all_refs {
        if rev.is_some() || expected.is_some() || strict || verify_submodules || json {
            return Err(CliErr { code: 1, msg: "--all-refs cannot be combined with <rev>, --expect, --strict, --verify-submodules, or --json".into() });
        }
        let mut repo = GitRepo::open(None)?;
        println!("{}", fsck_repo_with_options(&mut repo, !no_shallow)?);
        return Ok(());
    }
    let mut repo = GitRepo::open(None)?;
    let target = rev.unwrap_or("HEAD");
    let report = inspect_revision_oid(&mut repo, target, expected.as_ref(), no_shallow, verify_submodules)?;
    if json {
        println!("{}", format_verify_report_oid_json(&report));
    }
    check_commitment_status(&report.status)?;
    if strict {
        let _ = report.require_verified()?;
        if verify_submodules && report.submodules.asserted_blake3_gitlinks > 0 {
            return Err(CliErr {
                code: 1,
                msg: format!(
                    "{} asserted BLAKE3 submodule gitlink(s) could not be independently verified (check out submodules locally)",
                    report.submodules.asserted_blake3_gitlinks
                ),
            });
        }
    }
    if !json {
        println!("{}", format_verify_report_oid_human(target, &report)?);
    }
    Ok(())
}

fn cmd_fsck(args: &[String]) -> CliResult {
    let mut no_shallow = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("fsck").unwrap());
                return Ok(());
            }
            "--no-shallow" => no_shallow = true,
            other => return Err(format!("unknown option for fsck: {other}").into()),
        }
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", fsck_repo_with_options(&mut repo, !no_shallow)?);
    Ok(())
}

fn cmd_lock(args: &[String]) -> CliResult {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut check_only = false;
    let mut pin_args = PinCliArgs::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("lock").unwrap());
                return Ok(());
            }
            "--check" => check_only = true,
            other if pin_args.take(other, &mut it, false)? => {}
            other if other.starts_with('-') => return Err(format!("unknown option for lock: {other}").into()),
            other => paths.push(PathBuf::from(other)),
        }
    }
    let root = repo_worktree_root();
    let wf_files = discover_workflows(&root, &paths)?;
    if wf_files.is_empty() {
        return Err("no workflow files found (pass path(s) or run inside a repo with `.github/workflows`)".into());
    }
    let layers = pin_args.load_policy(&root)?;
    let lf = pin_args.lockfile.unwrap_or_else(|| root.join(DEFAULT_LOCKFILE_REL));
    let (checked, added, pruned) = lock_pins(&wf_files, &layers, &lf, check_only, &pin_args.opts).map_err(CliErr::from_pin)?;
    if check_only {
        if added > 0 || pruned > 0 {
            return Err(format!("{} is out of date (+{added} new, -{pruned} stale; run `git bolt lock`)", lf.display()).into());
        }
        println!("git-bolt lock --check: {} is up to date ({checked} pin(s) checked)", lf.display());
    } else {
        println!("git-bolt lock: updated {} ({checked} pin(s) checked, +{added} added/updated, -{pruned} pruned)", lf.display());
    }
    Ok(())
}

fn cmd_scan(args: &[String]) -> CliResult {
    let mut notebook_path: Option<PathBuf> = None;
    let mut no_shallow = false;
    let mut read_only = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("scan").unwrap());
                return Ok(());
            }
            "--notebook" => notebook_path = Some(PathBuf::from(it.next().ok_or("--notebook requires a path")?)),
            "--no-shallow" => no_shallow = true,
            "--read-only" => read_only = true,
            other => return Err(format!("unknown option for scan: {other}").into()),
        }
    }
    let path = resolve_notebook_path(notebook_path)?;
    let mut repo = GitRepo::open(None)?;
    let report = scan_repo_to_path(&mut repo, &path, !no_shallow, read_only)?;
    let mode = if read_only { " (read-only)" } else { "" };
    println!(
        "git-bolt scan{mode}: {} ref(s), {} commit(s), {} tree(s), {} blob(s) checked (+{} new, {} matched; {} total in {})",
        report.refs_checked,
        report.commits_checked,
        report.trees_checked,
        report.blobs_checked,
        report.added,
        report.matched,
        report.total_entries,
        path.display()
    );
    Ok(())
}

fn is_forbidden_fetch_arg(arg: &str) -> bool {
    if arg == "-C" || arg == "-c" || arg.starts_with("-C") || arg.starts_with("-c") {
        return true;
    }
    let flag = arg.split_once('=').map_or(arg, |(f, _)| f);
    if !flag.starts_with("--") || flag.len() <= 2 {
        return false;
    }
    // Reject exact flags AND any unambiguous Git parse-options abbreviation (e.g. `--upload=<cmd>`).
    const FORBIDDEN_LONG: [&str; 8] =
        ["--git-dir", "--work-tree", "--config-env", "--upload-pack", "--exec-path", "--filter", "--recurse-submodules", "--recurse-submodules-default"];
    FORBIDDEN_LONG.iter().any(|&full| full.starts_with(flag))
}

fn is_local_work_ref(name: &str) -> bool {
    name.starts_with("refs/heads/") || name == "refs/stash" || name.starts_with("refs/bisect/")
}

fn snapshot_fetch_head(repo: &GitRepo) -> Result<Option<Vec<u8>>, String> {
    let fh = repo.git_dir.join("FETCH_HEAD");
    match fs::symlink_metadata(&fh) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("stat FETCH_HEAD: {e}")),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("refusing symlinked FETCH_HEAD {}", fh.display()));
            }
            fs::read(&fh).map(Some).map_err(|e| format!("read FETCH_HEAD: {e}"))
        }
    }
}

fn restore_fetch_head(repo: &GitRepo, before: &Option<Vec<u8>>) -> Result<(), String> {
    let fh = repo.git_dir.join("FETCH_HEAD");
    if let Ok(meta) = fs::symlink_metadata(&fh) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing symlinked FETCH_HEAD {}", fh.display()));
        }
    }
    match before {
        Some(bytes) => fs::write(&fh, bytes).map_err(|e| format!("restore FETCH_HEAD: {e}")),
        None => match fs::remove_file(&fh) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove FETCH_HEAD: {e}")),
        },
    }
}

fn restore_refs_snapshot(repo: &GitRepo, before: &BTreeMap<String, GitOid>, before_fetch_head: &Option<Vec<u8>>) -> Result<(), String> {
    let after: BTreeMap<String, GitOid> = repo.for_each_direct_ref_oid(None)?.into_iter().collect();
    let mut script: Vec<u8> = Vec::new();
    let all_names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for name in all_names {
        if is_local_work_ref(name) {
            continue;
        }
        match (before.get(name), after.get(name)) {
            (Some(old_oid), Some(cur_oid)) if old_oid != cur_oid => {
                script.extend_from_slice(format!("update {name}\0{}\0{}\0", old_oid.to_hex(), cur_oid.to_hex()).as_bytes());
            }
            (Some(old_oid), None) => {
                script.extend_from_slice(format!("create {name}\0{}\0", old_oid.to_hex()).as_bytes());
            }
            (None, Some(cur_oid)) => {
                script.extend_from_slice(format!("delete {name}\0{}\0", cur_oid.to_hex()).as_bytes());
            }
            _ => {}
        }
    }
    if !script.is_empty() {
        let mut child = repo
            .cmd()
            .env("GIT_BOLT_SKIP_HOOK", "1")
            .args(["update-ref", "--stdin", "-z", "--no-deref"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn git update-ref: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(&script);
        }
        let out = child.wait_with_output().map_err(|e| format!("wait git update-ref: {e}"))?;
        if !out.status.success() {
            let _ = restore_fetch_head(repo, before_fetch_head);
            return Err(format!("restore pre-fetch refs failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
    }
    restore_fetch_head(repo, before_fetch_head)
}

fn cmd_fetch(args: &[String]) -> CliResult {
    let mut nb_path: Option<PathBuf> = None;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut git_args: Vec<String> = Vec::new();
    let mut passthrough = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if passthrough {
            if is_forbidden_fetch_arg(arg) {
                return Err(format!("refusing repo-redirecting or unsafe fetch flag {arg:?}; cd into the target repository first").into());
            }
            git_args.push(arg.clone());
            continue;
        }
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("fetch").unwrap());
                return Ok(());
            }
            "--notebook" => nb_path = Some(PathBuf::from(it.next().ok_or("--notebook requires a path")?)),
            "--read-only" => read_only = true,
            "--verify-sig" => verify_sig = true,
            "--" => passthrough = true,
            other if is_forbidden_fetch_arg(other) => {
                return Err(format!("refusing repo-redirecting or unsafe fetch flag {other:?}; cd into the target repository first").into());
            }
            _ => git_args.push(arg.clone()),
        }
    }
    let cwd = env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    let mut repo = GitRepo::open(Some(&cwd))?;
    // Resolve notebook path and snapshot direct refs + FETCH_HEAD BEFORE fetching so no
    // post-fetch error can bypass verification or rollback.
    let path = resolve_notebook_path(nb_path)?;
    let before_refs: BTreeMap<String, GitOid> = repo.for_each_direct_ref_oid(None)?.into_iter().collect();
    let before_fetch_head = snapshot_fetch_head(&repo)?;
    let real_git = resolve_real_git()?;
    let status = scrubbed_git_cmd(&real_git, None)
        .current_dir(&cwd)
        .args(["fetch", "--no-recurse-submodules"])
        .args(&git_args)
        .status()
        .map_err(|e| format!("run git fetch: {e}"))?;

    // Always verify fetched objects/refs even when `git fetch` exited non-zero (partial update),
    // verifying anchor tags BEFORE writing into the notebook so rejected objects never poison it.
    let verify_res: Result<(git_bolt::notebook::ScanReport, usize), String> =
        verify_all_anchor_tags(&mut repo, true, verify_sig, false, true).and_then(|tags| {
            let scan = scan_repo_to_path(&mut repo, &path, true, read_only)?;
            Ok((scan, tags))
        });

    match verify_res {
        Err(err) => {
            let rollback_note = match restore_refs_snapshot(&repo, &before_refs, &before_fetch_head) {
                Ok(()) => "Pre-fetch refs were restored; run `git gc --prune=now --no-cruft` to purge dangling fetched objects.".to_owned(),
                Err(rb) => format!("WARNING: failed to restore pre-fetch refs ({rb}); inspect refs before running `git gc`."),
            };
            Err(CliErr::from_msg(format!("{err}\n{rollback_note}")))
        }
        Ok((scan, tags)) => {
            if !status.success() {
                return Err(CliErr { code: 1, msg: format!("git fetch failed with exit status {:?}", status.code()) });
            }
            println!(
                "git-bolt fetch: OK ({} commit(s), {} tree(s), {} blob(s) [+{} new, {} matched]; {} anchored tag(s))",
                scan.commits_checked, scan.trees_checked, scan.blobs_checked, scan.added, scan.matched, tags
            );
            Ok(())
        }
    }
}

fn cmd_status(args: &[String]) -> CliResult {
    if expect_no_args(args, "status")? {
        return Ok(());
    }
    println!("{}", status_report()?);
    Ok(())
}

fn cmd_doctor(args: &[String]) -> CliResult {
    if expect_no_args(args, "doctor")? {
        return Ok(());
    }
    let report = doctor_report();
    for line in &report.lines {
        println!("{line}");
    }
    if report.ok { Ok(()) } else { Err("doctor found one or more problems above".into()) }
}

fn cmd_tag(args: &[String]) -> CliResult {
    enum TagMode {
        Create,
        Format,
        VerifyOne(String),
        VerifyAll,
    }
    let mut mode = TagMode::Create;
    let set_mode = |slot: &mut TagMode, next: TagMode| -> Result<(), CliErr> {
        if !matches!(slot, TagMode::Create) {
            return Err("cannot combine --verify, --verify-all, and --format".into());
        }
        *slot = next;
        Ok(())
    };
    let mut unsigned = false;
    let mut sign_explicit = false;
    let mut digest_name = false;
    let mut lightweight = false;
    let mut only_digest_bound = false;
    let mut verify_sig = false;
    let mut strict = false;
    let mut message: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("tag").unwrap());
                return Ok(());
            }
            "-s" | "--sign" | "--anchor" => {
                sign_explicit = true;
                unsigned = false;
            }
            "--unsigned" => unsigned = true,
            "--digest-name" => digest_name = true,
            "--format" => set_mode(&mut mode, TagMode::Format)?,
            "--lightweight" => lightweight = true,
            "--verify" => set_mode(&mut mode, TagMode::VerifyOne(it.next().ok_or("--verify requires a tag name")?.clone()))?,
            "--verify-all" => set_mode(&mut mode, TagMode::VerifyAll)?,
            "--only-digest-bound" => only_digest_bound = true,
            "--verify-sig" => verify_sig = true,
            "--strict" => strict = true,
            "-m" | "--message" => {
                if message.is_some() {
                    return Err("-m/--message specified more than once".into());
                }
                message = Some(it.next().ok_or("-m/--message requires a tag message")?.clone());
            }
            other if other.starts_with('-') => return Err(format!("unknown option for tag: {other}").into()),
            other => positionals.push(other.to_owned()),
        }
    }

    if sign_explicit && unsigned {
        return Err("cannot combine -s/--sign/--anchor with --unsigned".into());
    }
    let has_create_flags = lightweight || unsigned || sign_explicit || digest_name || message.is_some();
    if only_digest_bound && !matches!(mode, TagMode::VerifyAll) {
        return Err("--only-digest-bound is only valid with --verify-all".into());
    }
    if verify_sig && !matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll) {
        return Err("--verify-sig is only valid with --verify or --verify-all".into());
    }
    if strict && !matches!(mode, TagMode::VerifyOne(_) | TagMode::VerifyAll | TagMode::Format) {
        return Err("--strict is only valid with --verify, --verify-all, or --format".into());
    }

    let mut repo = GitRepo::open(None)?;
    match mode {
        TagMode::VerifyOne(t) => {
            if !positionals.is_empty() || has_create_flags {
                return Err("unexpected extra arguments or creation flags with --verify / --verify-all".into());
            }
            let v = verify_anchor_tag_with_options(&mut repo, &t, verify_sig, false, strict, false)?;
            let sig_note = if v.signature_verified { ", sig verified" } else { "" };
            println!("OK {} ({}{sig_note})", v.tag, to_hex(&v.digest));
        }
        TagMode::VerifyAll => {
            if !positionals.is_empty() || has_create_flags {
                return Err("unexpected extra arguments or creation flags with --verify / --verify-all".into());
            }
            let count = verify_all_anchor_tags(&mut repo, only_digest_bound, verify_sig, strict, false)?;
            println!("OK: verified {count} anchored tag(s).");
        }
        TagMode::Format => {
            if has_create_flags {
                return Err("cannot combine --format with -m/--message, --lightweight, --unsigned, or --digest-name".into());
            }
            if positionals.is_empty() || positionals.len() > 2 {
                return Err("usage: git bolt tag <prefix> [<rev>] --format [--strict]".into());
            }
            let prefix = &positionals[0];
            let rev = positionals.get(1).map_or("HEAD", String::as_str);
            let tag = if strict {
                format_bolt_tag(&mut repo, prefix, rev)?.0
            } else {
                git_bolt::hooks::validate_tag_prefix(prefix)?;
                let report = inspect_revision_oid(&mut repo, rev, None, true, false)?;
                check_commitment_status(&report.status)?;
                let dig = report.digest.ok_or("could not compute BLAKE3 commit digest (shallow history?)")?;
                format!("{prefix}+blake3-{}", to_hex(&dig))
            };
            println!("{tag}");
        }
        TagMode::Create => {
            if lightweight && (message.is_some() || unsigned || sign_explicit || digest_name) {
                return Err("cannot combine --lightweight with -m/--message, -s/--sign, --unsigned, or --digest-name".into());
            }
            if positionals.is_empty() || positionals.len() > 2 {
                return Err("usage: git bolt tag <name> [<rev>] [-m <msg>] [--unsigned] [--digest-name]".into());
            }
            let name = &positionals[0];
            let rev = positionals.get(1).map_or("HEAD", String::as_str);
            let tag = if lightweight {
                create_bolt_tag(&mut repo, name, rev, message.as_deref(), true)?
            } else {
                create_anchor_tag(&mut repo, name, rev, &AnchorTagOptions { sign: !unsigned, digest_name, message, allow_shallow: false })?
            };
            println!("{tag}");
        }
    }
    Ok(())
}
