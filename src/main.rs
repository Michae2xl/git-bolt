use git_bolt::anchor::{AnchorTagOptions, create_anchor_tag, verify_all_anchor_tags, verify_anchor_tag};
use git_bolt::canonical::ContextKeys;
use git_bolt::chain::{peel_to_commit_oid, verify_commit_chain_oid};
use git_bolt::git::{GitRepo, resolve_real_git, scrubbed_git_cmd};
use git_bolt::hex::{decode_lower_hex, to_hex};
use git_bolt::hooks::{
    coverage_report_verbose, create_bolt_tag, disable_bolt, doctor_report, enable_bolt, enable_bolt_read_only, format_bolt_tag, format_verify_report_oid_human,
    format_verify_report_oid_json, fsck_repo_with_options, inspect_revision_oid, run_post_commit_hook, run_post_merge_hook, run_post_rewrite_hook,
    run_reference_transaction_hook, set_missing_policy,
};
use git_bolt::notebook::{Notebook, scan_repo_to_path};
use git_bolt::pins::{PinOptions, check_pins, collect_workflow_files, pin_workflow_files, pin_workflows_to_lockfile};
use git_bolt::watch::{check_repo_once, resolve_alert_log_path, watch_repos};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "\
git-bolt — transparent BLAKE3 integrity overlay for Git

Commands (v2.0 default: zero commit editing, zero Git 2.56 required):
  git bolt audit [options]            run all read-only checks (notebook + anchor tags + pins)
  git bolt scan [options]             read-only scan & verify against local BLAKE3 notebook
  git bolt tag [options]              create, sign, format, or verify BLAKE3 anchor tags
  git bolt check-pins [options]       verify `# blake3:` workflow & `.bolt.lock` pins
  git bolt pin-workflows [options]    compute/write `# blake3:` pins in GitHub Actions workflows
  git bolt fetch [options] [-- ...]   safe zero-hook `git fetch` + read-only verification
  git bolt watch [options] [<repo>..] read-only background ref watcher
  git bolt id [<rev>]                 print a commit's canonical 64-hex BLAKE3 ID
  git bolt check|verify [options]     verify a revision's BLAKE3 chain
  git bolt fsck [--no-shallow]        verify all refs in the repository
  git bolt doctor                     check Git version, hook setup, policy, and repo compatibility
  git bolt version                    print the git-bolt version

Hooks (optional; Git 2.56+ native `[hook]` entries):
  git bolt enable [--global|--local] [--stamp-commits]  install read-only `reference-transaction` hook (or per-commit stamping with `--stamp-commits`)
  git bolt disable [--global|--local]                   remove git-bolt hooks (default: --global)
  git bolt coverage [-v|--verbose]                      report how many ref tips carry BLAKE3 headers
  git bolt policy --missing ignore|warn|error [...]     set missing-header policy (default: --local)

Run `git bolt <command> --help` for full options.
";

const TAG_USAGE: &str = "\
usage:
  git bolt tag [-s|--sign|--anchor] <name> [<rev>] [-m <msg>] [--digest-name]
  git bolt tag <prefix> [<rev>] [-m <msg> | --lightweight] [--format]
  git bolt tag --verify <tag> [--verify-sig] [--strict]
  git bolt tag --verify-all [--only-digest-bound] [--verify-sig] [--strict]";

fn subcommand_help(cmd: &str) -> Option<String> {
    let text = match cmd {
        "enable" => {
            "usage: git bolt enable [--global | --local] [--stamp-commits]\n\nInstall Git 2.56+ read-only `reference-transaction` verification hook by default (commits are never rewritten). Pass `--stamp-commits` for advanced per-commit `bolt-*` header stamping (default scope: --global; leaves `core.hooksPath` untouched).\n"
        }
        "disable" => "usage: git bolt disable [--global | --local]\n\nRemove `hook.bolt-*` entries from Git config (default: --global).\n",
        "policy" => {
            "usage: git bolt policy --missing ignore|warn|error [--global | --local]\n\nSet `bolt.missing` behavior for commits without BLAKE3 headers (default: --local).\n"
        }
        "coverage" => "usage: git bolt coverage [-v | --verbose]\n\nReport how many ref tips in the repository carry BLAKE3 headers.\n",
        "id" => "usage: git bolt id [<rev>]\n\nVerify and print a commit's canonical 64-hex BLAKE3 ID (default: HEAD).\n",
        "tag" => {
            return Some(format!(
                "{TAG_USAGE}\n\nCreate, sign, format, or cryptographically verify BLAKE3 anchor tags (`Bolt-Commit: blake3:<64-hex>` and/or `<prefix>+blake3-<64-hex>`).\n"
            ));
        }
        "check" | "verify" => {
            "usage: git bolt check [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--json]\n\nVerify a revision's BLAKE3 tree and parent chain (default: HEAD).\n"
        }
        "fsck" => "usage: git bolt fsck [--no-shallow]\n\nVerify BLAKE3 chains across all refs in the repository (memory-only, ignores disk cache).\n",
        "scan" => {
            "usage: git bolt scan [--notebook <path>] [--no-shallow] [--read-only]\n\nRead-only scan of every reachable commit, tree, and blob against your local append-only BLAKE3 notebook (never edits Git objects or config).\n"
        }
        "check-pins" => {
            "usage: git bolt check-pins [<path>...] [--lockfile <path>] [--allow-unpinned] [--verify-tags] [--signed-tag-repo <owner/repo>[=<signers>]] [--only-signed-tag-repos] [--allowed-signers <path>] [--cache-dir <dir>] [--allow-custom-remotes] [--github-base <url>] [--map <slug>=<url>]\n\nRead-only verification of `.bolt.lock`, inline `# blake3:<64-hex>` pins, and publisher-signed `Bolt-Commit` tags against canonical BLAKE3 digests.\n"
        }
        "pin-workflows" => {
            "usage: git bolt pin-workflows [<path>...] [--lockfile <path>] [--write] [--update] [--verify-tags] [--signed-tag-repo <owner/repo>[=<signers>]] [--allowed-signers <path>] [--cache-dir <dir>] [--allow-custom-remotes] [--github-base <url>] [--map <slug>=<url>]\n\nCompute canonical BLAKE3 digests for SHA-pinned `uses:` lines and write them to `.bolt.lock` (`--lockfile`, Dependabot-safe) or inline `# blake3:<64-hex>` comments (skipping signed-tag repos).\n"
        }
        "audit" => {
            "usage: git bolt audit [--notebook <path>] [--no-shallow] [--read-only] [--verify-sig] [--skip-pins] [--allow-unpinned] [--verify-tags] [--signed-tag-repo <owner/repo>[=<signers>]] [--only-signed-tag-repos] [--allowed-signers <path>] [--cache-dir <dir>] [--allow-custom-remotes] [--github-base <url>] [--map <slug>=<url>]\n\nRun all zero-mutation v2.0 checks in one pass: local notebook scan + BLAKE3-anchored tags + workflow/`.bolt.lock` pins.\n"
        }
        "fetch" => {
            "usage: git bolt fetch [--notebook <path>] [--read-only] [--verify-sig] [--] [<git-fetch-args>...]\n\nRun stock `git fetch` (works on any Git version, zero hooks) and immediately verify fetched refs against your notebook and anchored tags.\n"
        }
        "watch" => {
            "usage: git bolt watch [<repo>...] [--interval <secs>] [--once] [--read-only] [--verify-sig] [--notebook <path>] [--alert-log <path>]\n\nRead-only background watcher monitoring `.git/HEAD` and `.git/refs/` across one or more repositories and logging collision/tamper alarms.\n"
        }
        "doctor" => "usage: git bolt doctor\n\nRead-only check of Git 2.56+ availability, hook binary paths, bolt policy, and current repo compatibility.\n",
        "version" => "usage: git bolt version\n\nPrint the git-bolt version.\n",
        _ => return None,
    };
    Some(text.to_owned())
}

fn resolve_notebook_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit {
        Some(p) => Ok(p),
        None => Notebook::default_path(),
    }
}

fn parse_pin_option(arg: &str, it: &mut std::slice::Iter<'_, String>, opts: &mut PinOptions, accept_allow_unpinned: bool) -> Result<bool, String> {
    match arg {
        "--allow-unpinned" if accept_allow_unpinned => {
            opts.allow_unpinned = true;
            Ok(true)
        }
        "--allow-custom-remotes" => {
            opts.allow_custom_remotes = true;
            Ok(true)
        }
        "--verify-tags" => {
            opts.verify_tags = true;
            Ok(true)
        }
        "--signed-tag-repo" => {
            let raw = it.next().ok_or("--signed-tag-repo requires `<owner/repo>` or `<owner/repo>=<allowed_signers_path>`")?;
            if let Some((repo, signers)) = raw.split_once('=') {
                if repo.is_empty() || signers.is_empty() {
                    return Err(format!("invalid --signed-tag-repo {raw:?} (expected `<owner/repo>=<path>`)"));
                }
                opts.signed_tag_repos.insert(repo.to_owned());
                opts.signed_tag_signers.insert(repo.to_owned(), PathBuf::from(signers));
            } else {
                opts.signed_tag_repos.insert(raw.clone());
            }
            Ok(true)
        }
        "--only-signed-tag-repos" => {
            opts.only_signed_tag_repos = true;
            Ok(true)
        }
        "--allowed-signers" => {
            opts.allowed_signers = Some(PathBuf::from(it.next().ok_or("--allowed-signers requires a file path")?));
            Ok(true)
        }
        "--cache-dir" => {
            opts.cache_dir = Some(PathBuf::from(it.next().ok_or("--cache-dir requires a directory path")?));
            Ok(true)
        }
        "--github-base" => {
            opts.github_base = it.next().ok_or("--github-base requires a URL")?.clone();
            Ok(true)
        }
        "--map" => {
            let (k, v) = parse_remote_map_arg(it.next().ok_or("--map requires `<slug>=<url>`")?)?;
            opts.remote_map.insert(k, v);
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn discover_pin_inputs(
    explicit_paths: &[PathBuf],
    explicit_lockfile: Option<PathBuf>,
    include_default_lockfile: bool,
) -> Result<(Vec<PathBuf>, Option<PathBuf>), String> {
    let mut paths = explicit_paths.to_vec();
    if paths.is_empty() {
        let def_wf = PathBuf::from(".github").join("workflows");
        if def_wf.is_dir() {
            paths.push(def_wf);
        }
    }
    let lockfile = if explicit_lockfile.is_some() {
        explicit_lockfile
    } else if include_default_lockfile {
        let def_lock = PathBuf::from(".bolt.lock");
        def_lock.is_file().then_some(def_lock)
    } else {
        None
    };
    Ok((collect_workflow_files(&paths)?, lockfile))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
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

    let res: Result<(), String> = match args[0].as_str() {
        "__hook-post-commit" => run_post_commit_hook(),
        "__hook-post-merge" => run_post_merge_hook(),
        "__hook-post-rewrite" => run_post_rewrite_hook(),
        "__hook-reference-transaction" => run_reference_transaction_hook(args.get(1).map_or("", String::as_str)),
        "enable" => cmd_enable_disable(&args[1..], true),
        "disable" => cmd_enable_disable(&args[1..], false),
        "policy" => cmd_policy(&args[1..]),
        "coverage" => cmd_coverage(&args[1..]),
        "id" => cmd_id(&args[1..]),
        "tag" => cmd_tag(&args[1..]),
        "check" | "verify" => cmd_check(&args[1..]),
        "fsck" => cmd_fsck(&args[1..]),
        "scan" => cmd_scan(&args[1..]),
        "check-pins" => cmd_check_pins(&args[1..]),
        "pin-workflows" => cmd_pin_workflows(&args[1..]),
        "audit" => cmd_audit(&args[1..]),
        "fetch" => cmd_fetch(&args[1..]),
        "watch" => cmd_watch(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "-V" | "--version" | "version" => {
            if args.get(1).is_some_and(|a| matches!(a.as_str(), "-h" | "--help")) {
                print!("{}", subcommand_help("version").unwrap());
            } else {
                println!("git-bolt {}", env!("CARGO_PKG_VERSION"));
            }
            Ok(())
        }
        other => Err(format!("unknown subcommand {other:?}\n\n{USAGE}")),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("git-bolt: error: {msg}");
            ExitCode::from(1)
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

fn cmd_enable_disable(args: &[String], enable: bool) -> Result<(), String> {
    let cmd = if enable { "enable" } else { "disable" };
    let mut scope = ScopeFlags::default();
    let mut stamp_commits = false;
    for a in args {
        if matches!(a.as_str(), "-h" | "--help") {
            print!("{}", subcommand_help(cmd).unwrap());
            return Ok(());
        }
        if enable && a == "--stamp-commits" {
            stamp_commits = true;
            continue;
        }
        if !scope.take(a) {
            return Err(format!("unknown option: {a}"));
        }
    }
    let global = scope.resolve(true)?;
    let label = if global { "global" } else { "local" };
    if enable {
        if stamp_commits {
            enable_bolt(global)?;
            println!("Enabled git-bolt ({label} advanced per-commit stamping `hook.bolt-*`; `core.hooksPath` untouched).");
        } else {
            enable_bolt_read_only(global)?;
            println!(
                "Enabled git-bolt ({label} read-only verification hook `hook.bolt-reference-transaction`; commits are never rewritten; pass `--stamp-commits` for per-commit headers)."
            );
        }
    } else {
        disable_bolt(global)?;
        println!("Disabled git-bolt ({label}).");
    }
    Ok(())
}

fn cmd_policy(args: &[String]) -> Result<(), String> {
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
            other => return Err(format!("unknown option for policy: {other}")),
        }
    }
    let global = scope.resolve(false)?;
    let pol = missing.ok_or("usage: git bolt policy --missing ignore|warn|error [--global | --local]")?;
    set_missing_policy(global, pol)?;
    println!("Set bolt.missing = {pol} ({}).", if global { "global" } else { "local" });
    Ok(())
}

fn cmd_coverage(args: &[String]) -> Result<(), String> {
    let mut verbose = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("coverage").unwrap());
                return Ok(());
            }
            "-v" | "--verbose" => verbose = true,
            other => return Err(format!("unknown option for coverage: {other} (expected --verbose)")),
        }
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", coverage_report_verbose(&mut repo, verbose)?);
    Ok(())
}

fn cmd_id(args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        print!("{}", subcommand_help("id").unwrap());
        return Ok(());
    }
    if args.len() > 1 {
        return Err("usage: git bolt id [<rev>]".into());
    }
    let rev = args.first().map_or("HEAD", String::as_str);
    let mut repo = GitRepo::open(None)?;
    let oid = repo.rev_parse_oid(rev)?;
    let commit_oid = peel_to_commit_oid(&mut repo, &oid)?;
    let ctx = ContextKeys::new();
    let report = verify_commit_chain_oid(&mut repo, &ctx, &commit_oid, None, true, true)?;
    let dig = report.digest.ok_or_else(|| "missing computed tip digest".to_string())?;
    println!("{}", to_hex(&dig));
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<(), String> {
    let mut rev: Option<&str> = None;
    let mut expected: Option<[u8; 32]> = None;
    let (mut no_shallow, mut strict, mut verify_submodules, mut json) = (false, false, false, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("check").unwrap());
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
            "--json" => json = true,
            other if other.starts_with('-') => return Err(format!("unknown option for check: {other}")),
            other => {
                if rev.is_some() {
                    return Err("usage: git bolt check [<rev>] [--expect <64-hex>] [--no-shallow] [--strict] [--verify-submodules] [--json]".into());
                }
                rev = Some(other);
            }
        }
    }
    let target = rev.unwrap_or("HEAD");
    let mut repo = GitRepo::open(None)?;
    let report = inspect_revision_oid(&mut repo, target, expected.as_ref(), no_shallow, verify_submodules)?;
    if json {
        println!("{}", format_verify_report_oid_json(&report));
    }
    if strict {
        let _ = report.require_verified()?;
        if verify_submodules && report.submodules.asserted_blake3_gitlinks > 0 {
            return Err(format!(
                "{} asserted BLAKE3 submodule gitlink(s) could not be independently verified (check out submodules locally)",
                report.submodules.asserted_blake3_gitlinks
            ));
        }
    } else if let Some(msg) = report.status.failure_message() {
        return Err(msg.to_owned());
    }
    if !json {
        println!("{}", format_verify_report_oid_human(target, &report)?);
    }
    Ok(())
}

fn cmd_fsck(args: &[String]) -> Result<(), String> {
    let mut no_shallow = false;
    for a in args {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("fsck").unwrap());
                return Ok(());
            }
            "--no-shallow" => no_shallow = true,
            other => return Err(format!("unknown option for fsck: {other}")),
        }
    }
    let mut repo = GitRepo::open(None)?;
    println!("{}", fsck_repo_with_options(&mut repo, !no_shallow)?);
    Ok(())
}

fn cmd_scan(args: &[String]) -> Result<(), String> {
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
            "--notebook" => {
                let p = it.next().ok_or("--notebook requires a file path")?;
                notebook_path = Some(PathBuf::from(p));
            }
            "--no-shallow" => no_shallow = true,
            "--read-only" => read_only = true,
            other => return Err(format!("unknown option for scan: {other}")),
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
        path.display(),
    );
    Ok(())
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

fn cmd_check_pins(args: &[String]) -> Result<(), String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut lockfile: Option<PathBuf> = None;
    let mut opts = PinOptions::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("check-pins").unwrap());
                return Ok(());
            }
            "--lockfile" => lockfile = Some(PathBuf::from(it.next().ok_or("--lockfile requires a file path")?)),
            other if parse_pin_option(other, &mut it, &mut opts, true)? => {}
            other if other.starts_with('-') => return Err(format!("unknown option for check-pins: {other}")),
            other => paths.push(PathBuf::from(other)),
        }
    }
    let (wf_files, lockfile) = discover_pin_inputs(&paths, lockfile, true)?;
    if wf_files.is_empty() && lockfile.is_none() {
        return Err("no workflow files or `.bolt.lock` found (pass workflow path(s) or `--lockfile <path>`)".into());
    }
    let report = check_pins(&wf_files, lockfile.as_deref(), &opts)?;
    for line in &report.verified_lines {
        println!("{line}");
    }
    println!(
        "git-bolt check-pins: {} file(s) scanned, {} pin(s) verified ({} unpinned, {} unique remote commit(s) checked)",
        report.files_scanned, report.pins_verified, report.pins_unpinned, report.unique_commits_checked
    );
    Ok(())
}

fn cmd_pin_workflows(args: &[String]) -> Result<(), String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut lockfile: Option<PathBuf> = None;
    let mut write = false;
    let mut update = false;
    let mut opts = PinOptions::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("pin-workflows").unwrap());
                return Ok(());
            }
            "--lockfile" => lockfile = Some(PathBuf::from(it.next().ok_or("--lockfile requires a file path")?)),
            "--write" => write = true,
            "--update" => update = true,
            other if parse_pin_option(other, &mut it, &mut opts, false)? => {}
            other if other.starts_with('-') => return Err(format!("unknown option for pin-workflows: {other}")),
            other => paths.push(PathBuf::from(other)),
        }
    }
    let (wf_files, _) = discover_pin_inputs(&paths, None, false)?;
    if wf_files.is_empty() {
        return Err("no workflow files found (pass path(s) or run inside a repo with `.github/workflows`)".into());
    }
    let (updated, total) = if let Some(lf) = &lockfile {
        pin_workflows_to_lockfile(&wf_files, lf, write, update, &opts)?
    } else {
        pin_workflow_files(&wf_files, write, update, &opts)?
    };
    let verb = if write { "updated" } else { "would update (pass --write to apply)" };
    let target = lockfile.as_ref().map_or_else(|| "inline".to_owned(), |p| p.display().to_string());
    println!("git-bolt pin-workflows ({target}): {total} SHA-pinned `uses:` line(s) inspected; {updated} {verb}");
    Ok(())
}

fn cmd_audit(args: &[String]) -> Result<(), String> {
    let mut nb_path: Option<PathBuf> = None;
    let mut no_shallow = false;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut skip_pins = false;
    let mut pin_opts = PinOptions::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("audit").unwrap());
                return Ok(());
            }
            "--notebook" => nb_path = Some(PathBuf::from(it.next().ok_or("--notebook requires a file path")?)),
            "--no-shallow" => no_shallow = true,
            "--read-only" => read_only = true,
            "--verify-sig" => verify_sig = true,
            "--skip-pins" => skip_pins = true,
            other if parse_pin_option(other, &mut it, &mut pin_opts, true)? => {}
            other => return Err(format!("unknown option for audit: {other}")),
        }
    }
    let path = resolve_notebook_path(nb_path)?;
    let mut repo = GitRepo::open(None)?;
    let scan = scan_repo_to_path(&mut repo, &path, !no_shallow, read_only)?;
    let tags = verify_all_anchor_tags(&mut repo, true, verify_sig, false, !no_shallow)?;

    let pin_summary = if skip_pins {
        "pins skipped".to_owned()
    } else {
        let (wf_files, lockfile) = discover_pin_inputs(&[], None, true)?;
        if wf_files.is_empty() && lockfile.is_none() {
            "0 pin files".to_owned()
        } else {
            let pr = check_pins(&wf_files, lockfile.as_deref(), &pin_opts)?;
            format!("{} pin(s) verified", pr.pins_verified)
        }
    };

    println!(
        "git-bolt audit: OK ({} commit(s), {} tree(s), {} blob(s) [+{} new, {} matched]; {} anchored tag(s); {pin_summary})",
        scan.commits_checked, scan.trees_checked, scan.blobs_checked, scan.added, scan.matched, tags
    );
    Ok(())
}

fn is_forbidden_fetch_arg(arg: &str) -> bool {
    matches!(arg, "-C" | "-c" | "--git-dir" | "--work-tree" | "--config-env" | "--upload-pack" | "--exec-path")
        || arg.starts_with("--git-dir=")
        || arg.starts_with("--work-tree=")
        || arg.starts_with("--config-env=")
        || arg.starts_with("--upload-pack=")
        || arg.starts_with("--exec-path=")
}

fn cmd_fetch(args: &[String]) -> Result<(), String> {
    let mut nb_path: Option<PathBuf> = None;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut git_args: Vec<String> = Vec::new();
    let mut passthrough = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if passthrough {
            if is_forbidden_fetch_arg(arg) {
                return Err(format!("refusing repo-redirecting or unsafe fetch flag {arg:?}; cd into the target repository first"));
            }
            git_args.push(arg.clone());
            continue;
        }
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("fetch").unwrap());
                return Ok(());
            }
            "--notebook" => nb_path = Some(PathBuf::from(it.next().ok_or("--notebook requires a file path")?)),
            "--read-only" => read_only = true,
            "--verify-sig" => verify_sig = true,
            "--" => passthrough = true,
            other if is_forbidden_fetch_arg(other) => {
                return Err(format!("refusing repo-redirecting or unsafe fetch flag {other:?}; cd into the target repository first"));
            }
            _ => git_args.push(arg.clone()),
        }
    }
    let cwd = env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    let _repo = GitRepo::open(Some(&cwd))?;
    let real_git = resolve_real_git()?;
    let status = scrubbed_git_cmd(&real_git, None).current_dir(&cwd).arg("fetch").args(&git_args).status().map_err(|e| format!("run git fetch: {e}"))?;
    if !status.success() {
        return Err(format!("git fetch failed with exit status {:?}", status.code()));
    }
    let path = resolve_notebook_path(nb_path)?;
    match check_repo_once(&cwd, &path, read_only, true, verify_sig) {
        Ok(summary) => {
            println!("git-bolt fetch: OK ({summary})");
            Ok(())
        }
        Err(err) => Err(format!("{err}\nHint: to purge dangling fetched objects run `git gc --prune=now --no-cruft`")),
    }
}

fn cmd_watch(args: &[String]) -> Result<(), String> {
    let mut repos: Vec<PathBuf> = Vec::new();
    let mut interval_secs: u64 = 5;
    let mut once = false;
    let mut read_only = false;
    let mut verify_sig = false;
    let mut nb_path: Option<PathBuf> = None;
    let mut alert_log: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("watch").unwrap());
                return Ok(());
            }
            "--interval" => {
                let s = it.next().ok_or("--interval requires seconds (>= 1)")?;
                interval_secs = s.parse::<u64>().map_err(|_| format!("invalid --interval {s:?}"))?;
                if interval_secs == 0 {
                    return Err("--interval must be at least 1 second".into());
                }
            }
            "--once" => once = true,
            "--read-only" => read_only = true,
            "--verify-sig" => verify_sig = true,
            "--notebook" => nb_path = Some(PathBuf::from(it.next().ok_or("--notebook requires a file path")?)),
            "--alert-log" => alert_log = Some(PathBuf::from(it.next().ok_or("--alert-log requires a file path")?)),
            other if other.starts_with('-') => return Err(format!("unknown option for watch: {other}")),
            other => repos.push(PathBuf::from(other)),
        }
    }
    if repos.is_empty() {
        repos.push(env::current_dir().map_err(|e| format!("current_dir: {e}"))?);
    }
    let nb = resolve_notebook_path(nb_path)?;
    let al = resolve_alert_log_path(alert_log)?;
    watch_repos(&repos, &nb, &al, Duration::from_secs(interval_secs), once, read_only, verify_sig)
}

fn cmd_doctor(args: &[String]) -> Result<(), String> {
    if let Some(a) = args.first() {
        return match a.as_str() {
            "-h" | "--help" => {
                print!("{}", subcommand_help("doctor").unwrap());
                Ok(())
            }
            other => Err(format!("unknown option for doctor: {other}")),
        };
    }
    let report = doctor_report();
    for line in &report.lines {
        println!("{line}");
    }
    if report.ok { Ok(()) } else { Err("doctor found one or more problems above".into()) }
}

enum TagAction {
    VerifyOne { tag: String, verify_sig: bool, strict: bool },
    VerifyAll { only_digest_bound: bool, verify_sig: bool, strict: bool },
    Format { prefix: String, rev: String },
    CreateAnchor { name: String, rev: String, opts: AnchorTagOptions },
    CreateLegacy { prefix: String, rev: String, message: Option<String>, lightweight: bool },
}

fn parse_tag_action(args: &[String]) -> Result<Option<TagAction>, String> {
    let mut verify_one: Option<String> = None;
    let mut verify_all = false;
    let mut only_digest_bound = false;
    let mut format_only = false;
    let mut lightweight = false;
    let mut sign = false;
    let mut anchor = false;
    let mut digest_name = false;
    let mut verify_sig = false;
    let mut strict = false;
    let mut message: Option<String> = None;
    let mut positionals: Vec<String> = Vec::new();

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--verify" => {
                if verify_one.is_some() {
                    return Err("--verify specified more than once".into());
                }
                verify_one = Some(it.next().ok_or("--verify requires a tag name")?.clone());
            }
            "--verify-all" => verify_all = true,
            "--only-digest-bound" => only_digest_bound = true,
            "--format" => format_only = true,
            "--lightweight" => lightweight = true,
            "-s" | "--sign" => {
                sign = true;
                anchor = true;
            }
            "--anchor" => anchor = true,
            "--digest-name" => digest_name = true,
            "--verify-sig" => verify_sig = true,
            "--strict" => strict = true,
            "-m" | "--message" => {
                if message.is_some() {
                    return Err("-m/--message specified more than once".into());
                }
                message = Some(it.next().ok_or("-m/--message requires a tag message")?.clone());
            }
            other if other.starts_with('-') => return Err(format!("unknown option for tag: {other}\n{TAG_USAGE}")),
            other => positionals.push(other.to_owned()),
        }
    }

    let mode_count = usize::from(verify_one.is_some()) + usize::from(verify_all) + usize::from(format_only);
    if mode_count > 1 {
        return Err(format!("cannot combine --verify, --verify-all, and --format\n{TAG_USAGE}"));
    }
    if only_digest_bound && !verify_all {
        return Err(format!("--only-digest-bound is only valid with --verify-all\n{TAG_USAGE}"));
    }
    if (verify_sig || strict) && verify_one.is_none() && !verify_all {
        return Err(format!("--verify-sig and --strict are only valid with --verify or --verify-all\n{TAG_USAGE}"));
    }

    let has_create_flags = lightweight || sign || anchor || digest_name || message.is_some();
    if let Some(tag) = verify_one {
        if !positionals.is_empty() || has_create_flags {
            return Err(format!("unexpected arguments with --verify\n{TAG_USAGE}"));
        }
        return Ok(Some(TagAction::VerifyOne { tag, verify_sig, strict }));
    }
    if verify_all {
        if !positionals.is_empty() || has_create_flags {
            return Err(format!("unexpected arguments with --verify-all\n{TAG_USAGE}"));
        }
        return Ok(Some(TagAction::VerifyAll { only_digest_bound, verify_sig, strict }));
    }

    if positionals.is_empty() || positionals.len() > 2 {
        return Err(TAG_USAGE.into());
    }
    let name = positionals[0].clone();
    let rev = positionals.get(1).cloned().unwrap_or_else(|| "HEAD".to_owned());

    if format_only {
        if has_create_flags {
            return Err(format!("cannot combine --format with -m/--message, --lightweight, -s, or --anchor\n{TAG_USAGE}"));
        }
        return Ok(Some(TagAction::Format { prefix: name, rev }));
    }
    if anchor {
        if lightweight {
            return Err(format!("cannot combine --lightweight with -s/--sign or --anchor\n{TAG_USAGE}"));
        }
        return Ok(Some(TagAction::CreateAnchor { name, rev, opts: AnchorTagOptions { sign, digest_name, message, allow_shallow: false } }));
    }
    if digest_name {
        return Err(format!("--digest-name is only valid with -s/--sign or --anchor\n{TAG_USAGE}"));
    }
    if lightweight && message.is_some() {
        return Err(format!("cannot combine --lightweight with -m/--message\n{TAG_USAGE}"));
    }
    Ok(Some(TagAction::CreateLegacy { prefix: name, rev, message, lightweight }))
}

fn cmd_tag(args: &[String]) -> Result<(), String> {
    let Some(action) = parse_tag_action(args)? else {
        print!("{}", subcommand_help("tag").unwrap());
        return Ok(());
    };
    let mut repo = GitRepo::open(None)?;
    match action {
        TagAction::VerifyOne { tag, verify_sig, strict } => {
            let v = verify_anchor_tag(&mut repo, &tag, verify_sig, strict, false)?;
            let sig_note = if v.signature_verified { ", sig verified" } else { "" };
            println!("OK {} ({}{sig_note})", v.tag, to_hex(&v.digest));
        }
        TagAction::VerifyAll { only_digest_bound, verify_sig, strict } => {
            let count = verify_all_anchor_tags(&mut repo, only_digest_bound, verify_sig, strict, false)?;
            println!("OK: verified {count} digest-bound tag(s).");
        }
        TagAction::Format { prefix, rev } => {
            let (tag, _, _) = format_bolt_tag(&mut repo, &prefix, &rev)?;
            println!("{tag}");
        }
        TagAction::CreateAnchor { name, rev, opts } => {
            let tag = create_anchor_tag(&mut repo, &name, &rev, &opts)?;
            println!("{tag}");
        }
        TagAction::CreateLegacy { prefix, rev, message, lightweight } => {
            let tag = create_bolt_tag(&mut repo, &prefix, &rev, message.as_deref(), lightweight)?;
            println!("{tag}");
        }
    }
    Ok(())
}
