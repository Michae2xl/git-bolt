//! Zero-mutation BLAKE3 Anchor Tags (`git bolt tag -s` / `--verify --verify-sig`).
//!
//! Creates and verifies annotated or cryptographically signed Git tags whose
//! signed payload commits to the canonical `git-bolt-blake3-v1` 256-bit BLAKE3
//! Merkle root (`Bolt-Commit: blake3:<64-hex>`) over the entire plain-commit
//! tree and ancestor history — with zero commit mutation, one signing tap, and
//! compatibility with Git 2.0+, plain SemVer tag names, GitHub UI merges,
//! Squash, Rebase-and-merge, Merge Queues, bots, and cloud coding agents.

use crate::canonical::{B3Digest, ContextKeys, sanitize_for_tty, split_header_body};
use crate::chain::{peel_to_commit_oid, verify_commit_chain_oid};
use crate::git::{GitOid, GitRepo, ObjKind};
use crate::hex::{agree, decode_lower_hex, to_hex};
use crate::hooks::{parse_digest_bound_tag_name, validate_tag_prefix};

/// Signed trailer line embedded in annotated/signed anchor tag bodies.
pub const BOLT_COMMIT_TRAILER_PREFIX: &str = "Bolt-Commit: blake3:";

/// Options for creating a BLAKE3 anchor tag on a plain or carrying repository.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnchorTagOptions {
    /// Invoke `git tag -s` to cryptographically sign the tag object (one tap).
    pub sign: bool,
    /// Append `+blake3-<64-hex>` to the tag name (false keeps plain `<name>`).
    pub digest_name: bool,
    /// Optional human tag message placed above `Bolt-Commit: blake3:<64-hex>`.
    pub message: Option<String>,
    /// Allow tagging/verifying across a `.git/shallow` boundary (default false).
    pub allow_shallow: bool,
}

/// Verified outcome of [`verify_anchor_tag`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAnchorTag {
    pub tag: String,
    pub commit_oid: GitOid,
    pub digest: B3Digest,
    pub signature_verified: bool,
}

/// Strip any trailing PGP / SSH / X.509 armor block from a Git tag body so
/// unsigned text appended after a signature can never be treated as signed.
fn signed_tag_body(body: &[u8]) -> &[u8] {
    let mut offset = 0usize;
    while offset < body.len() {
        let rest = &body[offset..];
        if rest.starts_with(b"-----BEGIN ") {
            return &body[..offset];
        }
        match rest.iter().position(|&b| b == b'\n') {
            Some(nl) => offset += nl + 1,
            None => break,
        }
    }
    body
}

/// Parse an annotated/signed Git tag object, returning `(inner_tag_name, optional_bolt_commit_digest)`.
///
/// Security checks:
/// - Requires exactly one `tag <name>` header line.
/// - Strips any signature armor block (`-----BEGIN ...`) before reading `Bolt-Commit:` lines.
/// - Fails closed on malformed `Bolt-Commit:` lines or conflicting duplicate digests.
pub fn parse_anchor_tag_object(raw_tag: &[u8]) -> Result<(String, Option<B3Digest>), String> {
    let (header, body) = split_header_body(raw_tag);
    let mut inner_name: Option<String> = None;
    for line in header.split(|&b| b == b'\n') {
        if let Some(name_bytes) = line.strip_prefix(b"tag ") {
            if inner_name.is_some() {
                return Err("malformed tag object: duplicate `tag ` header".into());
            }
            let name = std::str::from_utf8(name_bytes).map_err(|_| "malformed tag object: `tag ` header is not valid UTF-8".to_string())?;
            if name.is_empty() {
                return Err("malformed tag object: empty `tag ` header".into());
            }
            inner_name = Some(name.to_owned());
        }
    }
    let inner_name = inner_name.ok_or_else(|| "malformed tag object: missing `tag ` header".to_string())?;

    let mut body_digest: Option<B3Digest> = None;
    if let Some(body_bytes) = body {
        let signed = signed_tag_body(body_bytes);
        let text = String::from_utf8_lossy(signed);
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            if let Some(rest) = line.strip_prefix("Bolt-Commit:") {
                let val = rest.trim();
                let hex = val
                    .strip_prefix("blake3:")
                    .ok_or_else(|| format!("malformed Bolt-Commit trailer {line:?} (expected `Bolt-Commit: blake3:<64-lowercase-hex>`)"))?;
                let dig = decode_lower_hex::<32>(hex).map_err(|e| format!("invalid Bolt-Commit digest: {e}"))?;
                body_digest = agree(body_digest, Some(dig), |a, b| format!("conflicting Bolt-Commit trailers in tag body: {} vs {}", to_hex(a), to_hex(b)))?;
            }
        }
    }
    Ok((inner_name, body_digest))
}

/// Create an annotated (`-a`) or signed (`-s`) BLAKE3 anchor tag on `rev`
/// (works on plain, unmodified repos as well as carrying repos).
pub fn create_anchor_tag(repo: &mut GitRepo, name: &str, rev: &str, opts: &AnchorTagOptions) -> Result<String, String> {
    validate_tag_prefix(name)?;
    let oid = repo.rev_parse_oid(rev)?;
    let commit_oid = peel_to_commit_oid(repo, &oid)?;
    let ctx = ContextKeys::new();
    let report = verify_commit_chain_oid(repo, &ctx, &commit_oid, None, opts.allow_shallow, true)?;
    if let Some(msg) = report.status.failure_message() {
        return Err(msg.to_owned());
    }
    let dig = report.digest.ok_or_else(|| "missing computed canonical BLAKE3 commit digest".to_string())?;
    let dig_hex = to_hex(&dig);

    let tag_name = if opts.digest_name { format!("{name}+blake3-{dig_hex}") } else { name.to_owned() };
    let full_ref = format!("refs/tags/{tag_name}");
    let existing = repo.run_output(["rev-parse", "--verify", "--quiet", &full_ref])?;
    if existing.status.success() {
        return Err(format!("tag {:?} already exists", sanitize_for_tty(&tag_name)));
    }

    let base_msg = opts.message.as_deref().unwrap_or(name).trim_end_matches('\n');
    for raw_line in base_msg.lines() {
        let trimmed_cr = raw_line.trim_end_matches('\r');
        if trimmed_cr.starts_with("-----BEGIN ") {
            return Err("tag message must not contain a line starting with `-----BEGIN ` (reserved for signature armor)".into());
        }
        if trimmed_cr.starts_with("Bolt-Commit:") {
            return Err("tag message must not contain a manual `Bolt-Commit:` line (git-bolt appends it automatically)".into());
        }
    }
    let full_msg =
        if base_msg.is_empty() { format!("{BOLT_COMMIT_TRAILER_PREFIX}{dig_hex}\n") } else { format!("{base_msg}\n\n{BOLT_COMMIT_TRAILER_PREFIX}{dig_hex}\n") };

    let commit_hex = commit_oid.to_hex();
    let flag = if opts.sign { "-s" } else { "-a" };
    let out = repo.run_output(["tag", flag, "-m", &full_msg, "--", &tag_name, &commit_hex])?;
    if !out.status.success() {
        return Err(format!("git tag {flag} failed for {:?}: {}", sanitize_for_tty(&tag_name), String::from_utf8_lossy(&out.stderr).trim()));
    }
    if let Err(err) = verify_anchor_tag(repo, &tag_name, false, false, opts.allow_shallow) {
        let _ = repo.run_output(["tag", "-d", "--", &tag_name]);
        return Err(err);
    }
    Ok(tag_name)
}

/// Verify a BLAKE3 anchor tag (`Bolt-Commit: blake3:<64-hex>` body trailer and/or
/// `<prefix>+blake3-<64-hex>` tag name) against the full pure-BLAKE3 Merkle root
/// of its target commit and ancestry.
///
/// Security checks:
/// Verify an anchor tag with an optional explicit SSH `allowed_signers` file.
///
/// When `allowed_signers` is `Some(path)`, `git verify-tag` runs with
/// `-c gpg.format=ssh -c gpg.ssh.allowedSignersFile=<canonical_path>` so CI jobs
/// can verify publisher tags without modifying `~/.gitconfig`.
pub fn verify_anchor_tag_with_signers(
    repo: &mut GitRepo,
    tag: &str,
    verify_sig: bool,
    allowed_signers: Option<&std::path::Path>,
    require_carrying: bool,
    allow_shallow: bool,
) -> Result<VerifiedAnchorTag, String> {
    let bare = tag.strip_prefix("refs/tags/").unwrap_or(tag);
    let full_ref = format!("refs/tags/{bare}");
    let out = repo.run_output(["rev-parse", "--verify", "--quiet", &full_ref])?;
    if !out.status.success() {
        return Err(format!("tag {:?} does not exist", sanitize_for_tty(bare)));
    }
    let ref_oid = repo.rev_parse_oid(&full_ref)?;
    let (obj_kind, raw_obj) = repo.read_object_oid(&ref_oid)?;

    if verify_sig {
        if obj_kind != ObjKind::Tag {
            return Err(format!("tag {:?} is lightweight (not a signed tag object)", sanitize_for_tty(bare)));
        }
        // Verify the exact resolved immutable tag OID (not the mutable ref name) to prevent TOCTOU.
        let ref_oid_hex = ref_oid.to_hex();
        let sig_out = if let Some(signers) = allowed_signers {
            let canon = std::fs::canonicalize(signers).map_err(|e| format!("resolve allowed_signers {}: {e}", signers.display()))?;
            let raw_s = canon.to_string_lossy();
            #[cfg(windows)]
            let path_s: std::borrow::Cow<'_, str> = if let Some(unc) = raw_s.strip_prefix(r"\\?\UNC\") {
                std::borrow::Cow::Owned(format!(r"\\{unc}"))
            } else {
                std::borrow::Cow::Borrowed(raw_s.strip_prefix(r"\\?\").unwrap_or(&raw_s))
            };
            #[cfg(not(windows))]
            let path_s = raw_s;
            let cfg_val = format!("gpg.ssh.allowedSignersFile={path_s}");
            repo.run_output(["-c", "gpg.format=ssh", "-c", &cfg_val, "verify-tag", "--", &ref_oid_hex])?
        } else {
            repo.run_output(["verify-tag", "--", &ref_oid_hex])?
        };
        if !sig_out.status.success() {
            return Err(format!("git verify-tag failed for {:?}: {}", sanitize_for_tty(bare), String::from_utf8_lossy(&sig_out.stderr).trim()));
        }
    }

    let body_digest = if obj_kind == ObjKind::Tag {
        let (inner_name, bd) = parse_anchor_tag_object(&raw_obj)?;
        if inner_name != bare {
            return Err(format!("tag rename mismatch: ref is {:?} but signed tag header names {:?}", sanitize_for_tty(bare), sanitize_for_tty(&inner_name)));
        }
        bd
    } else {
        None
    };

    let name_digest = if bare.contains("+blake3-") { Some(parse_digest_bound_tag_name(bare)?.1) } else { None };
    let expected = agree(name_digest, body_digest, |a, b| {
        format!("tag {:?} has conflicting +blake3- name ({}) vs Bolt-Commit body ({})", sanitize_for_tty(bare), to_hex(a), to_hex(b))
    })?
    .ok_or_else(|| format!("tag {:?} carries neither a `Bolt-Commit: blake3:<64-hex>` trailer nor a `+blake3-<64-hex>` suffix", sanitize_for_tty(bare)))?;

    let commit_oid = peel_to_commit_oid(repo, &ref_oid)?;
    let ctx = ContextKeys::new();
    let report = verify_commit_chain_oid(repo, &ctx, &commit_oid, Some(&expected), allow_shallow, true)?;
    if require_carrying {
        let _ = report.require_verified()?;
    } else if let Some(msg) = report.status.failure_message() {
        return Err(msg.to_owned());
    }
    let dig = report.digest.ok_or_else(|| "missing computed canonical BLAKE3 commit digest".to_string())?;
    if dig != expected {
        return Err(format!("tag {:?} BLAKE3 mismatch: expected {}, got {}", sanitize_for_tty(bare), to_hex(&expected), to_hex(&dig)));
    }

    Ok(VerifiedAnchorTag { tag: bare.to_owned(), commit_oid, digest: dig, signature_verified: verify_sig })
}

/// - When `verify_sig` is true, requires an annotated/signed tag object and a
///   passing `git verify-tag` cryptographic signature check.
/// - For annotated/signed tag objects, verifies the signed `tag <name>` header
///   matches the ref name (preventing server-side tag-rename attacks).
/// - Fails closed if both `+blake3-` name and `Bolt-Commit:` body exist and disagree.
/// - Fails closed if neither anchor is present.
/// - Recomputes the canonical pure-BLAKE3 Merkle root over every blob, tree, and
///   ancestor commit (works on plain repos; set `require_carrying` for `--strict`).
pub fn verify_anchor_tag(repo: &mut GitRepo, tag: &str, verify_sig: bool, require_carrying: bool, allow_shallow: bool) -> Result<VerifiedAnchorTag, String> {
    verify_anchor_tag_with_signers(repo, tag, verify_sig, None, require_carrying, allow_shallow)
}

/// Find and cryptographically verify at least one signed `Bolt-Commit: blake3:<64-hex>`
/// anchor tag in `repo` whose peeled target commit is `commit_oid` and whose signed
/// BLAKE3 digest equals `observed_digest`.
///
/// Fails closed immediately if *any* tag pointing to `commit_oid` carries a conflicting
/// BLAKE3 digest, or if no tag pointing to `commit_oid` passes cryptographic signature
/// verification. Unsigned floating tags (such as `v1`) pointing to the same commit are
/// tolerated as long as at least one valid signed anchor tag (such as `v1.4.0`) verifies.
pub fn verify_signed_anchor_tag_for_commit(
    repo: &mut GitRepo,
    commit_oid: &GitOid,
    observed_digest: B3Digest,
    allowed_signers: Option<&std::path::Path>,
) -> Result<String, String> {
    let tags = repo.for_each_ref_oid(Some("refs/tags"))?;
    let mut verified_tag: Option<String> = None;
    let mut candidate_errors: Vec<String> = Vec::new();

    for (refname, tag_oid) in tags {
        let Ok(peeled) = peel_to_commit_oid(repo, &tag_oid) else {
            continue;
        };
        if peeled != *commit_oid {
            continue;
        }
        let bare = refname.strip_prefix("refs/tags/").unwrap_or(&refname);
        let (kind, raw) = repo.read_object_oid(&tag_oid)?;
        if kind != ObjKind::Tag {
            candidate_errors.push(format!("{bare}: lightweight (unsigned)"));
            continue;
        }
        let (_, body_dig) = parse_anchor_tag_object(&raw)?;
        let name_dig = if bare.contains("+blake3-") { Some(parse_digest_bound_tag_name(bare)?.1) } else { None };
        for d in [body_dig, name_dig].into_iter().flatten() {
            if d != observed_digest {
                return Err(format!(
                    "tag {:?} on commit {} has conflicting BLAKE3 digest {} (computed {})",
                    sanitize_for_tty(bare),
                    commit_oid.to_hex(),
                    to_hex(&d),
                    to_hex(&observed_digest)
                ));
            }
        }
        match verify_anchor_tag_with_signers(repo, bare, true, allowed_signers, false, false) {
            Ok(v) if v.digest == observed_digest => {
                if verified_tag.is_none() {
                    verified_tag = Some(v.tag);
                }
            }
            Ok(v) => {
                return Err(format!("tag {:?} BLAKE3 digest {} != computed {}", sanitize_for_tty(bare), to_hex(&v.digest), to_hex(&observed_digest)));
            }
            Err(e) => candidate_errors.push(format!("{bare}: {e}")),
        }
    }

    if let Some(tag) = verified_tag {
        return Ok(tag);
    }
    if candidate_errors.is_empty() {
        Err(format!("no signed `Bolt-Commit` tag points to commit {}", commit_oid.to_hex()))
    } else {
        Err(format!("no valid signed `Bolt-Commit` tag verified for {} ({})", commit_oid.to_hex(), candidate_errors.join("; ")))
    }
}

/// Check whether `refs/tags/<bare>` carries a BLAKE3 anchor (either `+blake3-` in name
/// or `Bolt-Commit:` in annotated/signed tag body).
pub fn tag_has_bolt_anchor(repo: &mut GitRepo, bare: &str) -> Result<bool, String> {
    if bare.contains("+blake3-") {
        return Ok(true);
    }
    let full_ref = format!("refs/tags/{bare}");
    let oid = repo.rev_parse_oid(&full_ref)?;
    let (kind, raw) = repo.read_object_oid(&oid)?;
    if kind != ObjKind::Tag {
        return Ok(false);
    }
    let (_, bd) = parse_anchor_tag_object(&raw)?;
    Ok(bd.is_some())
}

/// Verify all tags (or all anchored tags when `only_anchored` is true) using [`verify_anchor_tag`].
pub fn verify_all_anchor_tags(repo: &mut GitRepo, only_anchored: bool, verify_sig: bool, require_carrying: bool, allow_shallow: bool) -> Result<usize, String> {
    let tags = repo.for_each_ref_oid(Some("refs/tags"))?;
    let mut verified = 0usize;
    for (refname, _) in tags {
        let bare = refname.strip_prefix("refs/tags/").unwrap_or(&refname);
        if only_anchored && !tag_has_bolt_anchor(repo, bare)? {
            continue;
        }
        let _ = verify_anchor_tag(repo, bare, verify_sig, require_carrying, allow_shallow)?;
        verified += 1;
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_anchor_tag_ignores_text_after_signature_armor_and_rejects_conflicts() {
        let good_hex = "a".repeat(64);
        let evil_hex = "b".repeat(64);
        let raw = format!(
            "object {}\ntype commit\ntag v1.4.0\ntagger Alice <a@e> 1 +0000\n\nRelease v1.4.0\n\nBolt-Commit: blake3:{good_hex}\n-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\nBolt-Commit: blake3:{evil_hex}\n",
            "1".repeat(40)
        );
        let (name, dig) = parse_anchor_tag_object(raw.as_bytes()).expect("must ignore unsigned trailing trailer");
        assert_eq!(name, "v1.4.0");
        assert_eq!(dig, Some([0xaa; 32]));

        let conflict = format!(
            "object {}\ntype commit\ntag v1.4.0\ntagger Alice <a@e> 1 +0000\n\nBolt-Commit: blake3:{good_hex}\nBolt-Commit: blake3:{evil_hex}\n",
            "1".repeat(40)
        );
        assert!(parse_anchor_tag_object(conflict.as_bytes()).is_err());

        let bad_fmt = format!("object {}\ntype commit\ntag v1.4.0\ntagger Alice <a@e> 1 +0000\n\nBolt-Commit: sha256:{good_hex}\n", "1".repeat(40));
        assert!(parse_anchor_tag_object(bad_fmt.as_bytes()).is_err());

        // Legacy non-UTF-8 bytes in `tagger` header must still parse cleanly.
        let mut non_utf8 = format!("object {}\ntype commit\ntag v1.4.0\ntagger Ren", "1".repeat(40)).into_bytes();
        non_utf8.push(0xe9); // Latin-1 'é'
        non_utf8.extend_from_slice(format!(" <r@e> 1 +0000\n\nBolt-Commit: blake3:{good_hex}\n").as_bytes());
        let (n2, d2) = parse_anchor_tag_object(&non_utf8).expect("non-UTF-8 tagger must parse");
        assert_eq!(n2, "v1.4.0");
        assert_eq!(d2, Some([0xaa; 32]));
    }
}
