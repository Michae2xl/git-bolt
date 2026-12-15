//! L3 differential conformance (#30): canonical bytes computed by the Lean
//! model (`lean/TestVectors.lean`, regenerated and diffed in CI) must match
//! the shipped Rust `build_canonical_commit` byte-for-byte, so the proved
//! model cannot drift from the code.

include!("../tools/require_nextest.rs");

use git_bolt::anchor::parse_anchor_tag_object;
use git_bolt::canonical::build_canonical_commit;
use git_bolt::git::{ObjectFormat, parse_commit_tree_and_parents_oid};
use git_bolt::hex::{decode_lower_hex, extract_blake3_pin_from_refname, to_hex};
use std::fs;

fn unescape(s: &str) -> Vec<u8> {
    let inner = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')).expect("quoted string");
    let mut out = Vec::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next().expect("escape") {
                'n' => out.push(b'\n'),
                'r' => out.push(b'\r'),
                '\\' => out.push(b'\\'),
                '"' => out.push(b'"'),
                other => panic!("unsupported escape \\{other}"),
            }
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

#[test]
fn lean_model_canonical_bytes_match_rust() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/lean/test-vectors.txt");
    let text = fs::read_to_string(path).expect("lean/test-vectors.txt (generate: cd lean && lake env lean --run TestVectors.lean > test-vectors.txt)");
    let mut canon_cases = 0usize;
    let mut anchor_cases = 0usize;
    let mut hdr_cases = 0usize;
    let mut pin_cases = 0usize;
    let mut id = String::new();
    let mut oid_len = 40usize;
    let mut tree = [0u8; 32];
    let mut parents: Vec<[u8; 32]> = Vec::new();
    let mut raw: Vec<u8> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("ANCHOR_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("COMMIT_HDR_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("PIN_CASE ") {
            id = rest.to_owned();
        } else if let Some(rest) = line.strip_prefix("OID_LEN ") {
            oid_len = rest.parse().expect("OID_LEN integer");
        } else if let Some(rest) = line.strip_prefix("TREE ") {
            tree = decode_lower_hex::<32>(rest).unwrap();
        } else if let Some(rest) = line.strip_prefix("PARENTS ") {
            parents = if rest == "-" { Vec::new() } else { rest.split(',').map(|h| decode_lower_hex::<32>(h).unwrap()).collect() };
        } else if let Some(rest) = line.strip_prefix("RAW ") {
            raw = unescape(rest);
        } else if let Some(rest) = line.strip_prefix("EXPECTED ") {
            let expected = unescape(rest);
            let actual = build_canonical_commit(&tree, &parents, &raw);
            assert_eq!(actual, expected, "L3 canonical case {id}: Lean model and Rust build_canonical_commit disagree");
            canon_cases += 1;
        } else if let Some(rest) = line.strip_prefix("ANCHOR_EXPECTED ") {
            let actual = match parse_anchor_tag_object(&raw) {
                Err(_) => "ERR".to_owned(),
                Ok(parsed) => {
                    let td = parsed.tree_digest.map(|d| to_hex(&d)).unwrap_or_else(|| "-".to_owned());
                    let cd = parsed.commit_digest.map(|d| to_hex(&d)).unwrap_or_else(|| "-".to_owned());
                    format!("OK {} {} {}", parsed.inner_name, td, cd)
                }
            };
            assert_eq!(actual, rest, "L3 anchor case {id}: Lean model and Rust parse_anchor_tag_object disagree");
            anchor_cases += 1;
        } else if let Some(rest) = line.strip_prefix("COMMIT_HDR_EXPECTED ") {
            let fmt = match oid_len {
                40 => ObjectFormat::Sha1,
                64 => ObjectFormat::Sha256,
                other => panic!("unsupported OID_LEN {other}"),
            };
            let actual = match parse_commit_tree_and_parents_oid(&raw, fmt) {
                Err(_) => "ERR".to_owned(),
                Ok((t, ps)) => {
                    let pstr = if ps.is_empty() { "-".to_owned() } else { ps.iter().map(|p| p.to_hex()).collect::<Vec<_>>().join(",") };
                    format!("OK {} {pstr}", t.to_hex())
                }
            };
            assert_eq!(actual, rest, "L3 commit header case {id}: Lean model and Rust parse_commit_tree_and_parents_oid disagree");
            hdr_cases += 1;
        } else if let Some(rest) = line.strip_prefix("PIN_EXPECTED ") {
            let refname = std::str::from_utf8(&raw).expect("UTF-8 pin refname");
            let actual = match extract_blake3_pin_from_refname(refname) {
                Err(_) => "ERR".to_owned(),
                Ok(None) => "NONE".to_owned(),
                Ok(Some(d)) => format!("OK {}", to_hex(&d)),
            };
            assert_eq!(actual, rest, "L3 pin case {id}: Lean model and Rust extract_blake3_pin_from_refname disagree");
            pin_cases += 1;
        }
    }
    assert_eq!(canon_cases, 11, "expected all 11 Lean L3 canonical cases");
    assert_eq!(anchor_cases, 9, "expected all 9 Lean L3 anchor tag cases");
    assert_eq!(hdr_cases, 8, "expected all 8 Lean L3 commit header cases");
    assert_eq!(pin_cases, 18, "expected all 18 Lean L3 digest-pin cases");
}
