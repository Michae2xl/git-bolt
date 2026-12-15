//! Strict lowercase hexadecimal codecs and optional advanced `+blake3-<64>` digest-pin parsing.

pub const BLAKE3_PREFIX: &str = "blake3-";
pub const BLAKE3_HEX_LEN: usize = 64;

/// True iff every byte in `s` is lowercase ASCII hexadecimal (`0-9`, `a-f`).
pub fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = vec![0u8; bytes.len() * 2];
    for (dst, &b) in out.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        dst[0] = HEX[(b >> 4) as usize];
        dst[1] = HEX[(b & 0xf) as usize];
    }
    // Every byte is ASCII hex from `HEX`.
    String::from_utf8(out).expect("HEX lookup table produces valid ASCII")
}

pub fn decode_lower_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    if s.len() != 2 * N {
        return Err(format!("expected {} lowercase hex chars, got {}", 2 * N, s.len()));
    }
    let nibble = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(format!("invalid lowercase hex character {:?}", c as char)),
        }
    };
    let mut out = [0u8; N];
    for (dst, &[hi, lo]) in out.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *dst = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Ok(out)
}

/// Combine two independent optional expectations: equal values agree; distinct values fail.
pub fn agree<T: Eq>(a: Option<T>, b: Option<T>, on_conflict: impl FnOnce(&T, &T) -> String) -> Result<Option<T>, String> {
    match (a, b) {
        (Some(x), Some(y)) if x != y => Err(on_conflict(&x, &y)),
        (Some(x), _) => Ok(Some(x)),
        (None, y) => Ok(y),
    }
}

fn looks_like_hex_pin(payload: &str) -> bool {
    let first_seg = payload.split(['~', '^', '@', ':', '-']).next().unwrap_or("");
    first_seg.len() >= 8 && first_seg.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Optional advanced feature: extract an immutable `+blake3-<64-hex>` commit digest pin from a ref name.
/// Fails closed on any 64-char `blake3-` token with non-lowercase-hex chars, all-hex tokens of
/// length >= 8 and != 64, non-hyphenated tokens of length >= 40, revspec walk suffixes on hex pins,
/// conflicting pins, or walk operators (`^`, `~`, `..`) — while allowing descriptive hyphenated
/// branch names like `blake3-migrate-hashing-subsystem-to-new-streaming-api`.
pub fn extract_blake3_pin_from_refname(refname: &str) -> Result<Option<[u8; 32]>, String> {
    let mut found: Option<[u8; 32]> = None;
    let mut misplaced_pin = false;
    for token in refname.split(['/', '.', '+']) {
        for (pos, _) in token.match_indices(['b', 'B']) {
            let candidate = &token[pos..];
            if !candidate.as_bytes().get(..BLAKE3_PREFIX.len()).is_some_and(|p| p.eq_ignore_ascii_case(BLAKE3_PREFIX.as_bytes())) {
                continue;
            }
            let payload = &candidate[BLAKE3_PREFIX.len()..];
            if pos != 0 {
                // Reject malformed pin-shaped `blake3-<8+ hex>` tokens that do not sit at a `/`, `.`, or `+`
                // delimiter boundary (e.g. `v2.0.0-blake3-<64hex>`) so typos fail closed instead of unpinned.
                misplaced_pin |= looks_like_hex_pin(payload);
                continue;
            }
            if !candidate.starts_with(BLAKE3_PREFIX) {
                // Fail closed on mixed/uppercase variants (`+BLAKE3-...`) which can alias
                // lowercase refs on case-insensitive filesystems (macOS APFS / Windows NTFS).
                return Err(format!("non-lowercase blake3 digest pin prefix in token {token:?}"));
            }
            if payload.len() == BLAKE3_HEX_LEN {
                let dig = decode_lower_hex::<32>(payload)?;
                found = agree(found, Some(dig), |_, _| format!("conflicting blake3 digest pins in refname {refname:?}"))?;
            } else if looks_like_hex_pin(payload) || (payload.len() >= 40 && !payload.contains('-')) {
                return Err(format!("malformed blake3 digest pin token {token:?}"));
            }
        }
    }
    if misplaced_pin {
        return Err(format!("malformed blake3 digest pin not at a '+', '/', or '.' boundary in refname {refname:?}"));
    }
    if found.is_some() && (refname.contains('^') || refname.contains('~') || refname.contains("..") || refname.contains(':') || refname.contains("@{")) {
        return Err(format!("ambiguous revision walk operator on digest-bound ref {refname:?}"));
    }
    Ok(found)
}
