use std::fmt;

/// High-signal secret/PII pattern categories detected by the narrow zero-allocation scanner.
///
/// Note on `LuhnCandidate`: Luhn checksum validation over 13..=19 boundary-checked ASCII digits
/// is a candidate heuristic (~10% collision rate on arbitrary numeric IDs) and is reported
/// explicitly as `LuhnCandidate` rather than a guaranteed payment card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    ApiKeyPrefix,
    SsnPattern,
    LuhnCandidate,
}

impl SecretKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SecretKind::ApiKeyPrefix => "api_key_prefix",
            SecretKind::SsnPattern => "ssn_pattern",
            SecretKind::LuhnCandidate => "luhn_candidate",
        }
    }
}

impl fmt::Display for SecretKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Byte offset and length of the first matched high-signal secret pattern in a byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretMatch {
    pub kind: SecretKind,
    pub offset: usize,
    pub len: usize,
}

#[inline]
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
fn match_api_key_prefix(slice: &[u8]) -> Option<usize> {
    if slice.len() >= 3 && slice[0] == b's' && slice[1] == b'k' && slice[2] == b'-' {
        return Some(3);
    }
    if slice.len() >= 4
        && slice[0] == b'g'
        && slice[1] == b'h'
        && slice[2] == b'p'
        && slice[3] == b'_'
    {
        return Some(4);
    }
    if slice.len() >= 4
        && slice[0] == b'A'
        && slice[1] == b'K'
        && slice[2] == b'I'
        && slice[3] == b'A'
    {
        return Some(4);
    }
    if slice.len() >= 5
        && slice[0] == b'x'
        && slice[1] == b'o'
        && slice[2] == b'x'
        && slice[3] == b'b'
        && slice[4] == b'-'
    {
        return Some(5);
    }
    None
}

/// Fixed-width zero-allocation SSN pattern check (`DDD-DD-DDDD`, ASCII digits and hyphens).
pub fn is_ssn_pattern_11(bytes: &[u8; 11]) -> bool {
    bytes[3] == b'-'
        && bytes[6] == b'-'
        && bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit()
        && bytes[4].is_ascii_digit()
        && bytes[5].is_ascii_digit()
        && bytes[7].is_ascii_digit()
        && bytes[8].is_ascii_digit()
        && bytes[9].is_ascii_digit()
        && bytes[10].is_ascii_digit()
}

/// Zero-allocation Luhn checksum (`mod 10`) over a non-empty slice of ASCII digits.
/// Returns `None` if `digits` is empty or contains any non-ASCII-digit byte.
pub fn luhn_checksum_mod10(digits: &[u8]) -> Option<u8> {
    if digits.is_empty() {
        return None;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    let mut idx = digits.len();
    while idx > 0 {
        idx -= 1;
        let b = digits[idx];
        if !b.is_ascii_digit() {
            return None;
        }
        let mut d = (b - b'0') as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum = sum.wrapping_add(d);
        double = !double;
    }
    Some((sum % 10) as u8)
}

/// Returns `true` iff `digits` has length in `13..=19`, consists solely of ASCII digits,
/// and satisfies the Luhn checksum (`mod 10 == 0`).
pub fn is_luhn_candidate_digits(digits: &[u8]) -> bool {
    digits.len() >= 13 && digits.len() <= 19 && luhn_checksum_mod10(digits) == Some(0)
}

/// Zero-allocation byte-slice scanner for narrow high-signal secret patterns:
/// - API-key prefixes (`sk-`, `ghp_`, `AKIA`, `xoxb-`) with non-word left boundary and `>= 4` payload bytes
/// - Boundary-checked SSN-like patterns (`DDD-DD-DDDD`)
/// - Boundary-checked 13..=19 digit Luhn candidates (allowing single `-` or space separators between digits)
///
/// This is a defense-in-depth egress detector for `Public` outbound tool arguments only;
/// it never lowers `Private -> Public` confidentiality labels.
pub fn scan_secrets_bytes(bytes: &[u8]) -> Option<SecretMatch> {
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        // 1. High-signal API-key prefixes (non-alnum/underscore left boundary + >= 4 token bytes).
        let left_ok_api = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if left_ok_api {
            if let Some(plen) = match_api_key_prefix(&bytes[i..]) {
                let start_payload = i + plen;
                if start_payload + 4 <= n {
                    let mut j = start_payload;
                    while j < n && is_token_byte(bytes[j]) {
                        j += 1;
                    }
                    if j - start_payload >= 4 {
                        return Some(SecretMatch {
                            kind: SecretKind::ApiKeyPrefix,
                            offset: i,
                            len: j - i,
                        });
                    }
                }
            }
        }

        // 2. Boundary-checked SSN-like pattern `DDD-DD-DDDD`.
        let left_ok_num = i == 0 || !bytes[i - 1].is_ascii_digit();
        if left_ok_num && i + 11 <= n {
            let right_ok_ssn = i + 11 == n || !bytes[i + 11].is_ascii_digit();
            if right_ok_ssn {
                let win: [u8; 11] = [
                    bytes[i],
                    bytes[i + 1],
                    bytes[i + 2],
                    bytes[i + 3],
                    bytes[i + 4],
                    bytes[i + 5],
                    bytes[i + 6],
                    bytes[i + 7],
                    bytes[i + 8],
                    bytes[i + 9],
                    bytes[i + 10],
                ];
                if is_ssn_pattern_11(&win) {
                    return Some(SecretMatch {
                        kind: SecretKind::SsnPattern,
                        offset: i,
                        len: 11,
                    });
                }
            }
        }

        // 3. Boundary-checked 13..=19 digit Luhn candidate (zero-allocation stack buffer).
        if left_ok_num && bytes[i].is_ascii_digit() && i + 13 <= n {
            let mut digits = [0u8; 19];
            let mut dlen = 0usize;
            let mut j = i;
            let mut too_long = false;
            while j < n {
                let b = bytes[j];
                if b.is_ascii_digit() {
                    if dlen < 19 {
                        digits[dlen] = b;
                        dlen += 1;
                    } else {
                        too_long = true;
                    }
                    j += 1;
                } else if (b == b'-' || b == b' ') && j + 1 < n && bytes[j + 1].is_ascii_digit() {
                    j += 1;
                } else {
                    break;
                }
            }
            if !too_long && is_luhn_candidate_digits(&digits[..dlen]) {
                return Some(SecretMatch {
                    kind: SecretKind::LuhnCandidate,
                    offset: i,
                    len: j - i,
                });
            }
        }

        i += 1;
    }
    None
}

/// Convenience wrapper over `scan_secrets_bytes` for `&str` inputs.
pub fn scan_secrets_str(input: &str) -> Option<SecretMatch> {
    scan_secrets_bytes(input.as_bytes())
}
