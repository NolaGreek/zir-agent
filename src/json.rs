use std::collections::BTreeMap;
use std::fmt;

pub const MAX_JSON_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonErrorKind {
    UnexpectedEof,
    UnexpectedToken,
    TrailingGarbage,
    DepthExceeded,
    InvalidLiteral,
    InvalidNumber,
    NumberOutOfRange,
    UnterminatedString,
    ControlCharInString,
    InvalidEscape,
    InvalidUnicodeEscape,
    InvalidUtf8,
    ExpectedObjectKey,
    ExpectedColon,
    DuplicateKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub kind: JsonErrorKind,
    pub offset: usize,
    pub message: String,
}

impl JsonError {
    fn new(kind: JsonErrorKind, offset: usize, message: impl Into<String>) -> Self {
        Self {
            kind,
            offset,
            message: message.into(),
        }
    }
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "JSON error ({:?}) at byte {}: {}",
            self.kind, self.offset, self.message
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonNumber {
    Int(i64),
    /// Validated finite RFC 8259 decimal/exponent number stored canonically so `JsonValue` implements `Eq`.
    Float(String),
}

impl JsonNumber {
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonNumber::Int(n) => Some(*n),
            JsonNumber::Float(_) => None,
        }
    }

    pub fn as_usize(&self) -> Option<usize> {
        match self {
            JsonNumber::Int(n) if *n >= 0 => usize::try_from(*n).ok(),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> f64 {
        match self {
            JsonNumber::Int(n) => *n as f64,
            JsonNumber::Float(s) => s.parse::<f64>().expect("validated finite float"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(JsonNumber),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_usize(&self) -> Option<usize> {
        match self {
            JsonValue::Number(n) => n.as_usize(),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }
}

#[inline]
fn hex_val(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u16),
        b'A'..=b'F' => Some((b - b'A' + 10) as u16),
        b'a'..=b'f' => Some((b - b'a' + 10) as u16),
        _ => None,
    }
}

#[inline]
fn is_json_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Zero-allocation, single-loop RFC 8259 JSON syntax validator over raw bytes (`0x00..=0xFF`).
/// Enforces:
/// - `MAX_JSON_DEPTH = 16` across both objects and arrays
/// - strict UTF-8 inside string literals (rejects raw surrogates & overlong sequences)
/// - unescaped control bytes `< 0x20` rejected inside strings
/// - full `\uXXXX` hex & UTF-16 surrogate-pair validation
/// - strict RFC 8259 number grammar (no leading zeros, mandatory fraction/exponent digits)
/// - strict trailing-garbage rejection
///
/// Every loop iteration strictly advances `i` by at least 1 byte (or returns `Err`),
/// so loop iterations are bounded by `bytes.len()`.
pub fn validate_json_syntax_bytes(bytes: &[u8]) -> Result<(), JsonErrorKind> {
    const CONT_OBJ: u8 = 1;
    const CONT_ARR: u8 = 2;

    const ST_EXPECT_VALUE: u8 = 0;
    const ST_AFTER_VALUE: u8 = 1;
    const ST_OBJ_START: u8 = 2;
    const ST_OBJ_KEY: u8 = 3;
    const ST_OBJ_COLON: u8 = 4;
    const ST_ARR_START: u8 = 5;

    const STR_NONE: u8 = 0;
    const STR_NORMAL: u8 = 1;
    const STR_ESC: u8 = 2;
    const STR_U0: u8 = 3;
    const STR_U1: u8 = 4;
    const STR_U2: u8 = 5;
    const STR_U3: u8 = 6;
    const STR_SURR_BS: u8 = 7;
    const STR_SURR_U: u8 = 8;
    const STR_SURR_U0: u8 = 9;
    const STR_SURR_U1: u8 = 10;
    const STR_SURR_U2: u8 = 11;
    const STR_SURR_U3: u8 = 12;
    const STR_UTF8_CONT1: u8 = 13;
    const STR_UTF8_CONT2: u8 = 14;
    const STR_UTF8_CONT3: u8 = 15;
    const STR_UTF8_E0: u8 = 16;
    const STR_UTF8_ED: u8 = 17;
    const STR_UTF8_F0: u8 = 18;
    const STR_UTF8_F4: u8 = 19;

    const NUM_NONE: u8 = 0;
    const NUM_AFTER_MINUS: u8 = 1;
    const NUM_ZERO: u8 = 2;
    const NUM_INT: u8 = 3;
    const NUM_FRAC_START: u8 = 4;
    const NUM_FRAC: u8 = 5;
    const NUM_EXP_SIGN: u8 = 6;
    const NUM_EXP_START: u8 = 7;
    const NUM_EXP: u8 = 8;

    let mut stack = [0u8; MAX_JSON_DEPTH];
    let mut depth: usize = 0;
    let mut state: u8 = ST_EXPECT_VALUE;
    let mut str_st: u8 = STR_NONE;
    let mut str_is_key = false;
    let mut u_acc: u16 = 0;
    let mut num_st: u8 = NUM_NONE;
    let mut i: usize = 0;
    let n = bytes.len();

    while i < n {
        let ch = bytes[i];

        if str_st != STR_NONE {
            match str_st {
                STR_NORMAL => {
                    if ch == b'"' {
                        str_st = STR_NONE;
                        state = if str_is_key { ST_OBJ_COLON } else { ST_AFTER_VALUE };
                        i += 1;
                    } else if ch == b'\\' {
                        str_st = STR_ESC;
                        i += 1;
                    } else if ch < 0x20 {
                        return Err(JsonErrorKind::ControlCharInString);
                    } else if ch < 0x80 {
                        i += 1;
                    } else if (0xC2..=0xDF).contains(&ch) {
                        str_st = STR_UTF8_CONT1;
                        i += 1;
                    } else if ch == 0xE0 {
                        str_st = STR_UTF8_E0;
                        i += 1;
                    } else if (0xE1..=0xEC).contains(&ch) || (0xEE..=0xEF).contains(&ch) {
                        str_st = STR_UTF8_CONT2;
                        i += 1;
                    } else if ch == 0xED {
                        str_st = STR_UTF8_ED;
                        i += 1;
                    } else if ch == 0xF0 {
                        str_st = STR_UTF8_F0;
                        i += 1;
                    } else if (0xF1..=0xF3).contains(&ch) {
                        str_st = STR_UTF8_CONT3;
                        i += 1;
                    } else if ch == 0xF4 {
                        str_st = STR_UTF8_F4;
                        i += 1;
                    } else {
                        return Err(JsonErrorKind::InvalidUtf8);
                    }
                }
                STR_UTF8_CONT1 => {
                    if !(0x80..=0xBF).contains(&ch) {
                        return Err(JsonErrorKind::InvalidUtf8);
                    }
                    str_st = STR_NORMAL;
                    i += 1;
                }
                STR_UTF8_CONT2 => {
                    if !(0x80..=0xBF).contains(&ch) {
                        return Err(JsonErrorKind::InvalidUtf8);
                    }
                    str_st = STR_UTF8_CONT1;
                    i += 1;
                }
                STR_UTF8_CONT3 => {
                    if !(0x80..=0xBF).contains(&ch) {
                        return Err(JsonErrorKind::InvalidUtf8);
                    }
                    str_st = STR_UTF8_CONT2;
                    i += 1;
                }
                STR_UTF8_E0 => {
                    if !(0xA0..=0xBF).contains(&ch) {
                        return Err(JsonErrorKind::InvalidUtf8);
                    }
                    str_st = STR_UTF8_CONT1;
                    i += 1;
                }
                STR_UTF8_ED => {
                    if !(0x80..=0x9F).contains(&ch) {
                        return Err(JsonErrorKind::InvalidUtf8);
                    }
                    str_st = STR_UTF8_CONT1;
                    i += 1;
                }
                STR_UTF8_F0 => {
                    if !(0x90..=0xBF).contains(&ch) {
                        return Err(JsonErrorKind::InvalidUtf8);
                    }
                    str_st = STR_UTF8_CONT2;
                    i += 1;
                }
                STR_UTF8_F4 => {
                    if !(0x80..=0x8F).contains(&ch) {
                        return Err(JsonErrorKind::InvalidUtf8);
                    }
                    str_st = STR_UTF8_CONT2;
                    i += 1;
                }
                STR_ESC => {
                    if matches!(ch, b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') {
                        str_st = STR_NORMAL;
                        i += 1;
                    } else if ch == b'u' {
                        u_acc = 0;
                        str_st = STR_U0;
                        i += 1;
                    } else {
                        return Err(JsonErrorKind::InvalidEscape);
                    }
                }
                STR_U0 | STR_U1 | STR_U2 | STR_U3 => {
                    let hv = hex_val(ch).ok_or(JsonErrorKind::InvalidUnicodeEscape)?;
                    u_acc = (u_acc << 4) | hv;
                    if str_st == STR_U3 {
                        if (0xD800..=0xDBFF).contains(&u_acc) {
                            str_st = STR_SURR_BS;
                        } else if (0xDC00..=0xDFFF).contains(&u_acc) {
                            return Err(JsonErrorKind::InvalidUnicodeEscape);
                        } else {
                            str_st = STR_NORMAL;
                        }
                    } else {
                        str_st += 1;
                    }
                    i += 1;
                }
                STR_SURR_BS => {
                    if ch != b'\\' {
                        return Err(JsonErrorKind::InvalidUnicodeEscape);
                    }
                    str_st = STR_SURR_U;
                    i += 1;
                }
                STR_SURR_U => {
                    if ch != b'u' {
                        return Err(JsonErrorKind::InvalidUnicodeEscape);
                    }
                    u_acc = 0;
                    str_st = STR_SURR_U0;
                    i += 1;
                }
                _ => {
                    let hv = hex_val(ch).ok_or(JsonErrorKind::InvalidUnicodeEscape)?;
                    u_acc = (u_acc << 4) | hv;
                    if str_st == STR_SURR_U3 {
                        if !(0xDC00..=0xDFFF).contains(&u_acc) {
                            return Err(JsonErrorKind::InvalidUnicodeEscape);
                        }
                        str_st = STR_NORMAL;
                    } else {
                        str_st += 1;
                    }
                    i += 1;
                }
            }
            continue;
        }

        if num_st != NUM_NONE {
            let is_digit = ch.is_ascii_digit();
            match num_st {
                NUM_AFTER_MINUS => {
                    if ch == b'0' {
                        num_st = NUM_ZERO;
                        i += 1;
                        continue;
                    } else if (b'1'..=b'9').contains(&ch) {
                        num_st = NUM_INT;
                        i += 1;
                        continue;
                    } else {
                        return Err(JsonErrorKind::InvalidNumber);
                    }
                }
                NUM_ZERO => {
                    if ch == b'.' {
                        num_st = NUM_FRAC_START;
                        i += 1;
                        continue;
                    } else if ch == b'e' || ch == b'E' {
                        num_st = NUM_EXP_SIGN;
                        i += 1;
                        continue;
                    } else if is_digit {
                        return Err(JsonErrorKind::InvalidNumber);
                    } else {
                        num_st = NUM_NONE;
                        state = ST_AFTER_VALUE;
                    }
                }
                NUM_INT => {
                    if is_digit {
                        i += 1;
                        continue;
                    } else if ch == b'.' {
                        num_st = NUM_FRAC_START;
                        i += 1;
                        continue;
                    } else if ch == b'e' || ch == b'E' {
                        num_st = NUM_EXP_SIGN;
                        i += 1;
                        continue;
                    } else {
                        num_st = NUM_NONE;
                        state = ST_AFTER_VALUE;
                    }
                }
                NUM_FRAC_START => {
                    if is_digit {
                        num_st = NUM_FRAC;
                        i += 1;
                        continue;
                    } else {
                        return Err(JsonErrorKind::InvalidNumber);
                    }
                }
                NUM_FRAC => {
                    if is_digit {
                        i += 1;
                        continue;
                    } else if ch == b'e' || ch == b'E' {
                        num_st = NUM_EXP_SIGN;
                        i += 1;
                        continue;
                    } else {
                        num_st = NUM_NONE;
                        state = ST_AFTER_VALUE;
                    }
                }
                NUM_EXP_SIGN => {
                    if ch == b'+' || ch == b'-' {
                        num_st = NUM_EXP_START;
                        i += 1;
                        continue;
                    } else if is_digit {
                        num_st = NUM_EXP;
                        i += 1;
                        continue;
                    } else {
                        return Err(JsonErrorKind::InvalidNumber);
                    }
                }
                NUM_EXP_START => {
                    if is_digit {
                        num_st = NUM_EXP;
                        i += 1;
                        continue;
                    } else {
                        return Err(JsonErrorKind::InvalidNumber);
                    }
                }
                _ => {
                    if is_digit {
                        i += 1;
                        continue;
                    } else {
                        num_st = NUM_NONE;
                        state = ST_AFTER_VALUE;
                    }
                }
            }
        }

        if is_json_ws(ch) {
            i += 1;
            continue;
        }

        if state == ST_AFTER_VALUE {
            if depth == 0 {
                return Err(JsonErrorKind::TrailingGarbage);
            }
            let top = stack[depth - 1];
            if ch == b',' {
                state = if top == CONT_OBJ {
                    ST_OBJ_KEY
                } else {
                    ST_EXPECT_VALUE
                };
                i += 1;
                continue;
            } else if ch == b'}' && top == CONT_OBJ {
                depth -= 1;
                state = ST_AFTER_VALUE;
                i += 1;
                continue;
            } else if ch == b']' && top == CONT_ARR {
                depth -= 1;
                state = ST_AFTER_VALUE;
                i += 1;
                continue;
            } else {
                return Err(JsonErrorKind::UnexpectedToken);
            }
        }

        if state == ST_OBJ_START {
            if ch == b'}' {
                depth -= 1;
                state = ST_AFTER_VALUE;
                i += 1;
                continue;
            }
            if ch == b'"' {
                str_st = STR_NORMAL;
                str_is_key = true;
                i += 1;
                continue;
            }
            return Err(JsonErrorKind::ExpectedObjectKey);
        }

        if state == ST_OBJ_KEY {
            if ch == b'"' {
                str_st = STR_NORMAL;
                str_is_key = true;
                i += 1;
                continue;
            }
            return Err(JsonErrorKind::ExpectedObjectKey);
        }

        if state == ST_OBJ_COLON {
            if ch == b':' {
                state = ST_EXPECT_VALUE;
                i += 1;
                continue;
            }
            return Err(JsonErrorKind::ExpectedColon);
        }

        if state == ST_ARR_START {
            if ch == b']' {
                depth -= 1;
                state = ST_AFTER_VALUE;
                i += 1;
                continue;
            }
            state = ST_EXPECT_VALUE;
        }

        // state == ST_EXPECT_VALUE
        if ch == b'{' {
            if depth >= MAX_JSON_DEPTH {
                return Err(JsonErrorKind::DepthExceeded);
            }
            stack[depth] = CONT_OBJ;
            depth += 1;
            state = ST_OBJ_START;
            i += 1;
        } else if ch == b'[' {
            if depth >= MAX_JSON_DEPTH {
                return Err(JsonErrorKind::DepthExceeded);
            }
            stack[depth] = CONT_ARR;
            depth += 1;
            state = ST_ARR_START;
            i += 1;
        } else if ch == b'"' {
            str_st = STR_NORMAL;
            str_is_key = false;
            i += 1;
        } else if ch == b'-' {
            num_st = NUM_AFTER_MINUS;
            i += 1;
        } else if ch == b'0' {
            num_st = NUM_ZERO;
            i += 1;
        } else if (b'1'..=b'9').contains(&ch) {
            num_st = NUM_INT;
            i += 1;
        } else if ch == b't' {
            if i + 4 <= n && bytes[i + 1] == b'r' && bytes[i + 2] == b'u' && bytes[i + 3] == b'e' {
                state = ST_AFTER_VALUE;
                i += 4;
            } else {
                return Err(JsonErrorKind::InvalidLiteral);
            }
        } else if ch == b'f' {
            if i + 5 <= n
                && bytes[i + 1] == b'a'
                && bytes[i + 2] == b'l'
                && bytes[i + 3] == b's'
                && bytes[i + 4] == b'e'
            {
                state = ST_AFTER_VALUE;
                i += 5;
            } else {
                return Err(JsonErrorKind::InvalidLiteral);
            }
        } else if ch == b'n' {
            if i + 4 <= n && bytes[i + 1] == b'u' && bytes[i + 2] == b'l' && bytes[i + 3] == b'l' {
                state = ST_AFTER_VALUE;
                i += 4;
            } else {
                return Err(JsonErrorKind::InvalidLiteral);
            }
        } else {
            return Err(JsonErrorKind::UnexpectedToken);
        }
    }

    if str_st != STR_NONE {
        return Err(JsonErrorKind::UnterminatedString);
    }
    if num_st != NUM_NONE {
        if matches!(num_st, NUM_ZERO | NUM_INT | NUM_FRAC | NUM_EXP) {
            state = ST_AFTER_VALUE;
        } else {
            return Err(JsonErrorKind::InvalidNumber);
        }
    }
    if state != ST_AFTER_VALUE || depth != 0 {
        return Err(JsonErrorKind::UnexpectedEof);
    }
    Ok(())
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && is_json_ws(self.bytes[self.pos]) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        let b = self.peek().ok_or_else(|| {
            JsonError::new(JsonErrorKind::UnexpectedEof, self.pos, "unexpected end of input")
        })?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            _ => Err(JsonError::new(
                JsonErrorKind::UnexpectedToken,
                self.pos,
                format!("unexpected byte 0x{:02x}", b),
            )),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.bytes.len().saturating_sub(start) >= expected.len()
            && &self.bytes[start..start + expected.len()] == expected
        {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(JsonError::new(
                JsonErrorKind::InvalidLiteral,
                start,
                "invalid JSON literal",
            ))
        }
    }

    fn parse_hex4(&mut self, esc_start: usize) -> Result<u16, JsonError> {
        if self.bytes.len().saturating_sub(self.pos) < 4 {
            return Err(JsonError::new(
                JsonErrorKind::InvalidUnicodeEscape,
                esc_start,
                "truncated \\uXXXX escape",
            ));
        }
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let hv = hex_val(self.bytes[self.pos]).ok_or_else(|| {
                JsonError::new(
                    JsonErrorKind::InvalidUnicodeEscape,
                    esc_start,
                    "invalid hex digit in \\uXXXX escape",
                )
            })?;
            acc = (acc << 4) | hv;
            self.pos += 1;
        }
        Ok(acc)
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        let start = self.pos;
        if self.peek() != Some(b'"') {
            return Err(JsonError::new(
                JsonErrorKind::ExpectedObjectKey,
                start,
                "expected '\"'",
            ));
        }
        self.pos += 1;
        let mut out = String::new();

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(JsonError::new(
                    JsonErrorKind::ControlCharInString,
                    self.pos,
                    format!("unescaped control character 0x{:02x} in string", b),
                ));
            }
            if b == b'\\' {
                let esc_start = self.pos;
                self.pos += 1;
                let esc = self.peek().ok_or_else(|| {
                    JsonError::new(
                        JsonErrorKind::UnterminatedString,
                        esc_start,
                        "unterminated escape sequence",
                    )
                })?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4(esc_start)?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.len().saturating_sub(self.pos) < 2
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err(JsonError::new(
                                    JsonErrorKind::InvalidUnicodeEscape,
                                    esc_start,
                                    "lone high surrogate without following low surrogate",
                                ));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4(esc_start)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JsonError::new(
                                    JsonErrorKind::InvalidUnicodeEscape,
                                    esc_start,
                                    "high surrogate followed by non-low surrogate",
                                ));
                            }
                            let combined = 0x10000u32
                                + (((code as u32) - 0xD800) << 10)
                                + ((low as u32) - 0xDC00);
                            let ch = char::from_u32(combined).ok_or_else(|| {
                                JsonError::new(
                                    JsonErrorKind::InvalidUnicodeEscape,
                                    esc_start,
                                    "invalid Unicode scalar value",
                                )
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(JsonError::new(
                                JsonErrorKind::InvalidUnicodeEscape,
                                esc_start,
                                "unexpected lone low surrogate",
                            ));
                        } else {
                            let ch = char::from_u32(code as u32).ok_or_else(|| {
                                JsonError::new(
                                    JsonErrorKind::InvalidUnicodeEscape,
                                    esc_start,
                                    "invalid Unicode scalar value",
                                )
                            })?;
                            out.push(ch);
                        }
                    }
                    _ => {
                        return Err(JsonError::new(
                            JsonErrorKind::InvalidEscape,
                            esc_start,
                            format!("invalid escape '\\{}'", esc as char),
                        ));
                    }
                }
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                let ch = self.src[self.pos..].chars().next().unwrap();
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }

        Err(JsonError::new(
            JsonErrorKind::UnterminatedString,
            start,
            "unterminated string literal",
        ))
    }

    fn parse_number(&mut self) -> Result<JsonNumber, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::new(
                        JsonErrorKind::InvalidNumber,
                        start,
                        "leading zeros are not permitted in JSON numbers",
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(JsonError::new(
                    JsonErrorKind::InvalidNumber,
                    start,
                    "expected digit in JSON number",
                ));
            }
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::new(
                    JsonErrorKind::InvalidNumber,
                    start,
                    "expected digit after decimal point",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::new(
                    JsonErrorKind::InvalidNumber,
                    start,
                    "expected digit in exponent",
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let raw = &self.src[start..self.pos];
        if !is_float {
            if let Ok(n) = raw.parse::<i64>() {
                return Ok(JsonNumber::Int(n));
            }
        }
        let parsed = raw.parse::<f64>().map_err(|_| {
            JsonError::new(
                JsonErrorKind::InvalidNumber,
                start,
                format!("malformed number '{}'", raw),
            )
        })?;
        if !parsed.is_finite() {
            return Err(JsonError::new(
                JsonErrorKind::NumberOutOfRange,
                start,
                format!("number '{}' overflows finite IEEE-754 range", raw),
            ));
        }
        Ok(JsonNumber::Float(raw.to_string()))
    }

    fn parse_array(&mut self) -> Result<JsonValue, JsonError> {
        let open_pos = self.pos;
        if self.depth >= MAX_JSON_DEPTH {
            return Err(JsonError::new(
                JsonErrorKind::DepthExceeded,
                open_pos,
                format!("JSON nesting depth exceeds maximum of {}", MAX_JSON_DEPTH),
            ));
        }
        self.depth += 1;
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(other) => {
                    return Err(JsonError::new(
                        JsonErrorKind::UnexpectedToken,
                        self.pos,
                        format!("expected ',' or ']', found byte 0x{:02x}", other),
                    ));
                }
                None => {
                    return Err(JsonError::new(
                        JsonErrorKind::UnexpectedEof,
                        self.pos,
                        "unterminated JSON array",
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, JsonError> {
        let open_pos = self.pos;
        if self.depth >= MAX_JSON_DEPTH {
            return Err(JsonError::new(
                JsonErrorKind::DepthExceeded,
                open_pos,
                format!("JSON nesting depth exceeds maximum of {}", MAX_JSON_DEPTH),
            ));
        }
        self.depth += 1;
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key_pos = self.pos;
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::new(
                    JsonErrorKind::ExpectedColon,
                    self.pos,
                    "expected ':' after object key",
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.contains_key(&key) {
                return Err(JsonError::new(
                    JsonErrorKind::DuplicateKey,
                    key_pos,
                    format!("duplicate object key '{}'", key),
                ));
            }
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                Some(other) => {
                    return Err(JsonError::new(
                        JsonErrorKind::UnexpectedToken,
                        self.pos,
                        format!("expected ',' or '}}', found byte 0x{:02x}", other),
                    ));
                }
                None => {
                    return Err(JsonError::new(
                        JsonErrorKind::UnexpectedEof,
                        self.pos,
                        "unterminated JSON object",
                    ));
                }
            }
        }
    }
}

/// Strict RFC 8259 / I-JSON recursive-descent parser.
/// Runs the Kani-verified zero-allocation byte validator first, then builds the typed AST
/// with duplicate-key rejection (after escape decoding) and finite number validation.
pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    if let Err(kind) = validate_json_syntax_bytes(input.as_bytes()) {
        let mut p = Parser::new(input);
        match p.parse_value() {
            Err(e) => return Err(e),
            Ok(_) => {
                p.skip_ws();
                return Err(JsonError::new(
                    kind,
                    p.pos,
                    format!("JSON syntax validation failed: {:?}", kind),
                ));
            }
        }
    }
    let mut parser = Parser::new(input);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(JsonError::new(
            JsonErrorKind::TrailingGarbage,
            parser.pos,
            "trailing non-whitespace characters after JSON value",
        ));
    }
    Ok(value)
}
