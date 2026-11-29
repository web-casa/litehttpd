//! Strict flat JSON object parser for ALTCHA v1 payloads.
//!
//! Security properties:
//! - Only accepts a single flat JSON object `{ "k": string | int | bool | null, ... }`.
//! - Rejects nested objects and arrays (prevents parser confusion and depth DoS).
//! - Rejects duplicate keys (prevents HTTP/JSON parameter pollution).
//! - Rejects unescaped control characters (< 0x20), invalid escapes, trailing tokens,
//!   malformed UTF-8, and integer overflow.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonVal {
    Str(String),
    Int(i64),
    Bool(bool),
    Null,
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() {
            match self.src[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Result<u8, &'static str> {
        let b = *self.src.get(self.pos).ok_or("unexpected EOF")?;
        self.pos += 1;
        Ok(b)
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        let mut v: u16 = 0;
        for _ in 0..4 {
            let b = self.next_byte()?;
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err("invalid hex in \\u escape"),
            };
            v = (v << 4) | d;
        }
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.next_byte()? != b'"' {
            return Err("expected '\"'");
        }
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("unescaped control character");
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.next_byte()?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let cp = self.parse_hex4()?;
                        if (0xd800..=0xdfff).contains(&cp) {
                            return Err("surrogate escapes unsupported in payload");
                        }
                        if cp < 0x20 || cp == 0x7f {
                            return Err("control character escape rejected");
                        }
                        let ch = char::from_u32(cp as u32).ok_or("invalid unicode scalar")?;
                        out.push(ch);
                    }
                    _ => return Err("invalid escape sequence"),
                }
            } else {
                // Consume valid UTF-8 sequence directly from slice.
                let start = self.pos;
                while self.pos < self.src.len()
                    && self.src[self.pos] >= 0x20
                    && self.src[self.pos] != b'"'
                    && self.src[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                let s = core::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|_| "invalid utf-8 in string")?;
                out.push_str(s);
            }
        }
        Err("unterminated string")
    }

    fn parse_int(&mut self) -> Result<i64, &'static str> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zero in number");
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid number"),
        }
        if self.pos == digit_start {
            return Err("empty number");
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("non-integer number rejected");
        }
        let s = core::str::from_utf8(&self.src[start..self.pos]).map_err(|_| "invalid utf-8")?;
        s.parse::<i64>().map_err(|_| "integer overflow")
    }

    fn parse_value(&mut self) -> Result<JsonVal, &'static str> {
        self.skip_ws();
        match self.peek().ok_or("unexpected EOF")? {
            b'"' => Ok(JsonVal::Str(self.parse_string()?)),
            b'-' | b'0'..=b'9' => Ok(JsonVal::Int(self.parse_int()?)),
            b't' => {
                if self.src[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(JsonVal::Bool(true))
                } else {
                    Err("invalid literal")
                }
            }
            b'f' => {
                if self.src[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(JsonVal::Bool(false))
                } else {
                    Err("invalid literal")
                }
            }
            b'n' => {
                if self.src[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(JsonVal::Null)
                } else {
                    Err("invalid literal")
                }
            }
            b'{' | b'[' => Err("nested objects and arrays are rejected"),
            _ => Err("unexpected token"),
        }
    }
}

pub fn parse_flat_object(input: &[u8]) -> Result<BTreeMap<String, JsonVal>, &'static str> {
    if input.len() > 8192 {
        return Err("json exceeds 8KB limit");
    }
    let mut p = Parser::new(input);
    p.skip_ws();
    if p.next_byte()? != b'{' {
        return Err("expected '{'");
    }
    let mut map = BTreeMap::new();
    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.pos += 1;
        p.skip_ws();
        if p.pos != p.src.len() {
            return Err("trailing tokens after object");
        }
        return Ok(map);
    }
    loop {
        p.skip_ws();
        let key = p.parse_string()?;
        if map.contains_key(&key) {
            return Err("duplicate key rejected");
        }
        p.skip_ws();
        if p.next_byte()? != b':' {
            return Err("expected ':'");
        }
        let val = p.parse_value()?;
        map.insert(key, val);
        p.skip_ws();
        match p.next_byte()? {
            b',' => continue,
            b'}' => break,
            _ => return Err("expected ',' or '}'"),
        }
    }
    p.skip_ws();
    if p.pos != p.src.len() {
        return Err("trailing tokens after object");
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_altcha_object() {
        let raw = br#"{"algorithm":"SHA-256","challenge":"abcd","number":42,"salt":"s?expires=1","signature":"ef","took":7}"#;
        let obj = parse_flat_object(raw).unwrap();
        assert_eq!(obj.get("algorithm"), Some(&JsonVal::Str("SHA-256".into())));
        assert_eq!(obj.get("number"), Some(&JsonVal::Int(42)));
    }

    #[test]
    fn rejects_duplicate_keys_nesting_arrays_overflow_and_control() {
        assert!(parse_flat_object(br#"{"a":"1","a":"2"}"#).is_err());
        assert!(parse_flat_object(br#"{"a":{}}"#).is_err());
        assert!(parse_flat_object(br#"{"a":[]}"#).is_err());
        assert!(parse_flat_object(br#"{"n":999999999999999999999999999}"#).is_err());
        assert!(parse_flat_object(b"{\"a\":\"hi\x01\"}").is_err());
        assert!(parse_flat_object(br#"{"a":"\u0000"}"#).is_err());
        assert!(parse_flat_object(br#"{"a":"\u0009"}"#).is_err());
        assert!(parse_flat_object(br#"{"a":"\u007f"}"#).is_err());
        assert!(parse_flat_object(br#"{"a":"1"} trailing"#).is_err());
        assert!(parse_flat_object(br#"{"n":01}"#).is_err());
        assert!(parse_flat_object(br#"{"n":1.5}"#).is_err());
    }
}
