//! Pure-`std` single-pass Apache `ap_expr` lexer and recursive-descent parser.
//!
//! Produces a flat, post-order intermediate representation (`LhtExprIr`) into a
//! caller-owned buffer so zero Rust heap allocations cross the FFI boundary.
//!
//! Grammar (matches Apache `ap_expr` and LiteHTTPD baseline 100%):
//! - `expr     -> or_expr`
//! - `or_expr  -> and_expr ('||' and_expr)*`
//! - `and_expr -> not_expr ('&&' not_expr)*`
//! - `not_expr -> '!' not_expr | cmp_expr`
//! - `cmp_expr -> primary (CMP_OP primary | IPMATCH value)?`
//! - `primary  -> '(' expr ')' | FILE_TEST value | IPMATCH value | FUNC '(' expr ')' | value`
//! - `value    -> STRING | VAR | REGEX | INTEGER`

use crate::{LHT_RS_ERR_ARG, LHT_RS_ERR_BUF};

pub const LHT_EXPR_MAX_NODES: usize = 256;
pub const LHT_EXPR_MAX_DEPTH: u32 = 32;
pub const LHT_EXPR_STR_POOL_CAP: usize = 8192;
pub const LHT_EXPR_MAX_INPUT_LEN: usize = 16384;
pub const LHT_EXPR_NODE_NONE: u16 = 0xFFFF;
pub const LHT_EXPR_REGEX_ICASE: u8 = 0x01;

// Must match `expr_node_type_t` in include/htaccess_expr.h (append-only, verified by _Static_assert).
pub const NODE_STRING: u8 = 0;
pub const NODE_VAR: u8 = 1;
pub const NODE_REGEX: u8 = 2;
pub const NODE_INTEGER: u8 = 3;
pub const NODE_CMP_EQ: u8 = 4;
pub const NODE_CMP_NE: u8 = 5;
pub const NODE_CMP_LT: u8 = 6;
pub const NODE_CMP_GT: u8 = 7;
pub const NODE_CMP_LE: u8 = 8;
pub const NODE_CMP_GE: u8 = 9;
pub const NODE_REGEX_MATCH: u8 = 10;
pub const NODE_REGEX_NOMATCH: u8 = 11;
pub const NODE_INT_EQ: u8 = 12;
pub const NODE_INT_NE: u8 = 13;
pub const NODE_INT_LT: u8 = 14;
pub const NODE_INT_LE: u8 = 15;
pub const NODE_INT_GT: u8 = 16;
pub const NODE_INT_GE: u8 = 17;
pub const NODE_AND: u8 = 18;
pub const NODE_OR: u8 = 19;
pub const NODE_NOT: u8 = 20;
pub const NODE_FILE_F: u8 = 21;
pub const NODE_FILE_D: u8 = 22;
pub const NODE_FILE_S: u8 = 23;
pub const NODE_FILE_L: u8 = 24;
pub const NODE_FILE_E: u8 = 25;
pub const NODE_IPMATCH: u8 = 26;
pub const NODE_FUNC_TOLOWER: u8 = 27;
pub const NODE_FUNC_TOUPPER: u8 = 28;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LhtExprIrNode {
    pub kind: u8,
    pub regex_flags: u8,
    pub left: u16,
    pub right: u16,
    pub _pad: u16,
    pub str_off: u32,
    pub str_len: u32,
}

impl LhtExprIrNode {
    pub const ZERO: Self = Self {
        kind: 0,
        regex_flags: 0,
        left: LHT_EXPR_NODE_NONE,
        right: LHT_EXPR_NODE_NONE,
        _pad: 0,
        str_off: 0,
        str_len: 0,
    };
}

#[repr(C)]
pub struct LhtExprIr {
    pub nodes: [LhtExprIrNode; LHT_EXPR_MAX_NODES],
    pub str_pool: [u8; LHT_EXPR_STR_POOL_CAP],
    pub root: u16,
    pub node_count: u16,
    pub str_used: u32,
}

impl LhtExprIr {
    pub fn reset(&mut self) {
        self.root = LHT_EXPR_NODE_NONE;
        self.node_count = 0;
        self.str_used = 0;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokKind {
    Eof,
    String,
    Var,
    Regex,
    Integer,

    And,
    Or,
    Not,

    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
    RegexMatch,
    RegexNoMatch,

    IntEq,
    IntNe,
    IntLt,
    IntLe,
    IntGt,
    IntGe,

    FileF,
    FileD,
    FileS,
    FileL,
    FileE,

    IpMatch,

    LParen,
    RParen,

    FuncToLower,
    FuncToUpper,

    Error,
}

#[derive(Clone, Copy, Debug)]
struct Token<'a> {
    kind: TokKind,
    text: &'a [u8],
    flags: u8,
}

impl<'a> Token<'a> {
    const EOF: Self = Self {
        kind: TokKind::Eof,
        text: &[],
        flags: 0,
    };
}

fn is_ascii_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn is_word_char(b: u8) -> bool {
    b != 0
        && !is_ascii_space(b)
        && !matches!(
            b,
            b'(' | b')' | b'!' | b'=' | b'<' | b'>' | b'&' | b'|' | b'\'' | b'"'
        )
}

fn trim_ascii_spaces(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if is_ascii_space(first) {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if is_ascii_space(last) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn strip_outer_quotes(s: &[u8]) -> &[u8] {
    if s.len() >= 2 && s[0] == b'"' && s[s.len() - 1] == b'"' {
        let inner = &s[1..s.len() - 1];
        if !inner.contains(&b'"') {
            return inner;
        }
    }
    s
}

struct Parser<'a, 'b> {
    input: &'a [u8],
    pos: usize,
    cur: Token<'a>,
    prev_kind: TokKind,
    lex_error: bool,
    depth: u32,
    out: &'b mut LhtExprIr,
}

impl<'a, 'b> Parser<'a, 'b> {
    fn new(input: &'a [u8], out: &'b mut LhtExprIr) -> Self {
        out.reset();
        let mut p = Self {
            input,
            pos: 0,
            cur: Token::EOF,
            prev_kind: TokKind::Eof,
            lex_error: false,
            depth: 0,
            out,
        };
        p.tok_next();
        p
    }

    fn tok_next(&mut self) {
        self.prev_kind = self.cur.kind;
        self.cur = Token::EOF;

        let inp = self.input;
        let len = inp.len();
        while self.pos < len && is_ascii_space(inp[self.pos]) {
            self.pos += 1;
        }
        if self.pos >= len {
            self.cur.kind = TokKind::Eof;
            return;
        }

        let p = self.pos;
        let c = inp[p];

        if c == b'(' {
            self.cur.kind = TokKind::LParen;
            self.pos = p + 1;
            return;
        }
        if c == b')' {
            self.cur.kind = TokKind::RParen;
            self.pos = p + 1;
            return;
        }

        if p + 1 < len {
            let pair = (c, inp[p + 1]);
            let two_char = match pair {
                (b'&', b'&') => Some(TokKind::And),
                (b'|', b'|') => Some(TokKind::Or),
                (b'=', b'=') => Some(TokKind::Eq),
                (b'=', b'~') => Some(TokKind::RegexMatch),
                (b'!', b'=') => Some(TokKind::Ne),
                (b'!', b'~') => Some(TokKind::RegexNoMatch),
                (b'<', b'=') => Some(TokKind::Le),
                (b'>', b'=') => Some(TokKind::Ge),
                _ => None,
            };
            if let Some(kind) = two_char {
                self.cur.kind = kind;
                self.pos = p + 2;
                return;
            }
        }

        match c {
            b'!' => {
                self.cur.kind = TokKind::Not;
                self.pos = p + 1;
                return;
            }
            b'<' => {
                self.cur.kind = TokKind::Lt;
                self.pos = p + 1;
                return;
            }
            b'>' => {
                self.cur.kind = TokKind::Gt;
                self.pos = p + 1;
                return;
            }
            _ => {}
        }

        // Variable: %{NAME}
        if c == b'%' && p + 1 < len && inp[p + 1] == b'{' {
            if let Some(rel) = inp[p + 2..].iter().position(|&b| b == b'}') {
                let close = p + 2 + rel;
                self.cur.kind = TokKind::Var;
                self.cur.text = &inp[p..=close];
                self.pos = close + 1;
                return;
            }
        }

        // Quoted string: 'value' or "value"
        if c == b'\'' || c == b'"' {
            if let Some(rel) = inp[p + 1..].iter().position(|&b| b == c) {
                let inner = &inp[p + 1..p + 1 + rel];
                let is_dq_var = c == b'"'
                    && inner.len() >= 4
                    && inner[0] == b'%'
                    && inner[1] == b'{'
                    && inner[inner.len() - 1] == b'}'
                    && !inner[2..inner.len() - 1].contains(&b'}');
                self.cur.kind = if is_dq_var {
                    TokKind::Var
                } else {
                    TokKind::String
                };
                self.cur.text = inner;
                self.pos = p + 1 + rel + 1;
                return;
            }
            // Unterminated quote -- treat rest as string (baseline semantics)
            self.cur.kind = TokKind::String;
            self.cur.text = &inp[p + 1..];
            self.pos = len;
            return;
        }

        // Regex: /pattern/[i] or m<delim>pattern<delim>[i] -- ONLY after =~ or !~
        if self.prev_kind == TokKind::RegexMatch || self.prev_kind == TokKind::RegexNoMatch {
            let regex_delim = if c == b'/' {
                Some((b'/', p + 1))
            } else if c == b'm'
                && p + 1 < len
                && inp[p + 1].is_ascii_punctuation()
                && inp[p + 1] != b'\\'
            {
                Some((inp[p + 1], p + 2))
            } else {
                None
            };

            if let Some((delim, body_start)) = regex_delim {
                let mut q = body_start;
                while q < len {
                    if inp[q] == delim {
                        // Count preceding backslashes to distinguish escaped `\<delim>` from `\\<delim>`
                        let mut bs = 0usize;
                        let mut k = q;
                        while k > body_start && inp[k - 1] == b'\\' {
                            bs += 1;
                            k -= 1;
                        }
                        if (bs & 1) == 0 {
                            break;
                        }
                    }
                    q += 1;
                }
                if q < len {
                    self.cur.kind = TokKind::Regex;
                    self.cur.text = &inp[body_start..q];
                    self.pos = q + 1;
                    if self.pos < len && (inp[self.pos] == b'i' || inp[self.pos] == b'I') {
                        self.cur.flags |= LHT_EXPR_REGEX_ICASE;
                        self.pos += 1;
                    }
                    return;
                }
            }
        }

        // Dash keywords: -f, -d, -s, -l, -e, -R, -eq, -ne, -lt, -le, -gt, -ge, -ipmatch
        if c == b'-' && p + 1 < len && inp[p + 1].is_ascii_alphabetic() {
            let kw_start = p + 1;
            let mut kw_end = kw_start;
            while kw_end < len && (inp[kw_end].is_ascii_alphabetic() || inp[kw_end] == b'_') {
                kw_end += 1;
            }
            let next_is_word = kw_end < len && is_word_char(inp[kw_end]) && inp[kw_end] != b'-';
            if !next_is_word {
                let kw = &inp[kw_start..kw_end];
                let matched = match kw {
                    b"f" => Some(TokKind::FileF),
                    b"d" => Some(TokKind::FileD),
                    b"s" => Some(TokKind::FileS),
                    b"l" => Some(TokKind::FileL),
                    b"e" => Some(TokKind::FileE),
                    b"R" | b"ipmatch" => Some(TokKind::IpMatch),
                    b"eq" => Some(TokKind::IntEq),
                    b"ne" => Some(TokKind::IntNe),
                    b"lt" => Some(TokKind::IntLt),
                    b"le" => Some(TokKind::IntLe),
                    b"gt" => Some(TokKind::IntGt),
                    b"ge" => Some(TokKind::IntGe),
                    _ => None,
                };
                if let Some(kind) = matched {
                    self.cur.kind = kind;
                    self.pos = kw_end;
                    return;
                }
            }
        }

        // Unquoted word: tolower, toupper, true, false, integer, or bare string
        if is_word_char(c) || (c == b'-' && p + 1 < len) {
            let rest = &inp[p..];
            if rest.starts_with(b"tolower") && (rest.len() == 7 || !rest[7].is_ascii_alphabetic()) {
                self.cur.kind = TokKind::FuncToLower;
                self.pos = p + 7;
                return;
            }
            if rest.starts_with(b"toupper") && (rest.len() == 7 || !rest[7].is_ascii_alphabetic()) {
                self.cur.kind = TokKind::FuncToUpper;
                self.pos = p + 7;
                return;
            }
            if rest.starts_with(b"true") && (rest.len() == 4 || !rest[4].is_ascii_alphabetic()) {
                self.cur.kind = TokKind::String;
                self.cur.text = b"true";
                self.pos = p + 4;
                return;
            }
            if rest.starts_with(b"false") && (rest.len() == 5 || !rest[5].is_ascii_alphabetic()) {
                self.cur.kind = TokKind::String;
                self.cur.text = b"false";
                self.pos = p + 5;
                return;
            }

            let mut ws = p;
            while ws < len && is_word_char(inp[ws]) {
                ws += 1;
            }
            let word = &inp[p..ws];
            let digits = if word.first() == Some(&b'-') || word.first() == Some(&b'+') {
                &word[1..]
            } else {
                word
            };
            let is_int = !digits.is_empty() && digits.iter().all(|b| b.is_ascii_digit());
            self.cur.kind = if is_int {
                TokKind::Integer
            } else {
                TokKind::String
            };
            self.cur.text = word;
            self.pos = ws;
            return;
        }

        // Unknown character
        self.cur.kind = TokKind::Error;
        self.lex_error = true;
        self.pos = p + 1;
    }

    fn emit_node(
        &mut self,
        kind: u8,
        regex_flags: u8,
        left: u16,
        right: u16,
        text: Option<&[u8]>,
    ) -> Result<u16, i32> {
        let idx = self.out.node_count as usize;
        if idx >= LHT_EXPR_MAX_NODES {
            return Err(LHT_RS_ERR_BUF);
        }
        let (str_off, str_len) = match text {
            Some(bytes) => {
                let used = self.out.str_used as usize;
                let avail = LHT_EXPR_STR_POOL_CAP.saturating_sub(used);
                if bytes.len() > avail {
                    return Err(LHT_RS_ERR_BUF);
                }
                self.out.str_pool[used..used + bytes.len()].copy_from_slice(bytes);
                self.out.str_used = (used + bytes.len()) as u32;
                (used as u32, bytes.len() as u32)
            }
            None => (0, 0),
        };
        self.out.nodes[idx] = LhtExprIrNode {
            kind,
            regex_flags,
            left,
            right,
            _pad: 0,
            str_off,
            str_len,
        };
        self.out.node_count = (idx + 1) as u16;
        Ok(idx as u16)
    }

    fn parse_value(&mut self) -> Result<u16, i32> {
        let tok = self.cur;
        let (kind, flags) = match tok.kind {
            TokKind::String => (NODE_STRING, 0),
            TokKind::Var => (NODE_VAR, 0),
            TokKind::Regex => (NODE_REGEX, tok.flags),
            TokKind::Integer => (NODE_INTEGER, 0),
            _ => return Err(LHT_RS_ERR_ARG),
        };
        let id = self.emit_node(
            kind,
            flags,
            LHT_EXPR_NODE_NONE,
            LHT_EXPR_NODE_NONE,
            Some(tok.text),
        )?;
        self.tok_next();
        Ok(id)
    }

    fn parse_primary(&mut self) -> Result<u16, i32> {
        match self.cur.kind {
            TokKind::LParen => {
                self.depth += 1;
                if self.depth > LHT_EXPR_MAX_DEPTH {
                    return Err(LHT_RS_ERR_ARG);
                }
                self.tok_next();
                let inner = self.parse_or()?;
                if self.cur.kind != TokKind::RParen {
                    return Err(LHT_RS_ERR_ARG);
                }
                self.tok_next();
                self.depth -= 1;
                Ok(inner)
            }
            TokKind::FileF | TokKind::FileD | TokKind::FileS | TokKind::FileL | TokKind::FileE => {
                let ntype = match self.cur.kind {
                    TokKind::FileF => NODE_FILE_F,
                    TokKind::FileD => NODE_FILE_D,
                    TokKind::FileS => NODE_FILE_S,
                    TokKind::FileL => NODE_FILE_L,
                    TokKind::FileE => NODE_FILE_E,
                    _ => return Err(LHT_RS_ERR_ARG),
                };
                self.tok_next();
                let operand = self.parse_value()?;
                self.emit_node(ntype, 0, operand, LHT_EXPR_NODE_NONE, None)
            }
            TokKind::IpMatch => {
                self.tok_next();
                let operand = self.parse_value()?;
                self.emit_node(NODE_IPMATCH, 0, operand, LHT_EXPR_NODE_NONE, None)
            }
            TokKind::FuncToLower | TokKind::FuncToUpper => {
                let ntype = if self.cur.kind == TokKind::FuncToLower {
                    NODE_FUNC_TOLOWER
                } else {
                    NODE_FUNC_TOUPPER
                };
                self.depth += 1;
                if self.depth > LHT_EXPR_MAX_DEPTH {
                    return Err(LHT_RS_ERR_ARG);
                }
                self.tok_next();
                if self.cur.kind != TokKind::LParen {
                    return Err(LHT_RS_ERR_ARG);
                }
                self.tok_next();
                let arg = self.parse_or()?;
                if self.cur.kind != TokKind::RParen {
                    return Err(LHT_RS_ERR_ARG);
                }
                self.tok_next();
                self.depth -= 1;
                self.emit_node(ntype, 0, arg, LHT_EXPR_NODE_NONE, None)
            }
            _ => self.parse_value(),
        }
    }

    fn cmp_op_node(kind: TokKind) -> Option<u8> {
        match kind {
            TokKind::Eq => Some(NODE_CMP_EQ),
            TokKind::Ne => Some(NODE_CMP_NE),
            TokKind::Lt => Some(NODE_CMP_LT),
            TokKind::Gt => Some(NODE_CMP_GT),
            TokKind::Le => Some(NODE_CMP_LE),
            TokKind::Ge => Some(NODE_CMP_GE),
            TokKind::RegexMatch => Some(NODE_REGEX_MATCH),
            TokKind::RegexNoMatch => Some(NODE_REGEX_NOMATCH),
            TokKind::IntEq => Some(NODE_INT_EQ),
            TokKind::IntNe => Some(NODE_INT_NE),
            TokKind::IntLt => Some(NODE_INT_LT),
            TokKind::IntLe => Some(NODE_INT_LE),
            TokKind::IntGt => Some(NODE_INT_GT),
            TokKind::IntGe => Some(NODE_INT_GE),
            TokKind::IpMatch => Some(NODE_IPMATCH),
            _ => None,
        }
    }

    fn parse_cmp(&mut self) -> Result<u16, i32> {
        let left = self.parse_primary()?;
        if let Some(ntype) = Self::cmp_op_node(self.cur.kind) {
            if self.cur.kind == TokKind::IpMatch {
                self.tok_next();
                let right = self.parse_value()?;
                return self.emit_node(NODE_IPMATCH, 0, left, right, None);
            }
            self.tok_next();
            let right = self.parse_primary()?;
            return self.emit_node(ntype, 0, left, right, None);
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<u16, i32> {
        if self.cur.kind == TokKind::Not {
            self.depth += 1;
            if self.depth > LHT_EXPR_MAX_DEPTH {
                return Err(LHT_RS_ERR_ARG);
            }
            self.tok_next();
            let inner = self.parse_not()?;
            self.depth -= 1;
            return self.emit_node(NODE_NOT, 0, inner, LHT_EXPR_NODE_NONE, None);
        }
        self.parse_cmp()
    }

    fn parse_and(&mut self) -> Result<u16, i32> {
        let mut left = self.parse_not()?;
        while self.cur.kind == TokKind::And {
            self.tok_next();
            let right = self.parse_not()?;
            left = self.emit_node(NODE_AND, 0, left, right, None)?;
        }
        Ok(left)
    }

    fn parse_or(&mut self) -> Result<u16, i32> {
        let mut left = self.parse_and()?;
        while self.cur.kind == TokKind::Or {
            self.tok_next();
            let right = self.parse_and()?;
            left = self.emit_node(NODE_OR, 0, left, right, None)?;
        }
        Ok(left)
    }
}

/// Parse an `ap_expr` byte slice into a flat, post-order IR inside `out`.
pub fn parse_expr(input: &[u8], out: &mut LhtExprIr) -> Result<(), i32> {
    out.reset();
    if input.is_empty() || input.len() > LHT_EXPR_MAX_INPUT_LEN {
        return Err(LHT_RS_ERR_ARG);
    }
    if input.contains(&0) {
        return Err(LHT_RS_ERR_ARG);
    }

    let trimmed = trim_ascii_spaces(input);
    if trimmed.is_empty() {
        return Err(LHT_RS_ERR_ARG);
    }
    let body = strip_outer_quotes(trimmed);
    if body.is_empty() {
        return Err(LHT_RS_ERR_ARG);
    }

    let mut parser = Parser::new(body, out);
    let root = match parser.parse_or() {
        Ok(r) => r,
        Err(code) => {
            parser.out.reset();
            return Err(code);
        }
    };

    if parser.lex_error || parser.cur.kind != TokKind::Eof {
        parser.out.reset();
        return Err(LHT_RS_ERR_ARG);
    }

    parser.out.root = root;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new_ir() -> Box<LhtExprIr> {
        Box::new(LhtExprIr {
            nodes: [LhtExprIrNode::ZERO; LHT_EXPR_MAX_NODES],
            str_pool: [0u8; LHT_EXPR_STR_POOL_CAP],
            root: LHT_EXPR_NODE_NONE,
            node_count: 0,
            str_used: 0,
        })
    }

    fn node_str(ir: &LhtExprIr, idx: u16) -> &str {
        let n = &ir.nodes[idx as usize];
        let s = n.str_off as usize;
        let e = s + n.str_len as usize;
        core::str::from_utf8(&ir.str_pool[s..e]).unwrap()
    }

    #[test]
    fn golden_basic_and_precedence() {
        let mut ir = new_ir();
        parse_expr(
            b"%{REQUEST_URI} == '/a' && %{HTTPS} == 'on' || %{REQUEST_METHOD} == 'POST'",
            &mut ir,
        )
        .unwrap();
        let root = ir.nodes[ir.root as usize];
        assert_eq!(root.kind, NODE_OR);
        assert_eq!(ir.nodes[root.left as usize].kind, NODE_AND);
        assert_eq!(ir.nodes[root.right as usize].kind, NODE_CMP_EQ);
    }

    #[test]
    fn golden_quotes_and_var_expansion_distinction() {
        // Double-quoted "%{VAR}" -> NODE_VAR; single-quoted '%{VAR}' -> NODE_STRING
        let mut ir = new_ir();
        parse_expr(b"\"%{HTTP_HOST}\" == '%{HTTP_HOST}'", &mut ir).unwrap();
        let root = ir.nodes[ir.root as usize];
        assert_eq!(root.kind, NODE_CMP_EQ);
        assert_eq!(ir.nodes[root.left as usize].kind, NODE_VAR);
        assert_eq!(node_str(&ir, root.left), "%{HTTP_HOST}");
        assert_eq!(ir.nodes[root.right as usize].kind, NODE_STRING);
        assert_eq!(node_str(&ir, root.right), "%{HTTP_HOST}");

        // Outer quotes stripped only when no inner quotes exist
        parse_expr(b"\"%{REQUEST_URI} == '/test'\"", &mut ir).unwrap();
        assert_eq!(ir.nodes[ir.root as usize].kind, NODE_CMP_EQ);

        // Preserves '"a" == "a"'
        parse_expr(b"\"a\" == \"a\"", &mut ir).unwrap();
        let r = ir.nodes[ir.root as usize];
        assert_eq!(r.kind, NODE_CMP_EQ);
        assert_eq!(node_str(&ir, r.left), "a");
        assert_eq!(node_str(&ir, r.right), "a");
    }

    #[test]
    fn context_sensitive_regex_only_after_match_ops() {
        let mut ir = new_ir();
        // After =~: parsed as NODE_REGEX with ICASE
        parse_expr(b"%{HTTP_USER_AGENT} =~ /google\\/bot/i", &mut ir).unwrap();
        let r = ir.nodes[ir.root as usize];
        assert_eq!(r.kind, NODE_REGEX_MATCH);
        let rhs = ir.nodes[r.right as usize];
        assert_eq!(rhs.kind, NODE_REGEX);
        assert_eq!(rhs.regex_flags, LHT_EXPR_REGEX_ICASE);
        assert_eq!(node_str(&ir, r.right), "google\\/bot");

        // After ==: `/path/` MUST remain NODE_STRING, NOT NODE_REGEX
        parse_expr(b"%{REQUEST_URI} == /admin/", &mut ir).unwrap();
        let r2 = ir.nodes[ir.root as usize];
        assert_eq!(r2.kind, NODE_CMP_EQ);
        assert_eq!(ir.nodes[r2.right as usize].kind, NODE_STRING);
        assert_eq!(node_str(&ir, r2.right), "/admin/");

        // Nextcloud / Apache ap_expr alternate regex delimiter: m#/login$# and m|^/api/v1|i
        parse_expr(b"%{REQUEST_URI} =~ m#/login$#", &mut ir).unwrap();
        let r3 = ir.nodes[ir.root as usize];
        assert_eq!(r3.kind, NODE_REGEX_MATCH);
        assert_eq!(ir.nodes[r3.right as usize].kind, NODE_REGEX);
        assert_eq!(ir.nodes[r3.right as usize].regex_flags, 0);
        assert_eq!(node_str(&ir, r3.right), "/login$");

        parse_expr(b"%{REQUEST_URI} !~ m|^/api/v1\\|v2|i", &mut ir).unwrap();
        let r4 = ir.nodes[ir.root as usize];
        assert_eq!(r4.kind, NODE_REGEX_NOMATCH);
        assert_eq!(ir.nodes[r4.right as usize].kind, NODE_REGEX);
        assert_eq!(
            ir.nodes[r4.right as usize].regex_flags,
            LHT_EXPR_REGEX_ICASE
        );
        assert_eq!(node_str(&ir, r4.right), "^/api/v1\\|v2");
    }

    #[test]
    fn unary_and_binary_ipmatch_and_file_tests_and_funcs() {
        let mut ir = new_ir();
        parse_expr(b"-R '10.0.0.0/8'", &mut ir).unwrap();
        let r = ir.nodes[ir.root as usize];
        assert_eq!(r.kind, NODE_IPMATCH);
        assert_eq!(r.right, LHT_EXPR_NODE_NONE);
        assert_eq!(node_str(&ir, r.left), "10.0.0.0/8");

        parse_expr(b"%{REMOTE_ADDR} -ipmatch '192.168.0.0/16'", &mut ir).unwrap();
        let r2 = ir.nodes[ir.root as usize];
        assert_eq!(r2.kind, NODE_IPMATCH);
        assert_ne!(r2.right, LHT_EXPR_NODE_NONE);
        assert_eq!(node_str(&ir, r2.left), "%{REMOTE_ADDR}");
        assert_eq!(node_str(&ir, r2.right), "192.168.0.0/16");

        parse_expr(
            b"tolower(%{HTTP_HOST}) == 'example.com' && !-f %{REQUEST_FILENAME}",
            &mut ir,
        )
        .unwrap();
        let r3 = ir.nodes[ir.root as usize];
        assert_eq!(r3.kind, NODE_AND);
        let lhs_cmp = ir.nodes[r3.left as usize];
        assert_eq!(ir.nodes[lhs_cmp.left as usize].kind, NODE_FUNC_TOLOWER);
        let rhs_not = ir.nodes[r3.right as usize];
        assert_eq!(rhs_not.kind, NODE_NOT);
        assert_eq!(ir.nodes[rhs_not.left as usize].kind, NODE_FILE_F);
    }

    #[test]
    fn rejects_embedded_nul_overflow_depth_and_unbalanced() {
        let mut ir = new_ir();
        assert_eq!(parse_expr(b"'a\0b' == 'a'", &mut ir), Err(LHT_RS_ERR_ARG));
        assert_eq!(parse_expr(b"", &mut ir), Err(LHT_RS_ERR_ARG));
        assert_eq!(parse_expr(b"   ", &mut ir), Err(LHT_RS_ERR_ARG));
        assert_eq!(parse_expr(b"\"\"", &mut ir), Err(LHT_RS_ERR_ARG));
        assert_eq!(parse_expr(b"(%{VAR} == 'x'", &mut ir), Err(LHT_RS_ERR_ARG));
        assert_eq!(parse_expr(b"%{VAR} == 'x')", &mut ir), Err(LHT_RS_ERR_ARG));

        // 33 levels of parens exceeds LHT_EXPR_MAX_DEPTH (32)
        let mut deep = vec![b'('; 33];
        deep.extend_from_slice(b"'a' == 'a'");
        deep.extend_from_slice(&[b')'; 33]);
        assert_eq!(parse_expr(&deep, &mut ir), Err(LHT_RS_ERR_ARG));

        // Node overflow (> 256 nodes total) fails hard with LHT_RS_ERR_BUF
        let mut many = b"true".to_vec();
        for _ in 0..130 {
            many.extend_from_slice(b" && true");
        }
        assert_eq!(parse_expr(&many, &mut ir), Err(LHT_RS_ERR_BUF));

        // String pool overflow (> 8192 bytes) fails hard with LHT_RS_ERR_BUF (never truncates)
        let mut huge = Vec::new();
        huge.push(b'\'');
        huge.resize(1 + LHT_EXPR_STR_POOL_CAP + 10, b'x');
        huge.push(b'\'');
        assert_eq!(parse_expr(&huge, &mut ir), Err(LHT_RS_ERR_BUF));

        // Flat 40-term chain succeeds (81 nodes <= 256, depth 0 <= 32)
        let mut chain = b"true".to_vec();
        for _ in 0..40 {
            chain.extend_from_slice(b" && true");
        }
        parse_expr(&chain, &mut ir).unwrap();
        assert_eq!(ir.node_count, 81);
    }

    #[test]
    fn post_order_invariant_and_integers() {
        let mut ir = new_ir();
        parse_expr(b"%{SERVER_PORT} -ge -443 && +80 -lt 1024", &mut ir).unwrap();
        assert!(ir.root < ir.node_count);
        for (i, n) in ir.nodes.iter().take(ir.node_count as usize).enumerate() {
            if n.left != LHT_EXPR_NODE_NONE {
                assert!((n.left as usize) < i);
            }
            if n.right != LHT_EXPR_NODE_NONE {
                assert!((n.right as usize) < i);
            }
        }
    }
}
