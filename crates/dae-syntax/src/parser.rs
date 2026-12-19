// SPDX-License-Identifier: AGPL-3.0-only
//! Complete `#![forbid(unsafe_code)]` `.dae` lexer and recursive-descent parser.
//!
//! Covers every construct in `dae_config.g4`:
//! - `#` line comments, single/double-quoted literals, and bare literals (URLs, CIDRs, globs, durations)
//! - Nested sections (`global { ... }`, `dns { routing { request { ... } } }`, `must_rules { ... }`)
//! - Declarations (`key: val1, val2`, `filter: fn1(...) && !fn2(...) [add_latency: -500ms]`)
//! - Routing rules (`l4proto(udp) && !dip(geoip:cn) -> direct(mark: 0x10)`)
//! - Bare item lists (`subscription { https://... }`, `include { config.d/*.dae }`)

use thiserror::Error;

use crate::ast::{Function, Item, Param, RoutingRule, Section};

#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum SyntaxError {
    #[error("{file}:{line}:{column}: {message}")]
    Parse {
        file: String,
        line: usize,
        column: usize,
        message: String,
    },
    #[error("include error in `{file}`: {message}")]
    Include { file: String, message: String },
    #[error("configuration validation error: {0}")]
    Validation(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenKind {
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Comma,
    Semi,
    Bang,
    AndAnd,
    Arrow,
    Newline,
    Quoted(String),
    Bare(String),
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokenKind,
    line: usize,
    col: usize,
    /// True if immediately adjacent (no spaces) to the next token—used to reconstruct bare URLs like `https://LINK`.
    glued_next: bool,
}

fn is_bare_stop(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '{' | '}' | '(' | ')' | '[' | ']' | ':' | ',' | ';' | '#' | '\'' | '"'
        )
}

fn tokenize(file: &str, src: &str) -> Result<Vec<Token>, SyntaxError> {
    let mut tokens = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' => {
                i += 1;
                col += 1;
            }
            b'\n' => {
                tokens.push(Token {
                    kind: TokenKind::Newline,
                    line,
                    col,
                    glued_next: false,
                });
                i += 1;
                line += 1;
                col = 1;
            }
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'{' | b'}' | b'(' | b')' | b'[' | b']' | b':' | b',' | b';' => {
                let kind = match b {
                    b'{' => TokenKind::LBrace,
                    b'}' => TokenKind::RBrace,
                    b'(' => TokenKind::LParen,
                    b')' => TokenKind::RParen,
                    b'[' => TokenKind::LBracket,
                    b']' => TokenKind::RBracket,
                    b':' => TokenKind::Colon,
                    b',' => TokenKind::Comma,
                    _ => TokenKind::Semi,
                };
                let glued_next = i + 1 < bytes.len() && !bytes[i + 1].is_ascii_whitespace();
                tokens.push(Token {
                    kind,
                    line,
                    col,
                    glued_next,
                });
                i += 1;
                col += 1;
            }
            b'!' => {
                let glued_next = i + 1 < bytes.len() && !bytes[i + 1].is_ascii_whitespace();
                tokens.push(Token {
                    kind: TokenKind::Bang,
                    line,
                    col,
                    glued_next,
                });
                i += 1;
                col += 1;
            }
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
                let glued_next = i + 2 < bytes.len() && !bytes[i + 2].is_ascii_whitespace();
                tokens.push(Token {
                    kind: TokenKind::AndAnd,
                    line,
                    col,
                    glued_next,
                });
                i += 2;
                col += 2;
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'>' => {
                let glued_next = i + 2 < bytes.len() && !bytes[i + 2].is_ascii_whitespace();
                tokens.push(Token {
                    kind: TokenKind::Arrow,
                    line,
                    col,
                    glued_next,
                });
                i += 2;
                col += 2;
            }
            b'\'' | b'"' => {
                let quote = b;
                let start_line = line;
                let start_col = col;
                i += 1;
                col += 1;
                let mut val = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = src[i..].chars().next().unwrap_or('\0');
                    let ch_len = ch.len_utf8();
                    if ch as u8 == quote && ch_len == 1 {
                        i += 1;
                        col += 1;
                        closed = true;
                        break;
                    }
                    if ch == '\\' && quote == b'"' && i + 1 < bytes.len() {
                        i += 1;
                        col += 1;
                        let esc = src[i..].chars().next().unwrap_or('\0');
                        let esc_len = esc.len_utf8();
                        match esc {
                            'n' => val.push('\n'),
                            'r' => val.push('\r'),
                            't' => val.push('\t'),
                            '\\' => val.push('\\'),
                            '"' => val.push('"'),
                            '\'' => val.push('\''),
                            other => {
                                val.push('\\');
                                val.push(other);
                            }
                        }
                        i += esc_len;
                        col += 1;
                        continue;
                    }
                    if ch == '\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    val.push(ch);
                    i += ch_len;
                }
                if !closed {
                    return Err(SyntaxError::Parse {
                        file: file.to_owned(),
                        line: start_line,
                        column: start_col,
                        message: "unterminated quoted string literal".to_owned(),
                    });
                }
                let glued_next = i < bytes.len() && !bytes[i].is_ascii_whitespace();
                tokens.push(Token {
                    kind: TokenKind::Quoted(val),
                    line: start_line,
                    col: start_col,
                    glued_next,
                });
            }
            _ => {
                let start = i;
                let start_col = col;
                while i < bytes.len() {
                    if (bytes[i] == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&')
                        || (bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'>')
                    {
                        break;
                    }
                    let ch = src[i..].chars().next().unwrap_or('\0');
                    if is_bare_stop(ch) {
                        break;
                    }
                    i += ch.len_utf8();
                    col += 1;
                }
                let raw_word = &src[start..i];
                let glued_next = i < bytes.len() && !bytes[i].is_ascii_whitespace();
                tokens.push(Token {
                    kind: TokenKind::Bare(raw_word.to_owned()),
                    line,
                    col: start_col,
                    glued_next,
                });
            }
        }
    }

    Ok(coalesce_glued_colons(tokens))
}

/// Re-joins unquoted URIs, IPv6 literals, and MAC addresses (`https://LINK`, `aa:bb:cc:dd:ee:ff`,
/// `2001:4860:4860::8888`, `127.0.0.1:5353`) where colons are glued into bare tokens rather than `key: value`.
fn coalesce_glued_colons(raw: Vec<Token>) -> Vec<Token> {
    let mut out = Vec::with_capacity(raw.len());
    let mut idx = 0;
    while idx < raw.len() {
        if let TokenKind::Bare(first) = &raw[idx].kind
            && raw[idx].glued_next
            && idx + 2 < raw.len()
            && raw[idx + 1].kind == TokenKind::Colon
            && raw[idx + 1].glued_next
            && let TokenKind::Bare(after_colon) = &raw[idx + 2].kind
        {
            // Determine whether this is a multi-colon token (MAC/IPv6), a URI (`scheme://...`),
            // or a host:port (`1.2.3.4:53`), versus a single `key:val` like `geosite:cn` or `keyword:foo`.
            let has_more_glued_colons = idx + 3 < raw.len()
                && raw[idx + 2].glued_next
                && raw[idx + 3].kind == TokenKind::Colon;
            let is_uri = after_colon.starts_with("//");
            let is_ipv4_port = first.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                && first.contains('.')
                && after_colon.bytes().all(|b| b.is_ascii_digit());

            if has_more_glued_colons || is_uri || is_ipv4_port {
                let start_line = raw[idx].line;
                let start_col = raw[idx].col;
                let mut combined = first.clone();
                let mut cur = idx;
                while cur + 1 < raw.len() && raw[cur].glued_next {
                    match &raw[cur + 1].kind {
                        TokenKind::Colon => {
                            combined.push(':');
                            cur += 1;
                        }
                        TokenKind::Bare(seg) => {
                            combined.push_str(seg);
                            cur += 1;
                        }
                        _ => break,
                    }
                }
                let glued_next = raw[cur].glued_next;
                out.push(Token {
                    kind: TokenKind::Bare(combined),
                    line: start_line,
                    col: start_col,
                    glued_next,
                });
                idx = cur + 1;
                continue;
            }
        }
        out.push(raw[idx].clone());
        idx += 1;
    }
    out
}

struct Parser<'a> {
    file: &'a str,
    tokens: Vec<Token>,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(file: &'a str, tokens: Vec<Token>) -> Self {
        Self {
            file,
            tokens,
            pos: 0,
        }
    }

    fn err<T>(&self, msg: impl Into<String>) -> Result<T, SyntaxError> {
        let (line, column) = self
            .tokens
            .get(self.pos)
            .or_else(|| self.tokens.last())
            .map_or((1, 1), |t| (t.line, t.col));
        Err(SyntaxError::Parse {
            file: self.file.to_owned(),
            line,
            column,
            message: msg.into(),
        })
    }

    fn skip_separators(&mut self) {
        while let Some(tok) = self.tokens.get(self.pos) {
            if matches!(
                tok.kind,
                TokenKind::Newline | TokenKind::Semi | TokenKind::Comma
            ) {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn skip_newlines(&mut self) {
        while let Some(tok) = self.tokens.get(self.pos) {
            if tok.kind == TokenKind::Newline {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek_non_nl(&self, mut offset: usize) -> Option<&Token> {
        let mut p = self.pos;
        while let Some(tok) = self.tokens.get(p) {
            if tok.kind != TokenKind::Newline {
                if offset == 0 {
                    return Some(tok);
                }
                offset -= 1;
            }
            p += 1;
        }
        None
    }

    fn expect(&mut self, expected: &TokenKind) -> Result<Token, SyntaxError> {
        self.skip_newlines();
        match self.tokens.get(self.pos) {
            Some(tok) if &tok.kind == expected => {
                let cloned = tok.clone();
                self.pos += 1;
                Ok(cloned)
            }
            Some(tok) => Err(SyntaxError::Parse {
                file: self.file.to_owned(),
                line: tok.line,
                column: tok.col,
                message: format!("expected {expected:?}, found {:?}", tok.kind),
            }),
            None => self.err(format!("unexpected EOF while expecting {expected:?}")),
        }
    }

    fn parse_top_level(&mut self) -> Result<Vec<Section>, SyntaxError> {
        let mut sections = Vec::new();
        loop {
            self.skip_separators();
            if self.pos >= self.tokens.len() {
                break;
            }
            sections.push(self.parse_section()?);
        }
        Ok(sections)
    }

    fn parse_section(&mut self) -> Result<Section, SyntaxError> {
        self.skip_separators();
        let (name, start_line) = match self.tokens.get(self.pos) {
            Some(Token {
                kind: TokenKind::Bare(s) | TokenKind::Quoted(s),
                line,
                ..
            }) => {
                let out = (s.clone(), *line);
                self.pos += 1;
                out
            }
            _ => return self.err("expected section name"),
        };
        let _ = self.expect(&TokenKind::LBrace)?;
        let mut items = Vec::new();
        let end_line;
        loop {
            self.skip_separators();
            match self.tokens.get(self.pos) {
                None => return self.err(format!("unclosed section `{name}`")),
                Some(tok) if tok.kind == TokenKind::RBrace => {
                    end_line = tok.line;
                    self.pos += 1;
                    break;
                }
                _ => {
                    let parsed = self.parse_item()?;
                    if let Item::Section(sec) = &parsed
                        && sec.name == "must_rules"
                    {
                        // Flatten `must_rules { ... }` while tagging every inner rule with `must = true`.
                        for inner in &sec.items {
                            if let Item::RoutingRule(r) = inner {
                                let mut tagged = r.clone();
                                tagged.must = true;
                                items.push(Item::RoutingRule(tagged));
                            } else {
                                items.push(inner.clone());
                            }
                        }
                    } else {
                        items.push(parsed);
                    }
                }
            }
        }
        Ok(Section {
            name,
            items,
            start_line,
            end_line,
        })
    }

    fn parse_item(&mut self) -> Result<Item, SyntaxError> {
        self.skip_separators();
        let Some(t0) = self.tokens.get(self.pos) else {
            return self.err("unexpected EOF inside section");
        };

        // 1. Starts with `!` -> definitely a RoutingRule (`!fn(...) ... -> outbound`).
        if t0.kind == TokenKind::Bang {
            return Ok(Item::RoutingRule(self.parse_routing_rule()?));
        }

        // 2. Quoted literal -> either bare literal item (`'socks5://...'`) or section/declaration with quoted key.
        if matches!(t0.kind, TokenKind::Quoted(_)) {
            if let Some(t1) = self.peek_non_nl(1) {
                if t1.kind == TokenKind::LBrace {
                    return Ok(Item::Section(self.parse_section()?));
                }
                if t1.kind == TokenKind::Colon {
                    return Ok(Item::Param(self.parse_declaration()?));
                }
            }
            let lit = self.parse_literal()?;
            return Ok(Item::Param(Param {
                key: String::new(),
                val: lit,
                and_functions: Vec::new(),
                annotation: Vec::new(),
            }));
        }

        // 3. Bare identifier/literal: look ahead to distinguish Section (`{`), Declaration (`:`),
        //    RoutingRule (`(` ... `->`), or Bare Literal (`config.d/*.dae`, `https://LINK`).
        if matches!(t0.kind, TokenKind::Bare(_)) {
            match self.peek_non_nl(1).map(|t| &t.kind) {
                Some(TokenKind::LBrace) => return Ok(Item::Section(self.parse_section()?)),
                Some(TokenKind::Colon) => return Ok(Item::Param(self.parse_declaration()?)),
                Some(TokenKind::LParen) => return Ok(Item::RoutingRule(self.parse_routing_rule()?)),
                _ => {
                    let lit = self.parse_literal()?;
                    return Ok(Item::Param(Param {
                        key: String::new(),
                        val: lit,
                        and_functions: Vec::new(),
                        annotation: Vec::new(),
                    }));
                }
            }
        }

        self.err(format!("unexpected token {:?} in section", t0.kind))
    }

    fn parse_declaration(&mut self) -> Result<Param, SyntaxError> {
        let key = self.parse_literal()?;
        let _ = self.expect(&TokenKind::Colon)?;
        self.skip_newlines();

        // Determine if RHS is a FunctionPrototypeExpression (`!fn(...)` or `fn(...)`) or a comma-separated LiteralExpression.
        let is_func_rhs = match self.tokens.get(self.pos).map(|t| &t.kind) {
            Some(TokenKind::Bang) => true,
            Some(TokenKind::Bare(_)) => {
                matches!(self.peek_non_nl(1).map(|t| &t.kind), Some(TokenKind::LParen))
            }
            _ => false,
        };

        let (val, and_functions) = if is_func_rhs {
            (String::new(), self.parse_function_conjunction()?)
        } else {
            let mut lits = vec![self.parse_literal()?];
            while let Some(tok) = self.tokens.get(self.pos) {
                if tok.kind == TokenKind::Comma {
                    self.pos += 1;
                    self.skip_newlines();
                    lits.push(self.parse_literal()?);
                } else {
                    break;
                }
            }
            (lits.join(","), Vec::new())
        };

        let annotation = if matches!(
            self.tokens.get(self.pos).map(|t| &t.kind),
            Some(TokenKind::LBracket)
        ) {
            self.parse_annotation()?
        } else {
            Vec::new()
        };

        Ok(Param {
            key,
            val,
            and_functions,
            annotation,
        })
    }

    fn parse_annotation(&mut self) -> Result<Vec<Param>, SyntaxError> {
        let _ = self.expect(&TokenKind::LBracket)?;
        let params = self.parse_param_list(&TokenKind::RBracket)?;
        let _ = self.expect(&TokenKind::RBracket)?;
        Ok(params)
    }

    fn parse_routing_rule(&mut self) -> Result<RoutingRule, SyntaxError> {
        let and_functions = self.parse_function_conjunction()?;
        let _ = self.expect(&TokenKind::Arrow)?;
        self.skip_newlines();

        let outbound = if matches!(
            self.peek_non_nl(1).map(|t| &t.kind),
            Some(TokenKind::LParen)
        ) {
            self.parse_function()?
        } else {
            Function::bare(self.parse_literal()?)
        };

        let must = outbound.name.starts_with("must_");
        Ok(RoutingRule {
            and_functions,
            outbound,
            must,
        })
    }

    fn parse_function_conjunction(&mut self) -> Result<Vec<Function>, SyntaxError> {
        let mut funcs = vec![self.parse_function()?];
        loop {
            let saved = self.pos;
            self.skip_newlines();
            if matches!(
                self.tokens.get(self.pos).map(|t| &t.kind),
                Some(TokenKind::AndAnd)
            ) {
                self.pos += 1;
                self.skip_newlines();
                funcs.push(self.parse_function()?);
            } else {
                self.pos = saved;
                break;
            }
        }
        Ok(funcs)
    }

    fn parse_function(&mut self) -> Result<Function, SyntaxError> {
        self.skip_newlines();
        let mut not = false;
        if matches!(
            self.tokens.get(self.pos).map(|t| &t.kind),
            Some(TokenKind::Bang)
        ) {
            not = true;
            self.pos += 1;
            self.skip_newlines();
        }
        let name = self.parse_literal()?;
        let _ = self.expect(&TokenKind::LParen)?;
        let params = self.parse_param_list(&TokenKind::RParen)?;
        let _ = self.expect(&TokenKind::RParen)?;
        Ok(Function { name, not, params })
    }

    fn parse_param_list(&mut self, terminator: &TokenKind) -> Result<Vec<Param>, SyntaxError> {
        let mut params = Vec::new();
        loop {
            self.skip_newlines();
            match self.tokens.get(self.pos) {
                None => return self.err(format!("unclosed parameter list, expected {terminator:?}")),
                Some(tok) if &tok.kind == terminator => break,
                Some(tok) if tok.kind == TokenKind::Comma => {
                    self.pos += 1;
                    continue;
                }
                _ => {
                    let first = self.parse_literal()?;
                    let param = if matches!(
                        self.tokens.get(self.pos).map(|t| &t.kind),
                        Some(TokenKind::Colon)
                    ) {
                        self.pos += 1;
                        self.skip_newlines();
                        let val = self.parse_literal()?;
                        Param {
                            key: first,
                            val,
                            and_functions: Vec::new(),
                            annotation: Vec::new(),
                        }
                    } else {
                        Param {
                            key: String::new(),
                            val: first,
                            and_functions: Vec::new(),
                            annotation: Vec::new(),
                        }
                    };
                    params.push(param);
                }
            }
        }
        Ok(params)
    }

    fn parse_literal(&mut self) -> Result<String, SyntaxError> {
        self.skip_newlines();
        match self.tokens.get(self.pos) {
            Some(Token {
                kind: TokenKind::Bare(s) | TokenKind::Quoted(s),
                ..
            }) => {
                let out = s.clone();
                self.pos += 1;
                Ok(out)
            }
            Some(tok) => Err(SyntaxError::Parse {
                file: self.file.to_owned(),
                line: tok.line,
                column: tok.col,
                message: format!("expected literal or identifier, found {:?}", tok.kind),
            }),
            None => self.err("unexpected EOF while expecting literal"),
        }
    }
}

/// Parses a single `.dae` text document into top-level [`Section`] blocks.
pub fn parse_str_named(file_label: &str, input: &str) -> Result<Vec<Section>, SyntaxError> {
    let tokens = tokenize(file_label, input)?;
    Parser::new(file_label, tokens).parse_top_level()
}

/// Convenience wrapper parsing an in-memory `.dae` configuration string.
pub fn parse_str(input: &str) -> Result<Vec<Section>, SyntaxError> {
    parse_str_named("<memory>", input)
}
