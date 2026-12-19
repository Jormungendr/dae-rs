// SPDX-License-Identifier: AGPL-3.0-only
//! `.dae` concrete/abstract syntax tree types and domain atom helpers.

use winnow::{
    ModalResult, Parser as _,
    ascii::multispace0,
    combinator::{alt, opt, terminated},
    token::rest,
};

/// Domain pattern match kind in `.dae` routing and DNS rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DomainMatchKind {
    Full,
    Suffix,
    Keyword,
    Regex,
    Geosite,
}

/// Source file & 1-based line span recorded for each parsed top-level section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionOrigin {
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
}

/// A named block `name { ... }` in `.dae` syntax.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    pub name: String,
    pub items: Vec<Item>,
    pub start_line: usize,
    pub end_line: usize,
}

/// An item inside a [`Section`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    RoutingRule(RoutingRule),
    Param(Param),
    Section(Section),
}

/// A parameter or declaration inside a section, function argument list, or annotation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Param {
    /// Optional parameter key (empty for bare values like `'socks5://...'` or `dip(1.1.1.1)`).
    pub key: String,
    /// Literal value (populated when `and_functions` is empty).
    pub val: String,
    /// Function conjunction RHS (e.g. `filter: subtag(my_sub) && !name(keyword: 'ExpireAt:')`).
    pub and_functions: Vec<Function>,
    /// Optional trailing bracket annotation (e.g. `[add_latency: -500ms]`).
    pub annotation: Vec<Param>,
}

/// A predicate or outbound call `[!]name[(param1, param2, ...)]`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    pub not: bool,
    pub params: Vec<Param>,
}

impl Function {
    pub fn bare(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            not: false,
            params: Vec::new(),
        }
    }
}

/// A routing rule `fn1(...) && !fn2(...) -> outbound(...)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingRule {
    pub and_functions: Vec<Function>,
    pub outbound: Function,
    /// Set to `true` when lowered from a `must_rules { ... }` block or `must_*` outbound.
    pub must: bool,
}

fn domain_kind_prefix(input: &mut &str) -> ModalResult<DomainMatchKind> {
    let kind = alt((
        "geosite".value(DomainMatchKind::Geosite),
        "full".value(DomainMatchKind::Full),
        "suffix".value(DomainMatchKind::Suffix),
        "domain".value(DomainMatchKind::Suffix),
        "keyword".value(DomainMatchKind::Keyword),
        "contains".value(DomainMatchKind::Keyword),
        "regexp".value(DomainMatchKind::Regex),
        "regex".value(DomainMatchKind::Regex),
    ))
    .parse_next(input)?;
    let _ = (multispace0, ':', multispace0).parse_next(input)?;
    Ok(kind)
}

/// Parses a domain rule atom (`geosite:cn`, `full:a.com`, `suffix:b.com`, `keyword:foo`, `regexp:^bar`, or bare `example.com`).
pub fn parse_domain_atom(mut raw: &str) -> (DomainMatchKind, &str) {
    let parsed: ModalResult<(Option<DomainMatchKind>, &str)> = (
        multispace0,
        opt(domain_kind_prefix),
        terminated(rest, multispace0),
    )
        .map(|(_, kind, tail): (&str, Option<DomainMatchKind>, &str)| (kind, tail.trim()))
        .parse_next(&mut raw);

    match parsed {
        Ok((Some(kind), pat)) => (kind, pat),
        Ok((None, pat)) => (DomainMatchKind::Suffix, pat),
        Err(_) => (DomainMatchKind::Suffix, raw.trim()),
    }
}

/// Parses a [`Param`] coming from a `domain(...)` or `qname(...)` argument list into `(DomainMatchKind, value)`.
pub fn domain_param_to_atom(param: &Param) -> (DomainMatchKind, &str) {
    if param.key.is_empty() {
        parse_domain_atom(&param.val)
    } else {
        let kind = match param.key.trim() {
            "geosite" => DomainMatchKind::Geosite,
            "full" => DomainMatchKind::Full,
            "suffix" | "domain" | "" => DomainMatchKind::Suffix,
            "keyword" | "contains" => DomainMatchKind::Keyword,
            "regexp" | "regex" => DomainMatchKind::Regex,
            _ => DomainMatchKind::Suffix,
        };
        (kind, param.val.trim())
    }
}
