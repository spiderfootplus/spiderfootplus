//! Matcher expressions (`type: dsl`), as public template sets write them:
//!
//! ```text
//! status_code == 200 && contains(body, "Index of /")
//! len(body) > 0 && !contains(to_lower(all_headers), "text/html")
//! compare_versions(version, ">= 2.0.0", "< 2.4.7")
//! ```
//!
//! An expression is compiled once when its template is read. A function the
//! evaluator does not have is a compile error, so a template is refused with
//! the reason instead of loading and never matching. Functions that reach
//! outside the response (random values, out-of-band callbacks, time) are
//! left out on purpose.
//!
//! Types are booleans, numbers and strings. `==` between different types is
//! false; `&&`, `||` and `!` want booleans; arithmetic wants numbers, except
//! `+`, which also joins strings.

use regex::Regex;
use std::fmt;

/// Nesting allowed in one expression. A template is untrusted input.
const MAX_DEPTH: usize = 64;
/// Longest expression accepted, in bytes and in tokens. The token limit
/// also bounds how deep a chain such as `a + b + c + ...` nests.
const MAX_LEN: usize = 8192;
const MAX_TOKENS: usize = 512;
/// Largest string an expression may build. A template can read a whole
/// response body; it should not be able to multiply it without end.
const MAX_VALUE: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Bool(bool),
    Num(f64),
    Str(String),
}

impl Value {
    /// The text of a value, as a function that wants a string reads it.
    pub fn text(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Num(n) if n.fract() == 0.0 && n.abs() < 1e15 => format!("{}", *n as i64),
            Value::Num(n) => n.to_string(),
        }
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text())
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Match,
    NoMatch,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

#[derive(Debug, Clone)]
enum Node {
    Lit(Value),
    Var(String),
    Not(Box<Node>),
    Neg(Box<Node>),
    Bin(Op, Box<Node>, Box<Node>),
    Call(&'static Func, Vec<Node>),
}

/// A compiled expression.
#[derive(Debug, Clone)]
pub struct Expr {
    root: Node,
}

// ---- lexer ------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(f64),
    Str(String),
    Ident(String),
    Sym(&'static str),
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    const SYMS: &[&str] = &[
        "&&", "||", "==", "!=", "<=", ">=", "=~", "!~", "(", ")", ",", "<", ">", "!", "+", "-",
        "*", "/", "%",
    ];
    let chars: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    'next: while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' || c == '`' {
            let quote = c;
            let mut s = String::new();
            i += 1;
            loop {
                let Some(&ch) = chars.get(i) else {
                    return Err("a string is not closed".into());
                };
                i += 1;
                if ch == quote {
                    break;
                }
                // A backtick string is taken as written.
                if ch == '\\' && quote != '`' {
                    let Some(&esc) = chars.get(i) else {
                        return Err("a string is not closed".into());
                    };
                    i += 1;
                    match esc {
                        'n' => s.push('\n'),
                        'r' => s.push('\r'),
                        't' => s.push('\t'),
                        '0' => s.push('\0'),
                        '\\' | '"' | '\'' | '`' => s.push(esc),
                        // Anything else stays as written, so a regular
                        // expression keeps its `\d` and `\.`.
                        other => {
                            s.push('\\');
                            s.push(other);
                        }
                    }
                    continue;
                }
                s.push(ch);
            }
            out.push(Tok::Str(s));
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            let text: String = chars[start..i].iter().collect();
            let n = text
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite())
                .ok_or_else(|| format!("`{text}` is not a number"))?;
            out.push(Tok::Num(n));
            continue;
        }
        if c.is_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            out.push(Tok::Ident(chars[start..i].iter().collect()));
            continue;
        }
        for sym in SYMS {
            let len = sym.chars().count();
            if chars.len() >= i + len && chars[i..i + len].iter().copied().eq(sym.chars()) {
                out.push(Tok::Sym(sym));
                i += len;
                continue 'next;
            }
        }
        return Err(format!("unexpected `{c}`"));
    }
    Ok(out)
}

// ---- parser -----------------------------------------------------------------

struct Parser {
    toks: Vec<Tok>,
    at: usize,
    depth: usize,
}

impl Parser {
    fn peek_sym(&self, sym: &str) -> bool {
        matches!(self.toks.get(self.at), Some(Tok::Sym(s)) if *s == sym)
    }

    fn eat(&mut self, sym: &str) -> bool {
        let hit = self.peek_sym(sym);
        if hit {
            self.at += 1;
        }
        hit
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("the expression is nested too deeply".into());
        }
        Ok(())
    }

    /// One left-associative level: `next (op next)*`.
    fn level(
        &mut self,
        ops: &[(&str, Op)],
        next: fn(&mut Parser) -> Result<Node, String>,
    ) -> Result<Node, String> {
        let mut left = next(self)?;
        'more: loop {
            for (sym, op) in ops {
                if self.eat(sym) {
                    let right = next(self)?;
                    left = Node::Bin(*op, Box::new(left), Box::new(right));
                    continue 'more;
                }
            }
            return Ok(left);
        }
    }

    fn or(&mut self) -> Result<Node, String> {
        self.enter()?;
        let n = self.level(&[("||", Op::Or)], Parser::and);
        self.depth -= 1;
        n
    }

    fn and(&mut self) -> Result<Node, String> {
        self.level(&[("&&", Op::And)], Parser::compare)
    }

    fn compare(&mut self) -> Result<Node, String> {
        self.level(
            &[
                ("==", Op::Eq),
                ("!=", Op::Ne),
                ("<=", Op::Le),
                (">=", Op::Ge),
                ("=~", Op::Match),
                ("!~", Op::NoMatch),
                ("<", Op::Lt),
                (">", Op::Gt),
            ],
            Parser::sum,
        )
    }

    fn sum(&mut self) -> Result<Node, String> {
        self.level(&[("+", Op::Add), ("-", Op::Sub)], Parser::product)
    }

    fn product(&mut self) -> Result<Node, String> {
        self.level(
            &[("*", Op::Mul), ("/", Op::Div), ("%", Op::Rem)],
            Parser::unary,
        )
    }

    fn unary(&mut self) -> Result<Node, String> {
        if self.eat("!") {
            self.enter()?;
            let n = self.unary()?;
            self.depth -= 1;
            return Ok(Node::Not(Box::new(n)));
        }
        if self.eat("-") {
            self.enter()?;
            let n = self.unary()?;
            self.depth -= 1;
            return Ok(Node::Neg(Box::new(n)));
        }
        self.primary()
    }

    fn primary(&mut self) -> Result<Node, String> {
        let Some(tok) = self.toks.get(self.at).cloned() else {
            return Err("the expression ends early".into());
        };
        self.at += 1;
        match tok {
            Tok::Num(n) => Ok(Node::Lit(Value::Num(n))),
            Tok::Str(s) => Ok(Node::Lit(Value::Str(s))),
            Tok::Sym("(") => {
                let n = self.or()?;
                if !self.eat(")") {
                    return Err("a `(` is not closed".into());
                }
                Ok(n)
            }
            Tok::Sym(s) => Err(format!("unexpected `{s}`")),
            Tok::Ident(name) => {
                if !self.eat("(") {
                    return Ok(match name.as_str() {
                        "true" => Node::Lit(Value::Bool(true)),
                        "false" => Node::Lit(Value::Bool(false)),
                        _ => Node::Var(name),
                    });
                }
                let func = FUNCS
                    .iter()
                    .find(|f| f.names.contains(&name.as_str()))
                    .ok_or_else(|| format!("function `{name}` is not supported"))?;
                let mut args = Vec::new();
                if !self.eat(")") {
                    loop {
                        args.push(self.or()?);
                        if self.eat(")") {
                            break;
                        }
                        if !self.eat(",") {
                            return Err(format!("the arguments of `{name}` are not closed"));
                        }
                    }
                }
                if args.len() < func.min || args.len() > func.max {
                    return Err(format!(
                        "`{name}` takes {} argument(s), not {}",
                        if func.min == func.max {
                            func.min.to_string()
                        } else if func.max == usize::MAX {
                            format!("at least {}", func.min)
                        } else {
                            format!("{} to {}", func.min, func.max)
                        },
                        args.len()
                    ));
                }
                Ok(Node::Call(func, args))
            }
        }
    }
}

/// Compile an expression, or say what is wrong with it.
pub fn compile(src: &str) -> Result<Expr, String> {
    if src.len() > MAX_LEN {
        return Err("the expression is too long".into());
    }
    let toks = lex(src)?;
    if toks.is_empty() {
        return Err("the expression is empty".into());
    }
    if toks.len() > MAX_TOKENS {
        return Err("the expression is too long".into());
    }
    let mut p = Parser {
        toks,
        at: 0,
        depth: 0,
    };
    let root = p.or()?;
    if p.at != p.toks.len() {
        return Err(match &p.toks[p.at] {
            Tok::Sym(s) => format!("unexpected `{s}`"),
            Tok::Ident(s) => format!("unexpected `{s}`"),
            Tok::Num(n) => format!("unexpected `{n}`"),
            Tok::Str(_) => "unexpected string".to_string(),
        });
    }
    Ok(Expr { root })
}

// ---- functions --------------------------------------------------------------

struct Func {
    names: &'static [&'static str],
    min: usize,
    max: usize,
    run: fn(&[Value]) -> Result<Value, String>,
}

impl fmt::Debug for Func {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.names[0])
    }
}

fn s(v: &Value) -> String {
    v.text()
}

fn num(v: &Value) -> Result<f64, String> {
    match v {
        Value::Num(n) => Ok(*n),
        // `parse` also reads "NaN" and "inf", which are not numbers here.
        Value::Str(t) => t
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|n| n.is_finite())
            .ok_or_else(|| format!("`{t}` is not a number")),
        Value::Bool(_) => Err("a boolean is not a number".into()),
    }
}

fn regex(pattern: &str) -> Result<Regex, String> {
    regex::RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .build()
        .map_err(|_| format!("`{pattern}` is not a valid regular expression"))
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        out.push(B64[(b[0] >> 2) as usize] as char);
        out.push(B64[(((b[0] & 0x03) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64[(((b[1] & 0x0f) << 2) | (b[2] >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[(b[2] & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u8);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\r' | b'\n' | b' ' => continue,
            _ => return Err("not base64".into()),
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

fn url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h * 16 + l);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The numeric parts of a version: `2.4.7-beta` is `[2, 4, 7]`.
fn version_parts(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .split(['.', '-', '_', '+'])
        .map_while(|p| {
            let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .collect()
}

fn compare_versions(args: &[Value]) -> Result<Value, String> {
    let have = version_parts(&s(&args[0]));
    if have.is_empty() {
        return Ok(Value::Bool(false));
    }
    for constraint in &args[1..] {
        // One argument may hold several constraints: ">= 1.0, < 2.0".
        for c in s(constraint).split(',') {
            let c = c.trim();
            let (op, rest) = ["<=", ">=", "==", "!=", "<", ">", "="]
                .iter()
                .find_map(|op| c.strip_prefix(op).map(|rest| (*op, rest)))
                .unwrap_or(("==", c));
            let want = version_parts(rest);
            if want.is_empty() {
                return Err(format!("`{c}` is not a version constraint"));
            }
            let width = have.len().max(want.len());
            let pad = |v: &[u64]| {
                let mut v = v.to_vec();
                v.resize(width, 0);
                v
            };
            let ord = pad(&have).cmp(&pad(&want));
            let ok = match op {
                "<" => ord.is_lt(),
                "<=" => ord.is_le(),
                ">" => ord.is_gt(),
                ">=" => ord.is_ge(),
                "!=" => ord.is_ne(),
                _ => ord.is_eq(),
            };
            if !ok {
                return Ok(Value::Bool(false));
            }
        }
    }
    Ok(Value::Bool(true))
}

const MANY: usize = usize::MAX;

static FUNCS: &[Func] = &[
    Func {
        names: &["contains"],
        min: 2,
        max: 2,
        run: |a| Ok(Value::Bool(s(&a[0]).contains(&s(&a[1])))),
    },
    Func {
        names: &["contains_all"],
        min: 2,
        max: MANY,
        run: |a| {
            let hay = s(&a[0]);
            Ok(Value::Bool(a[1..].iter().all(|n| hay.contains(&s(n)))))
        },
    },
    Func {
        names: &["contains_any"],
        min: 2,
        max: MANY,
        run: |a| {
            let hay = s(&a[0]);
            Ok(Value::Bool(a[1..].iter().any(|n| hay.contains(&s(n)))))
        },
    },
    Func {
        names: &["starts_with"],
        min: 2,
        max: MANY,
        run: |a| {
            let hay = s(&a[0]);
            Ok(Value::Bool(a[1..].iter().any(|p| hay.starts_with(&s(p)))))
        },
    },
    Func {
        names: &["ends_with"],
        min: 2,
        max: MANY,
        run: |a| {
            let hay = s(&a[0]);
            Ok(Value::Bool(a[1..].iter().any(|p| hay.ends_with(&s(p)))))
        },
    },
    Func {
        names: &["len"],
        min: 1,
        max: 1,
        run: |a| Ok(Value::Num(s(&a[0]).len() as f64)),
    },
    Func {
        names: &["to_lower", "tolower"],
        min: 1,
        max: 1,
        run: |a| Ok(Value::Str(s(&a[0]).to_lowercase())),
    },
    Func {
        names: &["to_upper", "toupper"],
        min: 1,
        max: 1,
        run: |a| Ok(Value::Str(s(&a[0]).to_uppercase())),
    },
    Func {
        names: &["trim_space"],
        min: 1,
        max: 1,
        run: |a| Ok(Value::Str(s(&a[0]).trim().to_string())),
    },
    Func {
        names: &["trim"],
        min: 2,
        max: 2,
        run: |a| {
            let cut: Vec<char> = s(&a[1]).chars().collect();
            Ok(Value::Str(s(&a[0]).trim_matches(&cut[..]).to_string()))
        },
    },
    Func {
        names: &["trim_left"],
        min: 2,
        max: 2,
        run: |a| {
            let cut: Vec<char> = s(&a[1]).chars().collect();
            Ok(Value::Str(
                s(&a[0]).trim_start_matches(&cut[..]).to_string(),
            ))
        },
    },
    Func {
        names: &["trim_right"],
        min: 2,
        max: 2,
        run: |a| {
            let cut: Vec<char> = s(&a[1]).chars().collect();
            Ok(Value::Str(s(&a[0]).trim_end_matches(&cut[..]).to_string()))
        },
    },
    Func {
        names: &["trim_prefix"],
        min: 2,
        max: 2,
        run: |a| {
            let (text, p) = (s(&a[0]), s(&a[1]));
            Ok(Value::Str(
                text.strip_prefix(p.as_str()).unwrap_or(&text).to_string(),
            ))
        },
    },
    Func {
        names: &["trim_suffix"],
        min: 2,
        max: 2,
        run: |a| {
            let (text, p) = (s(&a[0]), s(&a[1]));
            Ok(Value::Str(
                text.strip_suffix(p.as_str()).unwrap_or(&text).to_string(),
            ))
        },
    },
    Func {
        names: &["replace"],
        min: 3,
        max: 3,
        run: |a| {
            let (text, from, to) = (s(&a[0]), s(&a[1]), s(&a[2]));
            if !from.is_empty() && text.matches(from.as_str()).count() * to.len() > MAX_VALUE {
                return Err("the value is too large".into());
            }
            Ok(Value::Str(text.replace(&from, &to)))
        },
    },
    Func {
        names: &["replace_regex"],
        min: 3,
        max: 3,
        run: |a| {
            let (text, re, to) = (s(&a[0]), regex(&s(&a[1]))?, s(&a[2]));
            if re.find_iter(&text).count() * to.len() > MAX_VALUE {
                return Err("the value is too large".into());
            }
            Ok(Value::Str(
                re.replace_all(&text, regex::NoExpand(&to)).into_owned(),
            ))
        },
    },
    Func {
        // regex(pattern, text)
        names: &["regex"],
        min: 2,
        max: 2,
        run: |a| Ok(Value::Bool(regex(&s(&a[0]))?.is_match(&s(&a[1])))),
    },
    Func {
        names: &["concat"],
        min: 1,
        max: MANY,
        run: |a| Ok(Value::Str(a.iter().map(s).collect())),
    },
    Func {
        // join(separator, parts...)
        names: &["join"],
        min: 2,
        max: MANY,
        run: |a| {
            let parts: Vec<String> = a[1..].iter().map(s).collect();
            Ok(Value::Str(parts.join(&s(&a[0]))))
        },
    },
    Func {
        names: &["to_string"],
        min: 1,
        max: 1,
        run: |a| Ok(Value::Str(s(&a[0]))),
    },
    Func {
        names: &["to_number"],
        min: 1,
        max: 1,
        run: |a| Ok(Value::Num(num(&a[0])?)),
    },
    Func {
        names: &["md5"],
        min: 1,
        max: 1,
        run: |a| {
            use md5::Digest;
            Ok(Value::Str(hex::encode(md5::Md5::digest(s(&a[0])))))
        },
    },
    Func {
        names: &["sha256"],
        min: 1,
        max: 1,
        run: |a| {
            use sha2::Digest;
            Ok(Value::Str(hex::encode(sha2::Sha256::digest(s(&a[0])))))
        },
    },
    Func {
        names: &["base64"],
        min: 1,
        max: 1,
        run: |a| Ok(Value::Str(base64_encode(s(&a[0]).as_bytes()))),
    },
    Func {
        names: &["base64_decode"],
        min: 1,
        max: 1,
        run: |a| {
            Ok(Value::Str(
                String::from_utf8_lossy(&base64_decode(&s(&a[0]))?).into_owned(),
            ))
        },
    },
    Func {
        names: &["hex_encode"],
        min: 1,
        max: 1,
        run: |a| Ok(Value::Str(hex::encode(s(&a[0])))),
    },
    Func {
        names: &["hex_decode"],
        min: 1,
        max: 1,
        run: |a| {
            let bytes = hex::decode(s(&a[0]).trim()).map_err(|_| "not hex".to_string())?;
            Ok(Value::Str(String::from_utf8_lossy(&bytes).into_owned()))
        },
    },
    Func {
        names: &["url_encode"],
        min: 1,
        max: 1,
        run: |a| Ok(Value::Str(url_encode(&s(&a[0])))),
    },
    Func {
        names: &["url_decode"],
        min: 1,
        max: 1,
        run: |a| Ok(Value::Str(url_decode(&s(&a[0])))),
    },
    Func {
        // compare_versions(version, ">= 1.2", "< 2.0")
        names: &["compare_versions"],
        min: 2,
        max: MANY,
        run: compare_versions,
    },
];

/// The names of the functions an expression may call.
pub fn functions() -> Vec<&'static str> {
    FUNCS.iter().flat_map(|f| f.names.iter().copied()).collect()
}

// ---- evaluation -------------------------------------------------------------

fn truth(v: Value) -> Result<bool, String> {
    match v {
        Value::Bool(b) => Ok(b),
        other => Err(format!("`{other}` is not true or false")),
    }
}

impl Expr {
    /// Evaluate with `vars` supplying each variable. A variable that is not
    /// set, or a value of the wrong type, is an error.
    pub fn eval(&self, vars: &dyn Fn(&str) -> Option<Value>) -> Result<Value, String> {
        eval(&self.root, vars)
    }

    /// Whether the expression holds. An error counts as "no".
    pub fn holds(&self, vars: &dyn Fn(&str) -> Option<Value>) -> bool {
        matches!(self.eval(vars), Ok(Value::Bool(true)))
    }

    /// Whether the expression reads no variable and calls no function, so
    /// it has one value whatever the response.
    pub fn is_constant(&self) -> bool {
        fn fixed(n: &Node) -> bool {
            match n {
                Node::Lit(_) => true,
                Node::Var(_) | Node::Call(..) => false,
                Node::Not(a) | Node::Neg(a) => fixed(a),
                Node::Bin(_, a, b) => fixed(a) && fixed(b),
            }
        }
        fixed(&self.root)
    }

    /// Every variable the expression reads.
    pub fn variables(&self) -> Vec<&str> {
        fn walk<'a>(n: &'a Node, out: &mut Vec<&'a str>) {
            match n {
                Node::Lit(_) => {}
                Node::Var(v) => out.push(v),
                Node::Not(a) | Node::Neg(a) => walk(a, out),
                Node::Bin(_, a, b) => {
                    walk(a, out);
                    walk(b, out);
                }
                Node::Call(_, args) => args.iter().for_each(|a| walk(a, out)),
            }
        }
        let mut out = Vec::new();
        walk(&self.root, &mut out);
        out.sort_unstable();
        out.dedup();
        out
    }
}

fn eval(n: &Node, vars: &dyn Fn(&str) -> Option<Value>) -> Result<Value, String> {
    let value = eval_node(n, vars)?;
    match &value {
        Value::Str(text) if text.len() > MAX_VALUE => Err("the value is too large".into()),
        Value::Num(n) if !n.is_finite() => Err("the number is out of range".into()),
        _ => Ok(value),
    }
}

fn eval_node(n: &Node, vars: &dyn Fn(&str) -> Option<Value>) -> Result<Value, String> {
    Ok(match n {
        Node::Lit(v) => v.clone(),
        Node::Var(name) => vars(name).ok_or_else(|| format!("`{name}` is not set"))?,
        Node::Not(a) => Value::Bool(!truth(eval(a, vars)?)?),
        Node::Neg(a) => Value::Num(-num(&eval(a, vars)?)?),
        Node::Call(f, args) => {
            let vals = args
                .iter()
                .map(|a| eval(a, vars))
                .collect::<Result<Vec<_>, _>>()?;
            (f.run)(&vals)?
        }
        // Short-circuit, so `status_code == 200 && contains(body, x)` does
        // not need the right side when the left is false.
        Node::Bin(Op::And, a, b) => Value::Bool(truth(eval(a, vars)?)? && truth(eval(b, vars)?)?),
        Node::Bin(Op::Or, a, b) => Value::Bool(truth(eval(a, vars)?)? || truth(eval(b, vars)?)?),
        Node::Bin(op, a, b) => {
            let (l, r) = (eval(a, vars)?, eval(b, vars)?);
            match op {
                Op::Eq => Value::Bool(same(&l, &r)),
                Op::Ne => Value::Bool(!same(&l, &r)),
                Op::Match => Value::Bool(regex(&s(&r))?.is_match(&s(&l))),
                Op::NoMatch => Value::Bool(!regex(&s(&r))?.is_match(&s(&l))),
                Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                    let ord = match (&l, &r) {
                        (Value::Str(x), Value::Str(y)) => x.cmp(y),
                        _ => num(&l)?.partial_cmp(&num(&r)?).ok_or("not comparable")?,
                    };
                    Value::Bool(match op {
                        Op::Lt => ord.is_lt(),
                        Op::Le => ord.is_le(),
                        Op::Gt => ord.is_gt(),
                        _ => ord.is_ge(),
                    })
                }
                Op::Add => match (&l, &r) {
                    (Value::Num(x), Value::Num(y)) => Value::Num(x + y),
                    _ => Value::Str(s(&l) + &s(&r)),
                },
                Op::Sub => Value::Num(num(&l)? - num(&r)?),
                Op::Mul => Value::Num(num(&l)? * num(&r)?),
                Op::Div | Op::Rem => {
                    let (x, y) = (num(&l)?, num(&r)?);
                    if y == 0.0 {
                        return Err("division by zero".into());
                    }
                    Value::Num(if *op == Op::Div { x / y } else { x % y })
                }
                Op::And | Op::Or => unreachable!("handled above"),
            }
        }
    })
}

/// `==`: equal values of one type. A number and a string that spells it are
/// equal too, since a header value such as `content_length` arrives as text.
fn same(l: &Value, r: &Value) -> bool {
    match (l, r) {
        (Value::Num(n), Value::Str(t)) | (Value::Str(t), Value::Num(n)) => {
            t.trim().parse::<f64>().is_ok_and(|x| x == *n)
        }
        _ => l == r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(name: &str) -> Option<Value> {
        Some(match name {
            "status_code" => Value::Num(200.0),
            "body" => Value::Str("<title>Index of /backup</title>\nVersion 2.4.7".into()),
            "all_headers" => Value::Str("Server: nginx/1.18.0\nContent-Type: text/html".into()),
            "content_length" => Value::Num(45.0),
            "server" => Value::Str("nginx/1.18.0".into()),
            "version" => Value::Str("2.4.7".into()),
            "big" => Value::Num(1e150),
            _ => return None,
        })
    }

    fn holds(src: &str) -> bool {
        compile(src)
            .unwrap_or_else(|e| panic!("{src}: {e}"))
            .holds(&vars)
    }

    #[test]
    fn expressions_from_public_templates() {
        for src in [
            "status_code == 200",
            "status_code==200 && contains(body, \"Index of /\")",
            "contains(body, 'Index of') && !contains(body, 'nothing')",
            "status_code == 200 || status_code == 403",
            "len(body) > 0",
            "len(body) == content_length",
            "contains(to_lower(all_headers), 'text/html')",
            "contains(tolower(all_headers), \"server: nginx\")",
            "contains_all(body, 'Index', 'backup')",
            "contains_any(body, 'nope', 'backup')",
            "starts_with(server, 'nginx')",
            "ends_with(server, '1.18.0', 'x')",
            "regex('Version [0-9.]+', body)",
            "body =~ 'Version \\d+\\.\\d+'",
            "server !~ '^Apache'",
            "(status_code >= 200 && status_code < 300) && len(body) != 0",
            "status_code != 404 && status_code != 500",
            "compare_versions(version, '>= 2.0.0', '< 2.4.8')",
            "compare_versions(version, '>= 2.0, < 3')",
            "compare_versions('v1.10.0', '> 1.9')",
            "md5('hello') == '5d41402abc4b2a76b9719d911017c592'",
            "sha256('') == 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'",
            "base64('hello') == 'aGVsbG8='",
            "base64_decode('aGVsbG8=') == 'hello'",
            "hex_encode('AB') == '4142' && hex_decode('4142') == 'AB'",
            "url_encode('a b&c') == 'a%20b%26c' && url_decode('a%20b+c') == 'a b c'",
            "trim_space('  x ') == 'x' && trim('xxhixx', 'x') == 'hi'",
            "trim_prefix('nginx/1.18', 'nginx/') == '1.18' && trim_suffix('a.php', '.php') == 'a'",
            "replace('a-b-c', '-', '') == 'abc'",
            "replace_regex('a1b22c', '[0-9]+', '#') == 'a#b#c'",
            "concat('a', 1, 'b') == 'a1b' && join('-', 'a', 'b') == 'a-b'",
            "to_number('42') + 1 == 43",
            "'a' + 'b' == 'ab'",
            "1 + 2 * 3 == 7 && (1 + 2) * 3 == 9 && 7 % 4 == 3 && 6 / 4 == 1.5",
            "-status_code == -200",
            "!false && true",
            "'abc' < 'abd'",
            "to_string(status_code) == '200'",
            "status_code == '200'",
            "`back\\tick` == 'back\\\\tick'",
        ] {
            assert!(holds(src), "{src}");
        }
    }

    #[test]
    fn expressions_that_do_not_hold() {
        for src in [
            "status_code == 404",
            "contains(body, 'absent')",
            "status_code == 200 && contains(body, 'absent')",
            "compare_versions(version, '< 2.4.7')",
            "compare_versions('', '> 1')",
            "'200' == 201",
            "body == 200",
            // A variable that is not set, a wrong type: not a match, not a panic.
            "missing == 1",
            "contains(missing, 'x')",
            "status_code && true",
            "1 / 0 == 1",
            "body > 5",
            "!status_code",
            "regex('(', body)",
            "base64_decode('!!!') == ''",
            "to_number('abc') == 0",
            "to_number('NaN') != 0",
            "to_number('inf') > 0",
            "-body == 1",
            // Past what a number can hold: no value, rather than infinity.
            "big * big * big > 0",
        ] {
            assert!(!holds(src), "{src}");
        }
        // False on the left: the right side is not needed.
        assert!(!holds("status_code == 404 && missing == 1"));
        assert!(holds("status_code == 200 || missing == 1"));
    }

    #[test]
    fn bad_expressions_are_refused_with_a_reason() {
        let huge = "9".repeat(400) + " > 1";
        for (src, want) in [
            ("", "empty"),
            ("   ", "empty"),
            ("status_code ==", "ends early"),
            ("(status_code == 200", "not closed"),
            ("contains(body, 'x'", "not closed"),
            ("'unterminated", "not closed"),
            ("status_code == 200)", "unexpected `)`"),
            ("status_code 200", "unexpected `200`"),
            ("status_code === 200", "unexpected"),
            ("a # b", "unexpected `#`"),
            (
                "rand_base(6) == 'x'",
                "function `rand_base` is not supported",
            ),
            ("mmh3(base64_py(body)) == '1'", "is not supported"),
            ("wait_for(1)", "function `wait_for` is not supported"),
            ("contains(body)", "takes 2 argument(s), not 1"),
            ("len()", "takes 1 argument(s), not 0"),
            ("replace('a')", "takes 3 argument(s), not 1"),
            ("contains_all(body)", "takes at least 2 argument(s), not 1"),
            ("1.2.3 == 1", "is not a number"),
            (huge.as_str(), "is not a number"),
        ] {
            let err = compile(src).expect_err(src);
            assert!(err.contains(want), "{src:?}: {err}");
        }
        assert!(compile(&"(".repeat(200)).unwrap_err().contains("nested"));
        assert!(compile(&"!".repeat(200)).unwrap_err().contains("nested"));
        assert!(compile(&"1+".repeat(5000))
            .unwrap_err()
            .contains("too long"));
        let chain = "1+".repeat(300) + "1";
        assert!(compile(&chain).unwrap_err().contains("too long"));
        assert!(compile(&("1+".repeat(200) + "1")).is_ok());
    }

    #[test]
    fn a_value_cannot_grow_without_end() {
        let big = "a".repeat(1024 * 1024);
        let vars = |name: &str| (name == "body").then(|| Value::Str(big.clone()));
        // Each `concat` doubles the body: 2^6 MiB is past the limit.
        let mut src = "body".to_string();
        for _ in 0..6 {
            src = format!("concat({src}, {src})");
        }
        let err = compile(&format!("len({src}) > 0")).unwrap().eval(&vars);
        assert_eq!(err, Err("the value is too large".to_string()));
        for src in [
            "len(replace(body, 'a', body)) > 0",
            "len(replace_regex(body, 'a', body)) > 0",
            "len(body + body + body + body + body + body + body + body + body + body + body + body + body + body + body + body + body) > 0",
        ] {
            let got = compile(src).unwrap().eval(&vars);
            assert_eq!(got, Err("the value is too large".to_string()), "{src}");
        }
        // Within the limit, they work.
        assert!(compile("len(concat(body, body)) == 2097152")
            .unwrap()
            .holds(&vars));
        assert!(compile("replace(body, 'b', body) == body")
            .unwrap()
            .holds(&vars));
    }

    #[test]
    fn lists_the_variables_it_reads() {
        let e = compile("status_code_2 == 200 && contains(body_1, x) || len(body_1) > 0").unwrap();
        assert_eq!(e.variables(), ["body_1", "status_code_2", "x"]);
        assert!(functions().contains(&"contains") && functions().contains(&"tolower"));
    }

    #[test]
    fn values_print_the_way_templates_expect() {
        assert_eq!(Value::Num(200.0).text(), "200");
        assert_eq!(Value::Num(1.5).text(), "1.5");
        assert_eq!(Value::Bool(true).text(), "true");
        assert_eq!(Value::Str("x".into()).to_string(), "x");
    }
}
