//! The paths a `json` extractor reads out of a JSON answer.
//!
//! Public templates write these as `jq` filters. The ones that only walk the
//! document are supported: `.a.b`, `.a[0]`, `.a[]`, `."a b"`, `.["a"]`, and
//! several of those joined with `|`. Anything else (`select`, `keys`,
//! arithmetic, `,`) is refused when the template is read, so an extractor
//! never loads and then finds nothing.

use serde_json::Value;

/// One step down a JSON document.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    /// A member of an object.
    Key(String),
    /// An element of an array; negative counts from the end.
    Index(i64),
    /// Every element of an array, or every value of an object.
    Each,
}

/// A compiled path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path(Vec<Step>);

/// Values past this many are not collected: an answer holding a very long
/// array does not become a very long finding.
const MAX_VALUES: usize = 1000;

pub fn compile(src: &str) -> Result<Path, String> {
    let refuse = |why: &str| {
        format!(
            "`{src}`: {why}; a json extractor reads a path (`.a.b`, `.a[0]`, `.a[]`, `.a | .b`)"
        )
    };
    let chars: Vec<char> = src.chars().collect();
    let mut steps = Vec::new();
    let mut i = 0;
    let skip_space = |i: &mut usize| {
        while chars.get(*i).is_some_and(|c| c.is_whitespace()) {
            *i += 1;
        }
    };
    // A quoted string starting at `chars[*i] == '"'`.
    let quoted = |i: &mut usize| -> Result<String, String> {
        let mut out = String::new();
        *i += 1;
        loop {
            match chars.get(*i) {
                None => return Err(refuse("a quote is not closed")),
                Some('"') => {
                    *i += 1;
                    return Ok(out);
                }
                Some('\\') => {
                    match chars.get(*i + 1) {
                        Some(c @ ('"' | '\\' | '/')) => out.push(*c),
                        Some('n') => out.push('\n'),
                        Some('t') => out.push('\t'),
                        _ => return Err(refuse("an escape in a quoted name is not supported")),
                    }
                    *i += 2;
                }
                Some(c) => {
                    out.push(*c);
                    *i += 1;
                }
            }
        }
    };
    skip_space(&mut i);
    if i == chars.len() {
        return Err(refuse("it is empty"));
    }
    loop {
        // One filter: a `.`, then names and brackets.
        skip_space(&mut i);
        if chars.get(i) != Some(&'.') {
            return Err(refuse("a path starts with `.`"));
        }
        while chars.get(i) == Some(&'.') {
            i += 1;
            match chars.get(i) {
                Some('"') => steps.push(Step::Key(quoted(&mut i)?)),
                Some(c) if c.is_alphabetic() || *c == '_' => {
                    let start = i;
                    while chars
                        .get(i)
                        .is_some_and(|c| c.is_alphanumeric() || *c == '_')
                    {
                        i += 1;
                    }
                    steps.push(Step::Key(chars[start..i].iter().collect()));
                }
                Some('.') => return Err(refuse("`..` is not supported")),
                // `.` alone, or `.[`: nothing to read here.
                _ => {}
            }
            loop {
                match chars.get(i) {
                    Some('[') => {
                        i += 1;
                        skip_space(&mut i);
                        match chars.get(i) {
                            Some(']') => steps.push(Step::Each),
                            Some('"') => steps.push(Step::Key(quoted(&mut i)?)),
                            _ => {
                                let start = i;
                                while chars
                                    .get(i)
                                    .is_some_and(|c| c.is_ascii_digit() || *c == '-')
                                {
                                    i += 1;
                                }
                                let n: String = chars[start..i].iter().collect();
                                let n = n.parse::<i64>().map_err(|_| {
                                    refuse("between `[` and `]` goes a number, a quoted name or nothing")
                                })?;
                                steps.push(Step::Index(n));
                            }
                        }
                        skip_space(&mut i);
                        if chars.get(i) != Some(&']') {
                            return Err(refuse("a `[` is not closed"));
                        }
                        i += 1;
                    }
                    // "Do not fail when it is not there": never fails here.
                    Some('?') => i += 1,
                    _ => break,
                }
            }
        }
        skip_space(&mut i);
        match chars.get(i) {
            None => break,
            Some('|') => i += 1,
            Some(_) => return Err(refuse("only paths are supported")),
        }
    }
    Ok(Path(steps))
}

impl Path {
    /// What the path finds in `doc`, as text: a string as it is, a number or
    /// `true`/`false` as written, an object or array as compact JSON. `null`
    /// and what is not there give nothing.
    pub fn find(&self, doc: &Value) -> Vec<String> {
        let mut now: Vec<&Value> = vec![doc];
        for step in &self.0 {
            let mut next: Vec<&Value> = Vec::new();
            for v in now {
                match (step, v) {
                    (Step::Key(k), Value::Object(m)) => next.extend(m.get(k)),
                    (Step::Index(n), Value::Array(a)) => {
                        let at = if *n < 0 {
                            a.len().checked_sub(n.unsigned_abs() as usize)
                        } else {
                            Some(*n as usize)
                        };
                        next.extend(at.and_then(|at| a.get(at)));
                    }
                    (Step::Each, Value::Array(a)) => next.extend(a.iter()),
                    (Step::Each, Value::Object(m)) => next.extend(m.values()),
                    _ => {}
                }
                if next.len() >= MAX_VALUES {
                    next.truncate(MAX_VALUES);
                    break;
                }
            }
            now = next;
        }
        now.into_iter()
            .filter_map(|v| match v {
                Value::Null => None,
                Value::String(s) => Some(s.clone()),
                other => Some(other.to_string()),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn find(path: &str, doc: &Value) -> Vec<String> {
        compile(path).unwrap().find(doc)
    }

    #[test]
    fn a_path_walks_the_document() {
        let doc = json!({
            "version": "2.4.1",
            "build": 77,
            "ok": true,
            "none": null,
            "a b": {"c": "spaced"},
            "items": [
                {"name": "one", "tags": ["x", "y"]},
                {"name": "two", "tags": []},
                {"id": 3}
            ]
        });
        assert_eq!(find(".version", &doc), ["2.4.1"]);
        assert_eq!(find(" .build ", &doc), ["77"]);
        assert_eq!(find(".ok", &doc), ["true"]);
        assert_eq!(find(".items[0].name", &doc), ["one"]);
        assert_eq!(find(".items[-1].id", &doc), ["3"]);
        assert_eq!(find(".items[].name", &doc), ["one", "two"]);
        assert_eq!(find(".items[] | .name", &doc), ["one", "two"]);
        assert_eq!(find(".items | .[] | .tags[]", &doc), ["x", "y"]);
        assert_eq!(find(".\"a b\".c", &doc), ["spaced"]);
        assert_eq!(find(".[\"a b\"][\"c\"]", &doc), ["spaced"]);
        assert_eq!(find(".items[0]?.name?", &doc), ["one"]);
        assert_eq!(find(".items[1].tags", &doc), ["[]"]);
        assert_eq!(find(".items[2]", &doc), ["{\"id\":3}"]);
        // Not there, null, or not the shape the path expects: nothing.
        for path in [
            ".missing",
            ".none",
            ".version.x",
            ".items[9]",
            ".items[-9]",
            ".version[]",
            ".items.name",
        ] {
            assert!(find(path, &doc).is_empty(), "{path}");
        }
        assert_eq!(find(".", &json!("whole")), ["whole"]);
        assert_eq!(find(".[]", &json!({"a": 1, "b": 2})), ["1", "2"]);
    }

    #[test]
    fn what_is_not_a_path_is_refused() {
        for (src, want) in [
            ("", "it is empty"),
            ("version", "starts with `.`"),
            (".a | length", "starts with `.`"),
            (".items[] | select(.id == 3)", "starts with `.`"),
            (".a, .b", "only paths are supported"),
            (".a + 1", "only paths are supported"),
            (".a[", "a number, a quoted name or nothing"),
            (".a[x]", "a number, a quoted name or nothing"),
            (".a[1", "is not closed"),
            (".\"a", "a quote is not closed"),
            (".a |", "starts with `.`"),
            ("..name", "`..` is not supported"),
        ] {
            let err = compile(src).unwrap_err();
            assert!(err.contains(want), "{src:?}: {err}");
        }
    }

    #[test]
    fn a_very_long_array_is_cut() {
        let doc = Value::Array((0..5000).map(|n| json!({ "n": n })).collect());
        assert_eq!(find(".[].n", &doc).len(), MAX_VALUES);
    }
}
