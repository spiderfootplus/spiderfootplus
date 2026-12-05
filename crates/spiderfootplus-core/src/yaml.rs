//! Reading and writing YAML: the configuration, correlation rules,
//! fingerprints, profiles and templates. One place, so every file is read
//! with the same rules.

use serde::de::DeserializeOwned;
use serde::Serialize;

/// Read a value from YAML text.
///
/// Only `true` and `false` are booleans. A bare `yes`, `no`, `on` or `off`
/// is text, as it is in YAML 1.2, so a matcher word or a country code is
/// never turned into a boolean. A mapping that names a key twice is an
/// error.
pub fn from_str<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    let options = serde_saphyr::options! {
        strict_booleans: true,
    };
    serde_saphyr::from_str_with_options(text, options).map_err(|e| e.to_string())
}

/// Write a value as YAML text.
pub fn to_string<T: Serialize>(value: &T) -> Result<String, String> {
    serde_saphyr::to_string(value).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::collections::BTreeMap;

    #[derive(Debug, Deserialize, Serialize, PartialEq)]
    struct Doc {
        name: String,
        #[serde(default)]
        on: bool,
        #[serde(default)]
        words: Vec<String>,
        #[serde(default)]
        ports: Vec<u16>,
        #[serde(default)]
        opts: BTreeMap<String, String>,
    }

    #[test]
    fn reads_what_the_bundled_files_use() {
        let d: Doc = from_str(
            "name: a # comment\non: true\nwords: [x, 'y z', \"q\"]\nports:\n  - 80\n  - 443\nopts:\n  k: v\n",
        )
        .unwrap();
        assert_eq!(d.name, "a");
        assert!(d.on);
        assert_eq!(d.words, ["x", "y z", "q"]);
        assert_eq!(d.ports, [80, 443]);
        assert_eq!(d.opts["k"], "v");
    }

    #[test]
    fn text_that_looks_like_something_else_stays_text() {
        // Country codes, version numbers and switches, where text is asked for.
        let d: Doc = from_str("name: no\nwords: [yes, on, off, NO, 1.10, 0x1f, 007]\n").unwrap();
        assert_eq!(d.name, "no");
        assert_eq!(d.words, ["yes", "on", "off", "NO", "1.10", "0x1f", "007"]);
        // Nothing is not text: an empty value where text is asked for is a
        // mistake in the file, and is reported as one.
        assert!(from_str::<Doc>("name: a\nwords: [null]\n").is_err());
        assert!(from_str::<Doc>("name: ~\n").is_err());
        assert_eq!(from_str::<Doc>("name: 'null'\n").unwrap().name, "null");
        // A boolean is `true` or `false`, nothing else.
        assert!(from_str::<Doc>("name: a\non: yes\n").is_err());
        // Into a value without a schema, they are text too.
        let v: serde_json::Value = from_str("a: yes\nb: off\nc: true\nd: 3\ne: '3'\n").unwrap();
        assert_eq!(v["a"], "yes");
        assert_eq!(v["b"], "off");
        assert_eq!(v["c"], true);
        assert_eq!(v["d"], 3);
        assert_eq!(v["e"], "3");
    }

    #[test]
    fn mistakes_are_errors_with_a_place() {
        for bad in [
            "name: a\nname: b\n",
            "name: [unclosed\n",
            "name: a\n  on: true\n",
            "name: a\nports: [80, eighty]\n",
            "name: a\nports: [70000]\n",
            "",
            "- a\n- b\n",
        ] {
            assert!(from_str::<Doc>(bad).is_err(), "{bad:?}");
        }
        let e = from_str::<Doc>("name: a\nports: [80, eighty]\n").unwrap_err();
        assert!(e.contains('2'), "the error should name line 2: {e}");
    }

    #[test]
    fn what_is_written_reads_back_the_same() {
        let d = Doc {
            name: "a: b # not a comment".into(),
            on: true,
            words: vec![
                "yes".into(),
                "no".into(),
                "1.10".into(),
                "".into(),
                " lead".into(),
                "multi\nline\n".into(),
                "quote ' and \"".into(),
                "- dash".into(),
                "{{BaseURL}}/x?a=1&b=[2]".into(),
                "null".into(),
                "true".into(),
                "@at".into(),
                "tab\there".into(),
                "ünïcode".into(),
            ],
            ports: vec![0, 65535],
            opts: BTreeMap::from([("k: 1".to_string(), "*v".to_string())]),
        };
        let text = to_string(&d).unwrap();
        assert_eq!(from_str::<Doc>(&text).unwrap(), d, "{text}");
    }
}
