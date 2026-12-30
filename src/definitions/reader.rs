//! EDN values remain data. A symbol, keyword, string, vector and list are
//! deliberately different even when their text happens to match.
use super::*;

#[derive(Debug)]
pub(super) enum Node {
    Map(BTreeMap<String, Node>),
    List(Vec<Node>),
    Vector(Vec<Node>),
    Symbol(String),
    Keyword(String),
    String(String),
    Bool(bool),
    Integer(i64),
    Other,
}
impl Node {
    pub fn string(&self, field: &str) -> Result<&str> {
        match self {
            Node::String(s) => Ok(s),
            _ => Err(bad(field, "expected-text")),
        }
    }
    pub fn symbol(&self, field: &str) -> Result<&str> {
        match self {
            Node::Symbol(s) => Ok(s),
            _ => Err(bad(field, "expected-symbol")),
        }
    }
    pub fn keyword(&self, field: &str) -> Result<&str> {
        match self {
            Node::Keyword(s) => Ok(s),
            _ => Err(bad(field, "expected-keyword")),
        }
    }
    pub fn items(&self, field: &str) -> Result<&[Node]> {
        match self {
            Node::Vector(v) => Ok(v),
            _ => Err(bad(field, "expected-vector")),
        }
    }
    pub fn form(&self, field: &str, min: usize, max: usize) -> Result<&[Node]> {
        match self {
            Node::List(v) if (min..=max).contains(&v.len()) && v[0].symbol(field)? == field => {
                Ok(v)
            }
            _ => Err(bad(field, "invalid-form")),
        }
    }
    pub fn fields<'a>(
        &'a self,
        field: &str,
        required: &[&str],
        optional: &[&str],
    ) -> Result<BTreeMap<&'a str, &'a Node>> {
        let Node::Map(map) = self else {
            return Err(bad(field, "expected-map"));
        };
        let mut result = BTreeMap::new();
        for (key, value) in map {
            let key = key
                .strip_prefix(':')
                .ok_or_else(|| bad(field, "expected-keyword-keys"))?;
            if !required.contains(&key) && !optional.contains(&key) {
                return Err(bad(field, &format!("unknown-field: {key}")));
            }
            result.insert(key, value);
        }
        check(
            required.iter().all(|k| result.contains_key(k)),
            field,
            "missing-field",
        )?;
        Ok(result)
    }
}
struct Reader<'a> {
    rest: &'a str,
}
impl Reader<'_> {
    fn skip(&mut self) {
        loop {
            self.rest = self.rest.trim_start_matches([' ', '\t', '\r', '\n', ',']);
            if !self.rest.starts_with(';') {
                break;
            }
            self.rest = self.rest.trim_start_matches(|c| c != '\r' && c != '\n');
        }
    }
    fn value(&mut self, depth: usize) -> Result<Node> {
        check(depth <= 32, "source", "nesting-limit")?;
        self.skip();
        let first = self
            .rest
            .chars()
            .next()
            .ok_or_else(|| bad("source", "unexpected-end"))?;
        if first == '"' {
            let mut iter = self.rest.char_indices().skip(1);
            while let Some((i, c)) = iter.next() {
                if c == '"' {
                    let value: String = serde_json::from_str(&self.rest[..=i])
                        .map_err(|_| bad("source", "invalid-string"))?;
                    check(!value.contains('\0'), "source", "invalid-text")?;
                    self.rest = &self.rest[i + 1..];
                    return Ok(Node::String(value));
                }
                if c == '\\' {
                    check(
                        iter.next()
                            .is_some_and(|(_, x)| matches!(x, '"' | '\\' | 't' | 'n' | 'r' | 'u')),
                        "source",
                        "invalid-escape",
                    )?;
                }
            }
            return Err(bad("source", "invalid-string"));
        }
        if matches!(first, '(' | '[' | '{') {
            check(depth < 32, "source", "nesting-limit")?;
            let end = match first {
                '(' => ')',
                '[' => ']',
                _ => '}',
            };
            self.rest = &self.rest[1..];
            let mut seq = Vec::new();
            loop {
                self.skip();
                if self.rest.starts_with(end) {
                    self.rest = &self.rest[1..];
                    break;
                }
                check(!self.rest.is_empty(), "source", "unclosed-form")?;
                seq.push(self.value(depth + 1)?);
            }
            return match first {
                '(' => Ok(Node::List(seq)),
                '[' => Ok(Node::Vector(seq)),
                _ => {
                    let mut map = BTreeMap::new();
                    let mut it = seq.into_iter();
                    while let Some(key) = it.next() {
                        let name = match key {
                            Node::Keyword(k) => format!(":{k}"),
                            // A string key must not impersonate a keyword after conversion.
                            Node::String(k) if !k.starts_with(':') => k,
                            _ => return Err(bad("source", "invalid-map-key")),
                        };
                        let item = it.next().ok_or_else(|| bad("source", "odd-map"))?;
                        check(
                            map.insert(name, item).is_none(),
                            "source",
                            "duplicate-map-key",
                        )?;
                    }
                    Ok(Node::Map(map))
                }
            };
        }
        let len = self
            .rest
            .find(|c: char| c.is_whitespace() || ",;()[]{}\"".contains(c))
            .unwrap_or(self.rest.len());
        let (token, rest) = self.rest.split_at(len);
        self.rest = rest;
        static ATOM: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^:?[A-Za-z][A-Za-z0-9._/-]*$").unwrap());
        match token {
            "true" | "false" => Ok(Node::Bool(token == "true")),
            "nil" => Ok(Node::Other),
            t if t.parse::<i64>().is_ok()
                && t.trim_start_matches('-').len() <= 19
                && (!t.trim_start_matches('-').starts_with('0') || matches!(t, "0" | "-0"))
                && !t.starts_with('+') =>
            {
                Ok(Node::Integer(t.parse().unwrap()))
            }
            t if ATOM.is_match(t) => Ok(if let Some(k) = t.strip_prefix(':') {
                Node::Keyword(k.into())
            } else {
                Node::Symbol(t.into())
            }),
            _ => Err(bad("source", "unsupported-token")),
        }
    }
}
fn toml_node(value: toml::Value, depth: usize) -> Result<Node> {
    check(depth <= 32, "source", "nesting-limit")?;
    use toml::Value as T;
    Ok(match value {
        T::Table(m) => Node::Map(
            m.into_iter()
                .map(|(k, v)| {
                    check(!k.contains('\0'), "source", "invalid-text")?;
                    let name = if depth == 1 { k } else { format!(":{k}") };
                    Ok((name, toml_node(v, depth + 1)?))
                })
                .collect::<Result<_>>()?,
        ),
        T::Array(v) => Node::Vector(
            v.into_iter()
                .map(|v| toml_node(v, depth + 1))
                .collect::<Result<_>>()?,
        ),
        T::String(s) => {
            check(!s.contains('\0'), "source", "invalid-text")?;
            Node::String(s)
        }
        T::Float(f) => {
            check(f.is_finite(), "source", "nonfinite-number")?;
            Node::Other
        }
        T::Boolean(b) => Node::Bool(b),
        T::Integer(i) => Node::Integer(i),
        _ => Node::Other,
    })
}
pub(super) fn parse(source: &str, format: &str) -> Result<Node> {
    if format == FORMATS[0] {
        return toml_node(
            toml::from_str(source).map_err(|_| bad("source", "malformed-document"))?,
            0,
        );
    }
    let mut reader = Reader { rest: source };
    let node = reader.value(0)?;
    reader.skip();
    check(reader.rest.is_empty(), "source", "trailing-input")?;
    Ok(node)
}
