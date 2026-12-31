//! Pure value semantics for direct writes, list filters and future batch plans.
use serde_json::{Value, json};
use std::cmp::Ordering;

#[derive(Debug, Clone, Copy)]
pub(super) struct Fault(pub u16, pub &'static str);
pub(super) type Checked<T> = std::result::Result<T, Fault>;
pub(super) const INVALID: Fault = Fault(400, "invalid-parameter");
pub(super) const BAD: Fault = Fault(400, "malformed-request");
pub(super) const UNMET: Fault = Fault(412, "precondition-failed");
pub(super) const NOT_FOUND: Fault = Fault(404, "resource-not-found");
pub(super) const DENIED: Fault = Fault(403, "forbidden");
pub(super) const TAKEN: Fault = Fault(409, "identity-taken");
pub(super) const GONE: Fault = Fault(410, "resource-erased");
pub(super) const UNSUPPORTED: Fault = Fault(405, "capability-not-supported");
pub(super) const INVALID_STATE: Fault = Fault(400, "validation-failed");
impl From<crate::Error> for Fault {
    fn from(cause: crate::Error) -> Self {
        match cause {
            crate::Error::Conflict => TAKEN,
            crate::Error::Invalid => INVALID,
            crate::Error::Unauthorized => Self(401, "unauthenticated"),
            crate::Error::Refused(_) => DENIED,
            crate::Error::Missing => NOT_FOUND,
            _ => Self(503, "temporarily-unavailable"),
        }
    }
}
pub(super) fn fields(v: &Value, allowed: &[&str]) -> Checked<()> {
    if v.as_object()
        .is_some_and(|m| m.keys().all(|k| allowed.contains(&k.as_str())))
    {
        Ok(())
    } else {
        Err(INVALID)
    }
}
pub(super) fn string(v: &Value) -> Checked<&str> {
    v.as_str()
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .ok_or(INVALID)
}

/// Canonical decimal coefficient and exponent. Never convert through binary64.
fn decimal(number: &serde_json::Number) -> (bool, String, num_bigint::BigInt) {
    let input = number.as_str();
    let (mantissa, exp) = input.split_once(['e', 'E']).unwrap_or((input, "0"));
    let scale = mantissa.split_once('.').map_or(0, |(_, s)| s.len());
    let digits = mantissa.trim_start_matches('-').replace('.', "");
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        return (false, "0".into(), 0.into());
    }
    let power =
        exp.parse::<num_bigint::BigInt>().expect("JSON exponent") + significant.len() - scale;
    (
        input.starts_with('-'),
        significant.trim_end_matches('0').into(),
        power,
    )
}
pub(super) fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => decimal(a) == decimal(b),
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|w| equal(v, w)))
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(x, y)| equal(x, y))
        }
        _ => a == b,
    }
}
pub(super) fn compare(a: &Value, b: &Value) -> Option<Ordering> {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => {
            let (neg, l, p) = decimal(a);
            let (minus, r, q) = decimal(b);
            if neg != minus {
                return Some(minus.cmp(&neg));
            }
            let order = if l == "0" || r == "0" {
                l.cmp(&r)
            } else {
                p.cmp(&q).then_with(|| l.cmp(&r))
            };
            Some(if neg { order.reverse() } else { order })
        }
        (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
        (Value::Bool(a), Value::Bool(b)) => Some(a.cmp(b)),
        (Value::Null, Value::Null) => Some(Ordering::Equal),
        _ => None,
    }
}

pub(super) fn same_state(a: &Value, b: &Value) -> bool {
    ["type", "authority", "body", "metadata"].iter().all(|key| {
        if *key == "metadata"
            && [a, b].iter().all(|v| {
                v.get(key)
                    .is_none_or(|m| m.as_object().is_some_and(|o| o.is_empty()))
            })
        {
            return true;
        }
        match (a.get(key), b.get(key)) {
            (Some(l), Some(r)) => equal(l, r),
            (None, None) => true,
            _ => false,
        }
    })
}
pub(super) fn field<'a>(resource: &'a Value, path: &Value) -> Checked<Option<&'a Value>> {
    let mut parts = path.as_array().ok_or(INVALID)?.iter();
    let first = string(parts.next().ok_or(INVALID)?)?;
    if !matches!(
        first,
        "id" | "type"
            | "body"
            | "authority"
            | "metadata"
            | "provenance"
            | "createdAt"
            | "storageClass"
            | "retired"
    ) {
        return Err(INVALID);
    }
    let mut cursor = resource.get(first);
    for segment in parts {
        let key = segment.as_str().ok_or(INVALID)?;
        cursor = cursor.and_then(|value| match value {
            Value::Array(items) => key
                .parse::<usize>()
                .ok()
                .filter(|i| i.to_string() == key)
                .and_then(|i| items.get(i)),
            _ => value.get(key),
        });
    }
    Ok(cursor)
}
// Resolve only typed filter operands. An object at body.authority is ordinary data.
fn normalize_condition(scope: &super::wire_data::Scope, expr: &mut Value) -> Checked<()> {
    match expr["kind"].as_str() {
        Some("not") => normalize_condition(scope, &mut expr["condition"])?,
        Some("is-type") => {
            if let Some(authority) = expr.get_mut("type").and_then(|v| v.get_mut("authority")) {
                super::wire_ops::absolute(scope, authority)?;
            }
        }
        Some("compare") if expr["field"] == json!(["authority"]) => {
            let op = expr["op"].as_str() == Some("in");
            let operand = expr.get_mut("value").ok_or(INVALID)?;
            let vals = if op {
                operand.as_array_mut().ok_or(INVALID)?.as_mut_slice()
            } else {
                std::slice::from_mut(operand)
            };
            for v in vals.iter_mut().filter(|v| v.is_object()) {
                super::wire_ops::absolute(scope, v)?;
            }
        }
        _ => {}
    }
    Ok(())
}
pub(super) fn satisfies(
    scope: &super::wire_data::Scope,
    rep: &Value,
    filter: &Value,
) -> Checked<bool> {
    let mut accepted = true;
    for c in filter.as_array().ok_or(INVALID)? {
        let mut condition_input = c.clone();
        normalize_condition(scope, &mut condition_input)?;
        accepted &= condition(rep, &condition_input)?;
    }
    Ok(accepted)
}
fn condition(rep: &Value, c: &Value) -> Checked<bool> {
    let kind = string(&c["kind"])?;
    if kind == "not" {
        fields(c, &["kind", "condition"])?;
        return Ok(!condition(rep, &c["condition"])?);
    }
    if kind == "is-type" {
        fields(c, &["kind", "type", "match"])?;
        let reference = &c["type"];
        fields(reference, &["type", "authority"])?;
        let requested = string(&reference["type"])?;
        let current = rep["type"].as_str().unwrap_or_default();
        let authority = reference.get("authority");
        if let Some(a) = authority {
            fields(a, &["scope", "id", "rev"])?;
            string(&a["id"])?;
        }
        let exact = current == requested;
        let matches = match c.get("match").map(string).transpose()?.unwrap_or("is-a") {
            // Slash prefixes are meaningful only inside the same non-Core
            // authority. No installed Core refinements are exposed here.
            "is-a" => {
                exact
                    || (authority.is_some_and(|a| !super::wire_ops::core_authority(a))
                        && current
                            .strip_prefix(requested)
                            .is_some_and(|tail| tail.starts_with('/')))
            }
            "exact" => exact,
            _ => return Err(INVALID),
        };
        return Ok(matches && authority.is_none_or(|a| a == &rep["authority"]));
    }
    let actual = field(rep, &c["field"])?;
    let operand = || c.get("value").ok_or(INVALID);
    let contains = |needle: &Value| {
        actual
            .and_then(Value::as_array)
            .is_some_and(|values| values.iter().any(|v| equal(v, needle)))
    };
    match kind {
        "has" | "missing" => {
            fields(c, &["kind", "field"])?;
            Ok(actual.is_some() == (kind == "has"))
        }
        "compare" => {
            fields(c, &["kind", "field", "op", "value"])?;
            let expected = operand()?;
            let test = match string(&c["op"])? {
                "eq" => actual.is_some_and(|v| equal(v, expected)),
                "ne" => actual.is_some_and(|v| !equal(v, expected)),
                "in" => expected
                    .as_array()
                    .ok_or(INVALID)?
                    .iter()
                    .any(|v| actual.is_some_and(|a| equal(a, v))),
                op @ ("lt" | "le" | "gt" | "ge") => actual
                    .and_then(|v| compare(v, expected))
                    .is_some_and(|order| match op {
                        "lt" => order.is_lt(),
                        "le" => order.is_le(),
                        "gt" => order.is_gt(),
                        _ => order.is_ge(),
                    }),
                _ => return Err(INVALID),
            };
            Ok(test)
        }
        "matches" => {
            fields(c, &["kind", "field", "pattern", "using"])?;
            let pattern = c["pattern"].as_str().ok_or(INVALID)?;
            let actual = actual.and_then(Value::as_str);
            match string(&c["using"])? {
                "substring" => Ok(actual.is_some_and(|s| s.contains(pattern))),
                "glob" | "regex" => {
                    let glob;
                    let expression = if c["using"] == "glob" {
                        glob = format!(
                            "(?s)\\A{}\\z",
                            regex::escape(pattern)
                                .replace("\\*", ".*")
                                .replace("\\?", ".")
                        );
                        &glob
                    } else {
                        pattern
                    };
                    let re = regex::RegexBuilder::new(expression)
                        .size_limit(1 << 20)
                        .build()
                        .map_err(|_| INVALID)?;
                    Ok(actual.is_some_and(|s| re.is_match(s)))
                }
                _ => Err(INVALID),
            }
        }
        "contains" | "excludes" => {
            fields(c, &["kind", "field", "value"])?;
            let any = contains(operand()?);
            Ok(actual.is_some_and(Value::is_array) && (kind == "contains") == any)
        }
        "contains-any" => {
            fields(c, &["kind", "field", "values"])?;
            Ok(c["values"].as_array().ok_or(INVALID)?.iter().any(contains))
        }
        _ => Err(INVALID),
    }
}

/// Only writer-controlled members are present in this view. Validate both
/// endpoints of a move/copy even if the patch would leave the resource intact.
pub(super) fn patch(rep: &Value, patch: &Value) -> Checked<Value> {
    let mut state = authored(rep);
    let ops = patch.as_array().ok_or(BAD)?;
    if ops.len() > 1024 {
        return Err(Fault(400, "limit-exceeded"));
    }
    for op in ops {
        let kind = op["op"].as_str().ok_or(BAD)?;
        for key in ["path", "from"] {
            if key == "from" && !matches!(kind, "copy" | "move") {
                continue;
            }
            let path = op[key].as_str().ok_or(BAD)?;
            if !["/type", "/authority", "/metadata", "/body"]
                .iter()
                .any(|name| {
                    path == *name || path.strip_prefix(name).is_some_and(|p| p.starts_with('/'))
                })
            {
                return Err(INVALID);
            }
        }
        let path = op["path"].as_str().ok_or(BAD)?;
        if kind == "test" {
            if !equal(
                state.pointer(path).ok_or(UNMET)?,
                op.get("value").ok_or(BAD)?,
            ) {
                return Err(UNMET);
            }
        } else {
            let instruction: json_patch::PatchOperation =
                serde_json::from_value(op.clone()).map_err(|_| BAD)?;
            json_patch::patch(&mut state, &[instruction]).map_err(|_| INVALID)?;
        }
    }
    Ok(state)
}
pub(super) fn authored(rep: &Value) -> Value {
    let mut result = json!({});
    for key in ["type", "authority", "metadata", "body"] {
        if let Some(v) = rep.get(key) {
            result[key] = v.clone();
        }
    }
    result
}

#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Selector {
    include: Option<Vec<String>>,
    omit: Vec<String>,
    expand: Vec<String>,
}
impl Selector {
    pub fn requires_expansion(&self) -> bool {
        !self.expand.is_empty()
    }

    pub fn from_params(params: &crate::wire::Params) -> Checked<Self> {
        let list = |key: &str| {
            params
                .get(key)
                .map(|text| text.split(',').map(ToString::to_string).collect())
        };
        let mut selector = if let Some(encoded) = params.get("select") {
            if ["include", "omit", "expand"]
                .iter()
                .any(|key| params.contains_key(*key))
            {
                return Err(INVALID);
            }
            let parsed = crate::wire::parse(encoded.as_bytes()).map_err(|_| INVALID)?;
            if !parsed.is_object()
                || parsed
                    .as_object()
                    .is_some_and(|m| m.values().any(|v| !v.is_array()))
            {
                return Err(INVALID);
            }
            serde_json::from_value(parsed).map_err(|_| INVALID)?
        } else {
            Self {
                include: list("include"),
                omit: list("omit").unwrap_or_default(),
                expand: list("expand").unwrap_or_default(),
            }
        };
        for pointer in selector
            .include
            .iter_mut()
            .flatten()
            .chain(&mut selector.omit)
        {
            if !pointer.is_empty() && !pointer.starts_with('/') {
                pointer.insert(0, '/');
            }
            if pointer
                .split('~')
                .skip(1)
                .any(|s| !s.starts_with(['0', '1']))
                || pointer.matches('/').count() > 64
            {
                return Err(INVALID);
            }
        }
        if selector
            .expand
            .iter()
            .any(|v| !matches!(v.as_str(), "source" | "target" | "authority"))
        {
            return Err(INVALID);
        }
        Ok(selector)
    }
    fn subtree(&self, value: &Value, path: &str, keep: bool) -> Option<Value> {
        if self.omit.iter().any(|key| key == path) {
            return None;
        }
        let keep = keep
            || self
                .include
                .as_ref()
                .is_none_or(|fields| fields.iter().any(|v| v == path));
        let nested = self.include.as_ref().is_some_and(|members| {
            members
                .iter()
                .any(|m| m.strip_prefix(path).is_some_and(|p| p.starts_with('/')))
        });
        if !keep && !nested {
            return None;
        }
        let project = |k: &str, v: &Value| {
            self.subtree(
                v,
                &format!("{path}/{}", k.replace('~', "~0").replace('/', "~1")),
                keep,
            )
        };
        match value {
            Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (key, v) in map {
                    if let Some(child) = project(key, v) {
                        out.insert(key.clone(), child);
                    }
                }
                (keep || !out.is_empty()).then_some(Value::Object(out))
            }
            Value::Array(input) => {
                let values: Vec<_> = input
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, v)| project(&idx.to_string(), v))
                    .collect();
                (keep || !values.is_empty()).then_some(Value::Array(values))
            }
            _ => keep.then(|| value.clone()),
        }
    }
    pub fn apply(&self, mut resource: Value) -> Value {
        if self.include.is_none() && self.omit.is_empty() {
            return resource;
        }
        let mut projected = self
            .subtree(&resource, "", false)
            .unwrap_or_else(|| json!({}));
        for essential in ["type", "id"] {
            projected[essential] = resource[essential].take();
        }
        projected
    }
    pub async fn expand(
        &self,
        mut resource: Value,
        scope: &super::wire_data::Scope,
        service: &crate::Provider,
    ) -> Checked<Value> {
        for key in &self.expand {
            let Some(reference) = resource
                .get(key)
                .cloned()
                .or_else(|| resource["body"].get(key).cloned())
            else {
                continue;
            };
            if !reference.is_object()
                || !reference["scope"].is_null() && reference["scope"] != scope.address
            {
                continue;
            }
            if let Some(name) = reference["id"].as_str()
                && let Some(rep) = scope.read(service, name, reference["rev"].as_str()).await?
            {
                if key == "authority" {
                    resource[key] = rep;
                } else {
                    resource["body"][key] = rep;
                }
            }
        }
        Ok(self.apply(resource))
    }
}
