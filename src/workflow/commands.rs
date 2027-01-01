//! Strict wire grammar. Only the typed reference positions are canonicalized;
//! arbitrary evidence and revision data are opaque, including embedded scope keys.
use super::*;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn validate_key(key: &str) -> Result<()> {
    flag(
        valid(key, 200)
            && key.trim() == key
            && key.bytes().all(|c| c == b' ' || c.is_ascii_graphic()),
    )
}
fn local(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
fn fields(v: &Value, keys: &str) -> Result<()> {
    let m = v.as_object().ok_or(Error::Invalid)?;
    flag(
        m.len() == keys.split_whitespace().count()
            && keys.split_whitespace().all(|k| m.contains_key(k)),
    )
}
pub(super) fn normalize_pin(v: &mut Value, address: (&str, Option<&str>)) -> Result<()> {
    if let Some(scope) = v.get("scope") {
        flag(valid(string(scope)?, 2000))?;
        if scope != address.0 && address.1 != Some(string(scope)?) {
            return Err(Error::Missing);
        }
        v.as_object_mut().unwrap().remove("scope");
    }
    fields(v, "id rev")?;
    static INTERNAL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:workflow/active-plan|(?:proposal|evidence|bound)/[0-9a-f-]{36}|definition/[A-Za-z][A-Za-z0-9_-]{0,63})$").unwrap()
    });
    let id = string(&v["id"])?;
    flag((local(id) || INTERNAL.is_match(id)) && valid(string(&v["rev"])?, 200))
}
fn pins(v: &mut Value, address: (&str, Option<&str>)) -> Result<()> {
    for p in v.as_array_mut().ok_or(Error::Invalid)? {
        normalize_pin(p, address)?
    }
    Ok(())
}
fn lease(a: &Value) -> Result<()> {
    let attempt = string(&a["attempt_id"])?
        .strip_prefix("attempt/")
        .ok_or(Error::Invalid)?;
    flag(
        Uuid::parse_str(attempt).is_ok_and(|id| id.to_string() == attempt)
            && local(string(&a["occurrence_id"])?)
            && valid(string(&a["token"])?, 200),
    )
}
pub(super) fn validate_submission(s: &mut Value, address: (&str, Option<&str>)) -> Result<()> {
    fields(s, "verdict commit evidence refs amendment")?;
    let commit = string(&s["commit"])?;
    flag(
        matches!(commit.len(), 40 | 64)
            && commit
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
    )?;
    flag(matches!(s["verdict"].as_str(), Some("passed" | "failed")) && s["evidence"].is_object())?;
    pins(&mut s["refs"], address)?;
    if !s["amendment"].is_null() {
        flag(s["verdict"] == "failed")?;
        let amend = &mut s["amendment"];
        fields(amend, "plan fix retest")?;
        flag(local(string(&amend["fix"])?) && local(string(&amend["retest"])?))?;
        normalize_pin(&mut amend["plan"], address)?;
    }
    Ok(())
}
fn validate_gates(a: &Value) -> Result<()> {
    let gates = a["gates"].as_object().ok_or(Error::Invalid)?;
    flag(gates.contains_key(string(&a["plan_gate"])?))?;
    for (name, gate) in gates {
        flag(local(name))?;
        fields(gate, "required approvers")?;
        let names = array(&gate["approvers"])?;
        let required = gate["required"].as_bool().ok_or(Error::Invalid)?;
        flag(!required || !names.is_empty())?;
        let mut unique = BTreeSet::new();
        for name in names {
            let p = string(name)?;
            flag(valid(p, 200) && unique.insert(p))?;
        }
    }
    Ok(())
}
pub(crate) fn clean(v: &Value) -> Result<()> {
    let mut queue = vec![(v, 0)];
    while let Some((item, depth)) = queue.pop() {
        flag(depth < 96)?;
        match item {
            Value::String(s) => flag(!s.contains('\0'))?,
            Value::Array(a) => queue.extend(a.iter().map(|v| (v, depth + 1))),
            Value::Object(m) => {
                for (k, v) in m {
                    flag(!k.contains('\0'))?;
                    queue.push((v, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}
pub(super) fn normalize(op: &str, mut a: Value, address: (&str, Option<&str>)) -> Result<Value> {
    let keys = match op {
        "grant-worker" => "worker",
        "put-revision" => "id kind body",
        "create-occurrence" => "id plan inputs guidance",
        "add-dependency" => "dependent prerequisite",
        "claim" => "occurrence duration_seconds",
        "heartbeat" => "occurrence_id attempt_id token duration_seconds",
        "release" => "occurrence_id attempt_id token",
        "complete" => "occurrence_id attempt_id token submission",
        "configure-policy" => "gates plan_gate legacy_base",
        "propose-plan" => "base plan",
        "decide-plan" => "base proposal decision",
        "publish-definition" => "name source_id format source",
        "invoke-definition" => "definition plan target bindings",
        _ => return Err(Error::Missing),
    };
    if op == "publish-definition" {
        fields(&a, keys).map_err(|_| definitions::bad("arguments", "invalid-arguments"))?;
        flag(keys.split_whitespace().all(|k| a[k].is_string()))
            .map_err(|_| definitions::bad("arguments", "expected-text"))?;
        return Ok(a);
    }
    fields(&a, keys)?;
    clean(&a)?;
    for key in ["id", "dependent", "prerequisite"] {
        if let Some(value) = a.get(key) {
            flag(local(string(value)?))?
        }
    }
    for k in ["plan", "base", "proposal", "definition", "occurrence"] {
        if let Some(v) = a.get_mut(k) {
            normalize_pin(v, address)?
        }
    }
    if let Some(n) = a.get("duration_seconds") {
        flag(n.as_u64().is_some_and(|n| (1..=3600).contains(&n)))?
    }
    if a.get("token").is_some() {
        lease(&a)?
    }
    match op {
        "grant-worker" => flag(valid(string(&a["worker"])?, 200))?,
        "put-revision" => {
            flag(
                a["body"].is_object()
                    && matches!(a["kind"].as_str(), Some("plan" | "input" | "guidance")),
            )?;
            if a["kind"] == "plan"
                && let Some(refs) = a["body"].get_mut("formula_pins")
            {
                pins(refs, address).map_err(|e| match e {
                    Error::Invalid => Error::Parameter("invalid-formula-pins"),
                    _ => e,
                })?;
                let mut seen = BTreeSet::new();
                for pin in array(refs)? {
                    if !seen.insert((string(&pin["id"])?, string(&pin["rev"])?)) {
                        return Err(Error::Parameter("invalid-formula-pins"));
                    }
                }
            }
        }
        "create-occurrence" => {
            pins(&mut a["inputs"], address)?;
            pins(&mut a["guidance"], address)?
        }
        "complete" => validate_submission(&mut a["submission"], address)?,
        "configure-policy" => {
            validate_gates(&a)?;
            if !a["legacy_base"].is_null() {
                normalize_pin(&mut a["legacy_base"], address)?
            }
        }
        "decide-plan" => flag(matches!(a["decision"].as_str(), Some("approve" | "reject")))?,
        "invoke-definition" => {
            flag(definitions::TARGETS.contains(&string(&a["target"])?))?;
            flag(
                a["bindings"]
                    .as_object()
                    .is_some_and(|m| m.values().all(Value::is_string)),
            )?
        }
        _ => {}
    }
    Ok(a)
}
