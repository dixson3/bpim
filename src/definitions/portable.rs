//! The mounted dialect shares the native graph checker, never the native capability.
use super::*;

pub const PROFILE: &str = "bpim.mounted-process/1";
pub const FORMAT: &str = "mounted-process-edn";
pub const PLAN: &str = "mounted-plan-edn";
/// Client-side compatibility check. No part of the mounted dialect is inferred
/// from successful negotiation of the native format.
pub fn supports(cap: &Value, scope: &str) -> bool {
    cap["profile"] == PROFILE
        && cap["scope"] == scope
        && cap["target"] == "process"
        && cap["format"] == FORMAT
        && cap["plan_format"] == PLAN
        && cap["attempts"] == 2
        && cap["maxBytes"] == MAX_BYTES
        && FEATURES.iter().all(|feature| {
            cap["features"]
                .as_array()
                .is_some_and(|items| items.contains(&json!(feature)))
        })
}
pub const FEATURES: [&str; 5] = ["plan", "process", "role-reference", "accepts", "projection"];

pub fn validate(request: &Definition) -> Result<Value> {
    if request.format != FORMAT && request.format != PLAN {
        return super::validate(request);
    }
    alias(&request.name, "name")?;
    check(
        (1..=512).contains(&request.source_id.chars().count())
            && !request.source_id.contains('\0')
            && !request.source.contains('\0')
            && request.source.len() <= MAX_BYTES,
        "source",
        "invalid-source",
    )?;
    let doc = reader::parse(&request.source, &request.format)?;
    let graph = if request.format == PLAN {
        plan(&doc)?
    } else {
        native(&doc, true)?
    };
    Ok(
        json!({"profile":PROFILE,"format":request.format,"source_id":request.source_id,"source":request.source,"digest":format!("{:x}",Sha256::digest(request.source.as_bytes())),"graph":graph}),
    )
}

fn declarations(node: &Node, output: bool) -> Result<Value> {
    let Node::Map(entries) = node else {
        return Err(bad("fields", "expected-map"));
    };
    check((1..=32).contains(&entries.len()), "fields", "field-limit")?;
    let mut fields = json!({});
    for (key, spec) in entries {
        let name = alias(
            key.strip_prefix(':')
                .ok_or_else(|| bad("field", "expected-keyword"))?,
            "field",
        )?;
        let data = if output {
            spec.fields(name, &["type", "from"], &[])?
        } else {
            spec.fields(name, &["type"], &["required"])?
        };
        let ty = data["type"].keyword(name)?;
        check(
            matches!(ty, "string" | "array" | "boolean" | "integer" | "object"),
            name,
            "unsupported-type",
        )?;
        if output {
            fields[name] = json!({"type":ty,"from":alias(data["from"].keyword(name)?,name)?});
        } else {
            let required = match data.get("required") {
                None => false,
                Some(Node::Bool(v)) => *v,
                _ => return Err(bad(name, "expected-boolean")),
            };
            fields[name] = json!({"type":ty,"required":required});
        }
    }
    Ok(fields)
}

pub(super) fn task(node: &Node, name: &str) -> Result<Value> {
    let fields = node.fields(name, &["title", "executor", "accepts"], &[])?;
    let executor = fields["executor"].fields(name, &["kind", "role"], &[])?;
    let role = executor["role"].string(name)?;
    check(
        executor["kind"].keyword(name)? == "agent"
            && role.len() <= 256
            && role.split('/').all(|component| {
                !matches!(component, "" | "." | "..")
                    && component
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            }),
        name,
        "invalid-role",
    )?;
    Ok(
        json!({"kind":"task","title":fields["title"].string(name)?,"executor":{"kind":"agent","role":role},"accepts":declarations(fields["accepts"],false)?}),
    )
}
pub(super) fn outputs(node: &Node) -> Result<Value> {
    declarations(node.fields("end", &["outputs"], &[])?["outputs"], true)
}

pub(crate) fn project(node: &Value, outputs: &Value, values: &Value) -> Result<Value> {
    let accepted = node["accepts"].as_object().ok_or(Error::Invalid)?;
    let given = values.as_object().ok_or(Error::Invalid)?;
    check(
        given.keys().all(|k| accepted.contains_key(k)),
        "result",
        "undeclared-output",
    )?;
    for (name, spec) in accepted {
        let Some(v) = given.get(name) else {
            check(spec["required"] != true, name, "missing-output")?;
            continue;
        };
        let ok = match spec["type"].as_str() {
            Some("string") => v.is_string(),
            Some("array") => v.is_array(),
            Some("boolean") => v.is_boolean(),
            Some("integer") => v.is_i64(),
            Some("object") => v.is_object(),
            _ => false,
        };
        check(ok, name, "wrong-output-type")?;
    }
    let mut projected = json!({});
    for (name, spec) in outputs.as_object().ok_or(Error::Invalid)? {
        if spec["from"] == node["id"] {
            projected[name] = given
                .get(name)
                .ok_or_else(|| bad(name, "missing-projection"))?
                .clone();
        }
    }
    Ok(projected)
}

/// Flat leaf plans explicitly name the logical process mount. The owner of the
/// case still has to publish and approve the revision containing this data.
fn plan(root: &Node) -> Result<Value> {
    let document = root.form("pim", 3, 3)?;
    let h = document[1].fields("pim", &["format", "version", "role", "id"], &[])?;
    check(
        h["format"].keyword("format")? == "pim/document"
            && matches!(h["version"], Node::Integer(1))
            && h["role"].keyword("role")? == "definition",
        "plan",
        "invalid-document",
    )?;
    let ns = document[2].form("namespace", 4, 4)?;
    check(
        ns[2].fields("namespace", &["app"], &[])?["app"].symbol("app")? == "issue",
        "namespace",
        "unsupported-app",
    )?;
    let epic = ns[3].form("epic", 4, 67)?;
    let fields = epic[2].fields("epic", &["title"], &["description"])?;
    let mut issues = json!({});
    for child in &epic[3..] {
        let task = child.form("issue", 3, 3)?;
        let name = alias(task[1].symbol("issue")?, "issue")?;
        check(issues.get(name).is_none(), name, "duplicate-id")?;
        let data = task[2].fields(
            name,
            &["title", "process", "hook"],
            &["description", "acceptance"],
        )?;
        let mount = data["process"].string(name)?;
        check(
            !mount.is_empty()
                && mount.len() <= 512
                && !mount.split('/').any(|v| matches!(v, "" | "." | "..")),
            name,
            "invalid-mount",
        )?;
        issues[name] = json!({"title":data["title"].string(name)?,"process":mount,"hook":alias(data["hook"].string(name)?,name)?});
        for field in ["description", "acceptance"] {
            if let Some(v) = data.get(field) {
                issues[name][field] = json!(v.string(field)?);
            }
        }
    }
    let mut body = json!({"document":h["id"].string("id")?,"namespace":alias(ns[1].symbol("namespace")?,"namespace")?,"epic":alias(epic[1].symbol("epic")?,"epic")?,"title":fields["title"].string("title")?,"issues":issues});
    if let Some(description) = fields.get("description") {
        body["description"] = json!(description.string("description")?);
    }
    Ok(body)
}
