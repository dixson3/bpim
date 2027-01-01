//! The mounted dialect shares the native graph checker, never the native capability.
use super::*;

pub const PROFILE: &str = "bpim.mounted-process/1";
pub const FORMAT: &str = "mounted-process-edn";
pub const CASEFILE: &str = "casefile-process-edn";
pub const CASEFILE_PLAN: &str = "casefile-plan-edn";
pub const CASEFILE_PROFILE: &str = "bpim.casefile-process/1";
pub const CASEFILE_FEATURES: [&str; 3] = [
    "role-reference",
    "independent-accepts",
    "independent-projection",
];
pub fn supports_casefile(cap: &Value, scope: &str) -> bool {
    cap["profile"] == CASEFILE_PROFILE
        && cap["scope"] == scope
        && cap["format"] == CASEFILE
        && cap["plan_format"] == CASEFILE_PLAN
        && cap["target"] == "process"
        && cap["maxBytes"] == MAX_BYTES
        && cap["attempts"] == 2
        && cap["features"] == json!(CASEFILE_FEATURES)
}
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

/// Resolve only a declared process, including when the source has a single graph.
/// The caller supplies the immutable edition, never a mutable definition head.
pub(crate) fn select_process<'a>(edition: &'a Value, selector: &str) -> Result<&'a Value> {
    check(
        edition["profile"] == CASEFILE_PROFILE && edition["format"] == CASEFILE,
        "format",
        "expected-casefile-process",
    )?;
    let source = &edition["graph"];
    let graph = match source.get("processes") {
        Some(processes) => processes
            .get(selector)
            .ok_or_else(|| bad("selector", "unknown-process"))?,
        None => source,
    };
    check(
        graph["provenance"]["process"] == selector,
        "selector",
        "unknown-process",
    )?;
    Ok(graph)
}

pub fn validate(request: &Definition) -> Result<Value> {
    if !matches!(
        request.format.as_str(),
        FORMAT | PLAN | CASEFILE | CASEFILE_PLAN
    ) {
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
    let graph = if matches!(request.format.as_str(), PLAN | CASEFILE_PLAN) {
        plan(&doc, request.format == CASEFILE_PLAN)?
    } else {
        native(&doc, &request.format)?
    };
    Ok(
        json!({"profile":if matches!(request.format.as_str(),CASEFILE | CASEFILE_PLAN) { CASEFILE_PROFILE } else { PROFILE },"format":request.format,"source_id":request.source_id,"source":request.source,"digest":format!("{:x}",Sha256::digest(request.source.as_bytes())),"graph":graph}),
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

pub(super) fn task(node: &Node, name: &str, independent: bool) -> Result<Value> {
    let fields = node.fields(
        name,
        &["title", "executor"],
        if independent {
            &["accepts", "required", "max_cycles", "rework"]
        } else {
            &["accepts"]
        },
    )?;
    let accepts = match fields.get("accepts") {
        Some(spec) => declarations(spec, false)?,
        None if independent => Value::Null,
        None => return Err(bad(name, "missing-accepts")),
    };
    let mut policy = json!({});
    if let Some(value) = fields.get("required") {
        let Node::Bool(required) = value else {
            return Err(bad(name, "invalid-required"));
        };
        policy["required"] = json!(required);
    }
    let cycles = if let Some(spec) = fields.get("rework") {
        check(!fields.contains_key("max_cycles"), name, "ambiguous-cycles")?;
        Some(spec.fields(name, &["max_cycles"], &[])?["max_cycles"])
    } else {
        fields.get("max_cycles").copied()
    };
    if let Some(value) = cycles {
        check(
            matches!(value, Node::Integer(0)),
            name,
            "unsupported-cycles",
        )?;
        if fields.contains_key("rework") {
            policy["rework"] = json!({"max_cycles":0});
        } else {
            policy["max_cycles"] = json!(0);
        }
    }
    let executor = fields["executor"].fields(name, &["kind"], &["role"])?;
    let kind = executor["kind"].keyword(name)?;
    // A policy-bound human action need not refer to a role document. Preserve
    // the declaration exactly: a missing role is distinct from an invalid role.
    let mut assignment = json!({"kind":kind});
    if let Some(value) = executor.get("role") {
        let role = value.string(name)?;
        check(
            (kind == "agent" || (independent && kind == "observer"))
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
        assignment["role"] = json!(role);
    } else {
        check(independent && kind == "observer", name, "missing-field")?;
    }
    let mut task = json!({"kind":"task","title":fields["title"].string(name)?,"executor":assignment,"accepts":accepts});
    if independent {
        task["policy"] = policy;
    }
    Ok(task)
}
/// Explicit step policy takes precedence. A nested zero-cycle declaration
/// can instead be made mandatory by a revision-pinned review binding on the active plan.
pub(crate) fn mandatory_review(task: &Value, binding: &Value) -> bool {
    let policy = &task["policy"];
    task["executor"]["kind"] == "agent"
        && (policy["required"] == true && policy["max_cycles"] == 0
            || policy["rework"]["max_cycles"] == 0
                && (policy["required"] == true
                    || (policy.get("required").is_none() && binding["required"] == true)))
}

pub(super) fn outputs(node: &Node) -> Result<Value> {
    declarations(node.fields("end", &["outputs"], &[])?["outputs"], true)
}

pub(crate) fn project(node: &Value, outputs: &Value, values: &Value) -> Result<Value> {
    let accepted = node["accepts"].as_object();
    let given = values.as_object().ok_or(Error::Invalid)?;
    check(
        accepted.is_none_or(|schema| given.keys().all(|k| schema.contains_key(k))),
        "result",
        "undeclared-output",
    )?;
    for (name, spec) in accepted.into_iter().flatten() {
        let Some(v) = given.get(name) else {
            check(spec["required"] != true, name, "missing-output")?;
            continue;
        };
        check(matches_type(spec, v), name, "wrong-output-type")?;
    }
    let mut projected = json!({});
    for (name, spec) in outputs.as_object().ok_or(Error::Invalid)? {
        if spec["from"] == node["id"] {
            let value = given
                .get(name)
                .ok_or_else(|| bad(name, "missing-projection"))?;
            check(matches_type(spec, value), name, "wrong-output-type")?;
            projected[name] = value.clone();
        }
    }
    Ok(projected)
}
fn matches_type(spec: &Value, v: &Value) -> bool {
    match spec["type"].as_str() {
        Some("string") => v.is_string(),
        Some("array") => v.is_array(),
        Some("boolean") => v.is_boolean(),
        Some("integer") => v.is_i64(),
        Some("object") => v.is_object(),
        _ => false,
    }
}

/// Flat leaf plans explicitly name the logical process mount. The owner of the
/// case still has to publish and approve the revision containing this data.
fn plan(root: &Node, siblings: bool) -> Result<Value> {
    let document = root.form("pim", 3, 3)?;
    let h = document[1].fields("pim", &["format", "version", "role", "id"], &[])?;
    check(
        h["format"].keyword("format")? == "pim/document"
            && matches!(h["version"], Node::Integer(1))
            && h["role"].keyword("role")? == "definition",
        "plan",
        "invalid-document",
    )?;
    let ns = document[2].form(
        "namespace",
        if siblings { 6 } else { 4 },
        if siblings { 6 } else { 4 },
    )?;
    check(
        ns[2].fields("namespace", &["app"], &[])?["app"].symbol("app")? == "issue",
        "namespace",
        "unsupported-app",
    )?;
    if siblings {
        let mut issues = json!({});
        for child in &ns[3..5] {
            let task = child.form("issue", 3, 3)?;
            let name = alias(task[1].symbol("issue")?, "issue")?;
            check(issues.get(name).is_none(), name, "duplicate-id")?;
            let data = task[2].fields(name, &["title"], &["description", "acceptance"])?;
            issues[name] = json!({"title":data["title"].string(name)?});
            for field in ["description", "acceptance"] {
                if let Some(value) = data.get(field) {
                    issues[name][field] = json!(value.string(field)?);
                }
            }
        }
        let edge = ns[5].form("depends-on", 4, 4)?;
        let id = alias(edge[1].symbol("dependency")?, "dependency")?;
        let dependent = edge[2].symbol("dependent")?;
        let owner = edge[3].symbol("owner")?;
        check(
            owner != dependent
                && issues.get(owner).is_some()
                && issues.get(dependent).is_some()
                && issues.get(id).is_none(),
            "dependency",
            "invalid-dependency",
        )?;
        return Ok(
            json!({"document":h["id"].string("id")?,"namespace":alias(ns[1].symbol("namespace")?,"namespace")?,"issues":issues,"dependency":{"id":id,"dependent":dependent,"owner":owner}}),
        );
    }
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

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn approval_is_not_an_agent_role() {
        let build = |source: &str, independent| {
            let node = reader::parse(source, CASEFILE)?;
            task(&node, "safety", independent)
        };
        let input = r#"{:title "Original audit" :executor {:kind :observer}}"#;
        let step = build(input, true).unwrap();
        assert_eq!(step["executor"], json!({"kind":"observer"}));
        assert!(!mandatory_review(&step, &json!({"required":true})));
        for bad_input in [
            r#"{:title "Work" :executor {:kind :agent}}"#,
            r#"{:title "Work" :executor {:kind :observer :role "../escape"}}"#,
            r#"{:title "Work" :executor {:kind :observer :role nil}}"#,
            r#"{:title "Work" :executor {:kind :observer :name "made-up"}}"#,
        ] {
            assert!(build(bad_input, true).is_err());
        }
        assert!(build(input, false).is_err());
    }

    #[test]
    fn bounded_review_needs_a_real_mandate() {
        let step = |policy: &str| {
            let source = format!(
                r#"{{:title "Public quality check" :executor {{:kind :agent :role "roles/audit.md"}} {policy}}}"#
            );
            task(&reader::parse(&source, CASEFILE)?, "audit", true)
        };
        let bounded = step(":rework {:max_cycles 0}").unwrap();
        let grant = json!({"required":true});
        assert!(mandatory_review(&bounded, &grant));
        assert!(bounded["policy"].get("required").is_none());
        for invalid in [
            json!({}),
            json!({"required":false}),
            json!({"required":"true"}),
        ] {
            assert!(!mandatory_review(&bounded, &invalid));
        }
        for unapproved in [
            ":required false :rework {:max_cycles 0}",
            ":max_cycles 0",
            ":required true",
            "",
        ] {
            assert!(!mandatory_review(&step(unapproved).unwrap(), &grant));
        }
        for invalid in [
            ":rework {:max_cycles 1}",
            ":rework {:max_cycles 0 :ignored true}",
            ":max_cycles 0 :rework {:max_cycles 0}",
            ":rework {}",
        ] {
            assert!(step(invalid).is_err());
        }
    }
}
