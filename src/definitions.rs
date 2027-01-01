//! The data-only definition profile shared by validation, publication and execution.
use crate::{Error, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::LazyLock,
};
pub mod portable;
mod reader;
use reader::Node;

pub const PROFILE: &str = "bpim.workflow-definitions/1";
pub const FORMATS: [&str; 3] = ["beads-toml", "beads-edn", "pim-process-edn"];
pub const TARGETS: [&str; 2] = ["issue-graph", "process"];
pub const COMPILER: &str = "bpim.process-template/1";
pub const MAX_BYTES: usize = 256 * 1024;
pub const MAX_WIRE: usize = 6 * MAX_BYTES + 8192;
pub const MAX_RENDER: usize = 1024 * 1024;
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    pub name: String,
    pub source_id: String,
    pub format: String,
    pub source: String,
}
pub fn profile(address: &str) -> Value {
    json!({"profile":PROFILE,"formats":FORMATS,"targets":TARGETS,"scope":address,"operations":["validate","publish-definition","pinned-show","invoke-definition"]})
}
pub fn supports(cap: &Value, scope: &str, format: &str, target: Option<&str>) -> bool {
    let has = |k: &str, v: &str| cap[k].as_array().is_some_and(|a| a.iter().any(|x| x == v));
    cap["profile"] == PROFILE
        && cap["scope"] == scope
        && FORMATS.contains(&format)
        && has("formats", format)
        && ["publish-definition", "pinned-show", "validate"]
            .iter()
            .all(|op| has("operations", op))
        && target.is_none_or(|t| {
            TARGETS.contains(&t) && has("targets", t) && has("operations", "invoke-definition")
        })
}
pub(crate) fn bad(field: &str, cause: &str) -> Error {
    Error::Definition {
        field: field.to_owned(),
        cause: cause.to_owned(),
    }
}
fn check(ok: bool, field: &str, cause: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(bad(field, cause)) }
}
fn alias<'a>(name: &'a str, field: &str) -> Result<&'a str> {
    check(name.len() <= 64 && part(name), field, "invalid-alias")?;
    Ok(name)
}
fn part(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
fn declarations(node: Option<&&Node>, native: bool) -> Result<Value> {
    let mut parameters = json!({});
    let Some(Node::Map(vars)) = node else {
        check(node.is_none(), "parameters", "expected-map")?;
        return Ok(parameters);
    };
    for (key, v) in vars {
        let name = if native {
            key.strip_prefix(':')
                .ok_or_else(|| bad("parameters", "expected-keyword"))?
        } else {
            key
        };
        let name = alias(name, "parameters")?;
        let field = format!("parameters.{name}");
        let spec = v.fields(
            &field,
            if native { &["type"] } else { &[] },
            &["required", "default"],
        )?;
        if native {
            check(
                spec["type"].keyword(&field)? == "string",
                &field,
                "unsupported-type",
            )?;
        }
        check(
            spec.contains_key("required") != spec.contains_key("default"),
            &field,
            "required-or-default",
        )?;
        let mut param = json!({"type":"string","locator":format!("{}.{name}",if native{"parameters"}else{"vars"}),"uses":[]});
        if let Some(r) = spec.get("required") {
            check(
                matches!(r, Node::Bool(true)),
                &field,
                "expected-required-true",
            )?;
            param["required"] = json!(true)
        } else {
            param["default"] = json!(spec["default"].string(&field)?)
        }
        parameters[name] = param;
    }
    Ok(parameters)
}
static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\{([^{}]*)\}\}").unwrap());
fn template<'a>(params: &mut Value, value: &'a str, field: &str) -> Result<&'a str> {
    let residue = PLACEHOLDER.replace_all(value, "");
    check(
        !residue.contains("{{") && !residue.contains("}}"),
        field,
        "malformed-interpolation",
    )?;
    for captures in PLACEHOLDER.captures_iter(value) {
        let name = &captures[1];
        let uses = params
            .get_mut(name)
            .ok_or_else(|| bad(field, "unknown-variable"))?["uses"]
            .as_array_mut()
            .unwrap();
        uses.push(json!(field));
    }
    Ok(value)
}
fn beads(root: &Node) -> Result<Value> {
    let fields = root.fields(
        "source",
        &["formula", "version", "type", "steps"],
        &["description", "vars"],
    )?;
    check(
        matches!(fields["version"], Node::Integer(1)),
        "version",
        "unsupported-version",
    )?;
    check(
        fields["type"].string("type")? == "workflow",
        "type",
        "unsupported-type",
    )?;
    let formula = alias(fields["formula"].string("formula")?, "formula")?;
    let mut params = declarations(fields.get("vars"), false)?;
    let description = template(
        &mut params,
        fields
            .get("description")
            .map_or(Ok(""), |n| n.string("description"))?,
        "description",
    )?;
    let entries = fields["steps"].items("steps")?;
    check(!entries.is_empty(), "steps", "expected-nonempty-vector")?;
    let mut steps = vec![];
    let mut edges = vec![];
    let mut degree = BTreeMap::new();
    let mut dependents = BTreeMap::<&str, Vec<&str>>::new();
    for entry in entries {
        let step = entry.fields("steps", &["id", "title"], &["description", "needs"])?;
        let name = alias(step["id"].string("steps.id")?, "steps.id")?;
        let title = template(
            &mut params,
            step["title"].string(name)?,
            &format!("{name}.title"),
        )?;
        let desc = template(
            &mut params,
            step.get("description").map_or(Ok(""), |n| n.string(name))?,
            &format!("{name}.description"),
        )?;
        let mut needs = vec![];
        let mut seen = BTreeSet::new();
        for (i, n) in step
            .get("needs")
            .map_or(Ok(&[][..]), |n| n.items(name))?
            .iter()
            .enumerate()
        {
            let dep = alias(n.string(name)?, name)?;
            check(seen.insert(dep), name, "duplicate-edge")?;
            needs.push(dep);
            dependents.entry(dep).or_default().push(name);
            edges.push(json!({"from":dep,"to":name,"locator":format!("{name}.needs[{i}]")}));
        }
        check(
            degree.insert(name, needs.len()).is_none(),
            name,
            "duplicate-id",
        )?;
        steps
            .push(json!({"id":name,"title":title,"description":desc,"needs":needs,"locator":name}));
    }
    check(
        dependents.keys().all(|name| degree.contains_key(name)),
        "steps",
        "unknown-prerequisite",
    )?;
    let mut ready = degree
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(&id, _)| id)
        .collect::<VecDeque<_>>();
    let mut count = 0;
    while let Some(id) = ready.pop_front() {
        count += 1;
        for next in dependents.get(id).into_iter().flatten() {
            let n = degree.get_mut(next).unwrap();
            *n -= 1;
            if *n == 0 {
                ready.push_back(next)
            }
        }
    }
    check(count == steps.len(), "steps", "cycle")?;
    Ok(
        json!({"steps":steps,"parameters":params,"description":description,"provenance":{"formula":formula},"edges":edges}),
    )
}

fn native(root: &Node, format: &str) -> Result<Value> {
    let mounted = matches!(format, portable::FORMAT | portable::CASEFILE);
    let independent = format == portable::CASEFILE;
    let doc = root.form("pim", 3, 3)?;
    let h = doc[1].fields("pim", &["format", "version", "role", "id"], &[])?;
    check(
        h["format"].keyword("format")? == "pim/document"
            && h["role"].keyword("role")? == "definition",
        "pim",
        "unsupported-document",
    )?;
    check(
        matches!(h["version"], Node::Integer(1)),
        "version",
        "unsupported-version",
    )?;
    let doc_id = h["id"].string("pim.id")?;
    let count = if independent { 5 } else { 4 };
    let ns = doc[2].form("namespace", 4, count)?;
    let namespace = ns[1].symbol("namespace")?;
    check(
        namespace.split('.').all(part) && !namespace.ends_with(".lock"),
        "namespace",
        "invalid-namespace",
    )?;
    check(
        ns[2].fields("namespace", &["app"], &[])?["app"].symbol("app")? == "process",
        "namespace.app",
        "unsupported-app",
    )?;
    if ns.len() == 5 {
        let mut processes = json!({});
        for source in &ns[3..] {
            let graph = process_graph(source, doc_id, namespace, mounted, independent)?;
            let selector = graph["provenance"]["process"]
                .as_str()
                .ok_or(Error::Invalid)?;
            check(
                processes.get(selector).is_none(),
                selector,
                "duplicate-process",
            )?;
            processes[selector] = graph.clone();
        }
        return Ok(json!({"processes": processes}));
    }
    process_graph(&ns[3], doc_id, namespace, mounted, independent)
}

fn process_graph(
    source: &Node,
    doc_id: &str,
    namespace: &str,
    mounted: bool,
    independent: bool,
) -> Result<Value> {
    let proc = source.form("process", 4, usize::MAX)?;
    let process = alias(proc[1].symbol("process")?, "process")?;
    let props = proc[2].fields("process", &["title"], &["parameters"])?;
    let parameters = declarations(props.get("parameters"), true)?;
    let title = props["title"].string("process.title")?;
    let mut nodes = json!({});
    let mut flows = Vec::new();
    let mut ids = BTreeSet::from([process]);
    let mut markers = BTreeMap::new();
    let mut outputs = if independent { json!({}) } else { Value::Null };
    for child in &proc[3..] {
        let Node::List(form) = child else {
            return Err(bad("process", "invalid-form"));
        };
        check(form.len() >= 2, "process", "invalid-form")?;
        let kind = form[0].symbol("process")?;
        let name = alias(form[1].symbol(kind)?, kind)?;
        check(ids.insert(name), name, "duplicate-id")?;
        match kind {
            "end" if mounted && (!independent || form.len() == 3) => {
                child.form(kind, 3, 3)?;
                outputs = portable::outputs(&form[2])?;
                check(markers.insert(kind, name).is_none(), "end", "duplicate-end")?;
                nodes[name] = json!({"kind":kind,"outputs":outputs});
            }
            "start" | "end" => {
                if form.len() == 3 {
                    form[2].fields(name, &[], &[])?;
                }
                child.form(kind, 2, 2)?;
                check(
                    markers.insert(kind, name).is_none(),
                    "process",
                    "expected-one-start-and-end",
                )?;
                nodes[name] = json!({"kind":kind});
                if independent && kind == "end" {
                    nodes[name]["outputs"] = json!({});
                }
            }
            "task" if mounted => {
                child.form(kind, 3, 3)?;
                nodes[name] = portable::task(&form[2], name, independent)?;
                nodes[name]["id"] = json!(name);
            }
            "task" => {
                child.form(kind, 3, 3)?;
                let task = form[2].fields(name, &["title", "executor"], &[])?;
                let executor = task["executor"].fields(name, &["kind", "role"], &[])?;
                check(
                    executor["kind"].keyword(name)? == "agent",
                    name,
                    "unsupported-executor",
                )?;
                nodes[name] = json!({"kind":kind,"title":task["title"].string(name)?,"executor":{"kind":"agent","role":executor["role"].string(name)?}});
            }
            "sequence-flow" => {
                child.form(kind, 4, 4)?;
                flows.push(
                    json!({"id":name,"from":form[2].symbol(name)?,"to":form[3].symbol(name)?}),
                );
            }
            _ => return Err(bad(name, &format!("unsupported-form: {kind}"))),
        }
    }
    check(markers.len() == 2, "process", "expected-one-start-and-end")?;
    let start = markers["start"];
    let end = markers["end"];
    let mut outgoing = BTreeMap::new();
    let mut incoming = BTreeSet::new();
    let mut edges = vec![];
    for link in &flows {
        let (from, to, id) = (
            link["from"].as_str().unwrap(),
            link["to"].as_str().unwrap(),
            link["id"].as_str().unwrap(),
        );
        check(
            nodes.get(from).is_some() && nodes.get(to).is_some(),
            id,
            "unknown-endpoint",
        )?;
        check(
            outgoing.insert(from, to).is_none() && incoming.insert(to),
            id,
            "unsupported-parallelism",
        )?;
        check(from != end && to != start, id, "invalid-direction")?;
        if from != start && to != end {
            edges.push(json!({"from":from,"to":to,"locator":id}))
        }
    }
    let mut at = start;
    let mut steps = Vec::<Value>::new();
    let mut visited = BTreeSet::new();
    while at != end {
        check(visited.insert(at), "process", "disconnected-or-cycle")?;
        if at != start {
            let needs = steps.last().map(|s| vec![&s["id"]]).unwrap_or_default();
            steps.push(json!({"id":at,"title":nodes[at]["title"],"description":"","needs":needs,"locator":at}))
        }
        at = outgoing
            .get(at)
            .ok_or_else(|| bad("process", "disconnected-or-cycle"))?;
    }
    check(
        visited.len() + 1 == nodes.as_object().unwrap().len() && !steps.is_empty(),
        "process",
        "disconnected-or-empty",
    )?;
    if mounted {
        for (name, spec) in outputs.as_object().ok_or(Error::Invalid)? {
            let from = spec["from"].as_str().ok_or(Error::Invalid)?;
            check(
                nodes.get(from).is_some_and(|v| {
                    v["kind"] == "task"
                        && ((independent && v["accepts"].is_null())
                            || (v["accepts"][name]["type"] == spec["type"]
                                && (independent || v["accepts"][name]["required"] == true)))
                }),
                name,
                "invalid-producer",
            )?;
        }
    }
    Ok(
        json!({"steps":steps,"parameters":parameters,"description":"","provenance":{"document_id":doc_id,"namespace":namespace,"process":process,"title":title,"start":start,"end":end,"nodes":nodes,"flows":flows},"edges":edges}),
    )
}

pub fn validate(args: &Definition) -> Result<Value> {
    alias(&args.name, "name")?;
    check(
        (1..=512).contains(&args.source_id.chars().count()),
        "source_id",
        "invalid-length",
    )?;
    check(
        !args.source.contains('\0') && !args.source_id.contains('\0'),
        "source",
        "invalid-text",
    )?;
    check(args.source.len() <= MAX_BYTES, "source", "size-limit")?;
    check(
        FORMATS.contains(&args.format.as_str()),
        "format",
        "unsupported-format",
    )?;
    let doc = reader::parse(&args.source, &args.format)?;
    let graph = if args.format == FORMATS[2] {
        native(&doc, &args.format)?
    } else {
        beads(&doc)?
    };
    Ok(
        json!({"profile":PROFILE,"format":args.format,"source_id":args.source_id,"source":args.source,"digest":format!("{:x}",Sha256::digest(args.source.as_bytes())),"graph":graph}),
    )
}

pub fn bind(graph: &Value, format: &str, supplied: &BTreeMap<String, String>) -> Result<Value> {
    let params = graph["parameters"].as_object().ok_or(Error::Installation)?;
    check(
        supplied.keys().all(|k| params.contains_key(k)),
        "bindings",
        "unknown-variable",
    )?;
    check(
        supplied.values().all(|v| !v.contains('\0')),
        "bindings",
        "invalid-text",
    )?;
    // Budget the source profile's UTF-8 JSON with one space after colons and commas.
    let bytes = serde_json::to_vec(supplied)
        .map_err(|_| Error::Invalid)?
        .len()
        + supplied.len()
        + supplied.len().saturating_sub(1);
    check(bytes <= MAX_BYTES, "bindings", "size-limit")?;
    let mut resolved = supplied.clone();
    let mut defaulted = vec![];
    for (name, spec) in params {
        if !supplied.contains_key(name) {
            let value = spec["default"]
                .as_str()
                .ok_or_else(|| bad(&format!("bindings.{name}"), "required-variable"))?;
            resolved.insert(name.clone(), value.to_owned());
            defaulted.push(name)
        }
    }
    let mut remaining = MAX_RENDER;
    let mut render = |text: &str| -> Result<String> {
        let mut out = String::new();
        let mut index = 0;
        let mut append = |piece: &str| -> Result<()> {
            remaining = remaining
                .checked_sub(piece.len())
                .ok_or_else(|| bad("render", "size-limit"))?;
            out.push_str(piece);
            Ok(())
        };
        if format.starts_with("beads-") {
            for found in PLACEHOLDER.captures_iter(text) {
                let m = found.get(0).unwrap();
                append(&text[index..m.start()])?;
                append(resolved.get(&found[1]).ok_or(Error::Installation)?)?;
                index = m.end()
            }
        }
        append(&text[index..])?;
        Ok(out)
    };
    let description = render(graph["description"].as_str().ok_or(Error::Installation)?)?;
    let mut steps = graph["steps"].clone();
    for step in steps.as_array_mut().ok_or(Error::Installation)? {
        for field in ["title", "description"] {
            step[field] = json!(render(step[field].as_str().ok_or(Error::Installation)?)?)
        }
    }
    Ok(
        json!({"steps":steps,"description":description,"supplied":supplied,"resolved":resolved,"defaulted":defaulted}),
    )
}
