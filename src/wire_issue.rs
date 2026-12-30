//! Scope-local issue handlers. The caller owns the scope lock and receipt.
//! Validation and planning produce only ordinary representations, even on a batch.
use super::{
    wire_calls::{Member, Member::*, PARAM, bound},
    wire_data::*,
    wire_ops::*,
    wire_values::*,
    *,
};

fn issue_rep(rep: &Value) -> bool {
    rep["retired"] != true
        && rep["type"]
            .as_str()
            .is_some_and(|t| t.eq_ignore_ascii_case("issue") || t.starts_with("issue/"))
        && rep["body"].is_object()
        && rep.get("authority").is_none_or(core_authority)
}
fn open_link(tx: &Commit<'_>, source: &str, edge_type: &str) -> usize {
    tx.heads
        .values()
        .filter(|v| {
            v["retired"] != true
                && v["type"] == edge_type
                && v.get("authority").is_none_or(core_authority)
        })
        .filter(|v| {
            let end = |name: &str| local_endpoint(tx.scope, &v["body"][name]).ok().flatten();
            end("source") == Some(source)
                && end("target")
                    .and_then(|id| tx.heads.get(id))
                    .is_some_and(|t| issue_rep(t) && t["body"]["closedAt"].is_null())
        })
        .count()
}
fn ready(tx: &Commit<'_>, args: &Value) -> Checked<Value> {
    let mut rows = Vec::new();
    let now = chrono::DateTime::parse_from_rfc3339(&tx.stamp).map_err(|_| Error::Installation)?;
    for (id, row) in &tx.heads {
        let body = &row["body"];
        if !issue_rep(row)
            || !body["closedAt"].is_null()
            || body["status"] != "open"
            || args.get("type").is_some_and(|t| t != &row["type"])
            || args.get("excludeType") == Some(&row["type"])
            || args.get("assignee").is_some_and(|a| a != &body["assignee"])
            || body
                .get("deferUntil")
                .and_then(Value::as_str)
                .is_some_and(|v| chrono::DateTime::parse_from_rfc3339(v).is_ok_and(|d| d > now))
            || open_link(tx, id, "dependency/ready-affecting/hard-blocking/blocks") > 0
        {
            continue;
        }
        rows.push(row.clone());
    }
    rows.sort_by_key(|r| r["body"]["priority"].as_i64().unwrap_or(5));
    rows.truncate(bound(args)?);
    Ok(Value::Array(rows))
}
/// Resolve and validate every local issue head before planning the first effect.
fn targets<'a>(
    tx: &'a Commit<'_>,
    member: Member,
    args: &'a Value,
) -> Checked<Vec<(&'a str, &'a Value)>> {
    let refs = if member == Assign {
        args["issues"].as_array().ok_or(PARAM)?.as_slice()
    } else {
        std::slice::from_ref(&args["issue"])
    };
    if refs.is_empty() || refs.len() > 128 {
        return Err(PARAM);
    }
    let mut planned = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for reference in refs {
        let mut local = reference.clone();
        absolute(tx.scope, &mut local).map_err(|_| PARAM)?;
        if local["scope"] != tx.scope.address {
            return Err(NOT_FOUND);
        }
        let id = string(&reference["id"])?;
        if !seen.insert(id) {
            return Err(PARAM);
        }
        let row = tx.heads.get(id).filter(|v| issue_rep(v)).ok_or(NOT_FOUND)?;
        if reference.get("rev").is_some_and(|r| r != &row["id"]["rev"]) {
            return Err(UNMET);
        }
        planned.push((id, row));
    }

    Ok(planned)
}
pub(super) fn issue(
    tx: &Commit<'_>,
    member: Member,
    args: &Value,
    provenance: &Value,
) -> Checked<(Value, Vec<Value>)> {
    if member == Ready {
        return Ok((json!({"kind":"success","value":ready(tx,args)?}), vec![]));
    }
    let planned = targets(tx, member, args)?;
    let fail = |name: &str| Ok((json!({"kind":"failure","error":{"kind":name}}), vec![]));
    let mut changes = Vec::new();
    for (id, row) in planned {
        let mut state = authored(row);
        let body = state["body"].as_object_mut().ok_or(PARAM)?;
        let closed = body.get("closedAt").is_some_and(|v| !v.is_null());
        match member {
            Claim | Assign => {
                if closed {
                    return fail("closed");
                }
                if body
                    .get("assignee")
                    .is_some_and(|v| !v.is_null() && v != "")
                {
                    return fail("already-claimed");
                }
                body.insert("assignee".into(), json!(tx.actor));
                body.insert("status".into(), json!("in_progress"));
                body.insert("startedAt".into(), json!(tx.stamp));
            }
            Release => {
                let Some(owner) = body.get("assignee").and_then(Value::as_str) else {
                    return fail("not-claimed");
                };
                if owner != tx.actor || args.get("ifAssignee").is_some_and(|a| a != owner) {
                    return fail("not-owner");
                }
                body.remove("assignee");
                if !closed {
                    body.insert("status".into(), json!("open"));
                }
            }
            Close => {
                if closed {
                    return fail("already-closed");
                }
                let children = open_link(tx, id, "dependency/ready-affecting/parent-child");
                let blocks = open_link(tx, id, "dependency/ready-affecting/hard-blocking/blocks");
                if (children > 0 || blocks > 0) && args["force"] != true {
                    return Ok((
                        json!({"kind":"failure","error":{"kind":"not-closable","openChildren":children}}),
                        vec![],
                    ));
                }
                body.insert("closedAt".into(), json!(tx.stamp));
                body.insert("status".into(), json!("closed"));
                if let Some(reason) = args.get("closeReason") {
                    body.insert("closeReason".into(), reason.clone());
                }
            }
            Reopen => {
                if !closed {
                    return fail("not-closed");
                }
                body.remove("closedAt");
                body.remove("closeReason");
                if let Some(reason) = args.get("reason") {
                    body.insert("reopenReason".into(), reason.clone());
                }
                body.insert("status".into(), json!("open"));
            }
            _ => return Err(PARAM),
        }
        changes.push(version(tx, id, state, provenance));
    }
    let value = if member == Assign {
        json!(changes)
    } else {
        changes[0].clone()
    };
    Ok((json!({"kind":"success","value":value}), changes))
}
