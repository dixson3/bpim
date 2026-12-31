//! Independent storage observations for the guard, ownership and review suites.
//! Use only with the private cluster administrator. Proofs and submitted payloads
//! stay in PostgreSQL. The returned snapshot is safe for equality assertions.
use bpim::Case;
use serde_json::Value;
use sqlx::PgConnection;

pub async fn observe(db: &mut PgConnection, case: &Case) -> Value {
    sqlx::query_scalar("SELECT jsonb_build_object(
      'heads',(SELECT jsonb_object_agg(id,rev) FROM bpim.current_resource WHERE scope=c.scope),
      'history',(SELECT count(*) FROM bpim.revisions WHERE scope=c.scope),
      'workers',ARRAY(SELECT principal FROM bpim.workers WHERE case_id=c.id ORDER BY principal),
      'journal',ARRAY(SELECT digest FROM bpim.journal WHERE case_id=c.id ORDER BY seq),
      'leases',ARRAY(SELECT jsonb_build_array(occurrence_id,attempt_id,principal,deadline) FROM bpim.leases WHERE case_id=c.id ORDER BY occurrence_id),
      'receipts',ARRAY(SELECT jsonb_build_array(operation,principal,generation, args->'_casefile'->'call',args->'_casefile'->'transaction',encode(sha256(convert_to(to_jsonb(r)::text,'UTF8')),'hex')) FROM bpim.receipts r WHERE case_id=c.id ORDER BY generation,operation,principal,key),
      'audit',ARRAY(SELECT jsonb_build_array(kind,id,rev) FROM bpim.revisions WHERE scope=c.scope AND kind IN ('bpim/attempt','bpim/evidence','bpim/outcome','bpim/decision') ORDER BY id,rev))
      FROM bpim.cases c WHERE id=$1").bind(case.id.0.to_string()).fetch_one(db).await.unwrap()
}
