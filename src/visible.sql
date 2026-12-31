SELECT id,scope,address,generation,state FROM bpim.cases c WHERE (owner_id=$1 OR (state<>'retired' AND (
 EXISTS (SELECT FROM bpim.workers w WHERE w.case_id=c.id AND w.principal=$1)
 OR ($2 AND EXISTS (SELECT FROM bpim.current_resource h JOIN bpim.revisions r USING(scope,id,rev)
 WHERE r.scope=c.scope AND ((r.kind='bpim/owner-guard' AND r.body->>'reviewer'=$1) OR (r.kind='bpim/proposal' AND (r.body->'gate'->'approvers') ? $1)
 OR (r.id='workflow/policy' AND EXISTS (SELECT FROM jsonb_each(r.body->'gates') gate WHERE (gate.value->'approvers') ? $1))))))))
