-- v12 keeps operational publication receipts outside the immutable cut.
CREATE TABLE bpim.publication_calls(
 case_id text NOT NULL, generation integer NOT NULL, principal text NOT NULL,
 operation text NOT NULL CHECK(operation IN ('export','verify')), key text NOT NULL,
 args jsonb NOT NULL, result jsonb NOT NULL, PRIMARY KEY(case_id,generation,key)
);
REVOKE ALL ON bpim.publication_calls FROM PUBLIC,bpim_app,bpim_storage,bpim_importer,bpim_verifier;
CREATE OR REPLACE FUNCTION bpim.case_guard(c text, g integer, p text, op text, k text)
RETURNS TABLE(managed boolean, occupied boolean)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
 SELECT EXISTS (SELECT FROM bpim.receipts WHERE case_id=c AND operation='enroll'),
        EXISTS (SELECT FROM bpim.receipts WHERE case_id=c AND generation=g AND key=k
                AND (principal<>p OR operation<>op)
           UNION ALL SELECT FROM bpim.publication_calls WHERE case_id=c AND generation=g AND key=k AND (principal<>p OR operation<>op))
$$;
CREATE OR REPLACE FUNCTION bpim.commit_work(c text,g integer,p text,op text,k text,arguments jsonb,reply jsonb,changes jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE binding jsonb:=arguments->'_casefile'; enrolled boolean; collision boolean; subject bpim.cases; item jsonb;
BEGIN
 SELECT * INTO STRICT subject FROM bpim.cases WHERE id=c AND generation=g FOR UPDATE;
 SELECT managed,occupied INTO enrolled,collision FROM bpim.case_guard(c,g,p,op,k);
 IF enrolled OR binding IS NOT NULL OR op='enroll' THEN
   IF collision OR (op='enroll')=enrolled OR (subject.owner_id<>p AND op NOT IN ('decide-plan','answer-request','claim-observer','submit-observer') AND (op NOT IN ('start-child','claim','heartbeat','release','handoff','redeem','cancel-handoff','expire','complete') OR NOT EXISTS(SELECT FROM bpim.workers WHERE case_id=c AND principal=p))) OR g<1
      OR op NOT IN ('tombstone','register-blob','close','seal','export','verify','enroll','grant-worker','put-revision','create-occurrence','add-dependency','authorize-run','revoke-run','claim','heartbeat','release','handoff','redeem','cancel-handoff','expire','configure-policy','propose-plan','decide-plan','complete','publish-definition','invoke-definition','start-child','enable-guard','seal-guard','answer-request','claim-observer','submit-observer','close-occurrence','reopen-occurrence')
      OR binding->>'id' IS DISTINCT FROM c OR binding->>'scope' IS DISTINCT FROM subject.address
      OR binding->'generation' IS DISTINCT FROM to_jsonb(g) OR binding->>'actor' IS DISTINCT FROM p
      OR binding->>'operation' IS DISTINCT FROM op OR binding->>'key' IS DISTINCT FROM k
      OR jsonb_typeof(binding->'expected') IS DISTINCT FROM 'object'
      OR binding->>'call' IS NULL OR binding->>'transaction' IS NULL THEN
     RAISE EXCEPTION 'guarded command required' USING ERRCODE='BP001';
   END IF;
   IF op IN ('export','verify') THEN
     IF subject.state <> 'sealed' OR subject.owner_id<>p OR jsonb_array_length(changes)<>0
        OR NOT EXISTS(SELECT FROM bpim.catalog t JOIN bpim.cuts h USING(case_id)
          WHERE t.case_id=c AND h.seq=(arguments->>'cut')::bigint
            AND t.entry-'locator'=reply-'state'-'ticket') THEN
       RAISE EXCEPTION 'publication unavailable' USING ERRCODE='BP001';
     END IF;
     INSERT INTO bpim.publication_calls VALUES(c,g,p,op,k,arguments,reply);
     RETURN;
   END IF;
   IF op IN ('answer-request','claim-observer','submit-observer') AND (
       EXISTS(SELECT FROM bpim.workers WHERE case_id=c AND principal=p)
       OR NOT EXISTS(SELECT FROM bpim.current_resource h JOIN bpim.revisions r USING(scope,id,rev)
          WHERE h.scope=subject.scope AND h.id=arguments->'guard'->>'id' AND h.rev=arguments->'guard'->>'rev'
            AND r.kind='bpim/owner-guard' AND r.body->>'reviewer'=p
            AND r.body->'request'=arguments->'request' AND r.body->'cycle'=arguments->'cycle'
            AND r.body->>'state'='sealed' AND (op<>'answer-request' OR (r.body->'choices') ? (arguments->>'choice')))) THEN
      RAISE EXCEPTION 'observer authority required' USING ERRCODE='BP001';
   END IF;
   IF op='decide-plan' AND (EXISTS(SELECT FROM bpim.workers WHERE case_id=c AND principal=p)
       OR NOT EXISTS(SELECT FROM bpim.revisions h WHERE scope=subject.scope AND id=arguments->'proposal'->>'id'
           AND rev=arguments->'proposal'->>'rev' AND kind='bpim/proposal' AND body->>'state'='pending'
           AND body->'gate'->'required'='true' AND (body->'gate'->'approvers') ? p
           AND body->>'proposer' IS DISTINCT FROM p AND body->'base'=arguments->'base')) THEN
      RAISE EXCEPTION 'review authority required' USING ERRCODE='BP001';
   END IF;
   IF op='start-child' AND NOT EXISTS (
       SELECT FROM bpim.leases l
       WHERE l.case_id=c AND l.generation=g AND l.occurrence_id=arguments->'occurrence'->>'id'
       AND l.attempt_id=arguments->'attempt'->>'id' AND l.principal=p
       AND l.proof=arguments->>'token' AND l.deadline>clock_timestamp()
   ) THEN RAISE EXCEPTION 'active acquisition required' USING ERRCODE='BP001'; END IF;
   IF op='complete' AND (jsonb_array_length(changes)=0 OR NOT EXISTS (
       SELECT FROM bpim.leases l JOIN bpim.revisions a ON a.scope=subject.scope AND a.id=l.attempt_id
       WHERE l.case_id=c AND l.generation=g AND l.occurrence_id=arguments->>'occurrence_id' AND l.attempt_id=arguments->>'attempt_id'
       AND a.rev=arguments->'attempt'->>'rev' AND a.kind='bpim/attempt' AND a.body->>'worker'=l.principal
       AND COALESCE(a.body->>'submitter',l.principal)=p AND a.body->'occurrence'=arguments->'occurrence')) THEN
      RAISE EXCEPTION 'acquisition required' USING ERRCODE='BP001';
   END IF;
   FOR item IN SELECT value FROM jsonb_array_elements(changes) LOOP
     IF (SELECT h.rev FROM bpim.current_resource h WHERE h.scope=subject.scope AND h.id=item->'id'->>'id')
          IS DISTINCT FROM (binding->'expected'->>(item->'id'->>'id')) THEN
       RAISE EXCEPTION 'changed head' USING ERRCODE='BP001';
     END IF;
   END LOOP;
 END IF;
 PERFORM bpim.native_commit(c,g,p,op,k,arguments,reply,changes);
 IF op = 'handoff' THEN
   -- The reservation occupies the existing row even though the former proof is invalid.
   UPDATE bpim.leases SET attempt_id=reply->'reservation'->>'id', principal=reply->>'target',
          proof='reserved', deadline=(reply->>'deadline')::timestamptz
    WHERE case_id=c AND generation=g AND occurrence_id=arguments->'occurrence'->>'id'
      AND attempt_id=arguments->>'attempt_id' AND principal=p;
   IF NOT FOUND THEN RAISE EXCEPTION 'stale lease' USING ERRCODE='BP001'; END IF;
 ELSIF op='redeem' THEN
   UPDATE bpim.leases SET attempt_id=reply->'attempt'->>'id',principal=p,
     proof=encode(sha256(convert_to(reply->>'token','UTF8')),'hex'), deadline=(reply->>'deadline')::timestamptz
   WHERE case_id=c AND generation=g AND occurrence_id=arguments->'occurrence'->>'id'
     AND principal=p AND attempt_id=arguments->>'reservation_id' AND proof='reserved';
   IF NOT FOUND THEN RAISE EXCEPTION 'stale reservation' USING ERRCODE='BP001'; END IF;
 ELSIF op IN ('expire','cancel-handoff','revoke-run') THEN
   DELETE FROM bpim.leases WHERE case_id=c AND generation=g AND occurrence_id=arguments->'occurrence'->>'id'
     AND attempt_id=reply->>'ended';
 END IF;
END $$;
-- A null key is reserved for private recovery by immutable binding or acquisition.
CREATE OR REPLACE FUNCTION bpim.receipt(c text,g integer,p text,op text,k text,attempt text)
RETURNS TABLE(args jsonb,result jsonb,key_match boolean)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
 SELECT q.args,q.result,q.key=k FROM bpim.receipts q
 WHERE q.case_id=c AND q.generation=g AND q.principal=p AND q.operation=op
 AND (q.key=k OR (op='complete' AND q.args->>'attempt_id'=attempt)
      OR (k IS NULL AND op='start-child' AND q.result->'binding'->>'id'=attempt)
      OR (k IS NULL AND op IN ('claim','redeem') AND q.result->'attempt'->>'id'=attempt))
 AND EXISTS(SELECT FROM bpim.cases AS subject WHERE subject.id=c AND (subject.state IN ('active','closed','replay-only') OR (subject.state='sealed' AND op IN ('close','seal','tombstone','register-blob'))))
 UNION ALL SELECT q.args,q.result,true FROM bpim.publication_calls q JOIN bpim.cases s ON s.id=q.case_id
 WHERE q.case_id=c AND q.generation=g AND s.generation=g AND s.state='sealed' AND s.owner_id=p
 AND q.operation=op AND q.principal=p AND q.key=k
 ORDER BY 3 DESC LIMIT 1
$$;
UPDATE bpim.version SET version=12;
