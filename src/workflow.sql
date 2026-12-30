-- A receipt is private to the authenticated caller. Its claim reply carries a
-- recoverable bearer proof. Live leases contain only the SHA-256 proof digest.
CREATE TABLE bpim.receipts(
 case_id text REFERENCES bpim.cases, generation integer, principal text, operation text,
 key text, args jsonb NOT NULL, result jsonb NOT NULL,
 PRIMARY KEY(case_id,generation,principal,operation,key));
CREATE INDEX completion_attempt ON bpim.receipts(case_id,generation,principal,(args->>'attempt_id'))
 WHERE operation='complete';
CREATE TABLE bpim.leases(
 case_id text REFERENCES bpim.cases, generation integer, occurrence_id text,
 principal text NOT NULL, attempt_id text UNIQUE NOT NULL, proof text NOT NULL,
 deadline timestamptz NOT NULL, PRIMARY KEY(case_id,generation,occurrence_id));
GRANT SELECT ON bpim.leases TO bpim_app;

-- The trusted application binds the actor. Take the lock in its own statement
-- so that authorization and clock_timestamp use a fresh post-wait snapshot.
CREATE FUNCTION bpim.lock_case(c text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
 SELECT id FROM bpim.cases WHERE id=c FOR UPDATE
$$;
CREATE FUNCTION bpim.receipt(c text,g integer,p text,op text,k text,attempt text)
RETURNS TABLE(args jsonb,result jsonb,key_match boolean)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
 SELECT q.args,q.result,q.key=k FROM bpim.receipts q
 WHERE q.case_id=c AND q.generation=g AND q.principal=p AND q.operation=op
 AND (q.key=k OR (op='complete' AND q.args->>'attempt_id'=attempt))
 ORDER BY (q.key=k) DESC LIMIT 1
$$;
CREATE FUNCTION bpim.commit_work(c text,g integer,p text,op text,k text,arguments jsonb,reply jsonb,changes jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE s text; item jsonb; lease jsonb;
BEGIN
 SELECT scope INTO STRICT s FROM bpim.cases WHERE id=c AND generation=g AND
 (state='active' OR (state='closed' AND op='complete' AND arguments->'submission'->'amendment'='null')) FOR UPDATE;
 IF op='grant-worker' THEN
   INSERT INTO bpim.workers VALUES(c,arguments->>'worker') ON CONFLICT DO NOTHING;
 END IF;
 FOR item IN SELECT value FROM jsonb_array_elements(changes) LOOP
   INSERT INTO bpim.revisions VALUES(s,item->'id'->>'id',item->'id'->>'rev',item->>'type',item->'body');
   INSERT INTO bpim.current_resource VALUES(s,item->'id'->>'id',item->'id'->>'rev')
    ON CONFLICT(scope,id) DO UPDATE SET rev=excluded.rev;
 END LOOP;
 IF op='claim' THEN
   INSERT INTO bpim.leases VALUES(c,g,arguments->'occurrence'->>'id',p,reply->'attempt'->>'id',
     encode(sha256(convert_to(reply->>'token','UTF8')),'hex'),(reply->>'deadline')::timestamptz)
   ON CONFLICT(case_id,generation,occurrence_id) DO UPDATE SET principal=excluded.principal,
    attempt_id=excluded.attempt_id,proof=excluded.proof,deadline=excluded.deadline;
 ELSIF op='heartbeat' THEN
   UPDATE bpim.leases SET deadline=(reply->>'deadline')::timestamptz
     WHERE case_id=c AND generation=g AND attempt_id=arguments->>'attempt_id';
 ELSIF op='release' OR (op='complete' AND jsonb_array_length(changes)>0) THEN
   DELETE FROM bpim.leases WHERE case_id=c AND generation=g AND attempt_id=arguments->>'attempt_id';
 END IF;
 INSERT INTO bpim.receipts VALUES(c,g,p,op,k,arguments,reply);
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA bpim FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bpim.lock_case(text),bpim.receipt(text,integer,text,text,text,text),
 bpim.commit_work(text,integer,text,text,text,jsonb,jsonb,jsonb) TO bpim_app;
UPDATE bpim.version SET version=2;
