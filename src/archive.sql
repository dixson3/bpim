-- Version 3. The case row serializes every writer, including the journal counter.
CREATE TABLE bpim.journal(
 case_id text REFERENCES bpim.cases, seq bigint, previous text NOT NULL, digest text NOT NULL,
 frame jsonb NOT NULL, PRIMARY KEY(case_id,seq), UNIQUE(case_id,digest));
CREATE TABLE bpim.blobs(
 scope text REFERENCES bpim.cases(scope), digest text CHECK(digest ~ '^[0-9a-f]{64}$'),
 length integer NOT NULL CHECK(length BETWEEN 0 AND 4194304), PRIMARY KEY(scope,digest));
CREATE TABLE bpim.cuts(
 case_id text PRIMARY KEY REFERENCES bpim.cases, seq bigint NOT NULL, digest text NOT NULL,
 public_bound bigint NOT NULL CHECK(public_bound BETWEEN 1 AND 67108864),
 private_bound bigint NOT NULL CHECK(private_bound BETWEEN 1 AND 67108864),
 source_digest text NOT NULL CHECK(source_digest ~ '^[0-9a-f]{64}$'),
 FOREIGN KEY(case_id,seq) REFERENCES bpim.journal);
CREATE TABLE bpim.catalog(
 case_id text PRIMARY KEY REFERENCES bpim.cuts, entry jsonb NOT NULL);
CREATE TABLE bpim.repairs(
 event text PRIMARY KEY, case_id text NOT NULL REFERENCES bpim.cases, digest text NOT NULL,
 cut bigint NOT NULL, outcome text NOT NULL, recorded timestamptz NOT NULL DEFAULT clock_timestamp());
GRANT SELECT ON bpim.journal,bpim.blobs,bpim.cuts,bpim.catalog TO bpim_app;
GRANT USAGE ON SCHEMA bpim TO bpim_storage;

-- A native v2 case has revisions and receipts but no cross-command ordering.
-- Represent that checkpoint explicitly rather than inventing a chronology.
ALTER FUNCTION bpim.commit_work(text,integer,text,text,text,jsonb,jsonb,jsonb) RENAME TO apply_work;
REVOKE EXECUTE ON FUNCTION bpim.apply_work(text,integer,text,text,text,jsonb,jsonb,jsonb) FROM bpim_app;
CREATE FUNCTION bpim.append_frame(c text, event jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE n bigint; prev text; data jsonb;
BEGIN
 SELECT seq,digest INTO n,prev FROM bpim.journal WHERE case_id=c ORDER BY seq DESC LIMIT 1;
 IF n IS NULL THEN
   n:=0; prev:=repeat('0',64);
   IF event->>'operation'<>'checkpoint' THEN
     PERFORM bpim.append_frame(c,jsonb_build_object('operation','checkpoint','changes',
       (SELECT jsonb_agg(jsonb_build_object('id',r.id,'rev',r.rev) ORDER BY r.id,(r.rev=h.rev),r.rev)
        FROM bpim.revisions r JOIN bpim.current_resource h USING(scope,id) JOIN bpim.cases x USING(scope) WHERE x.id=c)));
     SELECT seq,digest INTO STRICT n,prev FROM bpim.journal WHERE case_id=c ORDER BY seq DESC LIMIT 1;
   END IF;
 END IF;
 data:=event || jsonb_build_object('seq',n+1,'previous',prev,'case',c);
 INSERT INTO bpim.journal VALUES(c,n+1,prev,encode(sha256(convert_to(data::text,'UTF8')),'hex'),data);
END $$;
CREATE FUNCTION bpim.commit_work(c text,g integer,p text,op text,k text,arguments jsonb,reply jsonb,changes jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE s text; phase text; item jsonb; head text;
BEGIN
 SELECT scope,state INTO STRICT s,phase FROM bpim.cases WHERE id=c AND generation=g FOR UPDATE;
 IF phase<>'active' AND NOT (phase='closed' AND (op IN ('register-blob','seal') OR
   (op='put-revision' AND arguments->>'kind'='input') OR
   coalesce((op='complete' AND arguments->'submission'->'amendment'='null'::jsonb),false))) THEN
   RAISE EXCEPTION 'immutable' USING ERRCODE='BP001';
 END IF;
 IF op IN ('close','seal','register-blob','tombstone','put-revision') THEN
   PERFORM FROM bpim.cases WHERE id=c AND owner_id=p;
   IF NOT FOUND THEN RAISE EXCEPTION 'owner required' USING ERRCODE='BP001'; END IF;
 END IF;
 IF op IN ('close','seal') AND (arguments->>'scope_id' IS DISTINCT FROM s OR
    (op='seal')<>(phase='closed') OR jsonb_array_length(changes)<>0) THEN
   RAISE EXCEPTION 'invalid transition' USING ERRCODE='BP001';
 END IF;
 IF op IN ('put-revision','tombstone') THEN
   SELECT h.rev INTO head FROM bpim.current_resource h JOIN bpim.revisions r USING(scope,id,rev)
    WHERE h.scope=s AND h.id=arguments->>'id' AND r.kind='bpim/tombstone';
   IF FOUND THEN RAISE EXCEPTION 'immutable identity' USING ERRCODE='BP001'; END IF;
 END IF;
 IF op='tombstone' THEN
   SELECT h.rev INTO STRICT head FROM bpim.current_resource h JOIN bpim.revisions r USING(scope,id,rev)
    WHERE h.scope=s AND h.id=arguments->>'id' AND r.kind='bpim/input' AND h.rev=arguments->>'expected_head';
 END IF;
 PERFORM bpim.append_frame(c,jsonb_build_object('operation',op,'principal',p,'generation',g,'key',k,
   'changes',COALESCE((SELECT jsonb_agg(value->'id') FROM jsonb_array_elements(changes)),'[]')));
 IF op IN ('close','seal','register-blob','tombstone') OR (phase='closed' AND op='put-revision') THEN
   IF op='close' THEN UPDATE bpim.cases SET state='closed' WHERE id=c;
   ELSIF op='seal' THEN UPDATE bpim.cases SET state='sealed' WHERE id=c;
   ELSIF op='register-blob' THEN
     INSERT INTO bpim.blobs VALUES(s,arguments->>'digest',(arguments->>'length')::integer) ON CONFLICT DO NOTHING;
     PERFORM FROM bpim.blobs WHERE scope=s AND digest=arguments->>'digest' AND length=(arguments->>'length')::integer;
     IF NOT FOUND THEN RAISE EXCEPTION 'blob mismatch' USING ERRCODE='BP001'; END IF;
   ELSE
     IF op='put-revision' THEN
       IF jsonb_array_length(changes)<>1 OR changes->0->>'type'<>'bpim/input' OR changes->0->'id' IS DISTINCT FROM reply
          OR reply->>'id' IS DISTINCT FROM arguments->>'id' OR changes->0->'body' IS DISTINCT FROM arguments->'body' THEN
         RAISE EXCEPTION 'invalid draining revision' USING ERRCODE='BP001';
       END IF;
       INSERT INTO bpim.revisions VALUES(s,arguments->>'id',reply->>'rev','bpim/input',arguments->'body');
     ELSE
     INSERT INTO bpim.revisions VALUES(s,arguments->>'id',reply->>'rev',
       CASE WHEN op='tombstone' THEN 'bpim/tombstone' ELSE 'bpim/input' END,reply->'body');
     END IF;
     INSERT INTO bpim.current_resource VALUES(s,arguments->>'id',reply->>'rev')
      ON CONFLICT(scope,id) DO UPDATE SET rev=excluded.rev;
   END IF;
   INSERT INTO bpim.receipts VALUES(c,g,p,op,k,arguments,reply);
 ELSE
   PERFORM bpim.apply_work(c,g,p,op,k,arguments,reply,changes);
 END IF;
END $$;
-- Keep workflow proofs inaccessible after the cut, including via direct receipt calls.
CREATE OR REPLACE FUNCTION bpim.receipt(c text,g integer,p text,op text,k text,attempt text)
RETURNS TABLE(args jsonb,result jsonb,key_match boolean)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
 SELECT q.args,q.result,q.key=k FROM bpim.receipts q
 WHERE q.case_id=c AND q.generation=g AND q.principal=p AND q.operation=op
 AND (q.key=k OR (op='complete' AND q.args->>'attempt_id'=attempt))
 AND EXISTS(SELECT FROM bpim.cases AS subject WHERE subject.id=c AND (subject.state IN ('active','closed') OR (subject.state='sealed' AND op IN ('close','seal'))))
 ORDER BY (q.key=k) DESC LIMIT 1
$$;
CREATE FUNCTION bpim.history(c text) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
 SELECT jsonb_build_object('case',to_jsonb(x),
 'request',(SELECT to_jsonb(q) FROM bpim.requests q WHERE case_id=c),
 'workers',ARRAY(SELECT principal FROM bpim.workers WHERE case_id=c ORDER BY principal),
 -- A UUID orders neither revisions nor tombstones. Order native changes by
 -- their committed frame, with the current pointer last for v2 checkpoints.
 'revisions',ARRAY(SELECT to_jsonb(r) FROM bpim.revisions r
    JOIN bpim.current_resource h USING(scope,id)
    LEFT JOIN (SELECT j.seq,a.idx,a.pin->>'id' AS rid,a.pin->>'rev' AS revision
       FROM bpim.journal j CROSS JOIN LATERAL jsonb_array_elements(j.frame->'changes') WITH ORDINALITY a(pin,idx)
       WHERE j.case_id=c) log ON log.rid=r.id AND log.revision=r.rev
    WHERE r.scope=x.scope ORDER BY r.id,(h.rev=r.rev),log.seq,log.idx,r.rev),
 'heads',ARRAY(SELECT to_jsonb(h) FROM bpim.current_resource h WHERE scope=x.scope ORDER BY id),
 'leases',ARRAY(SELECT to_jsonb(l) || jsonb_build_object('deadline',to_char(deadline AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS.US')) FROM bpim.leases l WHERE case_id=c ORDER BY occurrence_id),
 'receipts',ARRAY(SELECT to_jsonb(q) FROM bpim.receipts q WHERE case_id=c ORDER BY generation,principal,operation,key),
 'journal',ARRAY(SELECT to_jsonb(j) || jsonb_build_object('source',frame::text) FROM bpim.journal j WHERE case_id=c ORDER BY seq),
 'blobs',ARRAY(SELECT to_jsonb(b) FROM bpim.blobs b WHERE scope=x.scope ORDER BY digest))
 FROM bpim.cases x WHERE x.id=c
$$;
CREATE FUNCTION bpim.finalize(c text,n bigint,d text,pub bigint,priv bigint,source_hash text,metadata jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
BEGIN
 PERFORM FROM bpim.cases WHERE id=c AND state='sealed' FOR UPDATE;
 IF NOT FOUND OR NOT EXISTS(SELECT FROM bpim.journal WHERE case_id=c AND seq=n AND digest=d
   AND frame->>'operation'='seal' AND n=(SELECT max(seq) FROM bpim.journal WHERE case_id=c)) THEN
   RAISE EXCEPTION 'cut mismatch' USING ERRCODE='BP001';
 END IF;
 IF metadata IS NULL THEN INSERT INTO bpim.cuts VALUES(c,n,d,pub,priv,source_hash);
 ELSE
   PERFORM FROM bpim.cuts WHERE case_id=c AND seq=n AND digest=d AND public_bound=pub AND private_bound=priv AND source_digest=source_hash;
   IF NOT FOUND THEN RAISE EXCEPTION 'bound mismatch' USING ERRCODE='BP001'; END IF;
   INSERT INTO bpim.catalog VALUES(c,metadata);
 END IF;
END $$;
CREATE FUNCTION bpim.repair(c text,s text,d text,n bigint,event text,outcome text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE size integer;
BEGIN
 PERFORM FROM bpim.cases WHERE id=c AND scope=s AND state IN ('active','closed','sealed') FOR UPDATE;
 IF NOT FOUND OR n IS DISTINCT FROM COALESCE((SELECT max(seq) FROM bpim.journal WHERE case_id=c),0) THEN
   RAISE EXCEPTION 'wrong cut' USING ERRCODE='BP001'; END IF;
 SELECT length INTO STRICT size FROM bpim.blobs WHERE scope=s AND digest=d;
 -- Recheck the durable attempt under the writer lock without double auditing.
 IF outcome='locked' THEN RETURN size; END IF;
 IF outcome IN ('started','restored','refused','intact') THEN
   INSERT INTO bpim.repairs(event,case_id,digest,cut,outcome) VALUES(event,c,d,n,outcome);
 ELSE RAISE EXCEPTION 'invalid audit'; END IF;
 RETURN size;
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA bpim FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bpim.commit_work(text,integer,text,text,text,jsonb,jsonb,jsonb),
 bpim.history(text),bpim.finalize(text,bigint,text,bigint,bigint,text,jsonb) TO bpim_app;
GRANT EXECUTE ON FUNCTION bpim.repair(text,text,text,bigint,text,text) TO bpim_storage;
UPDATE bpim.version SET version=3;
