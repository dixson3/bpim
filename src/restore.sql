-- v4. The database identity is created once, before any package is admitted.
CREATE TABLE bpim.installation(singleton boolean PRIMARY KEY CHECK(singleton),identity text UNIQUE NOT NULL);
INSERT INTO bpim.installation VALUES(true,gen_random_uuid()::text);
CREATE TABLE bpim.integrity(case_id text PRIMARY KEY REFERENCES bpim.catalog, ticket jsonb NOT NULL);
CREATE TABLE bpim.restored(case_id text PRIMARY KEY REFERENCES bpim.cases, ticket jsonb NOT NULL,
 destination text NOT NULL, target text NOT NULL, store jsonb NOT NULL, activation jsonb);
-- Original deadlines are UTC text, exactly as authenticated. No live lease row
-- is inserted or made renewable on the destination.
CREATE TABLE bpim.inert(case_id text REFERENCES bpim.restored, occurrence_id text, fact jsonb NOT NULL,
 PRIMARY KEY(case_id,occurrence_id));
CREATE TABLE bpim.restore_proofs(case_id text PRIMARY KEY REFERENCES bpim.integrity, proof jsonb NOT NULL);
GRANT SELECT ON bpim.installation,bpim.restored,bpim.integrity,bpim.restore_proofs TO bpim_app;
GRANT SELECT ON bpim.version TO bpim_importer,bpim_verifier;

ALTER FUNCTION bpim.provision(text,text,text,text) RENAME TO create_native;
REVOKE EXECUTE ON FUNCTION bpim.create_native(text,text,text,text) FROM bpim_app;
CREATE FUNCTION bpim.provision(p text,k text,t text,base text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE existing text;
BEGIN
 PERFORM FROM bpim.installation FOR SHARE;
 SELECT r.case_id INTO existing FROM bpim.restored r JOIN bpim.cases c ON c.id=r.case_id WHERE c.state='replay-only';
 IF FOUND AND NOT EXISTS(SELECT FROM bpim.requests WHERE case_id=existing AND principal=p AND key=k) THEN
   RAISE EXCEPTION 'replay-only' USING ERRCODE='BP002';
 END IF;
 RETURN bpim.create_native(p,k,t,base);
END $$;
CREATE OR REPLACE FUNCTION bpim.receipt(c text,g integer,p text,op text,k text,attempt text)
RETURNS TABLE(args jsonb,result jsonb,key_match boolean)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
 SELECT q.args,q.result,q.key=k FROM bpim.receipts q
 WHERE q.case_id=c AND q.generation=g AND q.principal=p AND q.operation=op
 AND (q.key=k OR (op='complete' AND q.args->>'attempt_id'=attempt))
 AND EXISTS(SELECT FROM bpim.cases AS subject WHERE subject.id=c AND (subject.state IN ('active','closed','replay-only') OR (subject.state='sealed' AND op IN ('close','seal'))))
 ORDER BY (q.key=k) DESC LIMIT 1
$$;

-- The caller starts a fresh statement after a blocking lock. Otherwise the
-- snapshot could predate another importer's commit or a racing activation.
CREATE FUNCTION bpim.lock_installation(exclusive_access boolean) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE identity_token text;
BEGIN
 IF exclusive_access THEN SELECT identity INTO STRICT identity_token FROM bpim.installation FOR UPDATE;
 ELSE SELECT identity INTO STRICT identity_token FROM bpim.installation FOR SHARE; END IF;
 RETURN identity_token;
END $$;
CREATE FUNCTION bpim.restore_view(c text) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
 SELECT jsonb_build_object('installation',(SELECT identity FROM bpim.installation),
 'count',(SELECT count(*) FROM bpim.cases),
 'case',bpim.history(c),
 'cut',(SELECT to_jsonb(z)-'case_id' FROM bpim.cuts z WHERE z.case_id=c),
 'entry',(SELECT entry FROM bpim.catalog WHERE case_id=c),
 'integrity',(SELECT ticket FROM bpim.integrity WHERE case_id=c),
 'proof',(SELECT proof FROM bpim.restore_proofs WHERE case_id=c),
 'installed',(SELECT to_jsonb(d) FROM bpim.restored d WHERE case_id=c),
 'inert',ARRAY(SELECT fact FROM bpim.inert WHERE case_id=c ORDER BY occurrence_id))
$$;
CREATE FUNCTION bpim.import_case(history jsonb,ticket jsonb,base text,destination_id text,storage jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE c text:=history->'case'->>'id'; s text:=history->'case'->>'scope';
        g integer:=(history->'case'->>'generation')::integer; b jsonb:=ticket->'entry'->'cut';
BEGIN
 PERFORM FROM bpim.installation WHERE identity=destination_id FOR UPDATE;
 IF NOT FOUND OR EXISTS(SELECT FROM bpim.cases) OR EXISTS(SELECT FROM bpim.restored)
    OR ticket->>'installation' IS NOT DISTINCT FROM destination_id
    OR ticket->>'case_id' IS DISTINCT FROM c OR ticket->>'scope_id' IS DISTINCT FROM s
    OR ticket->'generation' IS DISTINCT FROM to_jsonb(g) OR g<>1
    OR history->'case'->>'state' IS DISTINCT FROM 'sealed'
    OR history->'case'->>'address' IS DISTINCT FROM (ticket->>'origin') || '/scopes/' || s || '/'
    OR base IS NULL OR base=ticket->>'origin' OR b IS NULL OR storage IS NULL THEN
    RAISE EXCEPTION 'bad restore identity' USING ERRCODE='BP002';
 END IF;
 INSERT INTO bpim.cases(id,scope,address,owner_id,generation,state)
 VALUES(c,s,base || '/scopes/' || s || '/',history->'case'->>'owner_id',g,'replay-only');
 INSERT INTO bpim.restored VALUES(c,ticket,destination_id,base,storage,NULL);
 INSERT INTO bpim.requests SELECT * FROM jsonb_populate_record(null::bpim.requests,history->'request');
 INSERT INTO bpim.workers SELECT c,value FROM jsonb_array_elements_text(history->'workers');
 INSERT INTO bpim.revisions SELECT * FROM jsonb_populate_recordset(null::bpim.revisions,history->'revisions');
 INSERT INTO bpim.current_resource SELECT * FROM jsonb_populate_recordset(null::bpim.current_resource,history->'heads');
 INSERT INTO bpim.receipts SELECT * FROM jsonb_populate_recordset(null::bpim.receipts,history->'receipts');
 INSERT INTO bpim.inert SELECT c,value->>'occurrence_id',value FROM jsonb_array_elements(history->'leases');
 INSERT INTO bpim.journal SELECT * FROM jsonb_populate_recordset(null::bpim.journal,history->'journal');
 INSERT INTO bpim.blobs SELECT * FROM jsonb_populate_recordset(null::bpim.blobs,history->'blobs');
 INSERT INTO bpim.cuts SELECT c,x.seq,x.digest,x.public_bound,x.private_bound,x.source_digest FROM jsonb_populate_record(null::bpim.cuts,b) x;
 IF NOT EXISTS(SELECT FROM bpim.cases WHERE id=c AND scope=s AND generation=g AND state='replay-only')
 OR EXISTS(SELECT FROM bpim.journal WHERE case_id<>c OR seq>(b->>'seq')::bigint OR digest<>encode(sha256(convert_to(frame::text,'UTF8')),'hex'))
 OR NOT EXISTS(SELECT FROM bpim.journal WHERE case_id=c AND seq=(b->>'seq')::bigint AND frame->>'operation'='seal' AND digest=b->>'digest')
 OR NOT EXISTS(SELECT FROM bpim.requests WHERE case_id=c AND principal=history->'case'->>'owner_id')
 OR EXISTS(SELECT FROM bpim.receipts WHERE case_id=c AND generation<>g)
 OR EXISTS(SELECT FROM bpim.inert WHERE fact->>'case_id' IS DISTINCT FROM c OR fact->'generation' IS DISTINCT FROM to_jsonb(g)) THEN
   RAISE EXCEPTION 'bad restore rows' USING ERRCODE='BP002';
 END IF;
END $$;
CREATE FUNCTION bpim.pin_catalog(c text,owner_name text,t jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
BEGIN
 PERFORM FROM bpim.cases x JOIN bpim.catalog y ON x.id=y.case_id WHERE x.id=c AND x.owner_id=owner_name AND x.state='sealed'
  AND t->>'case_id'=c AND t->>'scope_id'=x.scope AND t->'generation'=to_jsonb(x.generation)
  AND t->'entry'=y.entry AND t->>'installation'=(SELECT identity FROM bpim.installation) FOR UPDATE OF x;
 IF NOT FOUND THEN RAISE EXCEPTION 'unverified' USING ERRCODE='BP002'; END IF;
 INSERT INTO bpim.integrity VALUES(c,t) ON CONFLICT DO NOTHING;
 PERFORM FROM bpim.integrity WHERE case_id=c AND ticket=t;
 IF NOT FOUND THEN RAISE EXCEPTION 'ticket drift' USING ERRCODE='BP002'; END IF;
END $$;
CREATE FUNCTION bpim.prove_copy(c text,t jsonb,evidence jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
BEGIN
 PERFORM FROM bpim.cases x JOIN bpim.integrity i ON i.case_id=x.id JOIN bpim.catalog a USING(case_id)
   WHERE x.id=c AND x.state='sealed' AND i.ticket=t AND a.entry=t->'entry' AND evidence->'ticket'=t
    AND evidence->>'destination'<>(SELECT identity FROM bpim.installation) FOR UPDATE OF x;
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid source proof' USING ERRCODE='BP002'; END IF;
 INSERT INTO bpim.restore_proofs VALUES(c,evidence) ON CONFLICT DO NOTHING;
 PERFORM FROM bpim.restore_proofs WHERE case_id=c AND proof=evidence;
 IF NOT FOUND THEN RAISE EXCEPTION 'different destination' USING ERRCODE='BP002'; END IF;
END $$;
CREATE FUNCTION bpim.activate(c text,g integer,p text,k text,args jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE row_case bpim.cases; registered bpim.restored; answer jsonb;
BEGIN
 SELECT * INTO STRICT row_case FROM bpim.cases WHERE id=c FOR UPDATE;
 SELECT * INTO STRICT registered FROM bpim.restored WHERE case_id=c;
 IF row_case.owner_id<>p OR args->>'scope_id' IS DISTINCT FROM row_case.scope OR
    (registered.ticket->>'generation')::integer<>g OR registered.ticket#>>'{entry,private_digest}' IS DISTINCT FROM args->>'private_digest' OR
    registered.ticket#>'{entry,cut,seq}' IS DISTINCT FROM args->'cut' THEN
    RAISE EXCEPTION 'activation binding' USING ERRCODE='BP002'; END IF;
 IF registered.activation IS NOT NULL THEN
   IF row_case.state='active' AND row_case.generation=g+1 AND registered.activation->>'key'=k AND registered.activation->'args'=args THEN
      RETURN registered.activation->'result'; END IF;
   RAISE EXCEPTION 'already activated' USING ERRCODE='BP001';
 END IF;
 IF row_case.state<>'replay-only' OR row_case.generation<>g OR EXISTS(SELECT FROM bpim.leases WHERE case_id=c)
    OR EXISTS(SELECT FROM bpim.journal WHERE case_id=c AND seq>(args->>'cut')::bigint) THEN
   RAISE EXCEPTION 'invalid activation' USING ERRCODE='BP002'; END IF;
 PERFORM bpim.append_frame(c,jsonb_build_object('operation','activate','generation',g+1,'principal',p,'key',k,'changes','[]'::jsonb));
 UPDATE bpim.cases SET generation=g+1,state='active' WHERE id=c;
 answer:=jsonb_build_object('state','active','generation',g+1,'scope_id',row_case.scope,'case_id',c,'previous_cut',args->'cut','address',row_case.address);
 UPDATE bpim.restored SET activation=jsonb_build_object('key',k,'args',args,'result',answer) WHERE case_id=c;
 RETURN answer;
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA bpim FROM PUBLIC;
GRANT USAGE ON SCHEMA bpim TO bpim_importer,bpim_verifier;
GRANT EXECUTE ON FUNCTION bpim.provision(text,text,text,text),bpim.pin_catalog(text,text,jsonb),bpim.activate(text,integer,text,text,jsonb) TO bpim_app;
GRANT EXECUTE ON FUNCTION bpim.lock_installation(boolean) TO bpim_importer,bpim_verifier;
GRANT EXECUTE ON FUNCTION bpim.import_case(jsonb,jsonb,text,text,jsonb) TO bpim_importer;
GRANT EXECUTE ON FUNCTION bpim.restore_view(text) TO bpim_importer,bpim_verifier;
GRANT EXECUTE ON FUNCTION bpim.lock_case(text),bpim.prove_copy(text,jsonb,jsonb) TO bpim_verifier;
CREATE FUNCTION bpim.inert_history(c text) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
 SELECT to_jsonb(ARRAY(SELECT fact FROM bpim.inert WHERE case_id=c ORDER BY occurrence_id))
$$;
REVOKE ALL ON FUNCTION bpim.inert_history(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bpim.inert_history(text) TO bpim_app;
UPDATE bpim.version SET version=4;
