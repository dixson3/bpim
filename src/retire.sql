-- The immutable catalog retains its cut descriptor after the journal is reclaimed.
ALTER TABLE bpim.catalog DROP CONSTRAINT catalog_case_id_fkey,
 ADD FOREIGN KEY (case_id) REFERENCES bpim.cases(id);
CREATE TABLE bpim.retirements(
 case_id text PRIMARY KEY REFERENCES bpim.cases, request_key text NOT NULL,
 arguments jsonb NOT NULL, evidence jsonb NOT NULL, terminal jsonb, cleaned boolean NOT NULL DEFAULT false,
 CHECK (NOT cleaned OR terminal IS NOT NULL));
GRANT SELECT ON bpim.retirements TO bpim_app;
CREATE FUNCTION bpim.retire_step(c text,actor text,k text,args jsonb,evidence jsonb,phase text,inventory jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE x bpim.cases; r bpim.retirements; s text; t jsonb; answer jsonb;
BEGIN
 SELECT * INTO STRICT x FROM bpim.cases WHERE id=c FOR UPDATE;
 s:=x.scope;
 SELECT i.ticket INTO t FROM bpim.integrity i JOIN bpim.restore_proofs p USING(case_id)
  JOIN bpim.catalog a USING(case_id) WHERE i.case_id=c AND p.proof=evidence AND p.proof->'ticket'=i.ticket
  AND a.entry=i.ticket->'entry' AND i.ticket->>'installation'=(SELECT identity FROM bpim.installation)
  AND p.proof->>'destination'<>i.ticket->>'installation' FOR SHARE OF i,p,a;
 IF t IS NULL OR x.owner_id IS DISTINCT FROM actor OR k IS NULL OR k='' OR t->>'case_id' IS DISTINCT FROM c
  OR t->>'scope_id' IS DISTINCT FROM s OR t->'generation' IS DISTINCT FROM to_jsonb(x.generation)
  OR args IS DISTINCT FROM jsonb_build_object('scope_id',s,'cut',t#>'{entry,cut,seq}',
    'handle',t#>'{entry,handle}','locator',t#>'{entry,locator}','inspection_digest',t#>'{entry,public_digest}','private_digest',t#>'{entry,private_digest}')
 THEN RAISE EXCEPTION 'unproven retirement' USING ERRCODE='BP002'; END IF;
 IF phase IN ('intent','purge') THEN
  PERFORM FROM bpim.cuts b WHERE b.case_id=c AND (to_jsonb(b)-'case_id')=t#>'{entry,cut}' FOR SHARE;
  IF NOT FOUND OR (SELECT count(*) FROM bpim.revisions WHERE scope=s) IS DISTINCT FROM
      jsonb_array_length(inventory->'revisions')::bigint THEN
   RAISE EXCEPTION 'cut or scoped inventory changed' USING ERRCODE='BP002';
  END IF;
 END IF;
 SELECT * INTO r FROM bpim.retirements WHERE case_id=c FOR UPDATE;
 IF phase='intent' AND x.state='sealed' AND r.case_id IS NULL AND inventory=bpim.history(c) THEN
  INSERT INTO bpim.retirements(case_id,request_key,arguments,evidence) VALUES(c,k,args,evidence);
  UPDATE bpim.cases SET state='retiring' WHERE id=c;
  RETURN 'null'::jsonb;
 END IF;
 IF r.case_id IS NULL OR (r.request_key,r.arguments,r.evidence) IS DISTINCT FROM (k,args,evidence)
 THEN RAISE EXCEPTION 'intent conflict' USING ERRCODE='BP002'; END IF;
 IF phase='purge' AND x.state='retiring' AND r.terminal IS NULL AND inventory=bpim.history(c) THEN
  DELETE FROM bpim.leases WHERE case_id=c;
  DELETE FROM bpim.receipts WHERE case_id=c;
  DELETE FROM bpim.workers WHERE case_id=c;
  DELETE FROM bpim.current_resource WHERE scope=s;
  DELETE FROM bpim.revisions WHERE scope=s;
  DELETE FROM bpim.blobs WHERE scope=s;
  DELETE FROM bpim.cuts WHERE case_id=c;
  DELETE FROM bpim.journal WHERE case_id=c;
  UPDATE bpim.cases SET state='retired' WHERE id=c;
  answer:=args || jsonb_build_object('id',c,'generation',x.generation,'address',x.address,'state','retired','source_objects','reclaimed-after-commit');
  UPDATE bpim.retirements SET terminal=answer WHERE case_id=c;
  RETURN answer;
 END IF;
 IF phase='cleanup' AND x.state='retired' AND r.terminal IS NOT NULL THEN
  UPDATE bpim.retirements SET cleaned=true WHERE case_id=c AND NOT cleaned;
  RETURN r.terminal;
 END IF;
 RAISE EXCEPTION 'invalid retirement phase' USING ERRCODE='BP002';
END $$;
REVOKE ALL ON FUNCTION bpim.retire_step(text,text,text,jsonb,jsonb,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bpim.retire_step(text,text,text,jsonb,jsonb,text,jsonb) TO bpim_app;
CREATE OR REPLACE FUNCTION bpim.prove_copy(c text,t jsonb,evidence jsonb) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
BEGIN
 PERFORM FROM bpim.cases x JOIN bpim.integrity i ON i.case_id=x.id JOIN bpim.catalog a USING(case_id)
   WHERE x.id=c AND x.state='sealed' AND i.ticket=t AND a.entry=t->'entry' AND evidence->'ticket'=t
    AND evidence->>'destination'<>(SELECT identity FROM bpim.installation) FOR UPDATE OF x;
 IF NOT FOUND THEN RAISE EXCEPTION 'invalid source proof' USING ERRCODE='BP002'; END IF;
 INSERT INTO bpim.restore_proofs VALUES(c,evidence) ON CONFLICT (case_id) DO UPDATE SET proof=excluded.proof
  WHERE bpim.restore_proofs.proof=excluded.proof-'attestation' AND excluded.proof ? 'attestation';
 PERFORM FROM bpim.restore_proofs WHERE case_id=c AND proof=evidence;
 IF NOT FOUND THEN RAISE EXCEPTION 'different destination' USING ERRCODE='BP002'; END IF;
END $$;
UPDATE bpim.version SET version=5;
