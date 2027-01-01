-- v6 preserves v5 history bytes. An owner enrollment is itself a journaled receipt.
-- The app can check the fence without reading another principal's proofs.
CREATE FUNCTION bpim.case_guard(c text, g integer, p text, op text, k text)
RETURNS TABLE(managed boolean, occupied boolean)
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
 SELECT EXISTS (SELECT FROM bpim.receipts WHERE case_id=c AND operation='enroll'),
        EXISTS (SELECT FROM bpim.receipts WHERE case_id=c AND generation=g AND key=k
                AND (principal<>p OR operation<>op))
$$;
ALTER FUNCTION bpim.commit_work(text,integer,text,text,text,jsonb,jsonb,jsonb) RENAME TO native_commit;
REVOKE EXECUTE ON FUNCTION bpim.native_commit(text,integer,text,text,text,jsonb,jsonb,jsonb) FROM bpim_app;
CREATE FUNCTION bpim.commit_work(c text,g integer,p text,op text,k text,arguments jsonb,reply jsonb,changes jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE binding jsonb:=arguments->'_casefile'; enrolled boolean; collision boolean; subject bpim.cases; item jsonb;
BEGIN
 SELECT * INTO STRICT subject FROM bpim.cases WHERE id=c AND generation=g FOR UPDATE;
 SELECT managed,occupied INTO enrolled,collision FROM bpim.case_guard(c,g,p,op,k);
 IF enrolled OR binding IS NOT NULL OR op='enroll' THEN
   IF collision OR (op='enroll')=enrolled OR subject.owner_id<>p OR g<1
      OR op NOT IN ('enroll','grant-worker','put-revision','create-occurrence','add-dependency')
      OR binding->>'id' IS DISTINCT FROM c OR binding->>'scope' IS DISTINCT FROM subject.address
      OR binding->'generation' IS DISTINCT FROM to_jsonb(g) OR binding->>'actor' IS DISTINCT FROM p
      OR binding->>'operation' IS DISTINCT FROM op OR binding->>'key' IS DISTINCT FROM k
      OR jsonb_typeof(binding->'expected') IS DISTINCT FROM 'object'
      OR binding->>'call' IS NULL OR binding->>'transaction' IS NULL THEN
     RAISE EXCEPTION 'guarded command required' USING ERRCODE='BP001';
   END IF;
   FOR item IN SELECT value FROM jsonb_array_elements(changes) LOOP
     IF (SELECT h.rev FROM bpim.current_resource h WHERE h.scope=subject.scope AND h.id=item->'id'->>'id')
          IS DISTINCT FROM (binding->'expected'->>(item->'id'->>'id')) THEN
       RAISE EXCEPTION 'changed head' USING ERRCODE='BP001';
     END IF;
   END LOOP;
 END IF;
 PERFORM bpim.native_commit(c,g,p,op,k,arguments,reply,changes);
END $$;
REVOKE ALL ON FUNCTION bpim.case_guard(text,integer,text,text,text),bpim.commit_work(text,integer,text,text,text,jsonb,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bpim.case_guard(text,integer,text,text,text),bpim.commit_work(text,integer,text,text,text,jsonb,jsonb,jsonb) TO bpim_app;
UPDATE bpim.version SET version=6;
