-- Check effective privileges, including grants through PUBLIC and column ACLs.
WITH restricted AS (
 SELECT oid,rolname FROM pg_roles WHERE rolname IN
 ('bpim_app','bpim_storage','bpim_importer','bpim_verifier')
), relations AS (
 SELECT oid,relname,relowner FROM pg_class
 WHERE relnamespace='bpim'::regnamespace AND relkind IN ('r','p','v','f','m')
)
SELECT (SELECT array_agg(version) FROM bpim.version)=ARRAY[12]
 AND (SELECT jsonb_object_agg(relname,fields) FROM (
   SELECT t.relname,string_agg(a.attname || ':' || a.atttypid::regtype::text,',' ORDER BY a.attnum) AS fields
   FROM relations t JOIN pg_attribute a ON a.attrelid=t.oid
   WHERE a.attnum>0 AND NOT a.attisdropped GROUP BY t.relname
 ) layout)=jsonb_build_object(
    'version','version:integer',
    'publication_calls','case_id:text,generation:integer,principal:text,operation:text,key:text,args:jsonb,result:jsonb',
    'cases','id:text,scope:text,address:text,owner_id:text,generation:integer,state:text',
    'requests','principal:text,key:text,title:text,case_id:text',
    'revisions','scope:text,id:text,rev:text,kind:text,body:jsonb',
    'current_resource','scope:text,id:text,rev:text',
    'leases','case_id:text,generation:integer,occurrence_id:text,principal:text,attempt_id:text,proof:text,deadline:timestamp with time zone',
    'receipts','case_id:text,generation:integer,principal:text,operation:text,key:text,args:jsonb,result:jsonb',
    'workers','case_id:text,principal:text',
    'journal','case_id:text,seq:bigint,previous:text,digest:text,frame:jsonb',
    'blobs','scope:text,digest:text,length:integer',
    'cuts','case_id:text,seq:bigint,digest:text,public_bound:bigint,private_bound:bigint,source_digest:text',
    'catalog','case_id:text,entry:jsonb',
    'repairs','event:text,case_id:text,digest:text,cut:bigint,outcome:text,recorded:timestamp with time zone',
    'installation','singleton:boolean,identity:text',
    'integrity','case_id:text,ticket:jsonb',
    'restored','case_id:text,ticket:jsonb,destination:text,target:text,store:jsonb,activation:jsonb',
    'inert','case_id:text,occurrence_id:text,fact:jsonb',
    'restore_proofs','case_id:text,proof:jsonb',
    'retirements','case_id:text,request_key:text,arguments:jsonb,evidence:jsonb,terminal:jsonb,cleaned:boolean')
 AND (SELECT nspowner='bpim_installer'::regrole FROM pg_namespace WHERE nspname='bpim')
 AND NOT EXISTS (
  SELECT FROM pg_trigger WHERE tgrelid IN (SELECT oid FROM relations) AND NOT tgisinternal)
 AND NOT EXISTS (
  SELECT FROM restricted r WHERE has_schema_privilege(r.oid,'bpim','CREATE')
   OR has_schema_privilege(r.oid,'bpim','USAGE')<>(r.rolname IN ('bpim_app','bpim_storage','bpim_importer','bpim_verifier'))
   OR EXISTS (SELECT FROM pg_proc f WHERE f.pronamespace='bpim'::regnamespace
    AND has_function_privilege(r.oid,f.oid,'EXECUTE')<> CASE f.proname
     WHEN 'create_native' THEN false
     WHEN 'lock_installation' THEN r.rolname IN ('bpim_importer','bpim_verifier')
     WHEN 'restore_view' THEN r.rolname IN ('bpim_importer','bpim_verifier')
     WHEN 'lock_case' THEN r.rolname IN ('bpim_app','bpim_verifier')
     WHEN 'import_case' THEN r.rolname='bpim_importer'
     WHEN 'prove_copy' THEN r.rolname='bpim_verifier'
     WHEN 'native_commit' THEN false WHEN 'apply_work' THEN false WHEN 'append_frame' THEN false
     WHEN 'repair' THEN r.rolname='bpim_storage' ELSE r.rolname='bpim_app' END))
 AND NOT EXISTS (
  SELECT FROM restricted r CROSS JOIN relations t
  WHERE t.relowner <> 'bpim_installer'::regrole
   OR has_table_privilege(r.oid,t.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   OR has_any_column_privilege(r.oid,t.oid,'INSERT,UPDATE,REFERENCES')
   OR has_table_privilege(r.oid,t.oid,'SELECT')<>((r.rolname='bpim_app' AND t.relname NOT IN ('receipts','repairs','inert','publication_calls')) OR (t.relname='version' AND r.rolname IN ('bpim_importer','bpim_verifier')))
   OR ((r.rolname<>'bpim_app' OR t.relname IN ('receipts','repairs','inert','publication_calls')) AND NOT(t.relname='version' AND r.rolname IN ('bpim_importer','bpim_verifier')) AND has_any_column_privilege(r.oid,t.oid,'SELECT')))
 AND (SELECT count(*)=20 AND bool_and((oid='bpim.create_native(text,text,text,text)'::regprocedure AND prosrc=$1
    OR oid='bpim.lock_case(text)'::regprocedure AND prosrc=$2
    OR oid='bpim.apply_work(text,integer,text,text,text,jsonb,jsonb,jsonb)'::regprocedure AND prosrc=$3
    OR oid='bpim.append_frame(text,jsonb)'::regprocedure AND prosrc=$4
    OR oid='bpim.native_commit(text,integer,text,text,text,jsonb,jsonb,jsonb)'::regprocedure AND prosrc=$5
    OR oid='bpim.case_guard(text,integer,text,text,text)'::regprocedure AND prosrc=$19
    OR oid='bpim.commit_work(text,integer,text,text,text,jsonb,jsonb,jsonb)'::regprocedure AND prosrc=$20
    OR oid='bpim.history(text)'::regprocedure AND prosrc=$6
    OR oid='bpim.finalize(text,bigint,text,bigint,bigint,text,jsonb)'::regprocedure AND prosrc=$7
    OR oid='bpim.repair(text,text,text,bigint,text,text)'::regprocedure AND prosrc=$8
    OR oid='bpim.provision(text,text,text,text)'::regprocedure AND prosrc=$9
    OR oid='bpim.receipt(text,integer,text,text,text,text)'::regprocedure AND prosrc=$10
    OR oid='bpim.lock_installation(boolean)'::regprocedure AND prosrc=$11
    OR oid='bpim.restore_view(text)'::regprocedure AND prosrc=$12
    OR oid='bpim.import_case(jsonb,jsonb,text,text,jsonb)'::regprocedure AND prosrc=$13
    OR oid='bpim.pin_catalog(text,text,jsonb)'::regprocedure AND prosrc=$14
    OR oid='bpim.prove_copy(text,jsonb,jsonb)'::regprocedure AND prosrc=$18
    OR oid='bpim.activate(text,integer,text,text,jsonb)'::regprocedure AND prosrc=$15
    OR oid='bpim.inert_history(text)'::regprocedure AND prosrc=$16
    OR oid='bpim.retire_step(text,text,text,jsonb,jsonb,text,jsonb)'::regprocedure AND prosrc=$17)
    AND (proname NOT IN ('commit_work','native_commit','case_guard') OR NOT EXISTS(SELECT FROM aclexplode(coalesce(proacl,acldefault('f',proowner))) a WHERE a.grantee=0))
    AND proowner='bpim_installer'::regrole AND prosecdef
    AND proconfig IS NOT NULL AND proconfig=ARRAY['search_path=pg_catalog, bpim, pg_temp'])
  FROM pg_proc WHERE pronamespace='bpim'::regnamespace)
