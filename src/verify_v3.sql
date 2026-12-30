-- Check effective privileges, including grants through PUBLIC and column ACLs.
WITH restricted AS (
 SELECT oid,rolname FROM pg_roles WHERE rolname IN
 ('bpim_app','bpim_storage','bpim_importer','bpim_verifier')
), relations AS (
 SELECT oid,relname,relowner FROM pg_class
 WHERE relnamespace='bpim'::regnamespace AND relkind IN ('r','p','v','f','m')
)
SELECT (SELECT array_agg(version) FROM bpim.version)=ARRAY[3]
 AND (SELECT jsonb_object_agg(relname,fields) FROM (
   SELECT t.relname,string_agg(a.attname || ':' || a.atttypid::regtype::text,',' ORDER BY a.attnum) AS fields
   FROM relations t JOIN pg_attribute a ON a.attrelid=t.oid
   WHERE a.attnum>0 AND NOT a.attisdropped GROUP BY t.relname
 ) layout)=jsonb_build_object(
    'version','version:integer',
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
    'repairs','event:text,case_id:text,digest:text,cut:bigint,outcome:text,recorded:timestamp with time zone')
 AND (SELECT nspowner='bpim_installer'::regrole FROM pg_namespace WHERE nspname='bpim')
 AND NOT EXISTS (
  SELECT FROM pg_trigger WHERE tgrelid IN (SELECT oid FROM relations) AND NOT tgisinternal)
 AND NOT EXISTS (
  SELECT FROM restricted r WHERE has_schema_privilege(r.oid,'bpim','CREATE')
   OR has_schema_privilege(r.oid,'bpim','USAGE')<>(r.rolname IN ('bpim_app','bpim_storage'))
   OR EXISTS (SELECT FROM pg_proc f WHERE f.pronamespace='bpim'::regnamespace
    AND has_function_privilege(r.oid,f.oid,'EXECUTE')<> CASE f.proname
     WHEN 'apply_work' THEN false WHEN 'append_frame' THEN false
     WHEN 'repair' THEN r.rolname='bpim_storage' ELSE r.rolname='bpim_app' END))
 AND NOT EXISTS (
  SELECT FROM restricted r CROSS JOIN relations t
  WHERE t.relowner <> 'bpim_installer'::regrole
   OR has_table_privilege(r.oid,t.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   OR has_any_column_privilege(r.oid,t.oid,'INSERT,UPDATE,REFERENCES')
   OR has_table_privilege(r.oid,t.oid,'SELECT')<>(r.rolname='bpim_app' AND t.relname NOT IN ('receipts','repairs'))
   OR ((r.rolname<>'bpim_app' OR t.relname IN ('receipts','repairs')) AND has_any_column_privilege(r.oid,t.oid,'SELECT')))
 AND (SELECT count(*)=9 AND bool_and((oid='bpim.provision(text,text,text,text)'::regprocedure AND prosrc=$1
    OR oid='bpim.lock_case(text)'::regprocedure AND prosrc=$2
    OR oid='bpim.receipt(text,integer,text,text,text,text)'::regprocedure AND prosrc=$6
    OR oid='bpim.apply_work(text,integer,text,text,text,jsonb,jsonb,jsonb)'::regprocedure AND prosrc=$3
    OR oid='bpim.append_frame(text,jsonb)'::regprocedure AND prosrc=$4
    OR oid='bpim.commit_work(text,integer,text,text,text,jsonb,jsonb,jsonb)'::regprocedure AND prosrc=$5
    OR oid='bpim.history(text)'::regprocedure AND prosrc=$7
    OR oid='bpim.finalize(text,bigint,text,bigint,bigint,text,jsonb)'::regprocedure AND prosrc=$8
    OR oid='bpim.repair(text,text,text,bigint,text,text)'::regprocedure AND prosrc=$9)
    AND proowner='bpim_installer'::regrole AND prosecdef
    AND proconfig IS NOT NULL AND proconfig=ARRAY['search_path=pg_catalog, bpim, pg_temp'])
  FROM pg_proc WHERE pronamespace='bpim'::regnamespace)
