-- Check effective privileges, including grants through PUBLIC and column ACLs.
WITH restricted AS (
 SELECT oid,rolname FROM pg_roles WHERE rolname IN
 ('bpim_app','bpim_storage','bpim_importer','bpim_verifier')
), relations AS (
 SELECT oid,relname,relowner FROM pg_class
 WHERE relnamespace='bpim'::regnamespace AND relkind IN ('r','p','v','f','m')
)
SELECT (SELECT array_agg(version) FROM bpim.version)=ARRAY[1]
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
    'workers','case_id:text,principal:text')
 AND (SELECT nspowner='bpim_installer'::regrole FROM pg_namespace WHERE nspname='bpim')
 AND NOT EXISTS (
  SELECT FROM pg_trigger WHERE tgrelid IN (SELECT oid FROM relations) AND NOT tgisinternal)
 AND NOT EXISTS (
  SELECT FROM restricted r WHERE has_schema_privilege(r.oid,'bpim','CREATE')
   OR has_schema_privilege(r.oid,'bpim','USAGE')<>(r.rolname='bpim_app')
   OR has_function_privilege(r.oid,'bpim.provision(text,text,text,text)','EXECUTE')<>(r.rolname='bpim_app'))
 AND NOT EXISTS (
  SELECT FROM restricted r CROSS JOIN relations t
  WHERE t.relowner <> 'bpim_installer'::regrole
   OR has_table_privilege(r.oid,t.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
   OR has_any_column_privilege(r.oid,t.oid,'INSERT,UPDATE,REFERENCES')
   OR has_table_privilege(r.oid,t.oid,'SELECT')<>(r.rolname='bpim_app')
   OR (r.rolname<>'bpim_app' AND has_any_column_privilege(r.oid,t.oid,'SELECT')))
 AND (SELECT count(*)=1 AND bool_and(oid='bpim.provision(text,text,text,text)'::regprocedure
    AND proowner='bpim_installer'::regrole AND prosecdef
    AND proconfig=ARRAY['search_path=pg_catalog, bpim, pg_temp'] AND prosrc=$1)
  FROM pg_proc WHERE pronamespace='bpim'::regnamespace)
