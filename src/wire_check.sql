WITH wire AS (SELECT * FROM pg_namespace WHERE nspname='bpim_wire'),
 actors AS (SELECT oid,rolname FROM pg_roles WHERE rolname IN
     ('bpim_app','bpim_storage','bpim_importer','bpim_verifier')),
 tables AS (SELECT c.* FROM pg_class c JOIN wire w ON w.oid=c.relnamespace WHERE relkind<>'i'),
 routines AS (SELECT p.* FROM pg_proc p JOIN wire w ON w.oid=p.pronamespace)
SELECT (SELECT nspowner='bpim_installer'::regrole FROM wire)
 AND (SELECT array_agg(version) FROM bpim.version)=ARRAY[5]
 AND (SELECT count(*) FROM actors)=4
 AND NOT EXISTS (SELECT FROM actors,wire WHERE has_schema_privilege(actors.oid,wire.oid,'CREATE')
    OR has_schema_privilege(actors.oid,wire.oid,'USAGE')<>(rolname='bpim_app'))
 AND (SELECT jsonb_object_agg(relname,fields) FROM (
     SELECT t.relname,string_agg(a.attname||':'||a.atttypid::regtype::text||CASE WHEN a.attnotnull THEN '!' ELSE '' END,',' ORDER BY a.attnum) fields
     FROM tables t JOIN pg_attribute a ON a.attrelid=t.oid WHERE a.attnum>0 AND NOT a.attisdropped GROUP BY t.relname
 ) layout)=jsonb_build_object(
    'scopes','scope:uuid!,address:text!,creator:text!,request_key:text!,policy:jsonb!',
    'commits','scope:uuid!,ordinal:bigint!,tx:uuid!,committed_at:timestamp with time zone!,cause:text!,actor:text!',
    'versions','scope:uuid!,id:text!,rev:text!,ordinal:bigint!,previous:text,document:text!',
    'heads','scope:uuid!,id:text!,rev:text!',
    'effects','scope:uuid!,ordinal:bigint!,position:integer!,id:text!,rev:text!,event:text!',
    'receipts','scope:uuid!,actor:text!,operation:text!,replay_key:text!,fingerprint:text!,reply:text!')
 AND NOT EXISTS (SELECT FROM tables t,actors a WHERE t.relowner<>'bpim_installer'::regrole OR t.relkind<>'r'
     OR t.relpersistence<>'p' OR t.relrowsecurity OR t.relhasrules
     OR has_table_privilege(a.oid,t.oid,'SELECT')<>(a.rolname='bpim_app')
     OR has_table_privilege(a.oid,t.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
     OR has_any_column_privilege(a.oid,t.oid,'INSERT,UPDATE,REFERENCES'))
 AND NOT EXISTS (SELECT FROM pg_trigger WHERE tgrelid IN (SELECT oid FROM tables) AND (NOT tgisinternal OR tgenabled<>'O'))
 AND (SELECT count(*) FROM pg_constraint WHERE conrelid IN (SELECT oid FROM tables) AND convalidated AND contype IN ('p','u','f','c'))=19
 AND (SELECT count(*) FROM routines)=3
 AND (SELECT count(*) FROM routines WHERE prosrc=CASE oid
      WHEN 'bpim_wire.allocate(uuid,text,text,text,jsonb)'::regprocedure THEN $1
      WHEN 'bpim_wire.acquire(uuid)'::regprocedure THEN $2
      WHEN 'bpim_wire.publish(uuid,text,uuid,timestamptz,text,text[],text,text,text,text)'::regprocedure THEN $3 END
      AND proowner='bpim_installer'::regrole AND prosecdef AND proconfig=ARRAY['search_path=pg_catalog, pg_temp'])=3
 AND NOT EXISTS (SELECT FROM actors a,routines r WHERE has_function_privilege(a.oid,r.oid,'EXECUTE')<>(a.rolname='bpim_app'))
 AND NOT EXISTS (SELECT FROM routines r, LATERAL aclexplode(r.proacl) g WHERE g.grantee=0)
