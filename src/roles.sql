SELECT current_user=session_user
 AND ($1::text IS NULL OR current_user=$1)
 AND (SELECT count(*)=5
 AND bool_and(rolcanlogin
 AND NOT rolinherit
 AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
 AND NOT EXISTS(SELECT FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid)
 AND has_database_privilege(oid,current_database(),'CONNECT')
 AND NOT EXISTS (SELECT FROM pg_namespace n WHERE has_schema_privilege(r.oid,n.oid,'CREATE')
 AND NOT (r.rolname='bpim_installer'
 AND n.nspname IN ('bpim','bpim_wire')))
 AND has_database_privilege(oid,current_database(),'CREATE')=(rolname='bpim_installer')
 AND NOT has_database_privilege(oid,current_database(),'TEMP')
 AND NOT has_schema_privilege(oid,'public','CREATE')) FROM pg_roles r WHERE rolname IN ('bpim_installer','bpim_app','bpim_storage','bpim_importer','bpim_verifier'))
