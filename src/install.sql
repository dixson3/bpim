CREATE SCHEMA bpim;
REVOKE ALL ON SCHEMA bpim FROM PUBLIC;
GRANT USAGE ON SCHEMA bpim TO bpim_app;
CREATE TABLE bpim.version(version integer PRIMARY KEY);
INSERT INTO bpim.version VALUES (1);
CREATE TABLE bpim.cases(
 id text PRIMARY KEY, scope text UNIQUE NOT NULL, address text UNIQUE NOT NULL, owner_id text NOT NULL,
 generation integer NOT NULL DEFAULT 1 CHECK(generation>0), state text NOT NULL DEFAULT 'active' CHECK(state IN ('active','closed','sealed','replay-only','retiring','retired')),
 UNIQUE(id,scope));
CREATE TABLE bpim.requests(
 principal text, key text, title text NOT NULL, case_id text UNIQUE NOT NULL REFERENCES bpim.cases,
 PRIMARY KEY(principal,key));
CREATE TABLE bpim.revisions(
 scope text REFERENCES bpim.cases(scope), id text, rev text, kind text NOT NULL, body jsonb NOT NULL,
 PRIMARY KEY(scope,id,rev));
CREATE TABLE bpim.current_resource(
 scope text, id text, rev text NOT NULL, PRIMARY KEY(scope,id),
 FOREIGN KEY(scope,id,rev) REFERENCES bpim.revisions);
CREATE TABLE bpim.workers(
 case_id text REFERENCES bpim.cases, principal text, PRIMARY KEY(case_id,principal));
GRANT SELECT ON ALL TABLES IN SCHEMA bpim TO bpim_app;
CREATE FUNCTION bpim.provision(p text,k text,t text,base text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, bpim, pg_temp AS $$
DECLARE c text; s text; r text; previous text;
BEGIN
 IF p IS NULL OR k IS NULL OR t IS NULL OR base IS NULL OR length(p) NOT BETWEEN 1 AND 200
    OR length(k) NOT BETWEEN 1 AND 200 OR length(t) NOT BETWEEN 1 AND 1000
    OR btrim(t)='' OR k<>btrim(k) THEN RAISE EXCEPTION 'invalid request' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtext(p),hashtext(k));
 SELECT case_id,title INTO c,previous FROM bpim.requests WHERE principal=p AND key=k;
 IF FOUND THEN
   IF previous <> t THEN RAISE EXCEPTION 'request-conflict' USING ERRCODE='BP001'; END IF;
   RETURN c;
 END IF;
 c:=gen_random_uuid()::text; s:=gen_random_uuid()::text; r:=gen_random_uuid()::text;
 INSERT INTO bpim.cases(id,scope,owner_id,address) VALUES(c,s,p,base || '/scopes/' || s || '/');
 INSERT INTO bpim.revisions VALUES(s,'casefile',r,'bpim/casefile',jsonb_build_object('title',t));
 INSERT INTO bpim.current_resource VALUES(s,'casefile',r);
 INSERT INTO bpim.requests VALUES(p,k,t,c);
 RETURN c;
END $$;
REVOKE ALL ON FUNCTION bpim.provision(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bpim.provision(text,text,text,text) TO bpim_app;
