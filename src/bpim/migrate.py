"""Explicit transactional PostgreSQL schema installation."""

import os

import psycopg

LATEST = 5


def migrate(dsn):
    with psycopg.connect(dsn) as conn:
        if conn.execute("SELECT current_user").fetchone() != ("bpim_migration",):
            raise RuntimeError("Migration requires the bpim_migration role")
        conn.execute("SELECT pg_advisory_xact_lock(88262431)")
        conn.execute("CREATE SCHEMA IF NOT EXISTS bpim_registry")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS bpim_registry.migration (version integer PRIMARY KEY)"
        )
        installed = {
            row[0]
            for row in conn.execute("SELECT version FROM bpim_registry.migration")
        }
        if installed != set(range(1, len(installed) + 1)) or len(installed) > LATEST:
            raise RuntimeError("Unsupported schema version")
        for version in range(1, LATEST + 1):
            if version not in installed:
                if version == 1:
                    conn.execute("""
CREATE SCHEMA IF NOT EXISTS bpim_registry;
CREATE SCHEMA IF NOT EXISTS bpim_scopes;
CREATE TABLE IF NOT EXISTS bpim_scopes.scope (
    id text PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS bpim_scopes.resource (
    scope_id text NOT NULL REFERENCES bpim_scopes.scope(id),
    id text NOT NULL,
    rev text NOT NULL,
    type text NOT NULL,
    body jsonb NOT NULL,
    PRIMARY KEY (scope_id, id)
);
CREATE TABLE IF NOT EXISTS bpim_registry.casefile (
    id text PRIMARY KEY,
    scope_id text NOT NULL UNIQUE REFERENCES bpim_scopes.scope(id),
    address text NOT NULL UNIQUE,
    owner text NOT NULL,
    generation integer NOT NULL CHECK (generation > 0),
    state text NOT NULL CHECK (state = 'active'),
    UNIQUE (owner, id)
);
CREATE TABLE IF NOT EXISTS bpim_registry.create_request (
    principal text NOT NULL,
    request_id text NOT NULL,
    parameters jsonb NOT NULL,
    case_id text NOT NULL UNIQUE,
    PRIMARY KEY (principal, request_id),
    FOREIGN KEY (principal, case_id) REFERENCES bpim_registry.casefile(owner, id)
);
CREATE TABLE IF NOT EXISTS bpim_scopes.resource_revision (
    scope_id text NOT NULL,
    id text NOT NULL,
    rev text NOT NULL,
    type text NOT NULL,
    body jsonb NOT NULL,
    PRIMARY KEY (scope_id, id, rev),
    FOREIGN KEY (scope_id, id) REFERENCES bpim_scopes.resource(scope_id, id)
);
INSERT INTO bpim_scopes.resource_revision (scope_id, id, rev, type, body)
SELECT scope_id, id, rev, type, body FROM bpim_scopes.resource
ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS bpim_registry.worker (
    case_id text NOT NULL REFERENCES bpim_registry.casefile(id),
    principal text NOT NULL,
    PRIMARY KEY (case_id, principal)
);
CREATE TABLE IF NOT EXISTS bpim_scopes.lease (
    scope_id text NOT NULL,
    occurrence_id text NOT NULL,
    generation integer NOT NULL,
    worker text NOT NULL,
    attempt_id text NOT NULL,
    token_hash text NOT NULL,
    deadline timestamptz NOT NULL,
    PRIMARY KEY (scope_id, occurrence_id),
    FOREIGN KEY (scope_id, occurrence_id) REFERENCES bpim_scopes.resource(scope_id, id),
    FOREIGN KEY (scope_id, attempt_id) REFERENCES bpim_scopes.resource(scope_id, id)
);
CREATE TABLE IF NOT EXISTS bpim_scopes.completion (
    scope_id text NOT NULL,
    generation integer NOT NULL,
    attempt_id text NOT NULL,
    occurrence_id text NOT NULL,
    worker text NOT NULL,
    token_hash text NOT NULL,
    submission jsonb NOT NULL,
    result jsonb NOT NULL,
    PRIMARY KEY (scope_id, generation, attempt_id),
    FOREIGN KEY (scope_id, attempt_id) REFERENCES bpim_scopes.resource(scope_id, id),
    FOREIGN KEY (scope_id, occurrence_id) REFERENCES bpim_scopes.resource(scope_id, id)
);
CREATE TABLE IF NOT EXISTS bpim_registry.workflow_request (
    case_id text NOT NULL REFERENCES bpim_registry.casefile(id),
    generation integer NOT NULL,
    principal text NOT NULL,
    operation text NOT NULL,
    request_id text NOT NULL,
    arguments jsonb NOT NULL,
    result jsonb NOT NULL,
    PRIMARY KEY (case_id, generation, principal, operation, request_id)
);
""")
                elif version == 2:
                    conn.execute("""
ALTER TABLE bpim_registry.casefile DROP CONSTRAINT casefile_state_check;
ALTER TABLE bpim_registry.casefile ADD CHECK (state IN ('active', 'closed', 'sealed', 'retired'));
ALTER TABLE bpim_registry.casefile ADD COLUMN cut bigint;
CREATE TABLE bpim_scopes.scope_counter (
    scope_id text PRIMARY KEY REFERENCES bpim_scopes.scope(id),
    sequence bigint NOT NULL DEFAULT 0
);
INSERT INTO bpim_scopes.scope_counter(scope_id) SELECT id FROM bpim_scopes.scope;

CREATE TABLE bpim_scopes.journal (
    scope_id text NOT NULL REFERENCES bpim_scopes.scope(id),
    sequence bigint NOT NULL,
    frame_id uuid NOT NULL DEFAULT gen_random_uuid(),
    kind text NOT NULL,
    detail jsonb NOT NULL,
    PRIMARY KEY (scope_id, sequence),
    UNIQUE (frame_id)
);
CREATE TABLE bpim_registry.lifecycle_request (
    case_id text NOT NULL REFERENCES bpim_registry.casefile(id),
    generation integer NOT NULL,
    principal text NOT NULL,
    operation text NOT NULL,
    request_id text NOT NULL,
    arguments jsonb NOT NULL,
    result jsonb NOT NULL,
    PRIMARY KEY (case_id, generation, principal, operation, request_id)
);
CREATE TABLE bpim_scopes.blob (
    scope_id text NOT NULL REFERENCES bpim_scopes.scope(id),
    digest text NOT NULL,
    length bigint NOT NULL CHECK (length BETWEEN 0 AND 4194304),
    bytes bytea NOT NULL,
    PRIMARY KEY (scope_id, digest),
    CHECK (length = octet_length(bytes)),
    CHECK (digest = encode(sha256(bytes), 'hex'))
);
CREATE TABLE bpim_scopes.direct_revision (
    scope_id text NOT NULL REFERENCES bpim_scopes.scope(id),
    id text NOT NULL,
    generation integer NOT NULL CHECK (generation > 0),
    rev text NOT NULL CHECK (rev <> ''),
    body jsonb NOT NULL CHECK (jsonb_typeof(body) = 'object'),
    PRIMARY KEY (scope_id, id, rev)
);

CREATE FUNCTION bpim_registry.lock_case(case_key text)
RETURNS SETOF bpim_registry.casefile LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog AS $$
    SELECT * FROM bpim_registry.casefile WHERE id = case_key FOR UPDATE;
$$;

CREATE FUNCTION bpim_scopes.record_frame(scope_key text, frame_kind text, frame_detail jsonb)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE next_sequence bigint; owner_case bpim_registry.casefile;
BEGIN
    SELECT * INTO owner_case FROM bpim_registry.casefile WHERE scope_id = scope_key AND state IN ('active', 'closed') FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'scope is immutable or missing' USING ERRCODE = '55000'; END IF;
    UPDATE bpim_scopes.scope_counter SET sequence = sequence + 1
    WHERE scope_id = scope_key RETURNING sequence INTO next_sequence;
    IF next_sequence IS NULL THEN RAISE EXCEPTION 'scope is immutable or missing' USING ERRCODE = '55000'; END IF;
    INSERT INTO bpim_scopes.journal(scope_id, sequence, kind, detail)
    VALUES (scope_key, next_sequence, frame_kind, frame_detail || jsonb_build_object(
        'case_id', owner_case.id, 'generation', owner_case.generation,
        'previous_sequence', CASE WHEN next_sequence > 1 THEN next_sequence - 1 END));
    RETURN next_sequence;
END;
$$;

-- A baseline has no recoverable predecessor chronology. Preserve all historical
-- rows and explicitly record the exact head map observed at the upgrade.
SELECT bpim_scopes.record_frame(c.scope_id, 'baseline', jsonb_build_object(
    'history_order', 'unavailable', 'heads', COALESCE((SELECT jsonb_object_agg(id, rev)
    FROM bpim_scopes.resource WHERE scope_id = c.scope_id), '{}'::jsonb)))
FROM bpim_registry.casefile c;

CREATE FUNCTION bpim_scopes.guard_write() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog AS $$
DECLARE before_row jsonb; after_row jsonb; row_data jsonb; scope_key text; case_row bpim_registry.casefile;
BEGIN
    IF TG_OP <> 'INSERT' THEN before_row := to_jsonb(OLD); END IF;
    IF TG_OP <> 'DELETE' THEN after_row := to_jsonb(NEW); END IF;
    row_data := COALESCE(after_row, before_row);
    IF TG_TABLE_SCHEMA = 'bpim_registry' THEN
        SELECT * INTO case_row FROM bpim_registry.casefile WHERE id = row_data->>'case_id' FOR UPDATE;
    ELSE
        SELECT * INTO case_row FROM bpim_registry.casefile WHERE scope_id = row_data->>'scope_id' FOR UPDATE;
    END IF;
    scope_key := case_row.scope_id;
    IF TG_OP <> 'DELETE' AND row_data ? 'generation' AND (row_data->>'generation')::integer <> case_row.generation THEN
        RAISE EXCEPTION 'stale generation' USING ERRCODE = '55000';
    END IF;
    IF scope_key IS NULL OR case_row.state NOT IN ('active', 'closed') THEN
        RAISE EXCEPTION 'scope is immutable or missing' USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' AND (before_row->>'scope_id' IS DISTINCT FROM after_row->>'scope_id'
        OR before_row->>'case_id' IS DISTINCT FROM after_row->>'case_id'
        OR before_row->>'id' IS DISTINCT FROM after_row->>'id'
        OR before_row->>'occurrence_id' IS DISTINCT FROM after_row->>'occurrence_id') THEN
        RAISE EXCEPTION 'ownership is immutable' USING ERRCODE = '55000';
    END IF;
    IF case_row.state = 'closed' AND (TG_TABLE_NAME IN ('worker', 'create_request')
        OR (TG_TABLE_NAME = 'lease' AND TG_OP <> 'DELETE')
        OR (TG_TABLE_NAME = 'workflow_request' AND row_data->>'operation' NOT IN ('complete', 'register-blob'))) THEN
        RAISE EXCEPTION 'case is closed' USING ERRCODE = '55000';
    END IF;
    IF TG_WHEN = 'BEFORE' THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    PERFORM bpim_scopes.record_frame(scope_key, TG_TABLE_NAME || ':' || lower(TG_OP),
        jsonb_strip_nulls(jsonb_build_object('id', row_data->>'id', 'rev', row_data->>'rev',
        'previous_rev', before_row->>'rev', 'occurrence_id', row_data->>'occurrence_id',
        'attempt_id', row_data->>'attempt_id', 'operation', row_data->>'operation',
        'type', row_data->>'type', 'principal', row_data->>'principal', 'worker', row_data->>'worker',
        'request_id', row_data->>'request_id', 'digest', row_data->>'digest',
        'pins', CASE WHEN TG_TABLE_NAME IN ('completion', 'workflow_request') THEN
            jsonb_strip_nulls(jsonb_build_object('attempt', row_data->'result'->'attempt',
                'occurrence', row_data->'result'->'occurrence', 'outcome', row_data->'result'->'outcome',
                'evidence', row_data->'result'->'evidence', 'proposal', row_data->'result'->'proposal',
                'active', row_data->'result'->'active', 'run', row_data->'result'->'run',
                'invocation', row_data->'result'->'invocation')) END)));
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER resource_before BEFORE INSERT OR UPDATE OR DELETE ON bpim_scopes.resource FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER revision_before BEFORE INSERT OR UPDATE OR DELETE ON bpim_scopes.resource_revision FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER lease_before BEFORE INSERT OR UPDATE OR DELETE ON bpim_scopes.lease FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER completion_before BEFORE INSERT OR UPDATE OR DELETE ON bpim_scopes.completion FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER worker_before BEFORE INSERT OR UPDATE OR DELETE ON bpim_registry.worker FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER request_before BEFORE INSERT OR UPDATE OR DELETE ON bpim_registry.workflow_request FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER factory_before BEFORE INSERT OR UPDATE OR DELETE ON bpim_registry.create_request FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER blob_before BEFORE INSERT OR UPDATE OR DELETE ON bpim_scopes.blob FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();

CREATE TRIGGER resource_guard AFTER INSERT OR UPDATE OR DELETE ON bpim_scopes.resource FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER revision_guard AFTER INSERT OR UPDATE OR DELETE ON bpim_scopes.resource_revision FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER lease_guard AFTER INSERT OR UPDATE OR DELETE ON bpim_scopes.lease FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER completion_guard AFTER INSERT OR UPDATE OR DELETE ON bpim_scopes.completion FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER worker_guard AFTER INSERT OR UPDATE OR DELETE ON bpim_registry.worker FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER request_guard AFTER INSERT OR UPDATE OR DELETE ON bpim_registry.workflow_request FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER factory_guard AFTER INSERT OR UPDATE OR DELETE ON bpim_registry.create_request FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();
CREATE TRIGGER blob_guard AFTER INSERT OR UPDATE OR DELETE ON bpim_scopes.blob FOR EACH ROW EXECUTE FUNCTION bpim_scopes.guard_write();

CREATE FUNCTION bpim_registry.provision(case_key text, scope_key text, case_address text, case_owner text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    INSERT INTO bpim_scopes.scope VALUES (scope_key);
    INSERT INTO bpim_scopes.scope_counter(scope_id) VALUES (scope_key);
    INSERT INTO bpim_registry.casefile(id, scope_id, address, owner, generation, state)
    VALUES (case_key, scope_key, case_address, case_owner, 1, 'active');
END;
$$;

CREATE FUNCTION bpim_scopes.append_resource(scope_key text, expected_generation integer, resource_key text, revision_key text, resource_type text, resource_body jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE c bpim_registry.casefile; previous_type text; previous_body jsonb;
BEGIN
    SELECT * INTO c FROM bpim_registry.casefile WHERE scope_id = scope_key FOR UPDATE;
    IF NOT FOUND OR c.state NOT IN ('active','closed') OR c.generation <> expected_generation THEN
        RAISE EXCEPTION 'invalid scope state or generation' USING ERRCODE = '55000';
    END IF;
    IF c.state = 'closed' AND resource_type NOT IN ('bpim/input','bpim/evidence','bpim/outcome','bpim/occurrence','bpim/process-run') THEN
        RAISE EXCEPTION 'case is closed' USING ERRCODE = '55000';
    END IF;
    SELECT type, body INTO previous_type, previous_body FROM bpim_scopes.resource WHERE scope_id = scope_key AND id = resource_key;
    IF previous_type = 'bpim/tombstone' OR (previous_type = 'bpim/input' AND previous_body ? 'dispatch')
        OR (previous_type IS NOT NULL AND previous_type <> resource_type AND NOT (previous_type = 'bpim/input' AND resource_type = 'bpim/tombstone')) THEN
        RAISE EXCEPTION 'retired identity' USING ERRCODE = '55000';
    END IF;
    INSERT INTO bpim_scopes.resource VALUES (scope_key, resource_key, revision_key, resource_type, resource_body)
    ON CONFLICT (scope_id, id) DO UPDATE SET rev = EXCLUDED.rev, type = EXCLUDED.type, body = EXCLUDED.body;
    INSERT INTO bpim_scopes.resource_revision VALUES (scope_key, resource_key, revision_key, resource_type, resource_body);
END;
$$;

CREATE FUNCTION bpim_scopes.append_direct() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog AS $$
DECLARE c bpim_registry.casefile; current_resource bpim_scopes.resource;
BEGIN
    SELECT * INTO c FROM bpim_registry.casefile WHERE scope_id = NEW.scope_id FOR UPDATE;
    IF NOT FOUND OR c.state NOT IN ('active','closed') OR c.generation <> NEW.generation THEN
        RAISE EXCEPTION 'invalid scope state or generation' USING ERRCODE = '55000';
    END IF;
    SELECT * INTO current_resource FROM bpim_scopes.resource WHERE scope_id = NEW.scope_id AND id = NEW.id;
    IF NOT FOUND OR current_resource.type <> 'bpim/input' OR current_resource.body ? 'dispatch'
        OR NEW.id LIKE 'workflow/%' OR NEW.id LIKE 'input/%' THEN
        RAISE EXCEPTION 'not a mutable input' USING ERRCODE = '55000';
    END IF;
    PERFORM bpim_scopes.append_resource(NEW.scope_id, NEW.generation, NEW.id, NEW.rev, 'bpim/input', NEW.body);
    RETURN NEW;
END;
$$;
CREATE TRIGGER direct_append BEFORE INSERT ON bpim_scopes.direct_revision FOR EACH ROW EXECUTE FUNCTION bpim_scopes.append_direct();

CREATE FUNCTION bpim_scopes.admit_archive(scope_key text, case_key text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE item jsonb; attachment jsonb; total bigint := 65536; blob_total bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM bpim_registry.casefile WHERE id = case_key AND scope_id = scope_key) THEN
        RAISE EXCEPTION 'invalid case and scope identity' USING ERRCODE = '55000';
    END IF;
    FOR item IN
        SELECT to_jsonb(r) FROM bpim_scopes.resource_revision r WHERE scope_id = scope_key
        UNION ALL SELECT to_jsonb(r) FROM bpim_scopes.resource r WHERE scope_id = scope_key
        UNION ALL SELECT to_jsonb(r) FROM bpim_scopes.journal r WHERE scope_id = scope_key
        UNION ALL SELECT to_jsonb(r) FROM bpim_scopes.lease r WHERE scope_id = scope_key
        UNION ALL SELECT to_jsonb(r) FROM bpim_scopes.completion r WHERE scope_id = scope_key
        UNION ALL SELECT to_jsonb(r) FROM bpim_scopes.direct_revision r WHERE scope_id = scope_key
        UNION ALL SELECT to_jsonb(r) FROM bpim_registry.workflow_request r WHERE case_id = case_key
        UNION ALL SELECT to_jsonb(r) FROM bpim_registry.worker r WHERE case_id = case_key
        UNION ALL SELECT to_jsonb(r) FROM bpim_registry.create_request r WHERE case_id = case_key
        UNION ALL SELECT to_jsonb(r) FROM bpim_registry.lifecycle_request r WHERE case_id = case_key
        UNION ALL SELECT to_jsonb(r) FROM bpim_registry.casefile r WHERE id = case_key
    LOOP
        FOR attachment IN SELECT jsonb_path_query(item, 'strict $.**."$blob"') LOOP
            IF jsonb_typeof(attachment) IS DISTINCT FROM 'object' THEN
                RAISE EXCEPTION 'invalid blob reference' USING ERRCODE = '55000';
            END IF;
            IF NOT (attachment ?& ARRAY['digest','length']) OR attachment - 'digest' - 'length' <> '{}'::jsonb
                OR jsonb_typeof(attachment->'digest') <> 'string' OR jsonb_typeof(attachment->'length') <> 'number'
                OR (attachment->>'length') !~ '^[0-9]+$' OR NOT EXISTS (
                SELECT 1 FROM bpim_scopes.blob b WHERE scope_id = scope_key
                    AND b.digest = attachment->>'digest' AND to_jsonb(b.length) = attachment->'length'
                    AND b.length = octet_length(b.bytes) AND b.digest = encode(sha256(b.bytes), 'hex')
            ) THEN
                RAISE EXCEPTION 'missing or mismatched blob' USING ERRCODE = '55000';
            END IF;
        END LOOP;
        total := total + 4096 + 72 * octet_length(item::text)::bigint;
    END LOOP;
    SELECT COALESCE(sum(4096 + 2 * length), 0) INTO blob_total FROM bpim_scopes.blob WHERE scope_id = scope_key;
    total := total + blob_total;
    IF 2 * total + 65536 > 67108864 THEN
        RAISE EXCEPTION 'archive size limit' USING ERRCODE = '54000';
    END IF;
    RETURN jsonb_build_object('inspection', total, 'resumable', 2 * total + 65536);
END;
$$;

CREATE FUNCTION bpim_registry.transition(case_key text, expected_generation integer, caller text, operation_key text, request_key text, decision jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE c bpim_registry.casefile; final_cut bigint; target text; bounds jsonb; acknowledgment jsonb;
BEGIN
    SELECT * INTO c FROM bpim_registry.casefile WHERE id = case_key FOR UPDATE;
    target := CASE operation_key WHEN 'close' THEN 'closed' WHEN 'seal' THEN 'sealed' END;
    IF NOT FOUND OR c.generation <> expected_generation OR c.owner <> caller OR decision->>'scope_id' IS DISTINCT FROM c.scope_id
        OR target IS NULL OR NOT ((c.state = 'active' AND target = 'closed') OR (c.state = 'closed' AND target = 'sealed')) THEN
        RAISE EXCEPTION 'invalid lifecycle transition' USING ERRCODE = '55000';
    END IF;
    IF target = 'sealed' THEN bounds := bpim_scopes.admit_archive(c.scope_id, c.id); END IF;
    final_cut := bpim_scopes.record_frame(c.scope_id, target, jsonb_build_object('generation', expected_generation, 'decision', decision));
    UPDATE bpim_registry.casefile SET state = target, cut = CASE WHEN target = 'sealed' THEN final_cut END WHERE id = case_key;
    acknowledgment := jsonb_build_object('id', c.id, 'address', c.address, 'generation', c.generation, 'state', target, 'scope_id', c.scope_id);
    IF target = 'sealed' THEN acknowledgment := acknowledgment || jsonb_build_object('cut', final_cut, 'bounds', bounds); END IF;
    INSERT INTO bpim_registry.lifecycle_request VALUES (case_key, expected_generation, caller, operation_key, request_key, decision, acknowledgment);
    RETURN acknowledgment;
END;
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA bpim_registry, bpim_scopes FROM PUBLIC;
GRANT USAGE ON SCHEMA bpim_registry, bpim_scopes TO bpim_app;
GRANT SELECT ON ALL TABLES IN SCHEMA bpim_registry, bpim_scopes TO bpim_app;
GRANT INSERT ON bpim_registry.create_request, bpim_registry.worker,
    bpim_scopes.completion, bpim_registry.workflow_request,
    bpim_scopes.blob, bpim_scopes.direct_revision TO bpim_app;
GRANT INSERT, UPDATE (generation, worker, attempt_id, token_hash, deadline), DELETE ON bpim_scopes.lease TO bpim_app;
GRANT EXECUTE ON FUNCTION bpim_registry.lock_case(text), bpim_registry.transition(text, integer, text, text, text, jsonb),
    bpim_registry.provision(text, text, text, text), bpim_scopes.append_resource(text, integer, text, text, text, jsonb),
    bpim_scopes.admit_archive(text, text) TO bpim_app;
""")
                elif version == 3:
                    conn.execute("""
CREATE TABLE bpim_registry.archive_catalog (
    case_id text NOT NULL REFERENCES bpim_registry.casefile(id),
    scope_id text NOT NULL REFERENCES bpim_scopes.scope(id),
    generation integer NOT NULL CHECK (generation > 0),
    cut bigint NOT NULL CHECK (cut > 0),
    locator text NOT NULL UNIQUE CHECK (locator ~ '^[a-f0-9]{64}$'),
    inspection_digest text NOT NULL CHECK (inspection_digest ~ '^[a-f0-9]{64}$'),
    private_digest text NOT NULL CHECK (private_digest ~ '^[a-f0-9]{64}$'),
    inspection_size bigint NOT NULL CHECK (inspection_size BETWEEN 1 AND 67108864),
    private_size bigint NOT NULL CHECK (private_size BETWEEN 1 AND 67108864),
    integrity_verified boolean NOT NULL DEFAULT false,
    PRIMARY KEY (case_id, generation, cut)
);

CREATE FUNCTION bpim_registry.record_archive(case_key text, scope_key text, g integer, c bigint,
    caller text, artifact_locator text, public_digest text, secret_digest text, public_size bigint, secret_size bigint)
RETURNS SETOF bpim_registry.archive_catalog LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE source bpim_registry.casefile; admitted jsonb;
BEGIN
    SELECT * INTO source FROM bpim_registry.casefile WHERE id = case_key FOR UPDATE;
    IF NOT FOUND OR source.owner <> caller OR source.scope_id <> scope_key OR source.generation <> g
        OR source.cut IS DISTINCT FROM c OR source.state <> 'sealed' THEN
        RAISE EXCEPTION 'archive identity conflict' USING ERRCODE = '55000';
    END IF;
    SELECT result->'bounds' INTO admitted FROM bpim_registry.lifecycle_request WHERE case_id = case_key
        AND generation = g AND operation = 'seal' AND (result->>'cut')::bigint = c;
    IF admitted IS NULL OR public_size > (admitted->>'inspection')::bigint OR secret_size > (admitted->>'resumable')::bigint THEN
        RAISE EXCEPTION 'archive exceeds admitted cut' USING ERRCODE = '54000';
    END IF;
    INSERT INTO bpim_registry.archive_catalog(case_id,scope_id,generation,cut,locator,inspection_digest,private_digest,inspection_size,private_size)
    VALUES (case_key,scope_key,g,c,artifact_locator,public_digest,secret_digest,public_size,secret_size)
    ON CONFLICT (case_id,generation,cut) DO NOTHING;
    RETURN QUERY SELECT * FROM bpim_registry.archive_catalog a WHERE a.case_id = case_key AND a.generation = g AND a.cut = c
        AND a.locator = artifact_locator AND a.inspection_digest = public_digest AND a.private_digest = secret_digest
        AND a.inspection_size = public_size AND a.private_size = secret_size;
END;
$$;

CREATE FUNCTION bpim_registry.verify_archive(case_key text, scope_key text, g integer, c bigint,
    caller text, public_digest text, secret_digest text)
RETURNS SETOF bpim_registry.archive_catalog LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE source bpim_registry.casefile;
BEGIN
    SELECT * INTO source FROM bpim_registry.casefile WHERE id = case_key FOR UPDATE;
    IF NOT FOUND OR source.owner <> caller OR source.scope_id <> scope_key OR source.generation <> g
        OR source.cut IS DISTINCT FROM c OR source.state <> 'sealed' THEN
        RAISE EXCEPTION 'archive identity conflict' USING ERRCODE = '55000';
    END IF;
    RETURN QUERY UPDATE bpim_registry.archive_catalog a SET integrity_verified = true
    WHERE a.case_id = case_key AND a.scope_id = scope_key AND a.generation = g AND a.cut = c
        AND a.inspection_digest = public_digest AND a.private_digest = secret_digest RETURNING a.*;
END;
$$;

REVOKE ALL ON FUNCTION bpim_registry.record_archive(text,text,integer,bigint,text,text,text,text,bigint,bigint),
    bpim_registry.verify_archive(text,text,integer,bigint,text,text,text) FROM PUBLIC;
GRANT SELECT ON bpim_registry.archive_catalog TO bpim_app;
GRANT EXECUTE ON FUNCTION bpim_registry.record_archive(text,text,integer,bigint,text,text,text,text,bigint,bigint),
    bpim_registry.verify_archive(text,text,integer,bigint,text,text,text) TO bpim_app;
GRANT USAGE ON SCHEMA bpim_registry, bpim_scopes TO bpim_storage;
GRANT SELECT ON bpim_registry.casefile, bpim_scopes.blob TO bpim_storage;
""")
                elif version == 4:
                    conn.execute("""
ALTER TABLE bpim_registry.casefile DROP CONSTRAINT casefile_state_check;
ALTER TABLE bpim_registry.casefile ADD CHECK (state IN ('active','closed','sealed','retired','replay-only'));
ALTER TABLE bpim_registry.archive_catalog ADD COLUMN restore_verified boolean NOT NULL DEFAULT false;

CREATE TABLE bpim_registry.installation (
    singleton boolean PRIMARY KEY CHECK (singleton),
    id text NOT NULL UNIQUE,
    restore_origin text
);
INSERT INTO bpim_registry.installation VALUES (true,gen_random_uuid()::text,NULL);

CREATE TABLE bpim_registry.restored_from (
    case_id text PRIMARY KEY REFERENCES bpim_registry.casefile(id),
    scope_id text NOT NULL UNIQUE REFERENCES bpim_scopes.scope(id),
    generation integer NOT NULL,
    cut bigint NOT NULL,
    source_address text NOT NULL,
    destination_id text NOT NULL,
    destination_address text NOT NULL,
    inspection_digest text NOT NULL CHECK (inspection_digest ~ '^[0-9a-f]{64}$'),
    private_digest text NOT NULL CHECK (private_digest ~ '^[0-9a-f]{64}$'),
    authorities jsonb NOT NULL,
    result jsonb NOT NULL
);
CREATE TABLE bpim_registry.activation_request (
    case_id text PRIMARY KEY REFERENCES bpim_registry.casefile(id),
    generation integer NOT NULL,
    principal text NOT NULL,
    request_id text NOT NULL,
    arguments jsonb NOT NULL,
    result jsonb NOT NULL
);
CREATE TABLE bpim_scopes.historical_lease (LIKE bpim_scopes.lease INCLUDING ALL);
ALTER TABLE bpim_scopes.historical_lease ADD FOREIGN KEY (scope_id) REFERENCES bpim_scopes.scope(id);
ALTER TABLE bpim_scopes.historical_lease ADD FOREIGN KEY (scope_id, occurrence_id) REFERENCES bpim_scopes.resource(scope_id,id);
ALTER TABLE bpim_scopes.historical_lease ADD FOREIGN KEY (scope_id, attempt_id) REFERENCES bpim_scopes.resource(scope_id,id);

CREATE TABLE bpim_registry.restore_verification (
    case_id text NOT NULL,
    scope_id text NOT NULL,
    generation integer NOT NULL,
    cut bigint NOT NULL,
    inspection_digest text NOT NULL,
    private_digest text NOT NULL,
    destination_id text NOT NULL,
    proof_digest text NOT NULL CHECK (proof_digest ~ '^[0-9a-f]{64}$'),
    PRIMARY KEY (case_id,generation,cut,destination_id),
    FOREIGN KEY (case_id,generation,cut) REFERENCES bpim_registry.archive_catalog(case_id,generation,cut)
);

CREATE FUNCTION bpim_registry.import_archive(destination_key text, destination_origin text,
    source_identity jsonb, public_digest text, secret_digest text, trusted_authorities jsonb,
    inventory jsonb, blob_bytes jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE installed bpim_registry.installation; previous bpim_registry.restored_from;
    source_case bpim_registry.casefile; source_scope text; source_key text; g integer; c bigint;
    destination_address text; acknowledgment jsonb; relation record; item jsonb;
BEGIN
    IF session_user <> 'bpim_import' THEN RAISE EXCEPTION 'import role required' USING ERRCODE = '42501'; END IF;
    SELECT * INTO installed FROM bpim_registry.installation WHERE singleton FOR UPDATE;
    IF installed.id <> destination_key OR (installed.restore_origin IS NOT NULL AND installed.restore_origin <> destination_origin) THEN
        RAISE EXCEPTION 'destination identity mismatch' USING ERRCODE = '55000';
    END IF;
    source_key := source_identity->>'case_id'; source_scope := source_identity->>'scope_id';
    g := (source_identity->>'generation')::integer; c := (source_identity->>'cut')::bigint;
    destination_address := destination_origin || '/scopes/' || source_scope || '/';
    SELECT * INTO previous FROM bpim_registry.restored_from WHERE case_id = source_key;
    IF FOUND THEN
        IF previous.scope_id <> source_scope OR previous.generation <> g OR previous.cut <> c
            OR previous.inspection_digest <> public_digest OR previous.private_digest <> secret_digest
            OR previous.destination_id <> destination_key OR previous.destination_address <> destination_address
            OR previous.authorities <> trusted_authorities THEN
            RAISE EXCEPTION 'restore conflict' USING ERRCODE = '55000';
        END IF;
        RETURN jsonb_build_object('installed',false,'result',previous.result);
    END IF;
    LOCK TABLE bpim_scopes.scope, bpim_registry.casefile IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM bpim_registry.casefile) OR EXISTS (SELECT 1 FROM bpim_scopes.scope) THEN
        RAISE EXCEPTION 'destination occupied' USING ERRCODE = '55000';
    END IF;
    IF jsonb_array_length(inventory->'casefile') <> 1 OR jsonb_array_length(inventory->'scope') <> 1 THEN
        RAISE EXCEPTION 'invalid identity inventory' USING ERRCODE = '55000';
    END IF;
    SELECT * INTO source_case FROM jsonb_populate_record(NULL::bpim_registry.casefile,inventory->'casefile'->0);
    IF source_case.id <> source_key OR source_case.scope_id <> source_scope OR source_case.generation <> g
        OR source_case.cut IS DISTINCT FROM c OR source_case.state <> 'sealed'
        OR source_case.owner IS DISTINCT FROM trusted_authorities->>'owner'
        OR inventory->'scope'->0->>'id' IS DISTINCT FROM source_scope
        OR source_case.address = destination_address THEN
        RAISE EXCEPTION 'invalid source identity' USING ERRCODE = '55000';
    END IF;
    FOR relation IN SELECT * FROM jsonb_each(inventory) LOOP
        FOR item IN SELECT * FROM jsonb_array_elements(relation.value) LOOP
            IF (item ? 'scope_id' AND item->>'scope_id' IS DISTINCT FROM source_scope)
                OR (item ? 'case_id' AND item->>'case_id' IS DISTINCT FROM source_key) THEN
                RAISE EXCEPTION 'foreign row' USING ERRCODE = '55000';
            END IF;
        END LOOP;
    END LOOP;
    -- Only this confined operator routine may suppress the ordinary mutation
    -- triggers, and only in a locked, empty destination transaction. Foreign
    -- keys and check constraints remain enabled. All DDL rolls back on failure.
    ALTER TABLE bpim_scopes.resource DISABLE TRIGGER USER;
    ALTER TABLE bpim_scopes.resource_revision DISABLE TRIGGER USER;
    ALTER TABLE bpim_scopes.direct_revision DISABLE TRIGGER USER;
    ALTER TABLE bpim_scopes.completion DISABLE TRIGGER USER;
    ALTER TABLE bpim_scopes.blob DISABLE TRIGGER USER;
    ALTER TABLE bpim_registry.worker DISABLE TRIGGER USER;
    ALTER TABLE bpim_registry.create_request DISABLE TRIGGER USER;
    ALTER TABLE bpim_registry.workflow_request DISABLE TRIGGER USER;
    INSERT INTO bpim_scopes.scope VALUES (source_scope);
    INSERT INTO bpim_registry.casefile(id,scope_id,address,owner,generation,state,cut)
    VALUES (source_key,source_scope,destination_address,source_case.owner,g,'replay-only',c);
    INSERT INTO bpim_scopes.scope_counter SELECT * FROM jsonb_populate_recordset(NULL::bpim_scopes.scope_counter,inventory->'scope_counter');
    INSERT INTO bpim_scopes.resource SELECT * FROM jsonb_populate_recordset(NULL::bpim_scopes.resource,inventory->'resource');
    INSERT INTO bpim_scopes.resource_revision SELECT * FROM jsonb_populate_recordset(NULL::bpim_scopes.resource_revision,inventory->'resource_revision');
    INSERT INTO bpim_scopes.direct_revision SELECT * FROM jsonb_populate_recordset(NULL::bpim_scopes.direct_revision,inventory->'direct_revision');
    INSERT INTO bpim_scopes.journal SELECT * FROM jsonb_populate_recordset(NULL::bpim_scopes.journal,inventory->'journal');
    INSERT INTO bpim_scopes.historical_lease SELECT * FROM jsonb_populate_recordset(NULL::bpim_scopes.historical_lease,inventory->'lease');
    INSERT INTO bpim_scopes.completion SELECT * FROM jsonb_populate_recordset(NULL::bpim_scopes.completion,inventory->'completion');
    INSERT INTO bpim_registry.worker SELECT * FROM jsonb_populate_recordset(NULL::bpim_registry.worker,inventory->'worker');
    INSERT INTO bpim_registry.create_request SELECT * FROM jsonb_populate_recordset(NULL::bpim_registry.create_request,inventory->'create_request');
    INSERT INTO bpim_registry.workflow_request SELECT * FROM jsonb_populate_recordset(NULL::bpim_registry.workflow_request,inventory->'workflow_request');
    INSERT INTO bpim_registry.lifecycle_request SELECT * FROM jsonb_populate_recordset(NULL::bpim_registry.lifecycle_request,inventory->'lifecycle_request');
    INSERT INTO bpim_scopes.blob SELECT b.scope_id,b.digest,b.length,decode(blob_bytes->>b.digest,'base64')
        FROM jsonb_to_recordset(inventory->'blob') AS b(scope_id text,digest text,length bigint);
    ALTER TABLE bpim_scopes.resource ENABLE TRIGGER USER;
    ALTER TABLE bpim_scopes.resource_revision ENABLE TRIGGER USER;
    ALTER TABLE bpim_scopes.direct_revision ENABLE TRIGGER USER;
    ALTER TABLE bpim_scopes.completion ENABLE TRIGGER USER;
    ALTER TABLE bpim_scopes.blob ENABLE TRIGGER USER;
    ALTER TABLE bpim_registry.worker ENABLE TRIGGER USER;
    ALTER TABLE bpim_registry.create_request ENABLE TRIGGER USER;
    ALTER TABLE bpim_registry.workflow_request ENABLE TRIGGER USER;
    acknowledgment := jsonb_build_object('id',source_key,'scope_id',source_scope,'address',destination_address,
        'generation',g,'cut',c,'state','replay-only','destination_id',destination_key,'private_digest',secret_digest);
    INSERT INTO bpim_registry.restored_from VALUES (source_key,source_scope,g,c,source_case.address,destination_key,
        destination_address,public_digest,secret_digest,trusted_authorities,acknowledgment);
    UPDATE bpim_registry.installation SET restore_origin = destination_origin WHERE singleton;
    RETURN jsonb_build_object('installed',true,'result',acknowledgment);
END;
$$;

CREATE OR REPLACE FUNCTION bpim_registry.provision(case_key text, scope_key text, case_address text, case_owner text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    -- Match the first import lock without serializing ordinary factory inserts.
    LOCK TABLE bpim_scopes.scope IN ROW EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM bpim_registry.casefile WHERE state = 'replay-only') THEN
        RAISE EXCEPTION 'destination replay-only' USING ERRCODE = '55000';
    END IF;
    INSERT INTO bpim_scopes.scope VALUES (scope_key);
    INSERT INTO bpim_scopes.scope_counter(scope_id) VALUES (scope_key);
    INSERT INTO bpim_registry.casefile(id,scope_id,address,owner,generation,state)
    VALUES (case_key,scope_key,case_address,case_owner,1,'active');
END;
$$;

CREATE FUNCTION bpim_registry.activate_restored(case_key text, expected_generation integer, caller text,
    request_key text, arguments jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE source bpim_registry.casefile; provenance bpim_registry.restored_from; acknowledgment jsonb;
BEGIN
    SELECT * INTO source FROM bpim_registry.casefile WHERE id = case_key FOR UPDATE;
    SELECT * INTO provenance FROM bpim_registry.restored_from WHERE case_id = case_key;
    IF NOT FOUND OR source.state <> 'replay-only' OR source.owner <> caller OR source.generation <> expected_generation
        OR arguments->>'scope_id' IS DISTINCT FROM source.scope_id OR arguments->>'private_digest' IS DISTINCT FROM provenance.private_digest
        OR EXISTS (SELECT 1 FROM bpim_scopes.lease WHERE scope_id = source.scope_id) THEN
        RAISE EXCEPTION 'activation conflict' USING ERRCODE = '55000';
    END IF;
    UPDATE bpim_registry.casefile SET generation = expected_generation + 1, state = 'active', cut = NULL WHERE id = case_key;
    PERFORM bpim_scopes.record_frame(source.scope_id,'activated',jsonb_build_object('source_generation',expected_generation,'source_cut',provenance.cut));
    acknowledgment := jsonb_build_object('id',source.id,'address',source.address,'scope_id',source.scope_id,
        'generation',expected_generation+1,'state','active');
    INSERT INTO bpim_registry.activation_request VALUES (case_key,expected_generation,caller,request_key,arguments,acknowledgment);
    RETURN acknowledgment;
END;
$$;

CREATE FUNCTION bpim_registry.record_restore_verification(case_key text, scope_key text, g integer, c bigint,
    public_digest text, secret_digest text, destination_key text, proof text)
RETURNS SETOF bpim_registry.archive_catalog LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE source bpim_registry.casefile; catalog bpim_registry.archive_catalog;
BEGIN
    IF session_user <> 'bpim_verifier' THEN RAISE EXCEPTION 'verifier required' USING ERRCODE = '42501'; END IF;
    SELECT * INTO source FROM bpim_registry.casefile WHERE id = case_key FOR UPDATE;
    SELECT * INTO catalog FROM bpim_registry.archive_catalog WHERE case_id = case_key AND generation = g AND cut = c;
    IF NOT FOUND OR source.state <> 'sealed' OR source.scope_id <> scope_key OR source.generation <> g OR source.cut IS DISTINCT FROM c
        OR NOT catalog.integrity_verified OR catalog.inspection_digest <> public_digest OR catalog.private_digest <> secret_digest
        OR destination_key = (SELECT id FROM bpim_registry.installation WHERE singleton) THEN
        RAISE EXCEPTION 'verification conflict' USING ERRCODE = '55000';
    END IF;
    INSERT INTO bpim_registry.restore_verification VALUES (case_key,scope_key,g,c,public_digest,secret_digest,destination_key,proof)
    ON CONFLICT (case_id,generation,cut,destination_id) DO NOTHING;
    IF NOT EXISTS (SELECT 1 FROM bpim_registry.restore_verification WHERE case_id = case_key AND generation = g AND cut = c
        AND destination_id = destination_key AND proof_digest = proof) THEN
        RAISE EXCEPTION 'proof conflict' USING ERRCODE = '55000';
    END IF;
    RETURN QUERY UPDATE bpim_registry.archive_catalog a SET restore_verified = true
    WHERE a.case_id = case_key AND a.generation = g AND a.cut = c RETURNING a.*;
END;
$$;
REVOKE ALL ON FUNCTION bpim_registry.import_archive(text,text,jsonb,text,text,jsonb,jsonb,jsonb),
    bpim_registry.activate_restored(text,integer,text,text,jsonb),
    bpim_registry.record_restore_verification(text,text,integer,bigint,text,text,text,text) FROM PUBLIC;
GRANT USAGE ON SCHEMA bpim_registry,bpim_scopes TO bpim_import,bpim_verifier;
GRANT SELECT ON bpim_registry.installation,bpim_registry.restored_from TO bpim_import;
GRANT EXECUTE ON FUNCTION bpim_registry.import_archive(text,text,jsonb,text,text,jsonb,jsonb,jsonb) TO bpim_import;
GRANT SELECT ON ALL TABLES IN SCHEMA bpim_registry,bpim_scopes TO bpim_verifier;
GRANT EXECUTE ON FUNCTION bpim_registry.lock_case(text),
    bpim_registry.record_restore_verification(text,text,integer,bigint,text,text,text,text) TO bpim_verifier;
GRANT SELECT ON bpim_registry.installation,bpim_registry.restored_from,bpim_registry.activation_request,
    bpim_registry.restore_verification,bpim_scopes.historical_lease TO bpim_app;
GRANT EXECUTE ON FUNCTION bpim_registry.activate_restored(text,integer,text,text,jsonb) TO bpim_app;
""")
                elif version == 5:
                    conn.execute("""
ALTER TABLE bpim_registry.casefile DROP CONSTRAINT casefile_state_check;
ALTER TABLE bpim_registry.casefile ADD CHECK (state IN ('active','closed','sealed','retired','replay-only','retiring'));

CREATE TABLE bpim_registry.retirement_intent (
    case_id text PRIMARY KEY REFERENCES bpim_registry.casefile(id),
    scope_id text NOT NULL UNIQUE REFERENCES bpim_scopes.scope(id),
    generation integer NOT NULL CHECK (generation > 0),
    cut bigint NOT NULL CHECK (cut > 0),
    principal text NOT NULL,
    request_id text NOT NULL,
    arguments jsonb NOT NULL,
    locator text NOT NULL CHECK (locator ~ '^[a-f0-9]{64}$'),
    inspection_digest text NOT NULL CHECK (inspection_digest ~ '^[a-f0-9]{64}$'),
    private_digest text NOT NULL CHECK (private_digest ~ '^[a-f0-9]{64}$'),
    result jsonb,
    cleanup_completed boolean NOT NULL DEFAULT false,
    CHECK (NOT cleanup_completed OR result IS NOT NULL)
);

-- Only the scoped purge routine can make 'retiring' visible to triggers,
-- and only within the transaction that commits the terminal state. No
-- trigger disabling, global table locks, or general deletion authority is
-- granted to the runtime role.
CREATE OR REPLACE FUNCTION bpim_scopes.guard_write() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog AS $$
DECLARE before_row jsonb; after_row jsonb; row_data jsonb; scope_key text; case_row bpim_registry.casefile;
BEGIN
    IF TG_OP <> 'INSERT' THEN before_row := to_jsonb(OLD); END IF;
    IF TG_OP <> 'DELETE' THEN after_row := to_jsonb(NEW); END IF;
    row_data := COALESCE(after_row, before_row);
    IF TG_TABLE_SCHEMA = 'bpim_registry' THEN
        SELECT * INTO case_row FROM bpim_registry.casefile WHERE id = row_data->>'case_id' FOR UPDATE;
    ELSE
        SELECT * INTO case_row FROM bpim_registry.casefile WHERE scope_id = row_data->>'scope_id' FOR UPDATE;
    END IF;
    scope_key := case_row.scope_id;
    IF TG_OP = 'DELETE' AND case_row.state = 'retiring'
        AND TG_TABLE_NAME IN ('resource','resource_revision','lease','completion','worker','workflow_request','blob')
        AND EXISTS (SELECT 1 FROM bpim_registry.retirement_intent i WHERE i.case_id = case_row.id
            AND i.scope_id = scope_key AND i.generation = case_row.generation AND i.cut = case_row.cut AND i.result IS NULL) THEN
        RETURN OLD;
    END IF;
    IF TG_OP <> 'DELETE' AND row_data ? 'generation' AND (row_data->>'generation')::integer <> case_row.generation THEN
        RAISE EXCEPTION 'stale generation' USING ERRCODE = '55000';
    END IF;
    IF scope_key IS NULL OR case_row.state NOT IN ('active', 'closed') THEN
        RAISE EXCEPTION 'scope is immutable or missing' USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'UPDATE' AND (before_row->>'scope_id' IS DISTINCT FROM after_row->>'scope_id'
        OR before_row->>'case_id' IS DISTINCT FROM after_row->>'case_id'
        OR before_row->>'id' IS DISTINCT FROM after_row->>'id'
        OR before_row->>'occurrence_id' IS DISTINCT FROM after_row->>'occurrence_id') THEN
        RAISE EXCEPTION 'ownership is immutable' USING ERRCODE = '55000';
    END IF;
    IF case_row.state = 'closed' AND (TG_TABLE_NAME IN ('worker', 'create_request')
        OR (TG_TABLE_NAME = 'lease' AND TG_OP <> 'DELETE')
        OR (TG_TABLE_NAME = 'workflow_request' AND row_data->>'operation' NOT IN ('complete', 'register-blob'))) THEN
        RAISE EXCEPTION 'case is closed' USING ERRCODE = '55000';
    END IF;
    IF TG_WHEN = 'BEFORE' THEN
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    PERFORM bpim_scopes.record_frame(scope_key, TG_TABLE_NAME || ':' || lower(TG_OP),
        jsonb_strip_nulls(jsonb_build_object('id', row_data->>'id', 'rev', row_data->>'rev',
        'previous_rev', before_row->>'rev', 'occurrence_id', row_data->>'occurrence_id',
        'attempt_id', row_data->>'attempt_id', 'operation', row_data->>'operation',
        'type', row_data->>'type', 'principal', row_data->>'principal', 'worker', row_data->>'worker',
        'request_id', row_data->>'request_id', 'digest', row_data->>'digest',
        'pins', CASE WHEN TG_TABLE_NAME IN ('completion', 'workflow_request') THEN
            jsonb_strip_nulls(jsonb_build_object('attempt', row_data->'result'->'attempt',
                'occurrence', row_data->'result'->'occurrence', 'outcome', row_data->'result'->'outcome',
                'evidence', row_data->'result'->'evidence', 'proposal', row_data->'result'->'proposal',
                'active', row_data->'result'->'active', 'run', row_data->'result'->'run',
                'invocation', row_data->'result'->'invocation')) END)));
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION bpim_registry.assert_retirement(case_key text, scope_key text, g integer, c bigint,
    caller text, args jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE source bpim_registry.casefile; artifact bpim_registry.archive_catalog;
BEGIN
    SELECT * INTO source FROM bpim_registry.casefile WHERE id = case_key FOR UPDATE;
    IF NOT FOUND OR source.owner IS DISTINCT FROM caller OR source.scope_id IS DISTINCT FROM scope_key OR source.generation IS DISTINCT FROM g
        OR source.cut IS DISTINCT FROM c OR source.state <> 'sealed'
        OR args->>'scope_id' IS DISTINCT FROM scope_key OR (args->>'generation')::integer IS DISTINCT FROM g
        OR (args->>'cut')::bigint IS DISTINCT FROM c THEN
        RAISE EXCEPTION 'retirement identity conflict' USING ERRCODE = '55000';
    END IF;
    SELECT * INTO artifact FROM bpim_registry.archive_catalog WHERE case_id = case_key AND generation = g AND cut = c;
    IF NOT FOUND OR NOT artifact.integrity_verified OR NOT artifact.restore_verified
        OR NOT EXISTS (SELECT 1 FROM bpim_registry.restore_verification v WHERE v.case_id = case_key AND v.scope_id = scope_key
            AND v.generation = g AND v.cut = c AND v.inspection_digest = artifact.inspection_digest AND v.private_digest = artifact.private_digest) THEN
        RAISE EXCEPTION 'retirement verification required' USING ERRCODE = '55000';
    END IF;
    IF artifact.scope_id IS DISTINCT FROM scope_key OR args->>'locator' IS DISTINCT FROM artifact.locator
        OR args->>'handle' IS DISTINCT FROM artifact.locator OR args->>'inspection_digest' IS DISTINCT FROM artifact.inspection_digest
        OR args->>'private_digest' IS DISTINCT FROM artifact.private_digest THEN
        RAISE EXCEPTION 'retirement archive conflict' USING ERRCODE = '55000';
    END IF;
END;
$$;

CREATE FUNCTION bpim_registry.begin_retirement(case_key text, scope_key text, g integer, c bigint,
    caller text, request_key text, args jsonb)
RETURNS SETOF bpim_registry.retirement_intent LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    PERFORM bpim_registry.assert_retirement(case_key,scope_key,g,c,caller,args);
    INSERT INTO bpim_registry.retirement_intent(case_id,scope_id,generation,cut,principal,request_id,arguments,locator,inspection_digest,private_digest)
    VALUES (case_key,scope_key,g,c,caller,request_key,args,args->>'locator',args->>'inspection_digest',args->>'private_digest')
    ON CONFLICT (case_id) DO NOTHING;
    RETURN QUERY SELECT * FROM bpim_registry.retirement_intent i WHERE i.case_id = case_key AND i.scope_id = scope_key
        AND i.generation = g AND i.cut = c AND i.principal = caller AND i.request_id = request_key AND i.arguments = args;
END;
$$;

CREATE FUNCTION bpim_registry.purge_retirement(case_key text, scope_key text, g integer, c bigint,
    caller text, request_key text, args jsonb, interrupt boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE intent bpim_registry.retirement_intent; source bpim_registry.casefile; acknowledgment jsonb;
BEGIN
    PERFORM bpim_registry.assert_retirement(case_key,scope_key,g,c,caller,args);
    SELECT * INTO intent FROM bpim_registry.retirement_intent WHERE case_id = case_key FOR UPDATE;
    IF NOT FOUND OR intent.scope_id IS DISTINCT FROM scope_key OR intent.generation IS DISTINCT FROM g OR intent.cut IS DISTINCT FROM c
        OR intent.principal IS DISTINCT FROM caller OR intent.request_id IS DISTINCT FROM request_key OR intent.arguments IS DISTINCT FROM args OR intent.result IS NOT NULL THEN
        RAISE EXCEPTION 'retirement intent conflict' USING ERRCODE = '55000';
    END IF;
    UPDATE bpim_registry.casefile SET state = 'retiring' WHERE id = case_key;
    DELETE FROM bpim_registry.workflow_request WHERE case_id = case_key;
    DELETE FROM bpim_scopes.journal WHERE scope_id = scope_key;
    IF interrupt THEN RAISE EXCEPTION 'purge interrupted' USING ERRCODE = '57014'; END IF;
    DELETE FROM bpim_scopes.lease WHERE scope_id = scope_key;
    DELETE FROM bpim_scopes.historical_lease WHERE scope_id = scope_key;
    DELETE FROM bpim_scopes.completion WHERE scope_id = scope_key;
    DELETE FROM bpim_scopes.direct_revision WHERE scope_id = scope_key;
    DELETE FROM bpim_scopes.resource_revision WHERE scope_id = scope_key;
    DELETE FROM bpim_scopes.resource WHERE scope_id = scope_key;
    DELETE FROM bpim_scopes.blob WHERE scope_id = scope_key;
    DELETE FROM bpim_scopes.scope_counter WHERE scope_id = scope_key;
    DELETE FROM bpim_registry.worker WHERE case_id = case_key;
    UPDATE bpim_registry.casefile SET state = 'retired' WHERE id = case_key RETURNING * INTO source;
    acknowledgment := jsonb_build_object('id',source.id,'scope_id',source.scope_id,'address',source.address,
        'generation',g,'cut',c,'state','retired','locator',intent.locator,'handle',intent.locator,
        'inspection_digest',intent.inspection_digest,'private_digest',intent.private_digest,
        'source_objects','reclaimed-after-commit');
    UPDATE bpim_registry.retirement_intent SET result = acknowledgment WHERE case_id = case_key;
    RETURN acknowledgment;
END;
$$;

CREATE FUNCTION bpim_registry.finish_retirement_cleanup(case_key text, caller text, request_key text, args jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE source bpim_registry.casefile; acknowledgment jsonb;
BEGIN
    SELECT * INTO source FROM bpim_registry.casefile WHERE id = case_key FOR UPDATE;
    IF NOT FOUND OR source.state <> 'retired' OR source.owner IS DISTINCT FROM caller THEN
        RAISE EXCEPTION 'retirement cleanup conflict' USING ERRCODE = '55000';
    END IF;
    UPDATE bpim_registry.retirement_intent SET cleanup_completed = true
    WHERE case_id = case_key AND principal = caller AND request_id = request_key AND arguments = args AND result IS NOT NULL
    RETURNING result INTO acknowledgment;
    IF NOT FOUND THEN RAISE EXCEPTION 'retirement cleanup conflict' USING ERRCODE = '55000'; END IF;
    RETURN acknowledgment;
END;
$$;

REVOKE ALL ON FUNCTION bpim_registry.assert_retirement(text,text,integer,bigint,text,jsonb),
    bpim_registry.begin_retirement(text,text,integer,bigint,text,text,jsonb),
    bpim_registry.purge_retirement(text,text,integer,bigint,text,text,jsonb,boolean),
    bpim_registry.finish_retirement_cleanup(text,text,text,jsonb) FROM PUBLIC;
GRANT SELECT ON bpim_registry.retirement_intent TO bpim_app,bpim_verifier;
GRANT EXECUTE ON FUNCTION bpim_registry.begin_retirement(text,text,integer,bigint,text,text,jsonb),
    bpim_registry.purge_retirement(text,text,integer,bigint,text,text,jsonb,boolean),
    bpim_registry.finish_retirement_cleanup(text,text,text,jsonb) TO bpim_app;
""")
                conn.execute(
                    "INSERT INTO bpim_registry.migration VALUES (%s)", (version,)
                )


def main():
    migrate(os.environ["BPIM_MIGRATION_DATABASE_URL"])
