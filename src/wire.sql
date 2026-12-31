-- The ordinary scope ledger has no foreign keys, triggers or functions into the
-- Casefile authority. Only the installer owns these objects. Store representations
-- as JSON text so PostgreSQL never rounds a caller's numbers when lowering JSONB.
CREATE SCHEMA bpim_wire;
REVOKE ALL ON SCHEMA bpim_wire FROM PUBLIC;
GRANT USAGE ON SCHEMA bpim_wire TO bpim_app;
CREATE TABLE bpim_wire.scopes (
    scope uuid PRIMARY KEY,
    address text UNIQUE NOT NULL,
    creator text NOT NULL,
    request_key text NOT NULL,
    policy jsonb NOT NULL,
    UNIQUE(creator,request_key)
);
CREATE TABLE bpim_wire.commits (
    scope uuid NOT NULL REFERENCES bpim_wire.scopes,
    ordinal bigint NOT NULL CHECK(ordinal>0),
    tx uuid NOT NULL,
    committed_at timestamptz NOT NULL,
    cause text NOT NULL,
    actor text NOT NULL,
    PRIMARY KEY(scope,ordinal), UNIQUE(scope,tx)
);
CREATE TABLE bpim_wire.versions (
    scope uuid NOT NULL,
    id text COLLATE "C" NOT NULL,
    rev text COLLATE "C" NOT NULL,
    ordinal bigint NOT NULL,
    previous text,
    document text NOT NULL,
    PRIMARY KEY(scope,id,rev), UNIQUE(scope,id,ordinal),
    FOREIGN KEY(scope,ordinal) REFERENCES bpim_wire.commits,
    FOREIGN KEY(scope,id,previous) REFERENCES bpim_wire.versions(scope,id,rev)
);
CREATE TABLE bpim_wire.heads (
    scope uuid NOT NULL,
    id text COLLATE "C" NOT NULL,
    rev text NOT NULL,
    PRIMARY KEY(scope,id),
    FOREIGN KEY(scope,id,rev) REFERENCES bpim_wire.versions
);
CREATE TABLE bpim_wire.effects (
    scope uuid NOT NULL,
    ordinal bigint NOT NULL,
    position integer NOT NULL,
    id text NOT NULL,
    rev text NOT NULL,
    event text NOT NULL,
    PRIMARY KEY(scope,ordinal,position), UNIQUE(scope,id,rev),
    FOREIGN KEY(scope,id,rev) REFERENCES bpim_wire.versions,
    FOREIGN KEY(scope,ordinal) REFERENCES bpim_wire.commits
);
CREATE TABLE bpim_wire.receipts (
    scope uuid NOT NULL REFERENCES bpim_wire.scopes,
    actor text NOT NULL,
    operation text NOT NULL,
    replay_key text NOT NULL,
    fingerprint text NOT NULL,
    reply text NOT NULL,
    PRIMARY KEY(scope,actor,operation,replay_key)
);
GRANT SELECT ON ALL TABLES IN SCHEMA bpim_wire TO bpim_app;

CREATE FUNCTION bpim_wire.allocate(k uuid, addr text, who text, key text, options jsonb)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  INSERT INTO bpim_wire.scopes VALUES(k,addr,who,key,options)
  ON CONFLICT (creator,request_key) DO NOTHING;
$$;
CREATE FUNCTION bpim_wire.acquire(k uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
  SELECT FROM bpim_wire.scopes WHERE scope=k FOR UPDATE;
$$;
-- One serialized scope commit. Validate every predecessor, including absence,
-- even when a caller arrives with an old plan. Any error rolls back the batch.
CREATE FUNCTION bpim_wire.publish(k uuid, who text, marker uuid, stamp timestamptz,
    cause_token text, items text[], verb text, replay text, digest text, response text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE seq bigint; entry text; item json; name text; token text; prior text; pos integer:=0;
BEGIN
    PERFORM bpim_wire.acquire(k);
    IF cardinality(items)>0 OR verb='call' THEN
        SELECT coalesce(max(ordinal),0)+1 INTO seq FROM bpim_wire.commits WHERE scope=k;
        INSERT INTO bpim_wire.commits VALUES(k,seq,marker,stamp,cause_token,who);
        FOREACH entry IN ARRAY items LOOP
            item:=entry::json;
            name:=item->>'id'; token:=item->>'rev'; prior:=item->>'previous';
            IF (SELECT rev FROM bpim_wire.heads WHERE scope=k AND id=name) IS DISTINCT FROM prior THEN
                RAISE EXCEPTION USING ERRCODE='BP001';
            END IF;
            INSERT INTO bpim_wire.versions VALUES(k,name,token,seq,prior,item->>'document');
            INSERT INTO bpim_wire.heads VALUES(k,name,token)
              ON CONFLICT(scope,id) DO UPDATE SET rev=excluded.rev;
            INSERT INTO bpim_wire.effects VALUES(k,seq,pos,name,token,item->>'event');
            pos:=pos+1;
        END LOOP;
    END IF;
    IF replay IS NOT NULL THEN
        INSERT INTO bpim_wire.receipts VALUES(k,who,verb,replay,digest,response);
    END IF;
END;
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA bpim_wire FROM PUBLIC;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA bpim_wire TO bpim_app;
