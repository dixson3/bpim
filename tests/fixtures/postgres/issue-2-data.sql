INSERT INTO bpim_scopes.scope VALUES ('00000000-0000-4000-8000-000000000011');
INSERT INTO bpim_registry.casefile VALUES (
    '00000000-0000-4000-8000-000000000013', '00000000-0000-4000-8000-000000000011',
    current_setting('bpim.fixture_base') || '/scopes/00000000-0000-4000-8000-000000000011/',
    'alice', 1, 'active'
);
INSERT INTO bpim_registry.create_request VALUES ('alice', 'case', '{"title":"Execution case"}', '00000000-0000-4000-8000-000000000013');
INSERT INTO bpim_registry.worker VALUES
    ('00000000-0000-4000-8000-000000000013', 'bob'),
    ('00000000-0000-4000-8000-000000000013', 'carol');
INSERT INTO bpim_scopes.resource (scope_id,id,rev,type,body)
SELECT '00000000-0000-4000-8000-000000000011', id, rev, type, body::jsonb FROM (VALUES
    ('casefile','00000000-0000-4000-8000-000000000012','bpim/casefile','{"title":"Execution case"}'),
    ('plan','00000000-0000-4000-8000-000000000021','bpim/plan','{"steps":["verify"]}'),
    ('input','00000000-0000-4000-8000-000000000022','bpim/input','{"commit":"first"}'),
    ('guidance','00000000-0000-4000-8000-000000000023','bpim/guidance','{"rule":"test"}'),
    ('legacy-task','00000000-0000-4000-8000-000000000024','bpim/occurrence','{"state":"open","plan":{"id":"plan","rev":"00000000-0000-4000-8000-000000000021"},"inputs":[{"id":"input","rev":"00000000-0000-4000-8000-000000000022"}],"guidance":[{"id":"guidance","rev":"00000000-0000-4000-8000-000000000023"}],"dependencies":[]}'),
    ('legacy-pass','00000000-0000-4000-8000-000000000025','bpim/occurrence','{"state":"open","plan":{"id":"plan","rev":"00000000-0000-4000-8000-000000000021"},"inputs":[],"guidance":[],"dependencies":[]}')
) AS fixture(id,rev,type,body);
-- Match the predecessor's claim snapshot and original keyed acknowledgment shape.
CREATE TEMP TABLE legacy_claim AS
SELECT r.scope_id, r.id, r.rev, r.body, w.principal, w.attempt, w.attempt_rev, w.key,
    w.token, clock_timestamp() AS acquired, clock_timestamp() + interval '1 hour' AS deadline
FROM bpim_scopes.resource r JOIN (VALUES
    ('legacy-task','bob','attempt/00000000-0000-4000-8000-000000000031','00000000-0000-4000-8000-000000000041','legacy-claim','fixture-bob-acquisition'),
    ('legacy-pass','carol','attempt/00000000-0000-4000-8000-000000000032','00000000-0000-4000-8000-000000000042','legacy-pass-claim','fixture-carol-acquisition')
) AS w(task,principal,attempt,attempt_rev,key,token) ON r.id = w.task;
INSERT INTO bpim_scopes.resource
SELECT scope_id, attempt, attempt_rev, 'bpim/attempt', jsonb_build_object(
    'occurrence',jsonb_build_object('id',id,'rev',rev),'generation',1,'worker',principal,
    'plan',body->'plan','inputs',body->'inputs','guidance',body->'guidance',
    'acquired_at',acquired,'initial_deadline',deadline)
FROM legacy_claim;
INSERT INTO bpim_scopes.resource_revision SELECT * FROM bpim_scopes.resource;
INSERT INTO bpim_scopes.lease
SELECT scope_id,id,1,principal,attempt,encode(sha256(convert_to(token,'UTF8')),'hex'),deadline FROM legacy_claim;
INSERT INTO bpim_registry.workflow_request
SELECT '00000000-0000-4000-8000-000000000013',1,principal,'claim',key,
    jsonb_build_object('occurrence',jsonb_build_object('id',id,'rev',rev),'duration_seconds',3600),
    jsonb_build_object('attempt',jsonb_build_object('id',attempt,'rev',attempt_rev),'token',token,'deadline',deadline)
FROM legacy_claim;

-- The setup calls preceding the claims also produced private keyed receipts.
INSERT INTO bpim_registry.workflow_request
SELECT '00000000-0000-4000-8000-000000000013',1,'alice','grant-worker','grant-' || principal,
    jsonb_build_object('worker',principal),jsonb_build_object('worker',principal)
FROM bpim_registry.worker;
INSERT INTO bpim_registry.workflow_request
SELECT '00000000-0000-4000-8000-000000000013',1,'alice','put-revision',id || '-v1',
    jsonb_build_object('id',id,'kind',split_part(type,'/',2),'body',body),jsonb_build_object('id',id,'rev',rev)
FROM bpim_scopes.resource WHERE id IN ('plan','input','guidance');
INSERT INTO bpim_registry.workflow_request
SELECT '00000000-0000-4000-8000-000000000013',1,'alice','create-occurrence',id,
    jsonb_build_object('id',id,'plan',body->'plan','inputs',body->'inputs','guidance',body->'guidance'),
    jsonb_build_object('id',id,'rev',rev)
FROM bpim_scopes.resource WHERE id IN ('legacy-task','legacy-pass');