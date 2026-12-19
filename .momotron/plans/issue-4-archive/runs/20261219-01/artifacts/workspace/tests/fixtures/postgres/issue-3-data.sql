\ir issue-2-data.sql

-- The delivery baseline already stores accepted completions and proof-bound
-- private results. Preserve one ordinary accepted completion and a non-head run.
INSERT INTO bpim_scopes.resource VALUES
('00000000-0000-4000-8000-000000000011','evidence/00000000-0000-4000-8000-000000000051','00000000-0000-4000-8000-000000000061','bpim/evidence',
 jsonb_build_object('attempt',jsonb_build_object('id','attempt/00000000-0000-4000-8000-000000000032','rev','00000000-0000-4000-8000-000000000042'),'commit',repeat('a',40),'verdict','passed','data','{"command":["integration-test"],"exit_code":0}'::jsonb,'refs','[]'::jsonb)),
('00000000-0000-4000-8000-000000000011','outcome/00000000-0000-4000-8000-000000000052','00000000-0000-4000-8000-000000000062','bpim/outcome',
 jsonb_build_object('attempt',jsonb_build_object('id','attempt/00000000-0000-4000-8000-000000000032','rev','00000000-0000-4000-8000-000000000042'),'commit',repeat('a',40),'verdict','passed','evidence',jsonb_build_object('id','evidence/00000000-0000-4000-8000-000000000051','rev','00000000-0000-4000-8000-000000000061'),'proposal',NULL)),
('00000000-0000-4000-8000-000000000011','process-run/00000000-0000-4000-8000-000000000053','00000000-0000-4000-8000-000000000063','bpim/process-run','{"steps":{},"state":"complete"}');
UPDATE bpim_scopes.resource SET rev = '00000000-0000-4000-8000-000000000064', body = body ||
    '{"state":"completed","outcome":{"id":"outcome/00000000-0000-4000-8000-000000000052","rev":"00000000-0000-4000-8000-000000000062"}}'::jsonb
WHERE id='legacy-pass';
INSERT INTO bpim_scopes.resource_revision SELECT * FROM bpim_scopes.resource ON CONFLICT DO NOTHING;
INSERT INTO bpim_scopes.resource_revision VALUES
('00000000-0000-4000-8000-000000000011','process-run/00000000-0000-4000-8000-000000000053','00000000-0000-4000-8000-000000000065','bpim/process-run','{"steps":{},"state":"open"}');
CREATE TEMP TABLE accepted_claim AS
SELECT scope_id,id,attempt,principal,token,
    jsonb_build_object('verdict','passed','commit',repeat('a',40),'evidence','{"command":["integration-test"],"exit_code":0}'::jsonb,'refs','[]'::jsonb,'amendment',NULL) AS submission,
    '{"outcome":{"id":"outcome/00000000-0000-4000-8000-000000000052","rev":"00000000-0000-4000-8000-000000000062"},"occurrence":{"id":"legacy-pass","rev":"00000000-0000-4000-8000-000000000064"},"evidence":{"id":"evidence/00000000-0000-4000-8000-000000000051","rev":"00000000-0000-4000-8000-000000000061"},"proposal":null,"active":null,"decision":null}'::jsonb AS result
FROM legacy_claim WHERE principal='carol';
INSERT INTO bpim_scopes.completion
SELECT scope_id,1,attempt,id,principal,encode(sha256(convert_to(token,'UTF8')),'hex'),submission,result FROM accepted_claim;
INSERT INTO bpim_registry.workflow_request
SELECT '00000000-0000-4000-8000-000000000013',1,principal,'complete','legacy-complete',
    jsonb_build_object('occurrence_id',id,'attempt_id',attempt,'token',token,'submission',submission),result FROM accepted_claim;
DELETE FROM bpim_scopes.lease WHERE worker='carol';
