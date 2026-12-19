INSERT INTO bpim_scopes.scope VALUES ('00000000-0000-4000-8000-000000000001');
INSERT INTO bpim_scopes.resource VALUES (
    '00000000-0000-4000-8000-000000000001', 'casefile',
    '00000000-0000-4000-8000-000000000002', 'bpim/casefile', '{"title":"Existing case"}'
);
INSERT INTO bpim_registry.casefile VALUES (
    '00000000-0000-4000-8000-000000000003', '00000000-0000-4000-8000-000000000001',
    current_setting('bpim.fixture_base') || '/scopes/00000000-0000-4000-8000-000000000001/',
    'alice', 1, 'active'
);
INSERT INTO bpim_registry.create_request VALUES ('alice', 'legacy', '{"title":"Existing case"}', '00000000-0000-4000-8000-000000000003');
