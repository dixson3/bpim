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
