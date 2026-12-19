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
