REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    DO $$ BEGIN EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC',current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO bpim_app,bpim_storage,bpim_importer,bpim_verifier,bpim_installer',current_database());
    EXECUTE format('GRANT CREATE ON DATABASE %I TO bpim_installer',current_database());
    END $$
