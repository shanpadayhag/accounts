DO $$
BEGIN
    CREATE ROLE accounts_app LOGIN NOINHERIT;
EXCEPTION
    WHEN duplicate_object OR unique_violation THEN
        NULL;
END
$$;

REVOKE ALL ON SCHEMA accounts FROM PUBLIC;
GRANT USAGE ON SCHEMA accounts TO accounts_app;

DO $$
DECLARE
    accounts_table_name text;
    data_api_role_name text;
BEGIN
    FOR accounts_table_name IN
        SELECT tablename FROM pg_tables
        WHERE schemaname = 'accounts' AND tablename <> '_sqlx_migrations'
    LOOP
        EXECUTE format('ALTER TABLE accounts.%I ENABLE ROW LEVEL SECURITY', accounts_table_name);
        FOREACH data_api_role_name IN ARRAY ARRAY['anon', 'authenticated', 'service_role']
        LOOP
            IF EXISTS (SELECT FROM pg_roles WHERE rolname = data_api_role_name) THEN
                EXECUTE format('REVOKE ALL ON TABLE accounts.%I FROM %I', accounts_table_name, data_api_role_name);
            END IF;
        END LOOP;
        IF accounts_table_name <> 'security_events' THEN
            EXECUTE format(
                'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE accounts.%I TO accounts_app',
                accounts_table_name
            );
            EXECUTE format(
                'CREATE POLICY accounts_app_reads_and_writes ON accounts.%I FOR ALL TO accounts_app USING (true) WITH CHECK (true)',
                accounts_table_name
            );
        END IF;
    END LOOP;
END
$$;

GRANT SELECT, INSERT ON TABLE accounts.security_events TO accounts_app;

CREATE POLICY accounts_app_reads_security_events ON accounts.security_events
    FOR SELECT
    TO accounts_app
    USING (true);

CREATE POLICY accounts_app_adds_security_events ON accounts.security_events
    FOR INSERT
    TO accounts_app
    WITH CHECK (true);

REVOKE ALL ON TABLE accounts._sqlx_migrations FROM PUBLIC;
