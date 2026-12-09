-- Run once per environment as the Supabase owner role, after the first migration run.
-- Replace the password with a long random value and keep it only in that environment's secrets.
ALTER ROLE accounts_app WITH PASSWORD 'replace with a long random password';

REVOKE ALL ON SCHEMA accounts FROM daibx_app;
REVOKE ALL ON ALL TABLES IN SCHEMA accounts FROM daibx_app;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA accounts FROM daibx_app;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM accounts_app;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM accounts_app;
