-- Run once, as the server admin, against a NEW database. It creates the small role the gatekeeper
-- logs in as, then loads the demo tables (benchmarks/schema.sql DROPS tables with those names).
--   psql "host=... dbname=gatekeeper user=gkadmin sslmode=require" -v app_password="$APP_DB_PASSWORD" -f deploy/azure/bootstrap.sql
\set ON_ERROR_STOP on

SELECT 'CREATE ROLE gatekeeper_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT'
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'gatekeeper_app') \gexec
ALTER ROLE gatekeeper_app PASSWORD :'app_password';
-- Azure lets every role create objects in a new database's public schema (unlike plain PostgreSQL 15+).
-- The gatekeeper refuses to start with a role that can, so take that away first.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO gatekeeper_app;

\ir ../../benchmarks/schema.sql
