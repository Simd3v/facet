/** Copy-paste prompt for a DBA or coding agent setting up Facet. */
export function databaseSetupPrompt(opts?: { databaseName?: string }): string {
  const db = (opts?.databaseName || "").trim() || "<DB_NAME>";
  return [
    "I need a dedicated PostgreSQL login for Facet (governed AI access to our company database).",
    "",
    `On database ${db}, create role \`facet_link\`:`,
    "- LOGIN + CREATEROLE + NOSUPERUSER (never superuser)",
    "- Strong random password",
    "- GRANT CONNECT on the database",
    "- GRANT USAGE, CREATE on schema public (and any other schemas we will expose)",
    "- GRANT SELECT on all existing tables and sequences in those schemas",
    "- ALTER DEFAULT PRIVILEGES so future tables in those schemas also grant SELECT to facet_link",
    "",
    "Network: if this Postgres is not reachable from the Facet server, allow inbound TCP 5432 (or your Postgres port) from <localhost or your Facet server IP> only. Prefer SSL (clients use sslmode=require). Do not open 0.0.0.0/0.",
    "",
    "Return host, port, database name, username, password, and confirm SSL is required. Do not print the password in chat logs if you can write it to a local secrets file instead.",
  ].join("\n");
}

export const DATABASE_SETUP_SQL = `-- Run as a privileged DBA on your Postgres (replace DB name + password).
CREATE ROLE facet_link LOGIN PASSWORD 'replace_with_strong_password' CREATEROLE NOSUPERUSER;

GRANT CONNECT ON DATABASE your_database TO facet_link;
GRANT USAGE, CREATE ON SCHEMA public TO facet_link;

GRANT SELECT ON ALL TABLES IN SCHEMA public TO facet_link;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO facet_link;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT ON TABLES TO facet_link;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT ON SEQUENCES TO facet_link;`;
