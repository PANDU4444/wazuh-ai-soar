#!/bin/bash
# Runs once, on the first start of an empty data volume.
# Creates n8n's own database and the SOAR database, each with its own login role.
# Passwords arrive as environment variables and are passed to psql as variables,
# so they are quoted safely and never appear in the script.
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v n8n_pw="$N8N_DB_PASSWORD" -v soar_pw="$SOAR_DB_PASSWORD" <<'EOSQL'
CREATE ROLE n8n LOGIN PASSWORD :'n8n_pw';
CREATE DATABASE n8n OWNER n8n;
CREATE ROLE soar LOGIN PASSWORD :'soar_pw';
CREATE DATABASE soar OWNER soar;
EOSQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname soar <<'EOSQL'
CREATE EXTENSION IF NOT EXISTS vector;
EOSQL
