#!/usr/bin/env bash
# Starts the API and the Vite dev server for local testing with no SSO
# (every visitor is the default administrator). The first run prepares, in
# .dev/ at the repository root (gitignored): the configuration (the example
# with the oidc section emptied), a master key and, when no PostgreSQL is
# reachable, a local cluster. Later runs reuse them; edit .dev/api.yml to
# change settings (an SSO, for example). Ctrl+C stops everything.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
DEV="$ROOT/.dev"
PG_PORT="${DEV_PG_PORT:-55432}"
mkdir -p "$DEV"

if [[ ! -s "$DEV/api.yml" ]]; then
  sed -E '/^oidc:/,/^[a-z]/ s/^(  (issuer_url|client_id|client_secret|redirect_uri|post_login_redirect_uri|post_logout_redirect_uri):).*/\1 ""/' \
    "$ROOT/backend/configs/api.example.yml" >"$DEV/api.yml"
  echo "Created .dev/api.yml (no SSO)."
fi

# Encrypts the credentials stored in the database: keep it with the database.
if [[ ! -s "$DEV/master.key" ]]; then
  (umask 077 && head -c 32 /dev/urandom | base64 >"$DEV/master.key")
  echo "Created .dev/master.key."
fi
INFRALENS_MASTER_KEY="$(cat "$DEV/master.key")"
export INFRALENS_MASTER_KEY

pg_started=""
if [[ -z "${INFRALENS_DATABASE_DSN:-}" ]]; then
  if timeout 2 bash -c '</dev/tcp/postgres/5432' 2>/dev/null; then
    # The dev container's PostgreSQL service (credentials from .devcontainer/docker-compose.yml).
    INFRALENS_DATABASE_DSN="postgres://postgres:postgres@postgres:5432/postgres?sslmode=disable"
  else
    pg_bin="$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -n1 || true)"
    if [[ -z "$pg_bin" ]]; then
      echo "Installing PostgreSQL in this container (once per container build)..."
      sudo apt-get update -qq
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq postgresql >/dev/null
      pg_bin="$(ls -d /usr/lib/postgresql/*/bin | sort -V | tail -n1)"
    fi
    if [[ ! -s "$DEV/postgres/PG_VERSION" ]]; then
      "$pg_bin/initdb" -D "$DEV/postgres" -U postgres --auth=trust --encoding=UTF8 --locale=C.UTF-8 >/dev/null
    fi
    if ! "$pg_bin/pg_ctl" -D "$DEV/postgres" status >/dev/null 2>&1; then
      "$pg_bin/pg_ctl" -D "$DEV/postgres" -l "$DEV/postgres.log" -w \
        -o "-p $PG_PORT -k $DEV -c listen_addresses=127.0.0.1" start >/dev/null
      pg_started="$pg_bin"
    fi
    INFRALENS_DATABASE_DSN="postgres://postgres@127.0.0.1:$PG_PORT/postgres?sslmode=disable"
  fi
fi
export INFRALENS_DATABASE_DSN

cleanup() {
  jobs -p | xargs -r kill 2>/dev/null || true
  if [[ -n "$pg_started" ]]; then
    "$pg_started/pg_ctl" -D "$DEV/postgres" -m fast stop >/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

(cd "$ROOT/backend" && go build -o "$DEV/api" ./cmd/api)
(cd "$ROOT/backend" && exec "$DEV/api" -config "$DEV/api.yml") &
# Empty base URL: the SPA calls the API through the Vite proxy (same origin).
(cd "$ROOT/frontend" && export VITE_API_BASE_URL= && exec "${PKG_MANAGER:-pnpm}" run dev -- --host) &
echo "infra-lens: http://localhost:8080 (API on :3000). Ctrl+C stops everything."
wait -n # the first one to stop ends the others
