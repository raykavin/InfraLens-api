# InfraLens API

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/raykavin/InfraLens/main/docs/images/logo-dark.svg">
  <img src="https://raw.githubusercontent.com/raykavin/InfraLens/main/docs/images/logo.svg" alt="InfraLens logo" width="420">
</picture>

[Platform](https://github.com/raykavin/InfraLens) | [Web UI](https://github.com/raykavin/InfraLens-web) | [Server install](https://github.com/raykavin/InfraLens-deploy#readme) | [Swagger](internal/adapter/inbound/http/docs/swagger.yaml)

[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![Gin](https://img.shields.io/badge/Gin-HTTP-008ECF?logo=go&logoColor=white)](internal/adapter/inbound/http)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-4169E1?logo=postgresql&logoColor=white)](migrations)
[![SSH](https://img.shields.io/badge/SSH-agentless-4D4D4D?logo=openssh&logoColor=white)](internal/adapter/outbound/sshclient)
[![Sign-in](https://img.shields.io/badge/Sign--in-local_accounts-F78C40)](internal/usecase/auth)
[![Docker](https://img.shields.io/badge/Docker-image-2496ED?logo=docker&logoColor=white)](Dockerfile)

The Go REST API of [InfraLens](https://github.com/raykavin/InfraLens), with
the collector built in. It connects to each server over **SSH**, reads
`/proc`, `df` and, when enabled, the **Docker Engine API**. It turns those
readings into health states, alerts and incidents, and sends notifications
to webhooks and browsers.

- **Collector:** one SSH command per collection, a constant script with no
  agent and no root. It never changes the remote SSH daemon. Each
  collection opens its own connection, or (setting
  `monitoring.persistent_connections`) each server keeps one connection open
  between collections, checked by keepalive and renewed with a new login
  after `monitoring.connection_max_age`.
- **Docker:** read-only. Containers are never started, stopped or exec'd
  into, and logs, env values and secrets are never read.
- **Alerts and incidents:** thresholds with hysteresis and confirmation.
  Incidents open after consecutive failures and close after confirmed
  recovery.
- **Notifications:** an outbox written with each alert event, delivered at
  least once to signed webhooks and to Firebase Cloud Messaging push, with
  retries, backoff and a storm guard per destination.
- **Sign-in:** OpenID Connect in the BFF pattern. The API runs the flow and
  keeps the tokens; the browser only holds an HttpOnly session cookie.
- **Settings:** values from the config file, overridden globally or per
  server in the UI. Changes apply without a restart.

## Architecture

Hexagonal layout, wired by hand in `internal/app/`:

| Layer | Path |
| --- | --- |
| Entry point | `cmd/api/main.go` |
| Composition | `internal/app/` |
| Domain | `internal/domain/` |
| Ports | `internal/port/` |
| Use cases | `internal/usecase/<context>/` (one operation per file) |
| HTTP (handlers, routes, Swagger) | `internal/adapter/inbound/http/` |
| DTOs | `internal/dto/` |
| Outbound adapters (PostgreSQL, SSH, webhook, FCM, egress) | `internal/adapter/outbound/` |
| Infrastructure | `internal/infra/` |
| Configuration | `internal/config/` |
| SQL migrations (applied at startup) | `migrations/` |

Config, logging, HTTP server, database, pagination and health checks come
from [gobox](https://github.com/raykavin/gobox).

## Running

Run it from the [platform repository](https://github.com/raykavin/InfraLens),
whose dev container provides Go, Node.js and PostgreSQL. `make dev-local`
starts the API and the UI; the first access creates the administrator.

To run the API alone:

```sh
cp configs/api.example.yml configs/api.yml   # gitignored; edit it
export INFRALENS_MASTER_KEY="$(head -c 32 /dev/urandom | base64)"
export INFRALENS_DATABASE_DSN="postgres://user:password@localhost:5432/infralens?sslmode=disable"
go run ./cmd/api -config configs/api.yml
```

The API listens on `:3000` (`server.listen_port`) and the health check on
`:3001` (`GET /healthz`).

### Configuration

Every setting is documented in
[`configs/api.example.yml`](configs/api.example.yml). Secrets come from
environment variables that the file references:

| Variable | Purpose |
| --- | --- |
| `INFRALENS_MASTER_KEY` | Encrypts private keys, webhook secrets and push tokens. Keep it with the database backup: without it the stored secrets can't be decrypted. |
| `INFRALENS_DATABASE_DSN` | PostgreSQL connection string |
| `INFRALENS_FIREBASE_CREDENTIALS` | Firebase service account for browser push (optional; push is off without it) |

Users sign in with local accounts (the `auth` section: cookies, session
timeouts and the lock after wrong passwords). While no account has a
password, the first access creates the administrator, who manages the other
accounts in the UI.

## Development

| Task | Command |
| --- | --- |
| Build and vet | `go build ./... && go vet ./...` |
| Tests (race detector) | `go test -race ./...` |
| Lint | `golangci-lint run` |
| Regenerate Swagger | `scripts/sh/swagger.sh` |

The routes live under `/api/v1`. Responses use the envelope
`{ success, message, data, errors }`, and searches use
`POST /<resource>/search`. The contract is documented in
[`swagger.yaml`](internal/adapter/inbound/http/docs/swagger.yaml).

## Docker image

`Dockerfile` builds a multi-stage Alpine image that runs as a non-root
user. It applies the migrations at startup and reads its config from
`/infra-lens/config.yml`, mounted at runtime. Configs and secrets are never
copied into the image. For the full install, see
[InfraLens-deploy](https://github.com/raykavin/InfraLens-deploy).
