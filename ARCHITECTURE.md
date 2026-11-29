# Runic Architecture

## Project Summary

Runic is a self-hosted firewall policy management system for heterogeneous homelabs. It abstracts raw iptables rules into a human-readable policy model (Groups → Services → Servers), compiles those policies into host-specific `iptables-restore` rule bundles, delivers them via a lightweight Go agent running on every managed host, and provides a unified web UI for rule management, host health visibility, and real-time log monitoring.

The name is drawn from *Runic*, Celes Chere's ability in Final Fantasy VI — she raises her blade and absorbs everything that passes through the field, deciding what gets through. That is exactly what this system does.

---

## Design Principles

1. **Abstraction over syntax** — Users manage intent (who can reach what, on which port). The system generates iptables syntax. Users never write a rule manually.
2. **Atomic delivery** — Rule bundles are applied via `iptables-restore` in a single operation per host. Partial application is not possible.
3. **Safety-first** — Every rule apply includes a 90-second auto-revert watchdog. A bad push cannot permanently lock out a host.
4. **Default deny** — Every host operates on a whitelist model. If no policy permits traffic, it is dropped. The engine always emits a final `DROP` on INPUT and OUTPUT chains.
5. **Single binary deployment** — The control plane is one Go binary that serves both the REST API and the embedded React frontend. The agent is one Go binary per arch.
6. **No forced cloud** — Runic runs entirely on-premises. No telemetry, no license checks, no external dependencies at runtime.
7. **Auditable** — Every policy change is recorded with a timestamp and description. Every bundle pushed to a host is versioned. Log events are stored locally and queryable.

---

## Technology Stack

| Layer | Technology | Rationale |
|---|---|---|
| Control plane API | Go (stdlib + Gorilla Mux router) | Single binary, fast, cross-compile trivially |
| Database | SQLite (mattn/go-sqlite3) | Zero ops, single file, sufficient for homelab scale |
| Frontend | React 18 + Vite + Tailwind CSS | Fast to build, WebSocket-friendly, excellent DX |
| Frontend state | Zustand | Lightweight, no boilerplate |
| Frontend routing | React Router v6 | Standard SPA routing |
| Real-time | WebSocket (gorilla/websocket) | Log streaming to browser; SSE for agent notifications |
| Agent | Go (stdlib + shared internal packages) | Single binary, no runtime deps, cross-compile to arm64 |
| Auth | JWT (golang-jwt/jwt) + bcrypt passwords | Simple, stateless, no SSO required |
| Rule delivery | HTTPS pull + SSE push notification | Agent polls; control plane pings on change |
| Prometheus metrics | prometheus/client_golang | Request latency, error rates, agent health stats |

---

## System Architecture

### Two-Component Topology

```
┌─────────────────────────────────────────────────────────┐
│                    Control Plane (runic-server)          │
│                                                         │
│  ┌──────────┐  ┌──────────┐  ┌──────────────────────┐  │
│  │ REST API │  │  Engine  │  │  Embedded React SPA   │  │
│  │ (Mux)    │  │ Compiler │  │  (web/dist)           │  │
│  ├──────────┤  ├──────────┤  ├──────────────────────┤  │
│  │  Stores  │  │ Resolver │  │  WebSocket Log Hub   │  │
│  ├──────────┤  ├──────────┤  ├──────────────────────┤  │
│  │  Alerts  │  │  Signer  │  │  SSE Event Hub       │  │
│  └──────────┘  └──────────┘  └──────────────────────┘  │
│                                                         │
│  ┌──────────────────────────────────────────────────┐   │
│  │  SQLite DB (runic.db) + Logs DB (logs.db)        │   │
│  └──────────────────────────────────────────────────┘   │
└──────────────────────┬──────────────────────────────────┘
                       │ HTTPS (port 60443)
                       │
┌──────────────────────▼──────────────────────────────────┐
│              Agent (runic-agent) daemon                  │
│  ┌──────────┐  ┌──────────┐  ┌──────────────────────┐  │
│  │ Identity │  │  Puller  │  │   Rotation Manager   │  │
│  │ (Config) │  │  (HTTP)  │  │   (HMAC key rotate)  │  │
│  ├──────────┤  ├──────────┤  ├──────────────────────┤  │
│  │  Shipper │  │  Applier │  │   SSE Listener       │  │
│  │ (Logs)   │  │(iptables)│  │   (bundle updates)   │  │
│  └──────────┘  └──────────┘  └──────────────────────┘  │
│                                                         │
│  ┌──────────────────────────────────────────────────┐   │
│  │  Config file: /etc/runic-agent/config.json       │   │
│  │  Cache: /var/cache/runic-agent/                  │   │
│  │  iptables backup: /var/backups/runic-agent/      │   │
│  └──────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────┘
```

### Control Plane (runic-server)

The control plane is a single Go binary that serves:
- **REST API** under `/api/v1/` — authenticated via JWT (user tokens for web UI, agent tokens for agent communication)
- **Embedded React SPA** — built with Vite, served as a Go embed (`internal/api/embed.go` → `web/dist`)
- **WebSocket endpoints** for real-time log streaming
- **SSE endpoints** for agent bundle update notifications
- **Prometheus metrics** at `/metrics`

#### Main Entrypoint (`cmd/runic-server/main.go`)

The server bootstrap follows this sequence:
1. Parse flags and environment variables (TLS cert/key, port, DB paths)
2. Validate TLS certificates
3. Initialize the main database (`runic.db`) and logs database (`logs.db`)
4. Run the mandatory logs-database startup migration sequence under a bounded timeout, before any alert engine
   starts: `MigrateLogsDB` (legacy `firewall_logs` relocation from the main DB followed by canonical-UTC
   timestamp backfill, see Database Layer). A failure in either stage aborts boot.
5. Instantiate store layer, engine compiler, alert service, encryptor
6. Create the Gorilla Mux router and register all API routes
7. Start background goroutines (change worker, push worker, log cleanup, offline detector, token cleanup)
8. Start the HTTPS listener with modern TLS config (TLS 1.2+, AEAD cipher suites, P-256/X25519 curves)
9. Wait for shutdown signal, then run graceful shutdown sequence

#### API Layer (`internal/api/`)

The API is organized by domain, split into handler packages:
- `api.go` — Central API struct, NewAPI factory, route registration, middleware setup
- `middleware.go` — Panic recovery, request ID, security headers, CORS, CSP, request logging
- `spa.go` — SPA file serving with CSP nonce injection into HTML
- `agents/` — Agent registration, bundle serving, heartbeat, log ingestion, rotation
- `auth/` — Setup wizard, login/logout, token refresh, rate limiting
- `peers/` — Peer CRUD, agent update triggers, key rotation
- `groups/` — Group CRUD, member management
- `services/` — Service CRUD (port/protocol definitions)
- `policies/` — Policy CRUD (the core abstraction: Group→Service→Server)
- `policies/` → also: policy preview compilation
- `pending/` — Pending changes, bundle previews, apply/rollback/push workflows
- `dashboard/` — Dashboard statistics, peer health, blocked IPs
- `logs/` — Firewall log queries and WebSocket streaming
- `settings/` — Log retention settings, instance configuration
- `alerts/` — Alert rules, history, SMTP config, notification preferences
- `imports/` — iptables backup import workflow
- `keys/` — Setup keys management (SMTP passwords, etc.)
- `events/` — SSE hub for agent push notifications
- `downloads/` — Agent binary download endpoint
- `common/` — Shared helpers: response encoding, error handling, validation, and
  thin aliases (`change_aliases.go`, `tracker.go`) for the change/push workers.
  The implementations live in `internal/change/` (change worker, notifiers) so
  `internal/store` can fan out without importing the API layer. `api/common`
  does not own change logic.
- `middleware/` — Reusable Gorilla Mux middlewares (rate limiting, RBAC)

#### Pending-Change Signal (DB-driven, fail-closed)

Mutations (groups/services/policies/membership/imports) persist first, then
queue DB-driven `pending_changes` fan-out for every affected peer. The queue
path uses a detached context (`context.WithoutCancel`) with per-stage timeouts
so a client disconnect cannot cancel the fan-out after the mutation is durable.
A synchronous queue failure (nil/stopped/full worker, resolution failure) fails
the request with `500 pending signal incomplete; manual recompile required`
instead of acking `2xx` with zero rows. The background `ChangeWorker`
(`internal/change/change_worker.go`) persists rows via idempotent
`INSERT ... WHERE NOT EXISTS` and fans out SSE; import apply (`ApplySession`)
is fail-closed the same way, and policy PATCH queues the pre-mutation peers as
a fallback so the persisted change keeps at least a partial signal.

#### Middleware Stack

The middleware chain is layered as follows (outermost first):
1. **PanicRecovery** — Catches panics, logs stack traces, returns 500
2. **SecurityHeaders** — HSTS, X-Content-Type-Options, X-Frame-Options, Permissions-Policy, etc.
3. **RequestID** — Generates/injects X-Request-ID into context and response
4. **RequestLogger** — Logs request start and completion with duration
5. **Auth middleware** — JWT validation from cookie or Bearer header (applied to protected subroutes)
6. **Same-origin mutation guard** (`RequireSameOriginForMutations`) — Cookie-authenticated
   POST/PUT/PATCH/DELETE requests with a foreign `Origin`/`Referer` are rejected with 403; missing
   headers (non-browser clients) and Bearer/PAT auth pass
7. **RBAC middleware** — Role-based access: admin, editor, viewer (applied per subrouter)
8. **CORS** — Applied to `/api/v1` subrouter; configurable origin via `CORS_ORIGIN` env var
9. **CSP** — Per-request nonce-based Content-Security-Policy (SPA routes)
10. **Rate limiters** — Per-endpoint: login (5/min), register/refresh/logout (10/min), downloads (60/min)

#### Authentication Model

Two JWT systems — user and agent — plus a small public auth surface:

1. **Public auth endpoints (no user JWT)** — `POST /api/v1/auth/login`, first-run setup (`GET`/`POST /api/v1/setup`; the POST requires both a loopback TCP peer and the one-time `X-Runic-Setup-Secret` until the first user exists), `POST /api/v1/auth/refresh`, `POST /api/v1/auth/logout`, agent registration (`POST /api/v1/agent/register`), and the agent key-rotation exchange (`POST /api/v1/agent/rotate-key`, `POST /api/v1/agent/confirm-rotation`, authenticated by rotation token). The setup secret closes the same-host reverse-proxy gap: a proxy also connects from loopback, so the TCP peer alone cannot prove a local operator. It is generated at each server start while no users exist or supplied via `RUNIC_SETUP_SECRET`; generated values are printed to the journal, and setup fails closed when the secret is unconfigured. Logout is public by design: the access-token cookie expires after 1 hour while the refresh cookie lives 7 days, so logout must still revoke the refresh `jti` (and any presented live access token) when the access token is expired or absent. These endpoints are rate-limited per TCP peer IP with spoofable proxy headers stripped. `confirm-rotation` requires and verifies the rotation token before revealing any rotation state: unknown hostnames, manual peers, peers with no active rotation, and missing, wrong, or expired tokens all receive the same generic `401 invalid rotation token` with an identical body, so the endpoint cannot be used to enumerate registered hostnames or to identify which hostnames are manual peers. The rotation token survives `rotate-key` so one agent can retrieve, test, and then confirm the replacement key; `confirm-rotation` consumes the token atomically in the same statement that records the completed rotation, so a retrieved key cannot be fetched again after the agent confirms.
2. **Protected user-JWT routes** — The rest of the `/api/v1/` API surface is registered on the protected subrouter behind `auth.Middleware` (the bare `GET /api/v1` root returns unauthenticated version info): `/auth/me`, dashboard, logs and log stream, peers, groups, services, policies, pending changes, imports, users and personal access tokens, settings, alerts, events, and `/info`. The middleware accepts the access JWT from the `runic_access_token` cookie or an `Authorization: Bearer` header, as well as personal API tokens (`Bearer runic_pat_*`); for session-versioned JWTs it resolves the live user role, immutable `users.id`, and token version from the user row on every request and authorizes with that live role rather than the JWT-embedded role, so a role change applies on the next request. Tokens embed the immutable `users.id`; a session-versioned token must carry a positive id equal to the live row's id, and one whose id is missing or different is rejected, so deleting a user and re-creating the same username cannot revive an outstanding access or refresh token. Version-less legacy tokens predating session versioning are honored with their embedded role until they expire and can never be refreshed. Cookie-authenticated POST/PUT/PATCH/DELETE requests on that subrouter must also carry a same-origin `Origin`/`Referer` and are rejected with 403 otherwise; requests with neither header (non-browser clients) and Bearer/PAT authentication pass.
3. **Agent-token routes** — The remaining `/api/v1/agent/` handlers that read or mutate host-scoped data (bundle pull and apply confirmation, heartbeat, log ingestion, backup upload, SSE events, test-key, rotation check) run through `AgentAuthMiddleware` and require the long-lived agent JWT scoped to the path's `host_id`. Tokens are stored in the agent's config file with 0600 permissions. Authentication and bearer re-registration additionally bind a presented JWT to the live peer's stored `agent_token` when one exists, and deleting a peer revokes its stored token's `jti` in the delete transaction, so a deleted peer's token cannot authenticate or re-register against a peer later created with the same hostname.

User auth is username + bcrypt password; a successful login mints an access JWT with a 1-hour TTL (`AccessTokenTTL` in `internal/api/auth/tokens.go`) and a refresh token with a 7-day TTL, with both set as cookies whose MaxAge matches their token lifetime. Every new account is assigned a random 62-bit session epoch (`users.token_version`) at creation instead of the schema default; password changes bump it, and session validation requires an exact match, so a re-created username never inherits a deleted account's epoch. Access tokens minted under the earlier 8-hour lifetime remain valid until their own expiry and are treated as legacy tokens: revocation records and cleanup track each token's actual expiry, not the current 1-hour TTL. Sessions minted before identity binding are invalidated once on upgrade, when the startup migration bumps every existing user's session epoch. Refresh tokens use cookie-based rotation.

JWT signing keys support rotation: the current key and previous key are both accepted during the rotation window, and both are persisted to the database.

Rate limiting at the login layer includes account lockout (per-username + per-IP tracking of failed attempts).

### Engine (`internal/engine/`)

The engine is the policy compiler that transforms abstract policy definitions into concrete iptables rules.

#### Compiler (`compiler.go`)

The `Compiler` struct is the central orchestrator. It:
- Loads a peer's data (hostname, IP, Docker capability, IPSet capability)
- Queries all enabled policies applicable to that peer
- Resolves entity references (groups → member IPs, special targets → addresses)
- Pre-loads service definitions (port/protocol mappings)
- Resolves IPSet definitions for group-based rule optimization
- Generates the complete `iptables-restore` payload

The output is an `iptables-restore` formatted string with sections:
1. Header (version, hostname, timestamp, policy comments)
2. IPSet definitions (if applicable)
3. Filter table header (`*filter`)
4. Policy rules (INPUT/OUTPUT pairs per policy with conntrack state matching)
5. Docker DOCKER-USER chain rules (if host has Docker)
6. Standard rules (loopback, ICMP, established/related)
7. Logging rules (`[RUNIC-DROP]` prefix) and final DROP

#### Resolver (`resolver.go`)

The `Resolver` handles entity resolution:
- Resolves groups to member IP addresses (with transitive group membership)
- Resolves special targets (subnet broadcast, limited broadcast, IGMP, mDNS, any IP, all peers)
- Handles CIDR expansion
- Validates port specifications and expands port ranges into iptables-compatible clauses
- IPSet name sanitization

#### Signer (`signer.go`)

Provides HMAC-SHA256 signing and verification for rule bundles:
- `Version(content)` — SHA-256 hash of rules content for ETag/versioning
- `Sign(content, key)` — HMAC-SHA256 signature of rules content
- `Verify(content, key, signature, version)` — HMAC verification with version-key derivation
- `DeriveHMACKey(rawKey, purpose, versionNumber)` — Key derivation for bundle signing

### Agent (`internal/agent/`)

The agent runs as a systemd service on every managed host.

#### Core Agent (`core/agent.go`)

The `Agent` struct manages the daemon lifecycle:
1. Load config from `/etc/runic-agent/config.json`
2. Register with the control plane (if not yet registered)
3. Take initial iptables backup
4. Apply boot bundle (if configured)
5. Disable system-managed iptables services (if configured)
6. Start concurrent loops:
   - **Heartbeat loop** — Sends periodic heartbeats with host metrics (uptime, load, bundle version)
   - **Poll loop** — Periodically pulls latest rule bundle from control plane
   - **SSE listener** — Long-lived SSE connection for real-time bundle update notifications
   - **Rotation check loop** — Periodically checks for pending HMAC key rotation

#### Identity (`identity/`)

- `config.go` — Config struct with JSON serialization, load/save with 0600 permissions
- `register.go` — Agent registration: sends hostname, IP, OS type, arch, kernel version, Docker detection
- `os_detect.go` — OS detection via `/etc/os-release`, with normalization (e.g., Armbian → Debian)

#### Apply (`apply/`)

The applier handles rule bundle application with safety guarantees:
- `applier.go` — Bundle application: validate rules, verify HMAC, apply via `iptables-restore`, run smoke test, schedule 90-second auto-revert watchdog
- `validate.go` — Rules content validation (nft format detection, basic structural checks)
- `restore.go` — `iptables-restore` execution via temp file
- `revert.go` — Auto-revert: schedule a delayed revert, save/load persistent backups
- `docker.go` — Docker detection and Docker restart after rule changes
- `ipset.go` — IPSet creation, population, and cleanup

#### Transport (`transport/`)

- `puller.go` — HTTP client for pulling bundles, confirming apply, listening for SSE events
- `shipper.go` — Log shipper: tails `/var/log/runic/firewall.log`, parses kernel log lines, batches and ships to control plane
- `backup.go` — Sends iptables backup to control plane for import workflow

#### Rotation (`rotation/`)

HMAC key rotation manager with state machine: `idle → rotating → testing → confirmed → failed/fallback`. The control plane validates the admin-issued rotation token on `rotate-key` without consuming it, the agent signs a test message with the retrieved key, and `confirm-rotation` consumes the token in the same statement that records completion.

### Database Layer

Two SQLite databases:
1. **Main DB** (`runic.db`) — Users, peers, groups, services, policies, rule bundles, push jobs, alert rules/history, import sessions, system configuration
2. **Logs DB** (`logs.db`) — Firewall log events (separated for performance, avoids lock contention on the main DB)

#### `internal/db/` — Low-level database primitives
- `db.go` — `InitDB`, `InitLogsDB`, `Database` wrapper struct, `RunInTx` helper
- `schema.sql` — Complete DDL with tables, indexes, constraints, and seed data
- `migrations.go` — Schema migration (add missing columns, create tables)
- `interfaces.go` — `Querier`, `Beginner`, `DB` interfaces for testability

#### `internal/store/` — Domain-specific store layer
Each domain has a dedicated store that wraps SQL queries and provides typed methods:
- `peer_store.go` — Peer CRUD, bundle management, heartbeat updates, key rotation tokens, peer IPs
- `group_store.go` — Group CRUD, member management, snapshots for rollback
- `policy_store.go` — Policy CRUD, pending change tracking, special target listing
- `service_store.go` — Service CRUD, port validation
- `user_store.go` — User CRUD, credential retrieval, pagination
- `settings_store.go` — System configuration key-value store
- `token_store.go` — Token revocation tracking
- `alert_store.go` — Alert rules, alert history, SMTP configuration, notification preferences
- `dashboard_store.go` — Dashboard statistics, firewall log insertion, registration tokens
- `import_store.go` — Import session management, rule staging, apply workflow
- `key_store.go` — Encrypted secret storage (SMTP passwords)
- `pending_store.go` — Pending changes, bundle previews, snapshots, push jobs
- `logs_store.go` — Log querying with filtering and pagination

Store methods that modify data follow a snapshot-then-modify pattern for rollback support. The `transaction.go` file provides generic helpers for common SQL patterns.

#### Firewall Log Timestamp Contract (canonical UTC)

`firewall_logs.timestamp` is a DATETIME column compared as TEXT by every window query, so it has exactly one
canonical representation: UTC `YYYY-MM-DD HH:MM:SS` (`common.FirewallTimestampLayout`). SQLite compares TEXT
bytewise, so mixing RFC3339 `T` separators, timezone offsets, fractional seconds, or traditional syslog prefixes
with space-separated query bounds silently breaks every time-window query (alerts stop aging out, retention stops
deleting, dashboard windows over-count).

- **Owners** — `common.NormalizeFirewallTimestamp(raw, now)` converts RFC3339, SQLite datetime, date-only, and
  traditional syslog (`Jan _2 15:04:05`, year inferred from the control-plane clock with Dec/Jan rollover) into
  the canonical form. `common.FirewallTimestampCutoff(t)` formats every SQL comparison bound. No call site
  re-implements parsing or formatting.
- **Ingestion** — Agent log submission (`internal/api/agents`) validates and normalizes each event;
  `DashboardStore.InsertFirewallLog` normalizes again and rejects unparseable values. Empty and over-64-byte
  timestamps are dropped. Fractional seconds are truncated.
- **Backfill** — `db.MigrateLogsDB` runs at startup from `cmd/runic-server/main.go`, before the alert service
  starts, as one fail-closed sequence: `db.MigrateLogsFromMainDB` relocates legacy rows, then
  `db.MigrateFirewallLogTimestamps` rewrites parseable legacy rows with SQLite
  `strftime('%Y-%m-%d %H:%M:%S', timestamp)` (which understands `T`, offsets, `Z`, and date-only), deletes rows
  whose timestamp cannot be parsed (they can never be windowed, ordered, filtered, or retention-deleted), and
  records completion in the logs DB `PRAGMA user_version` so later startups skip the full-table scan. The gate is
  invalidated before a legacy relocation that can copy rows (the main-DB table exists and holds rows), on
  relocation failure, and when rows were copied, so it can never suppress normalization of unnormalized data. The
  empty `firewall_logs` table that `createSchema` recreates in the main DB on every boot is not legacy data and
  does not reset the gate; otherwise every restart would re-run the full-table scan.
- **Consumers** — Alert evaluators, spike detection, dashboard last-hour/last-24h counts, log `from`/`to`
  filters, and retention cleanup all bind cutoffs produced by `common.FirewallTimestampCutoff`.
- **Ingestion bounds** — `common.NormalizeFirewallTimestamp` rejects timestamps more than
  `common.FirewallTimestampMaxFutureSkew` (5 minutes) ahead of the server clock, so a compromised agent
  or a badly skewed clock cannot store rows that retention (`timestamp < cutoff`) would never delete.
  Agent `SubmitLogs` and `DashboardStore.InsertFirewallLog` both inherit the bound through the shared
  owner; past timestamps remain accepted and age out normally.
- **Retention fallback** — The cleanup worker deletes rows older than the retention cutoff and rows whose
  `datetime(timestamp)` is beyond the future skew. Using SQLite `datetime()` classifies legacy RFC3339
  rows by instant, so a recent legacy row is not misread as far-future, while genuinely implausible
  future rows are removed.
- **API/UI** — Log timestamps serialize as RFC3339 UTC (`time.Time`); the Logs page converts them to the
  viewer's local wall-clock time for display.

### Data Model

#### Core Abstraction

```
GROUP (source IPs) → SERVICE (ports/protocol) → SERVER (destination host)
```

A **Policy** says: "Members of group X may access service Y on server Z."

#### Entity Types

| Entity | Description |
|---|---|
| **Peer** | A managed host (agent or manual peer) with IP address, OS info, bundle version, heartbeat status |
| **Group** | A named set of peers (source IPs for policies) |
| **Service** | A named port/protocol definition (e.g., "SSH" = tcp/22) |
| **Policy** | The access rule connecting Group→Service→Server with action (ACCEPT/DROP/LOG_DROP), direction, priority, and target scope |
| **Rule Bundle** | A compiled `iptables-restore` payload for a specific peer, versioned and HMAC-signed |
| **Special Target** | Pre-defined targets (any IP, all peers, subnet broadcast, limited broadcast, multicast addresses) |

#### Policy Configuration

Policies support:
- **Source types**: Group, Peer, Any
- **Target types**: Peer, Any, Special (broadcast, multicast, etc.)
- **Actions**: ACCEPT, DROP, LOG_DROP
- **Direction**: forward (source→target), backward (target→source), both
- **Target scope**: host, docker, both (controls which chains are written)
- **Priority ordering**: Lower number = higher priority
- **IP override**: source_ip and target_ip fields for explicit addressing
- **Services with custom ports, protocols (tcp/udp/sctp), port ranges, source ports**
- **NoConntrack flag** for protocols like IGMP and VRRP

#### Rule Output Format

Each policy generates paired iptables rules:
- `-A INPUT -s <source_cidr> -p <proto> --dport <port> -m state --state NEW,ESTABLISHED -j ACCEPT`
- `-A OUTPUT -d <source_cidr> -p <proto> --sport <port> -m state --state ESTABLISHED -j ACCEPT`

With standard prologue (loopback, ICMP, established/related) and epilogue (logging, DROP).

### Alert System (`internal/alerts/`)

The alert system monitors firewall events and peer status:
- **Rule types**: peer_offline, bundle_failed, blocked_spike, peer_online, new_peer, bundle_deployed, agent_updated, bundle_notified
- **Delivery**: SMTP email with configurable SMTP settings (password encrypted at rest)
- **Digest mode**: Aggregated daily/weekly digests
- **Throttling**: Per-rule throttle window enforced through `alert_history` records (statuses pending/sent)
- **Notification preferences**: Per-user quiet hours, enabled alert types
- **Scheduling**: One-minute scheduler for rule evaluation and digest timing
- **Blocked-spike detection**: Two engines share the enabled `blocked_spike` rule. The scheduled
  `ConditionEvaluator` compares the recent window against the previous equal-length window (percentage increase
  against `threshold_value`); `SpikeDetector` compares the recent window's absolute blocked count against
  `threshold_value` and keeps its own in-memory last-alert time. Both read `firewall_logs` through the canonical
  timestamp contract so window bounds are exact UTC instants.
- **Email link safety**: The admin-configured `instance_url` is validated as an http(s) origin with an
  optional base path and no userinfo, query string, or fragment before it is stored. Both the alert and
  digest templates HTML-attribute escape the URL when building the footer settings link, so markup in a
  legacy stored value cannot break out of the `href`.
- **SMTP deadlines**: Dialing is bounded to 10 seconds, each conversation's greeting/read/write is bounded
  to 30 seconds, and a complete send including all retries is bounded to 2 minutes. A stalled SMTP server
  therefore cannot block the single alert processor goroutine and fill the alert queue.

### Metrics (`internal/metrics/`)

Prometheus-based instrumentation:
- Request counts, latency histograms, error rates by endpoint
- Agent heartbeat metrics (online/offline counts)
- Prometheus HTTP handler at `/metrics`

### Common Utilities (`internal/common/`)

Shared packages:
- `log/` — Structured logging with context propagation, request IDs
- `version/` — Build version injection at compile time
- `signal/` — OS signal handling (SIGINT, SIGTERM)
- `systemd/` — Systemd service management helpers
- `constants/` — Shared constants (timeouts, intervals)
- `crypto.go` — AES-256-GCM encryption for sensitive data
- `errors.go` — Standard error types (`ErrUnauthorized`, `HTTPStatusError`)
- `http.go` — HTTP client helpers (`DoJSONRequest`)
- `datetime.go` — SQLite datetime formatting plus the firewall timestamp owners
  `NormalizeFirewallTimestamp` and `FirewallTimestampCutoff`
- `ensure.go` — Path/directory creation helpers
- `system.go` — OS-level detection (firewalld, ufw, nftables)
- `peerids.go` — Single-source `MergePeerIDs` (dedup + sorted) for peer fan-out;
  shared by the engine compiler and the change worker to avoid duplication
- `lookups.go` — `PeerHostnameLookup` contract for hostname resolution without
  database dependencies in leaf packages

### Change Layer (`internal/change/`)

Low-level pending-change fan-out below `internal/api` in the dependency graph:
- `change_worker.go` — Detached-context background worker; idempotent
  `INSERT ... WHERE NOT EXISTS` persistence plus SSE fan-out
- `notifiers.go` — `PendingChangeNotifier` / `BundleNotifier` and
  `NotifyOutcome` shared by the workers and the SSE hub without import cycles
- `constraints.go` — Delete-constraint errors shared by stores and handlers
- Both `internal/store` and `internal/api/...` import it; it only depends on
  leaf packages (`internal/engine`, `internal/db`, `internal/common`)

### Importer (`internal/importer/`)

The import workflow allows users to migrate existing iptables rules into the policy model:
1. Agent sends iptables backup to control plane
2. Parser (`internal/iptparse/`) parses raw rules into structured format
3. Staging tables store parsed rules, group mappings, peer mappings, service mappings
4. Users review and map imported rules to existing or new policies/groups/services
5. Apply creates the policies and triggers bundle recompilation via per-entity
   multi-peer fan-out (each created peer/group/service/policy resolves its
   affected peers; fail-closed on queue errors like groups/services/policies)

### Security Architecture

1. **TLS everywhere** — All control plane communication requires TLS 1.2+ with modern AEAD cipher suites and P-256/X25519 curves
2. **JWT with rotation** — Signing keys support rotation; previous key accepted during rotation window
3. **CSP with nonces** — Per-request nonces prevent inline script injection; strict CSP for API routes
4. **Rate limiting** — Multi-layered: per-endpoint (login, register, etc.), per-IP (setup), account lockout (failed attempts)
5. **Token revocation** — Access and refresh tokens can be revoked and their revocation records track each token's own expiry; deleted users fail live lookup and their sessions are bound to the never-reused `users.id`, so deleting an account and re-creating the same username revokes the old sessions. Deleting a peer revokes its stored agent token's `jti` in the same transaction, and agent authentication/registration also compare a presented JWT to the live peer row, so a deleted peer's token cannot survive into a re-created same-hostname peer. Expired revocation records are cleaned up periodically
6. **RBAC** — Three roles: admin (full access), editor (CRUD operations), viewer (read-only)
7. **HMAC bundle signing** — Rule bundles are HMAC-SHA256 signed; agent verifies before applying
8. **Safe apply** — 90-second auto-revert watchdog prevents lockout from bad rules
9. **Encrypted secrets** — SMTP passwords encrypted with AES-256-GCM, key stored in database
10. **Security headers** — HSTS, X-Frame-Options: DENY, X-Content-Type-Options: nosniff, etc.
11. **CORS** — Explicit allowlist; no wildcard reflection in production
12. **No secrets on command lines** — The installers never accept a JWT signing key or registration
    token as an argument. argv is visible through `ps` and `/proc/<pid>/cmdline` and is retained in
    shell history, so secrets are read from a root-only file, a non-argv environment variable, or a
    silent TTY prompt (see Installer Secret Handling).
13. **Same-origin mutations and WebSocket handshakes** — Cookie-authenticated state-changing API
    requests must present a same-scheme, same-host, same-port `Origin`/`Referer`; a foreign value is
    rejected with 403, requests without either header (non-browser clients) pass, and Bearer/PAT
    authentication is exempt. The log-stream WebSocket handshake applies the same scheme+host+port
    check through the shared `common.SameOriginRequest` helper while still allowing a missing
    `Origin`. This closes the `SameSite=Strict` gap where a sibling subdomain or another port on the
    same site still receives the session cookie and where CORS blocks only the response, not the
    side effect.

#### Audit Remediation Baseline

The comprehensive-audit fixes landed in four batches. This section is the consolidated index for the
controls those batches introduced; the detailed behavior lives in the sections above.

1. **Identity and session integrity** — Session JWTs are bound to the immutable `users.id` plus a
   per-account session epoch resolved against the live user row on every request, so role changes apply
   immediately, deleted users and re-created usernames cannot revive old tokens, and versioned tokens
   without an identity binding cannot authenticate. Refresh rotation tracks each token's actual expiry.
2. **Secret handling and rotation** — JWT signing keys and registration tokens never appear in process
   argv (root-only file or non-argv environment/TTY input). Rotation tokens are verified before any
   rotation state is disclosed and consumed atomically on confirmation, so the public endpoint cannot be
   used to enumerate hostnames, and deleting a peer revokes its stored agent token.
3. **Firewall log timestamp trust boundary** — `firewall_logs.timestamp` has one canonical UTC form, a
   fail-closed startup migration normalizes legacy rows, ingestion rejects timestamps more than five
   minutes ahead of the server clock, and retention removes both expired rows and implausible future
   rows so far-future values cannot bypass cleanup.
4. **Alert delivery hardening** — The admin instance URL is origin-validated before storage and
   HTML-attribute escaped at every email sink; SMTP dial, conversation I/O, and complete sends
   (including retries) are deadline bounded so a stalled server cannot pin the alert processor.

#### Installer Secret Handling

- **Server JWT signing key** — `scripts/install-server.sh` generates the key automatically. To
  supply a specific key, store it in a root-owned file with mode `600` (or `400`) and pass
  `--jwt-secret-file PATH`; the installer rejects any other file mode or owner, never logs the
  value, and rejects the removed `--jwt-secret` flag. The key reaches `runic-server` through its
  environment, never through the child's argv.

  ```bash
  read -rs JWT_SECRET
  printf '%s\n' "$JWT_SECRET" | sudo tee /root/runic-jwt-secret >/dev/null
  sudo chmod 600 /root/runic-jwt-secret
  unset JWT_SECRET
  sudo ./scripts/install-server.sh --jwt-secret-file /root/runic-jwt-secret
  ```

- **Agent registration token** — `scripts/install-agent.sh` takes only the control-plane URL as a
  positional argument. It reads the single-use token from the `RUNIC_REGISTRATION_TOKEN`
  environment variable or, when installing first-time on a terminal, from a silent `read -rs`
  prompt on `/dev/tty`. A second positional argument is rejected, so the token cannot linger in
  argv or shell history. Existing installs preserve their config and need no token.

  ```bash
  read -rs RUNIC_REGISTRATION_TOKEN
  export RUNIC_REGISTRATION_TOKEN
  sudo -E ./scripts/install-agent.sh https://runic.home.lan:60443
  unset RUNIC_REGISTRATION_TOKEN
  ```

## Accepted Risks

- **Agent clock skew** — Firewall log events timestamped more than five minutes ahead of the server
  clock are rejected at ingestion. Hosts are expected to keep NTP-synchronized clocks; a badly skewed
  host loses those events instead of storing rows that escape retention.
- **No sustained per-agent log quota** — `SubmitLogs` caps each request at 1 MB / 1000 events and
  validates every event, but there is no separate sustained per-agent rate or storage quota. Volumetric
  abuse remains bounded by authentication and the per-request caps and is deferred.
- **Pre-existing future rows** — Rows written before the future bound existed are removed at the next
  retention cleanup when retention is enabled. Until that pass they can still appear in dashboard windows.
- **Unsigned agent binaries** — The agent self-update downloads the staged binary over HTTPS and swaps
  it in place without verifying a separate detached signature or checksum, so binary authenticity rests
  on TLS plus control-plane integrity.
- **Long-lived credentials** — Refresh tokens live 7 days and agent JWTs 72 hours; a stolen token stays
  usable until its own expiry unless its `jti` is revoked (logout, password change, or peer deletion).
- **Secrets at rest in the 0600 database** — SMTP passwords are AES-256-GCM encrypted, but the
  `encryption_key` passphrase is stored in the same SQLite database. File permissions (0600) are the
  only boundary between a local reader and both the ciphertext and its key.
- **Legacy versionless JWTs and HMAC bundle signatures** — Version-less legacy access tokens are honored
  with their embedded role until they expire. Rule bundles use HMAC-SHA256 with a symmetric per-peer
  key stored in the agent config, so a host that can read its own config can forge bundles for itself.
- **Public health, readiness, and version endpoints** — `/health`, `/ready`, and the bare `GET /api/v1`
  response are unauthenticated and disclose liveness, database readiness, and the API major version to
  anyone who can reach the port.
- **Root agent self-update** — The agent runs as root and replaces its own binary from the control
  plane, so compromise of the control plane or the update channel yields root code execution on every
  managed host.
- **Operator-selected SMTP plaintext** — When neither SMTPS nor STARTTLS is enabled, the SMTP
  conversation and the alert message body cross the network in plaintext; the operator is trusted to
  require TLS on untrusted networks.
- **Imported group-name validation** — Imported ipset names become group names and are written directly
  by the importer without the API's `common.ValidateName` allowlist. The compiler sanitizes them for
  ipset identifiers, so the residual risk is stored names that UI/API callers could not create rather
  than bundle injection.
- **Deleted-peer log residue** — Deleting a peer purges its main-database rows, but historical
  `firewall_logs` rows in the separate logs database survive the delete until retention cleanup
  removes them.

GO-2026-5932 (`golang.org/x/crypto/openpgp`) was remediated on 2026-11-25 by upgrading
`golang.org/x/crypto` from `v0.56.0` to the fixed `v0.58.1-0.20261009181718-2f1f834330b2`, and the
corresponding waiver comment was removed from `go.mod`.

---

## Directory Layout

```
cmd/runic-server/        — Control plane entrypoint
cmd/runic-agent/         — Agent entrypoint
internal/
  agent/                 — Agent implementation
    core/                — Agent daemon lifecycle
    identity/            — Config, registration, OS detection
    apply/               — Bundle application, validation, revert
    transport/           — HTTP puller, log shipper, SSE listener
    rotation/            — HMAC key rotation
    firewall/            — Command runner interface
    metrics/             — Heartbeat sender
  api/                   — HTTP API layer
    agents/              — Agent-facing endpoints
    alerts/              — Alert rule/history/notification endpoints
    auth/                — Authentication endpoints + rate limiting
    common/              — Shared API utilities (response, errors, validation, change_aliases)
    dashboard/           — Dashboard statistics endpoints
    downloads/           — Agent binary download
    events/              — SSE hub
    groups/              — Group CRUD endpoints
    imports/             — Import workflow endpoints
    keys/                — Secret management endpoints
    logs/                — Log query + WebSocket streaming
    middleware/          — Rate limiting, RBAC middlewares
    peers/               — Peer CRUD endpoints
    pending/             — Pending changes/bundle endpoints
    policies/            — Policy CRUD endpoints
    services/            — Service CRUD endpoints
    settings/            — Settings endpoints
    users/               — User management endpoints
  alerts/                — Alert rule engine, evaluator, SMTP, spike detector, scheduler, digest
  auth/                  — JWT utilities, middleware, token management
  change/                — Pending-change worker, notifiers, delete constraints (below api; owns fan-out)
  common/                — Shared utilities (log, crypto, HTTP, errors, system, peerids, lookups, datetime, etc.)
  crypto/                — AES-256-GCM encryptor
  db/                    — Database initialization, migrations, queries
  engine/                — Policy compiler, resolver, signer
  importer/              — iptables import workflow
  integrationtest/       — Integration tests
  iptparse/              — iptables-save output parser
  logcleanup/            — Log retention worker
  metrics/               — Prometheus metrics
  models/                — Data models (PeerRow, PolicyRow, etc.)
  resolve/               — DNS resolution utility
  sqlutil/               — SQL utilities
  store/                 — Domain-specific data stores
  testutil/              — Test helpers (test DB, HTTP test utilities)
web/                     — React frontend source (built to web/dist)
scripts/                 — Installation scripts, systemd units
docs/                    — API documentation (OpenAPI spec)
AGENT_DOCS/              — Agent-facing documentation
```

---

## Update History

| Date | Entry |
|---|---|
| 2026-07-12 | Initial architecture document created from project analysis. Captures the complete two-component (server + agent) architecture, engine compiler pipeline, store layer, alert system, security model, and data model for the Runic firewall policy management system. |
| 2026-09-17 | Documented GO-2026-5932 (`golang.org/x/crypto/openpgp`, no fixed version) as an accepted risk: `openpgp` subpackages verified unimported (only `bcrypt`/`hkdf`/`pbkdf2` used); references the `go.mod` waiver; upgrade when upstream publishes a fix. |
| 2026-11-25 | Added the firewall log timestamp contract: `firewall_logs.timestamp` is canonical UTC `YYYY-MM-DD HH:MM:SS`; ingestion normalization, a gated startup backfill (`MigrateFirewallLogTimestamps`) before alert engines start, and canonical UTC query bounds for alerts, dashboard windows, log filters, and retention. |
| 2026-11-25 | Remediated GO-2026-5932 by upgrading `golang.org/x/crypto` to the fixed `v0.58.1-0.20261009181718-2f1f834330b2` and removing the stale `go.mod` waiver; the Accepted Risks entry is closed. |
| 2026-11-26 | Made the startup logs migration one fail-closed sequence (`db.MigrateLogsDB`): boot aborts when legacy relocation or timestamp normalization fails, and the logs DB `PRAGMA user_version` gate is invalidated whenever legacy rows may be copied so normalization can never be permanently suppressed. |
| 2026-11-26 | Fixed the logs DB backfill gate so the empty main-DB `firewall_logs` table recreated by `createSchema` on every boot no longer resets `PRAGMA user_version`; later startups skip the full-table timestamp scan unless the legacy table actually holds rows. Added a restart regression test. |
| 2026-11-26 | Corrected the authentication model: active user access tokens use a 1-hour TTL (`AccessTokenTTL`), 8-hour tokens are legacy and remain valid until their own expiry, and the route coverage now separates public auth endpoints (login, setup, refresh, logout, agent registration/key rotation) from protected user-JWT routes and agent-token routes. |
| 2026-11-27 | Enforced live role authorization for session JWTs: `auth.Middleware` now authorizes with the role resolved from the live user row (alongside the existing token-version check) instead of the JWT-embedded role, so a demotion or promotion applies on the next request rather than waiting for the access token to expire. |
| 2026-11-27 | Bound user session JWTs to the immutable `users.id` and assigned a random never-reused session epoch at user creation: session middleware and refresh now reject tokens whose identity or version does not match the live row, and a one-time migration invalidates pre-binding sessions, so deleting a user and re-creating the same username cannot revive old access or refresh tokens. |
| 2026-11-27 | Removed the unbound-session identity exemption: every session-versioned access and refresh token must now carry a positive user id equal to the live `users.id`, and the internal versioned-token helper that minted unbound tokens was deleted, so no versioned token class can authenticate without the immutable identity binding. |
| 2026-11-27 | Removed command-line secrets from the installers and the `confirm-rotation` existence oracle: `--jwt-secret` and the positional registration token were replaced by a root-only `--jwt-secret-file` plus a non-argv environment/TTY token read, and unknown hostnames now receive the same generic `401 invalid rotation token` as manual peers. |
| 2026-11-27 | Closed the remaining `confirm-rotation` hostname existence oracle: the public endpoint now requires and verifies the rotation token before disclosing any rotation state, so unknown hostnames, manual peers, peers with no rotation, and missing, wrong, or expired tokens all receive an identical generic `401 invalid rotation token`; only a live rotation token completes the rotation. |
| 2026-11-27 | Fixed agent key rotation completion and deleted-peer credential reuse: `rotate-key` now validates the rotation token without consuming it and `confirm-rotation` consumes it atomically, so the agent's retrieve → test → confirm sequence succeeds; `DeletePeer` revokes the stored agent token's `jti` in the delete transaction, and agent auth plus bearer re-registration bind the presented JWT to the live peer row so a deleted peer's token cannot authenticate or take over a re-created same-hostname peer. |
| 2026-11-27 | Closed the final audit batch: `NormalizeFirewallTimestamp` rejects timestamps more than five minutes ahead of the server clock (inherited by `SubmitLogs` and `InsertFirewallLog`), retention also deletes implausible future rows via SQLite `datetime()`, `instance_url` is origin-validated before storage and HTML-attribute escaped at the alert and digest sinks, and SMTP dial/conversation/full-send retries are deadline bounded. Consolidated the four audit remediation batches under Security Architecture and recorded the residual risks. |
| 2026-11-28 | Enforced same-origin on cookie-authenticated mutations and WebSocket handshakes: the protected API subrouter rejects POST/PUT/PATCH/DELETE requests whose `Origin`/`Referer` names a different scheme, host, or port (missing headers and Bearer/PAT auth pass), and the log-stream WebSocket `CheckOrigin` now requires scheme+host+port equality while allowing a missing `Origin`. Closes the same-site sibling-subdomain and cross-port CSRF paths left open by `SameSite=Strict` alone. |
| 2026-11-28 | Aligned the Go toolchain baseline to Go `1.26.11` across `go.mod`, CI, and the server installer. GO-2026-6859 permits `>= go1.26.11` on the 1.26 line, so the security fix is retained, while the Lint Backend job switches to the prebuilt golangci-lint v2.11.4 binary (built with Go 1.26) instead of building linter modules in CI. |