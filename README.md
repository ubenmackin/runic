# Runic Firewall Management System

Manage `iptables` across multiple machines (VMs, Pis, Bare Metal, etc).

Runic lets you define firewall rules in one place, compiles them into host-specific bundles, and pushes them out via a small Go agent. If something goes wrong, a watchdog rolls the rules back so you don’t lock yourself out.

## What it does

- Central place to manage firewall rules
- Compiles policies into `iptables-restore` bundles per host
- Agent pulls and applies rules
- 90-second rollback if the agent loses contact
- Handles Docker (`DOCKER-USER` chain) correctly
- Streams firewall logs to the UI
- Default policy is DROP unless you allow it

## Quick start

### Run the server

One-liner installation (supports Ubuntu/Debian and openSUSE):

```bash
curl -sL https://raw.githubusercontent.com/ubenmackin/runic/main/scripts/install-server.sh | sudo bash
```

For custom options:
```bash
# Non-interactive with defaults
curl -sL https://raw.githubusercontent.com/ubenmackin/runic/main/scripts/install-server.sh | sudo bash -s -- --non-interactive

# With custom control plane URL
curl -sL https://raw.githubusercontent.com/ubenmackin/runic/main/scripts/install-server.sh | sudo bash -s -- --control-plane 192.168.1.100:60443
```

Server runs on `https://localhost:60443` by default.

## How it works (short version)

You define a policy → Runic expands it into raw `iptables` rules → signs the bundle → agent pulls it → verifies → applies it.

If the agent stops talking to the server, the watchdog restores the previous rules.

## Bundle Application Behavior

When the agent applies a rule bundle from the control plane:
1. Current iptables rules are flushed (ensures clean slate)
2. New rules are applied (deny by default)
3. If Docker is running, `systemctl restart docker` is executed

**Note:** Restarting Docker will temporarily disrupt running containers (brief network interruption).

## Config

### Server

Secrets (JWT keys) are stored in the `system_config` SQLite table and managed via the **Setup Keys** UI page.

Infrastructure env vars (optional, with defaults):
- `RUNIC_PORT` — Listen port (default: `60443`)
- `RUNIC_DB_PATH` — SQLite database path (default: `/opt/runic/runic.db`)
- `RUNIC_CERT_FILE` / `RUNIC_KEY_FILE` — TLS certificate and key
- `RUNIC_DOWNLOADS_DIR` — Agent binary download directory
- `RUNIC_SETUP_SECRET` — One-time secret required by first-run setup (default: generated at boot and printed to the journal while no users exist)

### First-run setup

The bootstrap administrator can only be created while no users exist, from the
server's loopback interface, and with the one-time setup secret. The secret is
printed once to the server journal at startup, or taken from
`RUNIC_SETUP_SECRET` when it is set, and is regenerated on each server start
until the first account exists. A same-host reverse proxy also connects from
loopback, so the secret is what prevents it from claiming the instance.

Complete setup from the server host (or over an SSH tunnel to `localhost`)
without putting the secret or the admin password in argv:

```bash
sudo journalctl -u runic-server --no-pager | grep -i 'setup secret'
read -rsp 'Setup secret: ' SETUP_SECRET && echo
read -rsp 'Admin password: ' ADMIN_PASSWORD && echo
printf '{"username":"admin","password":"%s"}\n' "$ADMIN_PASSWORD" | \
  curl -k --config <(printf 'header = "X-Runic-Setup-Secret: %s"\n' "$SETUP_SECRET") \
  -X POST https://localhost:60443/api/v1/setup \
  -H "Content-Type: application/json" \
  --data @-
unset SETUP_SECRET ADMIN_PASSWORD
```

Requests carrying `X-Forwarded-For` or `X-Real-IP` are rejected unless they
present the matching secret.

### Agent

Agents use a small JSON config at `/etc/runic-agent/config.json`:
```json
{
  "control_plane_url": "https://runic.home.lan:60443",
  "registration_token": "single-use token for initial registration",
  "pull_interval_seconds": 86400,
  "log_path": "/var/log/runic/firewall.log",
  "apply_on_boot": false,
  "apply_rules_bundle": false
}
```

## Metrics

`/metrics` is served only to direct loopback callers because it exposes
process, request, peer, and policy telemetry. Scrape it from a Prometheus
instance on the server host or through a localhost tunnel; remote scrapes and
requests carrying `X-Forwarded-For`/`X-Real-IP` receive `403`.

The checked-in systemd units and the installer-generated server unit set
`UMask=0077`, so files created by the services are not group/world readable.

## Troubleshooting

**Agent not connecting**
```bash
journalctl -u runic-agent -f
```

Check `control_plane_url` in `/etc/runic-agent/config.json`.

**Rules not applying**

Push rules to a specific peer or all peers:
```bash
# Push to all peers
curl -X POST -H "Authorization: Bearer $TOKEN" \
https://runic-server-host:60443/api/v1/pending-changes/push-all

# Push to a specific peer
curl -X POST -H "Authorization: Bearer $TOKEN" \
https://runic-server-host:60443/api/v1/pending-changes/push/<peerId>
```

**SQLite locked**

Stop the server, remove any `runic.db-*` lock files, start again.

## Contributing

PRs are fine for small stuff. For bigger changes (new backends, major features), open an issue first.

## API Documentation

The full OpenAPI spec is available at [`docs/api/openapi.yaml`](docs/api/openapi.yaml).

## License

MIT
