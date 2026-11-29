#!/bin/bash
set -e

# Logging configuration
# Log directory and exec redirect are set up early so that ALL timestamped
# step entries (download, stop, move, restart) are captured to update.log.
LOG_FILE="/var/log/runic/update.log"

# Clean up temp files on exit (download-then-move pattern avoids writing to
# the running binary, which fails with "Failure writing output to destination")
TMP_BINARY="$(mktemp)"
TMP_SERVICE="$(mktemp)"
cleanup() { rm -f "$TMP_BINARY" "$TMP_SERVICE"; }
trap cleanup EXIT

# Detect OS type from /etc/os-release and return a canonical family name.
# Mirrors the Go NormalizeOS() mapping so all downstream case arms only
# need to match canonical names: ubuntu, debian, raspbian, rhel, arch, opensuse.
# Note: Armbian systems have ID=debian in /etc/os-release, so they are treated
# as "debian" (consistent with Go's NormalizeOS mapping of "armbian" → "debian").
detect_os() {
	if [ -f /etc/os-release ]; then
		. /etc/os-release
		# Map raw OS ID to canonical family name (same as Go NormalizeOS)
		case "$ID" in
		ubuntu|pop|linuxmint)
			echo "ubuntu"
			;;
		debian|armbian)
			echo "debian"
			;;
		raspbian)
			echo "raspbian"
			;;
		fedora*|rhel*|centos|rocky|almalinux|ol)
			echo "rhel"
			;;
		arch*|manjaro|endeavouros)
			echo "arch"
			;;
		opensuse*|suse|sled|sles)
			echo "opensuse"
			;;
		*)
			echo "$ID"
			;;
		esac
	else
		echo "unknown"
	fi
}

ARCH=$(uname -m)
case $ARCH in
    x86_64) AGENT_ARCH="amd64" ;;
    aarch64) AGENT_ARCH="arm64" ;;
    armv7l) AGENT_ARCH="arm" ;;
    armv6l) AGENT_ARCH="armv6" ;;
    *) echo "Unsupported arch: $ARCH"; exit 1 ;;
esac

# Install ipset if available (non-fatal)
if ! command -v ipset &>/dev/null; then
    echo "Installing ipset..."
    if command -v apt-get &>/dev/null; then
        apt-get install -y ipset 2>/dev/null || echo "Warning: Failed to install ipset via apt-get"
    elif command -v yum &>/dev/null; then
        yum install -y ipset 2>/dev/null || echo "Warning: Failed to install ipset via yum"
    elif command -v apk &>/dev/null; then
        apk add ipset 2>/dev/null || echo "Warning: Failed to install ipset via apk"
    else
        echo "Warning: No supported package manager found for ipset installation"
    fi
else
    echo "ipset already installed."
fi

CONTROL_PLANE_URL="${1:-}"
REGISTRATION_TOKEN="${RUNIC_REGISTRATION_TOKEN:-}"
# Drop the source variable so child processes never inherit the token through
# their environment; the value is kept only in the unexported shell variable.
unset RUNIC_REGISTRATION_TOKEN
if [ -z "$CONTROL_PLANE_URL" ]; then
    echo "Usage: install-agent.sh <control-plane-url>"
    echo "Example: install-agent.sh https://runic.home.lan:60443"
    echo ""
    echo "The registration token is never accepted as a command-line argument."
    echo "Provide it through the RUNIC_REGISTRATION_TOKEN environment variable"
    echo "or enter it at the interactive prompt."
    exit 1
fi

# The registration token, agent JWT, HMAC key, and downloaded binary all cross
# this connection, so a non-TLS control plane URL is rejected before any
# credential is read or transmitted.
case "$CONTROL_PLANE_URL" in
    https://?*) ;;
    *)
        echo "Error: control plane URL must use https:// (got: ${CONTROL_PLANE_URL})" >&2
        echo "Plain HTTP would expose the registration token and agent credentials in transit." >&2
        exit 1
        ;;
esac

# A second positional argument used to carry the registration token. Reject
# it instead of silently ignoring it so the token never reaches argv.
if [ "$#" -gt 1 ]; then
    echo "Error: unexpected argument(s); the registration token must not be passed on the command line." >&2
    echo "Set RUNIC_REGISTRATION_TOKEN or run interactively to enter it securely." >&2
    exit 1
fi

# Read a first-time registration token from the controlling terminal with
# read -rs: it is never echoed, never part of argv, and never stored in shell
# history. Existing installs keep their config and need no token.
if [ -z "$REGISTRATION_TOKEN" ] && [ ! -f /etc/runic-agent/config.json ] && [ -r /dev/tty ]; then
    printf 'Registration token (leave empty to skip): ' > /dev/tty || true
    IFS= read -rs REGISTRATION_TOKEN < /dev/tty || true
    printf '\n' > /dev/tty || true
fi

BINARY_URL="${CONTROL_PLANE_URL}/downloads/runic-agent-${AGENT_ARCH}"

# Create log directory early so that the exec redirect captures ALL subsequent
# output (including timestamped step entries) to update.log.
mkdir -p -m 755 /var/log/runic || exit 1
chmod 755 /var/log/runic || exit 1
exec > >(tee -a "$LOG_FILE") 2>&1

# Download binary and service file to temp files FIRST, before stopping the
# service. This avoids "Failure writing output to destination" errors caused
# by writing to /usr/local/bin/runic-agent while the agent process has it open.
# After verification, we stop the service and atomically mv the files into place.

echo "Downloading runic-agent for ${AGENT_ARCH}..."
echo "[$(date '+%Y-%m-%d %H:%M:%S')] Step: Downloading binary from $BINARY_URL"
curl -fsSL --proto '=https' --proto-redir '=https' -o "$TMP_BINARY" "$BINARY_URL"
chmod +x "$TMP_BINARY" || { echo "Error: Failed to make binary executable"; rm -f "$TMP_BINARY"; exit 1; }

# Verify download succeeded
if [ ! -s "$TMP_BINARY" ]; then
	echo "Error: Binary download failed or file is empty"
	exit 1
fi

# Download service file
echo "Downloading runic-agent service file..."
curl -fsSL --proto '=https' --proto-redir '=https' -o "$TMP_SERVICE" \
	"${CONTROL_PLANE_URL}/downloads/runic-agent.service"

# Verify service file download
if [ ! -s "$TMP_SERVICE" ]; then
	echo "Error: Service file download failed or file is empty"
	exit 1
fi

# Both downloads verified -- now safe to stop the running agent.
if systemctl is-active --quiet runic-agent; then
	echo "Stopping existing runic-agent service..."
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Step: Stopping runic-agent service"
	systemctl stop runic-agent
fi

# Atomically move the verified downloads into place.
echo "[$(date '+%Y-%m-%d %H:%M:%S')] Step: Moving binary and service file into place"
mv "$TMP_BINARY" /usr/local/bin/runic-agent
mv "$TMP_SERVICE" /etc/systemd/system/runic-agent.service

# Temp files have been moved; prevent cleanup trap from removing them
TMP_BINARY=""
TMP_SERVICE=""

# Create config directory if it doesn't exist
# Use -m 700 so the directory is never world-readable in the window between
# mkdir (default 0755 under a 022 umask) and chmod.
mkdir -p -m 700 /etc/runic-agent || exit 1
chmod 700 /etc/runic-agent || exit 1

# Create writable cache and backup directories for bundle cache and
# pre-apply backups (see systemd ReadWritePaths).
mkdir -p -m 700 /var/cache/runic-agent /var/backups/runic-agent || exit 1
chmod 700 /var/cache/runic-agent /var/backups/runic-agent || exit 1

# Migrate a single legacy persistent file from /etc/runic-agent (pre-/var
# layout) when the new location is missing. The copy goes to a temp file
# followed by mv -n so a concurrent agent-created primary (agent uses O_EXCL)
# is never truncated, and a failed copy leaves only the temp behind (removed
# here) so the next run retries instead of seeing a partial new file.
migrate_legacy_file() {
    local _old="$1"
    local _new="$2"
    local _label="$3"
    local _tmp
    if [ ! -f "$_new" ] && [ -f "$_old" ]; then
        if [ -d "$_new" ]; then
            echo "Warning: Skipping legacy ${_label} migration, new path is a directory: ${_new}"
            return 1
        fi
        echo "Migrating legacy ${_label} to ${_new}..."
        _tmp="$(mktemp "$(dirname "$_new")/.migrate.XXXXXX")" || return 1
        if ! cp -p "$_old" "$_tmp"; then
            echo "Warning: Failed to migrate ${_label}, will retry on next run"
            rm -f "$_tmp"
            return 1
        fi
        if ! chmod 600 "$_tmp"; then
            echo "Warning: Failed to secure migrated ${_label}, will retry on next run"
            rm -f "$_tmp"
            return 1
        fi
        if ! mv -n "$_tmp" "$_new"; then
            echo "Warning: Failed to migrate ${_label}, will retry on next run"
            rm -f "$_tmp"
            return 1
        fi
        if [ -f "$_tmp" ]; then
            # mv -n exits 0 without moving when $_new already exists
            # (concurrent agent O_EXCL winner), leaving $_tmp behind. This
            # invocation installed nothing, so only remove the legacy file
            # when its content already matches the winner; otherwise keep
            # it instead of discarding content that was never copied.
            if cmp -s "$_old" "$_new" 2>/dev/null; then
                rm -f "$_old"
            else
                echo "Warning: ${_label} already present, keeping legacy file for next run"
            fi
            rm -f "$_tmp"
            return 0
        fi
        if [ -f "$_new" ]; then
            rm -f "$_old"
        else
            return 1
        fi
    fi
}

# Migrate legacy persistent files from /etc/runic-agent (pre-/var layout)
# when the new location is missing. Without this, upgrades orphan the
# cached bundle and crash-recovery backups. Each migration copies forward
# then removes the legacy file so a stale duplicate does not remain under
# /etc (mirrors CacheBundle legacy cleanup in internal/agent/apply).
migrate_legacy_file /etc/runic-agent/cached-bundle.rules /var/cache/runic-agent/cached-bundle.rules "cached bundle" || true
migrate_legacy_file /etc/runic-agent/pre-apply-backup.rules /var/backups/runic-agent/pre-apply-backup.rules "pre-apply backup" || true
migrate_legacy_file /etc/runic-agent/iptables-backup.rules /var/backups/runic-agent/iptables-backup.rules "iptables backup" || true

# Create empty firewall.log file (agent expects it to exist on startup)
touch /var/log/runic/firewall.log
chmod 644 /var/log/runic/firewall.log || exit 1

# Set appropriate ownership for log directory and file (distro-aware)
# Uses detect_os() for consistency with the rest of the script
# rsyslog needs write access to create firewall.log
OS_TYPE=$(detect_os)
case "$OS_TYPE" in
ubuntu|debian)
# Debian/Ubuntu family: rsyslog runs as syslog:adm, but check if user exists
if id syslog &>/dev/null; then
chown syslog:adm /var/log/runic /var/log/runic/firewall.log
else
chown root:adm /var/log/runic /var/log/runic/firewall.log
fi
;;
rhel)
# RHEL family: rsyslog typically runs as root
# Keep root:root ownership (755 permissions allow rsyslog to write)
;;
	raspbian)
		# Raspbian: check if syslog user exists
		if id syslog &>/dev/null; then
			chown syslog:adm /var/log/runic /var/log/runic/firewall.log
		else
			chown root:adm /var/log/runic /var/log/runic/firewall.log
		fi
		;;
*)
# Default: try syslog:adm (common for most distributions)
chown syslog:adm /var/log/runic /var/log/runic/firewall.log 2>/dev/null || true
;;
esac

# Install rsyslog config for firewall logs
if [ -d /etc/rsyslog.d ]; then
    cat > /etc/rsyslog.d/30-runic-firewall.conf << 'EOF'
# Runic Firewall - Route firewall log messages to dedicated file
:msg,contains,"[RUNIC" /var/log/runic/firewall.log
& stop
EOF
    chmod 644 /etc/rsyslog.d/30-runic-firewall.conf
    systemctl restart rsyslog 2>/dev/null || true
fi

# Disable iptables persistence services to prevent conflicts with runic's firewall management
# Different distributions use different services for iptables persistence
disable_iptables_services() {
    OS_TYPE=$(detect_os)
    echo "Detected OS: $OS_TYPE"

case "$OS_TYPE" in
ubuntu|debian)
echo "Disabling Debian/Ubuntu iptables persistence services..."
for service in netfilter-persistent iptables-persistent; do
if systemctl is-active --quiet "$service" 2>/dev/null || systemctl is-enabled --quiet "$service" 2>/dev/null; then
echo " -> Stopping and disabling $service..."
systemctl stop "$service" 2>/dev/null || true
systemctl disable "$service" 2>/dev/null || true
systemctl mask "$service" 2>/dev/null || true
fi
done
;;
arch)
echo "Disabling Arch Linux iptables services..."
for service in iptables ip6tables; do
if systemctl is-active --quiet "$service" 2>/dev/null || systemctl is-enabled --quiet "$service" 2>/dev/null; then
echo " -> Stopping and disabling $service.service..."
systemctl stop "$service" 2>/dev/null || true
systemctl disable "$service" 2>/dev/null || true
systemctl mask "$service" 2>/dev/null || true
fi
done
;;
opensuse)
echo "Disabling openSUSE/SUSE firewall services..."
# Modern openSUSE uses firewalld
for service in firewalld SuSEfirewall2; do
if systemctl is-active --quiet "$service" 2>/dev/null || systemctl is-enabled --quiet "$service" 2>/dev/null; then
echo " -> Stopping and disabling $service..."
systemctl stop "$service" 2>/dev/null || true
systemctl disable "$service" 2>/dev/null || true
systemctl mask "$service" 2>/dev/null || true
fi
done
;;
rhel)
echo "Disabling RHEL/CentOS/Fedora firewall services..."
# firewalld is default; iptables-services on older systems
for service in firewalld iptables-services; do
if systemctl is-active --quiet "$service" 2>/dev/null || systemctl is-enabled --quiet "$service" 2>/dev/null; then
echo " -> Stopping and disabling $service..."
systemctl stop "$service" 2>/dev/null || true
systemctl disable "$service" 2>/dev/null || true
systemctl mask "$service" 2>/dev/null || true
fi
done
;;
*)
            echo "Unknown OS: $OS_TYPE - attempting to disable common iptables persistence services..."
            # Try to disable common services as a fallback
            for service in netfilter-persistent iptables-persistent firewalld; do
                systemctl stop "$service" 2>/dev/null || true
                systemctl disable "$service" 2>/dev/null || true
                systemctl mask "$service" 2>/dev/null || true
            done
            ;;
    esac
}

# Only write config if it doesn't exist (preserve existing credentials)
if [ ! -f /etc/runic-agent/config.json ]; then
    echo "Creating initial config..."
    if [ -n "$REGISTRATION_TOKEN" ]; then
        cat > /etc/runic-agent/config.json << EOF
{
    "control_plane_url": "${CONTROL_PLANE_URL}",
    "registration_token": "${REGISTRATION_TOKEN}",
    "pull_interval_seconds": 86400,
    "log_path": "/var/log/runic/firewall.log",
    "apply_on_boot": false,
    "apply_rules_bundle": false,
    "disable_system_managed_iptables": false
}
EOF
    else
        cat > /etc/runic-agent/config.json << EOF
{
    "control_plane_url": "${CONTROL_PLANE_URL}",
    "pull_interval_seconds": 86400,
    "log_path": "/var/log/runic/firewall.log",
    "apply_on_boot": false,
    "apply_rules_bundle": false,
    "disable_system_managed_iptables": false
}
EOF
    fi
    chmod 600 /etc/runic-agent/config.json || exit 1
else
    echo "Preserving existing config (credentials retained)"
    # Migrate: Add missing config options for existing installs
    MIGRATED=0
    # Migrate: Update pull_interval_seconds to 86400 for existing installs
    if ! grep -q '"pull_interval_seconds"' /etc/runic-agent/config.json 2>/dev/null; then
        echo "Adding pull_interval_seconds=86400 to existing config"
sed -i 's/}$/,\n\t"pull_interval_seconds": 86400\n}/' /etc/runic-agent/config.json
        MIGRATED=1
    else
        # Key exists - check if value needs updating (not already 86400)
        CURRENT_INTERVAL=$(grep '"pull_interval_seconds"' /etc/runic-agent/config.json | grep -o '[0-9]\+')
        if [ -n "$CURRENT_INTERVAL" ] && [ "$CURRENT_INTERVAL" -lt 86400 ]; then
            echo "Updating pull_interval_seconds from ${CURRENT_INTERVAL} to 86400"
            sed -i 's/"pull_interval_seconds": [0-9]*/"pull_interval_seconds": 86400/' /etc/runic-agent/config.json
        fi
    fi
if ! grep -q '"apply_on_boot"' /etc/runic-agent/config.json 2>/dev/null; then
    echo "Adding apply_on_boot=false to existing config"
    sed -i 's/}$/,\n\t"apply_on_boot": false\n}/' /etc/runic-agent/config.json
    MIGRATED=1
fi
    if ! grep -q '"apply_rules_bundle"' /etc/runic-agent/config.json 2>/dev/null; then
        echo "Adding apply_rules_bundle=false to existing config"
        # Check if we already added a field (need comma handling)
if [ "$MIGRATED" -eq 1 ]; then
        sed -i 's/"apply_on_boot": false\n}/"apply_on_boot": false,\n\t"apply_rules_bundle": false\n}/' /etc/runic-agent/config.json
else
        sed -i 's/}$/,\n\t"apply_rules_bundle": false\n}/' /etc/runic-agent/config.json
    fi
        MIGRATED=1
    fi
    # AG-004: Migrate disable_system_managed_iptables if not present
    if ! grep -q '"disable_system_managed_iptables"' /etc/runic-agent/config.json 2>/dev/null; then
        echo "Adding disable_system_managed_iptables=false to existing config"
        # Check if we already added a field (need comma handling)
if [ "$MIGRATED" -eq 1 ]; then
        sed -i 's/"apply_rules_bundle": false\n}/"apply_rules_bundle": false,\n\t"disable_system_managed_iptables": false\n}/' /etc/runic-agent/config.json
else
        sed -i 's/}$/,\n\t"disable_system_managed_iptables": false\n}/' /etc/runic-agent/config.json
    fi
    fi
fi

# AG-005: Check config and conditionally disable iptables services
if grep '"disable_system_managed_iptables"' /etc/runic-agent/config.json 2>/dev/null | grep -q 'true'; then
    echo "Config: disable_system_managed_iptables=true - disabling system iptables services..."
    disable_iptables_services
else
    echo "Config: disable_system_managed_iptables=false - skipping system iptables services disable"
    echo "(Runic will manage iptables without disabling system services)"
fi

systemctl daemon-reload
systemctl enable runic-agent

# Use restart to handle both new installs and upgrades
echo "[$(date '+%Y-%m-%d %H:%M:%S')] Step: Restarting runic-agent service"
systemctl restart runic-agent

echo "Runic agent installed and started."
echo "Check status: systemctl status runic-agent"
echo "View logs: journalctl -u runic-agent -f"
