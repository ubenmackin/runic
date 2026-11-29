package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"runic/internal/change"
	ic "runic/internal/common"
	"runic/internal/common/constants"
	"runic/internal/common/log"
	"runic/internal/db"
	"runic/internal/models"
	"runic/internal/resolve"
)

const peerRowColumns = `id, hostname, ip_address, os_type, arch, has_docker, agent_key, agent_token, agent_version, is_manual, bundle_version, last_heartbeat, COALESCE(status, ''), created_at`

const ruleBundleRowColumns = `id, peer_id, version, version_number, rules_content, hmac, created_at, applied_at, first_applied_at`

// ErrPeerIPReferenced is returned by DeletePeerIPIfOrphan when the peer IP
// is still referenced by one or more policies. It is distinct from
// sql.ErrNoRows (row does not exist) so callers can map the two cases to
// 409 Conflict vs 404 Not Found respectively.
var ErrPeerIPReferenced = errors.New("peer IP is referenced by policies")

// ErrPeerIsManual is returned when an agent-credential operation targets a
// manual peer (is_manual=1). Manual peers have no agent, so they must never
// receive or exercise agent credentials.
var ErrPeerIsManual = errors.New("peer is manual")

// updatePeerHeartbeatSQL is the shared heartbeat UPDATE used by both
// UpdatePeerHeartbeat and UpdatePeerHeartbeatWithPrev. Empty version strings
// preserve the stored value so a heartbeat with a missing version cannot
// erase the confirmation signal used to track agent self-updates. A nil
// has_ipset preserves the stored value via COALESCE(?, has_ipset) so smoke
// (POST "{}") and tolerated-EOF empty heartbeats that report HasIPSet=nil
// cannot erase ipset capability and break compile fallback. database/sql
// binds a nil *bool as NULL (COALESCE keeps the column) and dereferences a
// non-nil *bool to its bool value for storage.
const updatePeerHeartbeatSQL = `UPDATE peers SET last_heartbeat = CURRENT_TIMESTAMP, status = 'online', agent_version = COALESCE(NULLIF(?, ''), agent_version), bundle_version = COALESCE(NULLIF(?, ''), bundle_version), has_ipset = COALESCE(?, has_ipset) WHERE id = ?`

// countPolicyRefsForPeerIPSQL counts policy references to a peer IP on both
// the source and target sides. Shared by DeletePeerIPIfOrphan,
// CountPolicyRefsForPeerIP, and SyncPeerIPs.
const countPolicyRefsForPeerIPSQL = `SELECT COUNT(*) FROM policies WHERE (source_id = ? AND source_ip = ?) OR (target_id = ? AND target_ip = ?)`

// heartbeatBusyBaseDelay is the base backoff between SQLITE_BUSY retries on
// hot heartbeat/SyncPeerIPs writes. The driver-level busy_timeout=5000
// (sqliteDSNWithPragmas plus PRAGMA busy_timeout=5000) already absorbs brief
// contention; this outer backoff spaces the up-to-BusyRetryAttempts attempts
// after that timeout expires. Retry budget: each Exec can block up to 5s in
// busy_timeout, so BusyRetryAttempts=3 spans up to ~15s plus backoff. Callers
// must run each operation on a detached context of at least 15s
// (heartbeatFinalizeCtx, mirroring PushWorker finalizeCtx) so the third
// attempt is not cut short, and must not share one deadline sequentially
// across heartbeat plus multi-statement SyncPeerIPs without accounting for
// the multiplied budget.
const heartbeatBusyBaseDelay = 25 * time.Millisecond

// execBusyRetry runs a single-statement write, retrying SQLITE_BUSY/LOCKED
// contention with exponential backoff up to db.BusyRetryAttempts. Non-busy
// errors fail fast without retry. The backoff sleep honors ctx so a timed-out
// caller stops retrying instead of sleeping past its deadline. Each attempt
// can block up to the 5s busy_timeout inside the driver, so a full retry
// cycle needs a ~15s caller budget; heartbeat callers provide a fresh 15s
// detached context per operation (heartbeat update, then IP sync) so the
// sequential SyncPeerIPs statements cannot starve on a single shared
// deadline.
func (s *PeerStore) execBusyRetry(ctx context.Context, query string, args ...any) error {
	var lastErr error
	for attempt := 0; attempt < db.BusyRetryAttempts; attempt++ {
		if attempt > 0 {
			backoff := heartbeatBusyBaseDelay * time.Duration(1<<(attempt-1))
			select {
			case <-ctx.Done():
				if lastErr != nil {
					return lastErr
				}
				return ctx.Err()
			case <-time.After(backoff):
			}
		}
		if _, err := s.db.ExecContext(ctx, query, args...); err == nil {
			return nil
		} else if !db.IsBusyError(err) {
			return err
		} else {
			lastErr = err
		}
	}
	return lastErr
}

type PeerIPView struct {
	ID        int    `json:"id"`
	PeerID    int    `json:"peer_id"`
	IPAddress string `json:"ip_address"`
	IsPrimary bool   `json:"is_primary"`
}

type PeerView struct {
	ID                   int          `json:"id"`
	Hostname             string       `json:"hostname"`
	IPAddress            string       `json:"ip_address"`
	OSType               string       `json:"os_type"`
	Arch                 string       `json:"arch"`
	HasDocker            bool         `json:"has_docker"`
	IsManual             bool         `json:"is_manual"`
	AgentVersion         string       `json:"agent_version"`
	LastHeartbeat        string       `json:"last_heartbeat"`
	Status               string       `json:"status"`
	IsOnline             bool         `json:"is_online"`
	HasPendingChanges    bool         `json:"has_pending_changes"`
	SyncStatus           string       `json:"sync_status"`
	BundleVersion        string       `json:"bundle_version"`
	PendingBundleVersion string       `json:"pending_bundle_version"`
	PendingChangesCount  int          `json:"pending_changes_count"`
	Groups               string       `json:"groups"`
	IPs                  []PeerIPView `json:"ips"`
	Description          string       `json:"description"`
	HMACKeyLastRotatedAt string       `json:"hmac_key_last_rotated_at"`
}

type PeerStore struct {
	db db.DB
}

func NewPeerStore(database db.DB) *PeerStore {
	return &PeerStore{db: database}
}

// ListPeers returns all peers. It uses a two-query approach: first fetches peers with a complex join, then
// fetches all peer IPs and joins them in Go.
//
// Manual-peer pending visibility: pending_changes rows are queued for every
// affected peer (including manual peers) because GetAffectedPeersByPolicy does
// not filter by is_manual and the compiler generates bundles for manual peers
// too. ListPeers therefore counts pending changes for all peers so policy
// edits targeting manual servers stay visible in the Peers UI instead of being
// silently invisible. Agent delivery stays agent-only: ListAgentBasedPeers and
// PushCurrentRules keep the is_manual=0 filter because manual peers have no
// agent to receive a push.
func (s *PeerStore) ListPeers(ctx context.Context) ([]PeerView, error) {
	// Offline threshold is a bound parameter, not interpolated SQL: the
	// modifier (e.g. "-30 seconds") is passed as an argument to
	// datetime('now', ?) so no fmt.Sprintf ever runs in the query path.
	offlineModifier := "-" + strconv.Itoa(int(constants.OfflineThreshold.Seconds())) + " seconds"
	query := `
SELECT p.id, p.hostname, p.ip_address, p.os_type, p.arch, p.has_docker, p.is_manual,
COALESCE(p.agent_version, '') as agent_version,
COALESCE(p.last_heartbeat, '') as last_heartbeat,
CASE
WHEN p.last_heartbeat IS NULL THEN 'pending'
WHEN p.last_heartbeat < datetime('now', ?) THEN 'offline'
ELSE COALESCE(p.status, 'online')
END as status,
COALESCE(p.bundle_version, '') as bundle_version,
COALESCE((SELECT rb.version_number FROM rule_bundles rb WHERE rb.peer_id = p.id ORDER BY rb.created_at DESC LIMIT 1), 0) as bundle_version_number,
COALESCE(GROUP_CONCAT(g.name, ','), '') as groups,
COALESCE(p.description, '') as description,
COALESCE(p.hmac_key_last_rotated_at, '') as hmac_key_last_rotated_at,
(SELECT COUNT(*) FROM pending_changes pc WHERE pc.peer_id = p.id) as pending_changes_count,
	CASE
		WHEN (SELECT COUNT(*) FROM pending_changes pc WHERE pc.peer_id = p.id) > 0 THEN 'pending'
		WHEN (SELECT rb.version FROM rule_bundles rb WHERE rb.peer_id = p.id ORDER BY rb.created_at DESC LIMIT 1) IS NOT NULL
		AND (
			(SELECT rb.applied_at FROM rule_bundles rb WHERE rb.peer_id = p.id ORDER BY rb.created_at DESC LIMIT 1) IS NULL
			OR (SELECT rb.version FROM rule_bundles rb WHERE rb.peer_id = p.id ORDER BY rb.created_at DESC LIMIT 1) != COALESCE(p.bundle_version, '')
		) THEN 'pending_sync'
		ELSE 'synced'
	END as sync_status
FROM peers p
LEFT JOIN group_members gm ON p.id = gm.peer_id
LEFT JOIN groups g ON gm.group_id = g.id
GROUP BY p.id
ORDER BY p.hostname ASC`

	rows, err := s.db.QueryContext(ctx, query, offlineModifier)
	if err != nil {
		return nil, fmt.Errorf("query peers: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.WarnContext(ctx, "failed to close rows", "error", cerr)
		}
	}()

	var peers []PeerView
	for rows.Next() {
		var p PeerView
		var agentVersion, lastHeartbeat, description, hmacKeyLastRotatedAt sql.NullString
		var groupsStr string
		var status string
		if err := rows.Scan(
			&p.ID, &p.Hostname, &p.IPAddress, &p.OSType, &p.Arch,
			&p.HasDocker, &p.IsManual, &agentVersion, &lastHeartbeat,
			&status, &p.BundleVersion, &p.PendingBundleVersion, &groupsStr,
			&description, &hmacKeyLastRotatedAt, &p.PendingChangesCount, &p.SyncStatus,
		); err != nil {
			return nil, fmt.Errorf("scan peer: %w", err)
		}
		if agentVersion.Valid {
			p.AgentVersion = agentVersion.String
		}
		if lastHeartbeat.Valid {
			p.LastHeartbeat = ic.FormatSQLiteDatetime(lastHeartbeat.String)
		}
		if description.Valid {
			p.Description = description.String
		}
		if hmacKeyLastRotatedAt.Valid {
			p.HMACKeyLastRotatedAt = ic.FormatSQLiteDatetime(hmacKeyLastRotatedAt.String)
		}

		p.Status = status
		p.IsOnline = p.Status == "online"
		p.HasPendingChanges = p.PendingChangesCount > 0 || p.SyncStatus == "pending"

		p.Groups = groupsStr

		p.IPs = []PeerIPView{}
		peers = append(peers, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}

	ipRows, err := s.db.QueryContext(ctx, "SELECT id, peer_id, ip_address, is_primary FROM peer_ips ORDER BY peer_id, is_primary DESC")
	if err != nil {
		log.WarnContext(ctx, "failed to query peer_ips", "error", err)
		// Non-fatal: return peers without IPs
		return ic.EnsureSlice(peers), nil
	}
	defer func() {
		if cerr := ipRows.Close(); cerr != nil {
			log.WarnContext(ctx, "failed to close rows", "error", cerr)
		}
	}()

	// Build a map of peer_id -> []PeerIPView
	// Row-scan contract (unified with queryRows and the engine fan-out
	// lookups): fail-fast. A single corrupt peer_ips row aborts ListPeers
	// instead of being skipped, so corruption can never silently drop
	// addresses from the response.
	ipMap := make(map[int][]PeerIPView)
	for ipRows.Next() {
		var pip PeerIPView
		var isPrimary int
		if err := ipRows.Scan(&pip.ID, &pip.PeerID, &pip.IPAddress, &isPrimary); err != nil {
			return nil, fmt.Errorf("scan peer_ip: %w", err)
		}
		pip.IsPrimary = isPrimary == 1
		ipMap[pip.PeerID] = append(ipMap[pip.PeerID], pip)
	}
	if err := ipRows.Err(); err != nil {
		return nil, fmt.Errorf("rows error peer_ips: %w", err)
	}

	// Attach IPs to each peer
	for i := range peers {
		if ips, ok := ipMap[peers[i].ID]; ok {
			peers[i].IPs = ips
		}
	}

	return ic.EnsureSlice(peers), nil
}

func (s *PeerStore) CreatePeer(ctx context.Context, hostname, ip, osType, arch, agentKey, hmacKey string, hasDocker bool, isManual bool) (int64, error) {
	if hostname == "" {
		return 0, errors.New("hostname is required")
	}
	// Peer ip_address contract: plain IP or CIDR range is accepted (CIDR
	// allowlisted so manual peers can represent subnets; bare IPs normalize
	// to /32 or /128 at compile time via normalizePeerCIDR). This is
	// intentionally broader than agent interface addresses (register IP,
	// all_ips, telemetry), which are plain-IP-only. /0 allow-all CIDRs are
	// rejected via ValidatePeerCIDR — use __any_ip__ instead.
	if ip != "" {
		if err := resolve.ValidatePeerCIDR(ip); err != nil {
			return 0, fmt.Errorf("invalid IP address %q: %w", ic.TruncateString(ip, resolve.MaxLoggedIPLen), err)
		}
	}
	result, err := s.db.ExecContext(ctx,
		`INSERT INTO peers (hostname, ip_address, os_type, arch, agent_key, hmac_key, has_docker, is_manual) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		hostname, ip, osType, arch, agentKey, hmacKey, hasDocker, isManual)
	if err != nil {
		return 0, fmt.Errorf("insert peer: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("get insert id: %w", err)
	}
	return id, nil
}

func (s *PeerStore) UpdatePeer(ctx context.Context, id int, hostname, ip, osType, arch string, hasDocker bool, description string) error {
	existing, err := s.GetPeerByID(ctx, id)
	if err != nil {
		return fmt.Errorf("get existing peer: %w", err)
	}

	// Merge: only overwrite fields that are non-empty (non-zero)
	if hostname == "" {
		hostname = existing.Hostname
	}
	if ip == "" {
		ip = existing.IPAddress
	}
	if osType == "" {
		osType = existing.OSType
	}
	if arch == "" {
		arch = existing.Arch
	}
	// hasDocker is a bool — we always use the input value (caller must pass the desired state)

	// Fail closed: the merged IP is persisted to the peers row, so it must
	// be re-validated here just like CreatePeer validates on insert.
	// Otherwise an invalid IP merged from either the caller or the stored
	// row would be written without any check. Same peer contract as
	// CreatePeer: plain-or-CIDR accepted, /0 rejected.
	if ip != "" {
		if err := resolve.ValidatePeerCIDR(ip); err != nil {
			return fmt.Errorf("invalid IP address %q: %w", ic.TruncateString(ip, resolve.MaxLoggedIPLen), err)
		}
	}

	_, err = s.db.ExecContext(ctx,
		"UPDATE peers SET hostname = ?, ip_address = ?, os_type = ?, arch = ?, has_docker = ?, description = ? WHERE id = ?",
		hostname, ip, osType, arch, hasDocker, description, id)
	if err != nil {
		return fmt.Errorf("update peer: %w", err)
	}
	return nil
}

// DeletePeer deletes a peer and all its associated data in a single transaction.
func (s *PeerStore) DeletePeer(ctx context.Context, id int) error {
	return db.RunInTx(ctx, s.db, func(ctx context.Context, tx *sql.Tx) error {
		// Re-check constraints inside the Tx: the handler pre-check above
		// is a fast 409, but a policy created between that check and the
		// commit must still block the delete instead of leaving a
		// constrained peer deleted (TOCTOU, mirroring groups/services).
		if err := s.CheckDeleteConstraintsTx(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM group_members WHERE peer_id = ?", id); err != nil {
			return fmt.Errorf("cleanup group_members: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM rule_bundles WHERE peer_id = ?", id); err != nil {
			return fmt.Errorf("cleanup rule_bundles: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM firewall_logs WHERE peer_id = ?", id); err != nil {
			// Non-fatal: firewall_logs may be in a separate logs database
			log.WarnContext(ctx, "failed to cleanup firewall_logs for peer", "peer_id", id, "error", err)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM peer_ips WHERE peer_id = ?", id); err != nil {
			return fmt.Errorf("cleanup peer_ips: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM pending_changes WHERE peer_id = ?", id); err != nil {
			return fmt.Errorf("cleanup pending_changes: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM change_snapshots WHERE entity_type = 'peer' AND entity_id = ?", id); err != nil {
			return fmt.Errorf("cleanup change_snapshots: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM pending_bundle_previews WHERE peer_id = ?", id); err != nil {
			return fmt.Errorf("cleanup pending_bundle_previews: %w", err)
		}
		var agentToken sql.NullString
		if err := tx.QueryRowContext(ctx, "SELECT agent_token FROM peers WHERE id = ?", id).Scan(&agentToken); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return sql.ErrNoRows
			}
			return fmt.Errorf("fetch peer agent token for revocation: %w", err)
		}
		// A deleted peer's agent JWT must not survive the row: revoke its jti
		// in the same transaction so a peer later re-created with the same
		// hostname cannot be taken over by the previous generation's token.
		agentJTI, agentExpiry := extractSupersededAgentJTI(agentToken, "")
		if agentJTI != "" {
			if _, err := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO revoked_tokens (unique_id, expires_at, token_type) VALUES (?, ?, 'agent')`,
				agentJTI, agentExpiry.UTC().Format(time.RFC3339)); err != nil {
				return fmt.Errorf("revoke deleted peer agent token: %w", err)
			}
		}
		result, err := tx.ExecContext(ctx, "DELETE FROM peers WHERE id = ?", id)
		if err != nil {
			return fmt.Errorf("delete peer: %w", err)
		}
		rowsAffected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("rows affected: %w", err)
		}
		if rowsAffected == 0 {
			return sql.ErrNoRows
		}
		return nil
	})
}

func (s *PeerStore) GetPeerByID(ctx context.Context, id int) (models.PeerRow, error) {
	var p models.PeerRow
	err := s.db.QueryRowContext(ctx,
		"SELECT "+peerRowColumns+" FROM peers WHERE id = ?",
		id,
	).Scan(&p.ID, &p.Hostname, &p.IPAddress, &p.OSType, &p.Arch, &p.HasDocker,
		&p.AgentKey, &p.AgentToken, &p.AgentVersion, &p.IsManual,
		&p.BundleVersion, &p.LastHeartbeat, &p.Status, &p.CreatedAt)
	if err != nil {
		return p, fmt.Errorf("query peer by id: %w", err)
	}
	return p, nil
}

func (s *PeerStore) GetPeerByHostname(ctx context.Context, hostname string) (models.PeerRow, error) {
	var p models.PeerRow
	err := s.db.QueryRowContext(ctx,
		"SELECT "+peerRowColumns+" FROM peers WHERE hostname = ?",
		hostname,
	).Scan(&p.ID, &p.Hostname, &p.IPAddress, &p.OSType, &p.Arch, &p.HasDocker,
		&p.AgentKey, &p.AgentToken, &p.AgentVersion, &p.IsManual,
		&p.BundleVersion, &p.LastHeartbeat, &p.Status, &p.CreatedAt)
	if err != nil {
		return p, fmt.Errorf("query peer by hostname: %w", err)
	}
	return p, nil
}

// GetPeerByIP looks up a peer by IP address. It first checks the
// ip_address column, then falls back to the peer_ips table for secondary IPs.
func (s *PeerStore) GetPeerByIP(ctx context.Context, ip string) (models.PeerRow, error) {
	var p models.PeerRow
	err := s.db.QueryRowContext(ctx,
		"SELECT "+peerRowColumns+" FROM peers WHERE ip_address = ?",
		ip,
	).Scan(&p.ID, &p.Hostname, &p.IPAddress, &p.OSType, &p.Arch, &p.HasDocker,
		&p.AgentKey, &p.AgentToken, &p.AgentVersion, &p.IsManual,
		&p.BundleVersion, &p.LastHeartbeat, &p.Status, &p.CreatedAt)
	if err == nil {
		return p, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return p, fmt.Errorf("query peer by ip: %w", err)
	}

	// Fallback: check peer_ips table for secondary IPs
	err = s.db.QueryRowContext(ctx,
		"SELECT p.id, p.hostname, p.ip_address, p.os_type, p.arch, p.has_docker, p.agent_key, p.agent_token, p.agent_version, p.is_manual, p.bundle_version, p.last_heartbeat, COALESCE(p.status, ''), p.created_at FROM peers p JOIN peer_ips pi ON p.id = pi.peer_id WHERE pi.ip_address = ?",
		ip,
	).Scan(&p.ID, &p.Hostname, &p.IPAddress, &p.OSType, &p.Arch, &p.HasDocker,
		&p.AgentKey, &p.AgentToken, &p.AgentVersion, &p.IsManual,
		&p.BundleVersion, &p.LastHeartbeat, &p.Status, &p.CreatedAt)
	if err != nil {
		return p, fmt.Errorf("query peer by ip (fallback): %w", err)
	}
	return p, nil
}

func (s *PeerStore) ListPeerIPs(ctx context.Context, peerID int) ([]PeerIPView, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, peer_id, ip_address, is_primary FROM peer_ips WHERE peer_id = ? ORDER BY is_primary DESC, id ASC",
		peerID)
	if err != nil {
		return nil, fmt.Errorf("query peer IPs: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.WarnContext(ctx, "failed to close rows", "error", cerr)
		}
	}()

	var ips []PeerIPView
	for rows.Next() {
		var pip PeerIPView
		var isPrimary int
		if err := rows.Scan(&pip.ID, &pip.PeerID, &pip.IPAddress, &isPrimary); err != nil {
			return nil, fmt.Errorf("scan peer IP: %w", err)
		}
		pip.IsPrimary = isPrimary == 1
		ips = append(ips, pip)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}
	return ic.EnsureSlice(ips), nil
}

func (s *PeerStore) AddPeerIP(ctx context.Context, peerID int, ip string, isPrimary bool) error {
	// Fail closed: peer_ips rows feed policy resolution, so invalid input
	// must be rejected before the insert rather than stored. Same peer
	// contract as CreatePeer: plain-or-CIDR accepted, /0 rejected
	// (use __any_ip__ for allow-all).
	if err := resolve.ValidatePeerCIDR(ip); err != nil {
		return fmt.Errorf("invalid IP address %q: %w", ic.TruncateString(ip, resolve.MaxLoggedIPLen), err)
	}
	isPrimaryInt := 0
	if isPrimary {
		isPrimaryInt = 1
	}
	_, err := s.db.ExecContext(ctx,
		"INSERT INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, ?)",
		peerID, ip, isPrimaryInt)
	if err != nil {
		return fmt.Errorf("insert peer IP: %w", err)
	}
	return nil
}

// GetPeerIP returns a single peer_ip row by its own id.
// Returns (*PeerIPView, nil) on success or (nil, sql.ErrNoRows) if not found.
func (s *PeerStore) GetPeerIP(ctx context.Context, ipID int) (*PeerIPView, error) {
	var pip PeerIPView
	var isPrimary int
	err := s.db.QueryRowContext(ctx,
		"SELECT id, peer_id, ip_address, is_primary FROM peer_ips WHERE id = ?",
		ipID,
	).Scan(&pip.ID, &pip.PeerID, &pip.IPAddress, &isPrimary)
	if err != nil {
		return nil, fmt.Errorf("get peer IP: %w", err)
	}
	pip.IsPrimary = isPrimary == 1
	return &pip, nil
}

// countPolicyRefsForPeerIP returns the number of policies referencing a peer
// IP as either source_ip or target_ip. Callers wrap the error with their own
// context.
func (s *PeerStore) countPolicyRefsForPeerIP(ctx context.Context, peerID int, ip string) (int, error) {
	var refCount int
	err := s.db.QueryRowContext(ctx, countPolicyRefsForPeerIPSQL,
		peerID, ip, peerID, ip).Scan(&refCount)
	if err != nil {
		return 0, err
	}
	return refCount, nil
}

// DeletePeerIPIfOrphan deletes a peer_ip by id, but only when it is not
// referenced by any policy (as source_ip or target_ip). Returns
// ErrPeerIPReferenced if policy references block the delete, or
// sql.ErrNoRows if the row does not exist.
func (s *PeerStore) DeletePeerIPIfOrphan(ctx context.Context, ipID int, peerID int, ipAddress string) error {
	refCount, err := s.countPolicyRefsForPeerIP(ctx, peerID, ipAddress)
	if err != nil {
		return fmt.Errorf("count policy refs: %w", err)
	}
	if refCount > 0 {
		return fmt.Errorf("peer IP %d is referenced by %d policy/policies: %w", ipID, refCount, ErrPeerIPReferenced)
	}
	result, err := s.db.ExecContext(ctx, "DELETE FROM peer_ips WHERE id = ?", ipID)
	if err != nil {
		return fmt.Errorf("delete peer IP: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if rows == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *PeerStore) DeletePeerIP(ctx context.Context, ipID int) error {
	result, err := s.db.ExecContext(ctx, "DELETE FROM peer_ips WHERE id = ?", ipID)
	if err != nil {
		return fmt.Errorf("delete peer IP: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// CountPolicyRefsForPeerIP counts policy references for a peer IP. This checks both source and target sides of policies.
func (s *PeerStore) CountPolicyRefsForPeerIP(ctx context.Context, peerID int, ip string) (int, error) {
	count, err := s.countPolicyRefsForPeerIP(ctx, peerID, ip)
	if err != nil {
		return 0, fmt.Errorf("count policy refs for peer IP: %w", err)
	}
	return count, nil
}

// UpsertPeerIPs inserts or ignores peer IPs. The primary IP gets is_primary = 1, all others get is_primary = 0.
// Uses INSERT OR IGNORE for duplicate safety, then updates is_primary for the primary.
// Peer contract (same as CreatePeer/AddPeerIP): plain-or-CIDR accepted,
// /0 rejected. Agent all_ips callers pre-filter to plain-only upstream;
// this store layer enforces the CIDR-capable peer side.
func (s *PeerStore) UpsertPeerIPs(ctx context.Context, peerID int, ips []string, primaryIP string) error {
	// Fail closed: validate every IP before any insert so an invalid entry
	// cannot leave a partially upserted set behind.
	for _, ip := range ips {
		if err := resolve.ValidatePeerCIDR(ip); err != nil {
			return fmt.Errorf("invalid IP address %q: %w", ic.TruncateString(ip, resolve.MaxLoggedIPLen), err)
		}
	}
	if primaryIP != "" {
		if err := resolve.ValidatePeerCIDR(primaryIP); err != nil {
			return fmt.Errorf("invalid primary IP address %q: %w", ic.TruncateString(primaryIP, resolve.MaxLoggedIPLen), err)
		}
	}
	for _, ip := range ips {
		isPrimary := 0
		if ip == primaryIP {
			isPrimary = 1
		}
		if err := s.execBusyRetry(ctx,
			"INSERT OR IGNORE INTO peer_ips (peer_id, ip_address, is_primary) VALUES (?, ?, ?)",
			peerID, ip, isPrimary); err != nil {
			return fmt.Errorf("insert peer IP %s: %w", ic.TruncateString(ip, resolve.MaxLoggedIPLen), err)
		}

		if isPrimary == 1 {
			if err := s.execBusyRetry(ctx,
				"UPDATE peer_ips SET is_primary = 1 WHERE peer_id = ? AND ip_address = ?",
				peerID, ip); err != nil {
				log.WarnContext(ctx, "failed to update is_primary flag", "error", err, "peer_id", peerID, "ip", ip)
			}
		}
	}
	return nil
}

// SyncPeerIPs synchronizes reported IPs with the database. It adds new IPs, removes stale IPs no longer reported (checking policy refs),
// and updates is_primary flags. Returns IDs of deleted peer_ip rows.
func (s *PeerStore) SyncPeerIPs(ctx context.Context, peerID int, ips []string, primaryIP string) ([]int64, error) {
	// First, upsert all current IPs
	if err := s.UpsertPeerIPs(ctx, peerID, ips, primaryIP); err != nil {
		return nil, err
	}

	// Build a set of reported IPs for fast lookup
	reportedSet := make(map[string]bool, len(ips))
	for _, ip := range ips {
		reportedSet[ip] = true
	}

	// Query existing IPs for this peer
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, ip_address FROM peer_ips WHERE peer_id = ?", peerID)
	if err != nil {
		return nil, fmt.Errorf("query existing peer IPs: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.WarnContext(ctx, "failed to close rows", "error", cerr)
		}
	}()

	type ipEntry struct {
		ID int64
		IP string
	}
	var existingIPs []ipEntry
	for rows.Next() {
		var entry ipEntry
		if err := rows.Scan(&entry.ID, &entry.IP); err != nil {
			return nil, fmt.Errorf("scan peer IP: %w", err)
		}
		existingIPs = append(existingIPs, entry)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}

	var deletedIDs []int64
	for _, entry := range existingIPs {
		if reportedSet[entry.IP] {
			continue
		}
		refCount, err := s.countPolicyRefsForPeerIP(ctx, peerID, entry.IP)
		if err != nil {
			log.WarnContext(ctx, "failed to check policy references for stale peer IP", "error", err, "peer_id", peerID, "ip", entry.IP)
			continue
		}
		if refCount > 0 {
			log.WarnContext(ctx, "skipping deletion of stale peer IP: referenced by active policies", "peer_id", peerID, "ip", entry.IP, "policy_count", refCount)
			continue
		}
		if err := s.execBusyRetry(ctx, "DELETE FROM peer_ips WHERE peer_id = ? AND ip_address = ?", peerID, entry.IP); err != nil {
			log.WarnContext(ctx, "failed to delete stale peer IP", "error", err, "peer_id", peerID, "ip", entry.IP)
			continue
		}
		deletedIDs = append(deletedIDs, entry.ID)
	}

	// Ensure only the primary IP has is_primary = 1. Each statement retries
	// SQLITE_BUSY with backoff so a concurrent OfflineDetector UPDATE peers
	// or bundle INSERT does not drop the primary flag; failures stay
	// best-effort warn-and-continue so SyncPeerIPs never fails the heartbeat.
	if err := s.execBusyRetry(ctx, "UPDATE peer_ips SET is_primary = 0 WHERE peer_id = ?", peerID); err != nil {
		log.WarnContext(ctx, "failed to reset is_primary flags", "error", err, "peer_id", peerID)
	}
	if primaryIP != "" {
		if err := s.execBusyRetry(ctx,
			"UPDATE peer_ips SET is_primary = 1 WHERE peer_id = ? AND ip_address = ?",
			peerID, primaryIP); err != nil {
			log.WarnContext(ctx, "failed to set primary IP flag", "error", err, "peer_id", peerID, "ip", primaryIP)
		}
	}

	return ic.EnsureSlice(deletedIDs), nil
}

func (s *PeerStore) UpdatePeerHeartbeat(ctx context.Context, peerID int, agentVersion, bundleVersion string, hasIPSet *bool) error {
	if err := s.execBusyRetry(ctx, updatePeerHeartbeatSQL,
		agentVersion, bundleVersion, hasIPSet, peerID); err != nil {
		return fmt.Errorf("update peer heartbeat: %w", err)
	}
	return nil
}

// UpdatePeerHeartbeatWithPrev records a heartbeat and returns the previously
// stored hostname and agent version without holding a read-to-write
// transaction. The pre-read runs outside any transaction and the heartbeat is
// a single auto-commit UPDATE with SQLITE_BUSY retry, so concurrent writers
// (OfflineDetector UPDATE peers, SaveBundle INSERT, SyncPeerIPs) never meet a
// lock-upgrade deadlock and only contend on the brief write lock already
// covered by busy_timeout=5000 plus the outer retry. Empty version strings
// preserve the stored value via COALESCE(NULLIF) so a missing version cannot
// erase the confirmation signal. A nil has_ipset preserves the stored value
// via COALESCE(?, has_ipset) so smoke and empty heartbeats cannot erase
// ipset capability. The pre-read is best-effort: when it fails,
// known is false and the heartbeat update still proceeds, so a read failure
// never fails the heartbeat itself. Callers log a version-change event only
// when known is true, the update succeeded, and the reported version is
// non-empty and differs from the previous value.
func (s *PeerStore) UpdatePeerHeartbeatWithPrev(ctx context.Context, peerID int, agentVersion, bundleVersion string, hasIPSet *bool) (hostname string, prevVersion sql.NullString, known bool, err error) {
	known = true
	if err := s.db.QueryRowContext(ctx, "SELECT hostname, agent_version FROM peers WHERE id = ?", peerID).Scan(&hostname, &prevVersion); err != nil {
		known = false
		hostname = ""
		prevVersion = sql.NullString{}
	}
	if err := s.execBusyRetry(ctx, updatePeerHeartbeatSQL,
		agentVersion, bundleVersion, hasIPSet, peerID); err != nil {
		return "", sql.NullString{}, false, fmt.Errorf("update peer heartbeat: %w", err)
	}
	return hostname, prevVersion, known, nil
}

func (s *PeerStore) GetPeerRotationState(ctx context.Context, hostname string) (rotationToken, hmacKey string, err error) {
	var rt sql.NullString
	err = s.db.QueryRowContext(ctx,
		"SELECT hostname, hmac_key, hmac_key_rotation_token FROM peers WHERE hostname = ?",
		hostname,
	).Scan(&hostname, &hmacKey, &rt)
	if err != nil {
		return "", "", fmt.Errorf("query peer rotation state: %w", err)
	}
	if rt.Valid {
		rotationToken = rt.String
	}
	return rotationToken, hmacKey, nil
}

func (s *PeerStore) StartKeyRotation(ctx context.Context, hostname string, newHMACKey, newToken string) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE peers SET hmac_key = ?, hmac_key_rotation_token = ?, hmac_key_last_rotated_at = CURRENT_TIMESTAMP WHERE hostname = ?",
		newHMACKey, newToken, hostname)
	if err != nil {
		return fmt.Errorf("start key rotation: %w", err)
	}
	return nil
}

func (s *PeerStore) ClearRotationToken(ctx context.Context, peerID int) error {
	_, err := s.db.ExecContext(ctx, "UPDATE peers SET hmac_key_rotation_token = NULL WHERE id = ?", peerID)
	if err != nil {
		return fmt.Errorf("clear rotation token: %w", err)
	}
	return nil
}

// ClearRotationTokenTx clears the rotation token for a peer within a transaction.
func (s *PeerStore) ClearRotationTokenTx(ctx context.Context, tx *sql.Tx, peerID int) error {
	_, err := tx.ExecContext(ctx, "UPDATE peers SET hmac_key_rotation_token = NULL WHERE id = ?", peerID)
	if err != nil {
		return fmt.Errorf("clear rotation token: %w", err)
	}
	return nil
}

// ConsumeRotationTokenByID clears the rotation token for a peer.
func (s *PeerStore) ConsumeRotationTokenByID(ctx context.Context, peerID int) error {
	_, err := s.db.ExecContext(ctx, "UPDATE peers SET hmac_key_rotation_token = NULL WHERE id = ?", peerID)
	if err != nil {
		return fmt.Errorf("consume rotation token by id: %w", err)
	}
	return nil
}

// ConsumeRotationTokenByIDTx clears the rotation token for a peer within a transaction.
func (s *PeerStore) ConsumeRotationTokenByIDTx(ctx context.Context, tx *sql.Tx, peerID int) error {
	_, err := tx.ExecContext(ctx, "UPDATE peers SET hmac_key_rotation_token = NULL WHERE id = ?", peerID)
	if err != nil {
		return fmt.Errorf("consume rotation token by id: %w", err)
	}
	return nil
}

// GetHMACKeyLastRotatedAt returns the hmac_key_last_rotated_at timestamp for a peer.
func (s *PeerStore) GetHMACKeyLastRotatedAt(ctx context.Context, peerID int) (sql.NullString, error) {
	var lastRotatedAt sql.NullString
	err := s.db.QueryRowContext(ctx, "SELECT hmac_key_last_rotated_at FROM peers WHERE id = ?", peerID).Scan(&lastRotatedAt)
	if err != nil {
		return lastRotatedAt, fmt.Errorf("get hmac key last rotated at: %w", err)
	}
	return lastRotatedAt, nil
}

// GetPeerIDAndLastRotatedAt returns the peer ID and last rotation timestamp by hostname.
func (s *PeerStore) GetPeerIDAndLastRotatedAt(ctx context.Context, hostname string) (int, sql.NullString, error) {
	var peerID int
	var lastRotatedAt sql.NullString
	err := s.db.QueryRowContext(ctx, "SELECT id, hmac_key_last_rotated_at FROM peers WHERE hostname = ?", hostname).Scan(&peerID, &lastRotatedAt)
	if err != nil {
		return 0, lastRotatedAt, fmt.Errorf("get peer id and last rotated at: %w", err)
	}
	return peerID, lastRotatedAt, nil
}

// ConfirmRotation completes a pending rotation and consumes its token in one
// statement so the retrieved key cannot be downloaded again after the agent
// confirms. It returns sql.ErrNoRows when no live rotation matches the token.
func (s *PeerStore) ConfirmRotation(ctx context.Context, hostname, rotationToken string) error {
	result, err := s.db.ExecContext(ctx,
		"UPDATE peers SET hmac_key_last_rotated_at = CURRENT_TIMESTAMP, hmac_key_rotation_token = NULL WHERE hostname = ? AND hmac_key_rotation_token = ?",
		hostname, rotationToken)
	if err != nil {
		return fmt.Errorf("confirm rotation: %w", err)
	}
	rowsAffected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("confirm rotation rows affected: %w", err)
	}
	if rowsAffected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// getPendingBundleInfo returns the latest (pending) bundle data and the deployed version
// for a peer. This is the shared query pattern used by both GetPeerBundle and
// GetPeerBundleWithDeployed.
func (s *PeerStore) getPendingBundleInfo(ctx context.Context, peerID int) (rulesContent, version, hmac, deployedVersion string, versionNumber int, err error) {
	err = s.db.QueryRowContext(ctx,
		"SELECT rules_content, version, version_number, hmac FROM rule_bundles WHERE peer_id = ? ORDER BY created_at DESC LIMIT 1",
		peerID,
	).Scan(&rulesContent, &version, &versionNumber, &hmac)
	if err != nil {
		return "", "", "", "", 0, fmt.Errorf("query pending bundle: %w", err)
	}

	var dv sql.NullString
	err = s.db.QueryRowContext(ctx,
		"SELECT bundle_version FROM peers WHERE id = ?", peerID,
	).Scan(&dv)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", "", "", "", 0, fmt.Errorf("query deployed version: %w", err)
	}
	if dv.Valid {
		deployedVersion = dv.String
	}
	return rulesContent, version, hmac, deployedVersion, versionNumber, nil
}

// GetPeerBundleWithDeployed returns both the pending (latest) and deployed bundle data
// in a single call, avoiding the double-query pattern.
// Returns pendingData, deployedData, pendingVersion, pendingVersionNumber, pendingHMAC, deployedVersion, error.
func (s *PeerStore) GetPeerBundleWithDeployed(ctx context.Context, peerID int) (pendingData, deployedData, version, hmac, deployedVersion string, versionNumber int, err error) {
	pendingData, version, hmac, deployedVersion, versionNumber, err = s.getPendingBundleInfo(ctx, peerID)
	if err != nil {
		return "", "", "", "", "", 0, err
	}

	// Get deployed bundle data if a deployed version exists
	if deployedVersion != "" {
		err = s.db.QueryRowContext(ctx,
			`SELECT rules_content FROM rule_bundles WHERE peer_id = ? AND version = ? ORDER BY created_at DESC LIMIT 1`,
			peerID, deployedVersion,
		).Scan(&deployedData)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", "", "", "", "", 0, fmt.Errorf("query deployed bundle: %w", err)
		}
		if errors.Is(err, sql.ErrNoRows) {
			deployedData = ""
		}
	}

	return pendingData, deployedData, version, hmac, deployedVersion, versionNumber, nil
}

// GetPeerBundle returns the rule bundle for a peer. If includePending is true,
// it returns the latest bundle; otherwise it returns the deployed bundle
// matching the peer's bundle_version.
// Returns bundleData (rules_content), version, versionNumber, hmac, deployedVersion, and any error.
func (s *PeerStore) GetPeerBundle(ctx context.Context, peerID int, includePending bool) (bundleData string, version string, versionNumber int, hmac string, deployedVersion string, err error) {
	if includePending {
		bundleData, version, hmac, deployedVersion, versionNumber, err = s.getPendingBundleInfo(ctx, peerID)
		if err != nil {
			return "", "", 0, "", "", err
		}
		return bundleData, version, versionNumber, hmac, deployedVersion, nil
	}

	// Deployed bundle mode
	err = s.db.QueryRowContext(ctx,
		`SELECT rb.rules_content, rb.version, rb.version_number, rb.hmac
		FROM rule_bundles rb
		JOIN peers p ON p.id = ?
		WHERE rb.version = p.bundle_version AND rb.peer_id = p.id
		ORDER BY rb.created_at DESC LIMIT 1`, peerID,
	).Scan(&bundleData, &version, &versionNumber, &hmac)
	if err != nil {
		return "", "", 0, "", "", fmt.Errorf("query deployed bundle: %w", err)
	}

	return bundleData, version, versionNumber, hmac, "", nil
}

func (s *PeerStore) UpdatePeerBundleVersion(ctx context.Context, peerID int, version string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE peers SET bundle_version = ? WHERE id = ?", version, peerID)
	if err != nil {
		return fmt.Errorf("update peer bundle version: %w", err)
	}
	return nil
}

// UpdatePeerBundleVersionTx updates the peer bundle version within a transaction.
func (s *PeerStore) UpdatePeerBundleVersionTx(ctx context.Context, tx *sql.Tx, peerID int, version string) error {
	_, err := tx.ExecContext(ctx, "UPDATE peers SET bundle_version = ? WHERE id = ?", version, peerID)
	if err != nil {
		return fmt.Errorf("update peer bundle version tx: %w", err)
	}
	return nil
}

// UpdateBundleAppliedAtTx updates the bundle applied_at and first_applied_at within a transaction.
func (s *PeerStore) UpdateBundleAppliedAtTx(ctx context.Context, tx *sql.Tx, peerID int, version string, appliedAt string) error {
	_, err := tx.ExecContext(ctx, `UPDATE rule_bundles SET applied_at = ?, first_applied_at = COALESCE(first_applied_at, ?) WHERE peer_id = ? AND version = ?`, appliedAt, appliedAt, peerID, version)
	if err != nil {
		return fmt.Errorf("update bundle applied_at tx: %w", err)
	}
	return nil
}

func (s *PeerStore) UpdatePeerAgentVersion(ctx context.Context, peerID int, version string) error {
	_, err := s.db.ExecContext(ctx, "UPDATE peers SET agent_version = ? WHERE id = ?", version, peerID)
	if err != nil {
		return fmt.Errorf("update peer agent version: %w", err)
	}
	return nil
}

func (s *PeerStore) GetPeerHostname(ctx context.Context, peerID int) (string, error) {
	var hostname string
	err := s.db.QueryRowContext(ctx, "SELECT hostname FROM peers WHERE id = ?", peerID).Scan(&hostname)
	if err != nil {
		return "", fmt.Errorf("get peer hostname: %w", err)
	}
	return hostname, nil
}

func (s *PeerStore) GetPeerPrimaryIP(ctx context.Context, peerID int) (string, error) {
	var ip string
	err := s.db.QueryRowContext(ctx, "SELECT ip_address FROM peers WHERE id = ?", peerID).Scan(&ip)
	if err != nil {
		return "", fmt.Errorf("get peer primary IP: %w", err)
	}
	return ip, nil
}

func (s *PeerStore) GetPeerHMACKey(ctx context.Context, peerID int) (string, error) {
	var hmacKey string
	var isManual bool
	err := s.db.QueryRowContext(ctx, "SELECT hmac_key, is_manual FROM peers WHERE id = ?", peerID).Scan(&hmacKey, &isManual)
	if err != nil {
		return "", fmt.Errorf("get peer HMAC key: %w", err)
	}
	// Manual peers have no agent. Never disclose their HMAC key material
	// through an agent-credential path.
	if isManual {
		return "", ErrPeerIsManual
	}
	return hmacKey, nil
}

func (s *PeerStore) GetPeerRotationToken(ctx context.Context, peerID int) (sql.NullString, error) {
	var token sql.NullString
	err := s.db.QueryRowContext(ctx, "SELECT hmac_key_rotation_token FROM peers WHERE id = ?", peerID).Scan(&token)
	if err != nil {
		return token, fmt.Errorf("get peer rotation token: %w", err)
	}
	return token, nil
}

// FindPeerByHostname finds a peer by hostname. Returns sql.ErrNoRows if no peer is found.
func (s *PeerStore) FindPeerByHostname(ctx context.Context, hostname string) (id int, token sql.NullString, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT id, agent_token FROM peers WHERE hostname = ?", hostname).Scan(&id, &token)
	if err != nil {
		return 0, token, fmt.Errorf("find peer by hostname: %w", err)
	}
	return id, token, nil
}

func (s *PeerStore) GetPeerIDByHostname(ctx context.Context, hostname string) (int, error) {
	var id int
	err := s.db.QueryRowContext(ctx, "SELECT id FROM peers WHERE hostname = ?", hostname).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("get peer ID by hostname: %w", err)
	}
	return id, nil
}

// GetPeerAuthStatusByHostname returns the peer ID and manual flag used by
// agent authentication decisions. Manual peers (is_manual=1) have no agent
// and must be rejected by agent endpoints and re-registration proofs. It
// returns sql.ErrNoRows (wrapped) when no peer matches so callers can
// distinguish a missing peer from a lookup failure.
func (s *PeerStore) GetPeerAuthStatusByHostname(ctx context.Context, hostname string) (peerID int, isManual bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT id, is_manual FROM peers WHERE hostname = ?", hostname).Scan(&peerID, &isManual)
	if err != nil {
		return 0, false, fmt.Errorf("get peer auth status by hostname: %w", err)
	}
	return peerID, isManual, nil
}

// GetLatestBundle returns the most recent rule bundle for a peer. Returns sql.ErrNoRows if no bundle is found.
func (s *PeerStore) GetLatestBundle(ctx context.Context, peerID int) (models.RuleBundleRow, error) {
	var bundle models.RuleBundleRow
	err := s.db.QueryRowContext(ctx,
		"SELECT "+ruleBundleRowColumns+" FROM rule_bundles WHERE peer_id = ? ORDER BY created_at DESC LIMIT 1",
		peerID,
	).Scan(&bundle.ID, &bundle.PeerID, &bundle.Version, &bundle.VersionNumber, &bundle.RulesContent, &bundle.HMAC, &bundle.CreatedAt, &bundle.AppliedAt, &bundle.FirstAppliedAt)
	if err != nil {
		return bundle, fmt.Errorf("get latest bundle: %w", err)
	}
	return bundle, nil
}

func (s *PeerStore) UpdateBundleAppliedAt(ctx context.Context, peerID int, version string, appliedAt string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE rule_bundles SET applied_at = ?, first_applied_at = COALESCE(first_applied_at, ?) WHERE peer_id = ? AND version = ?`, appliedAt, appliedAt, peerID, version)
	if err != nil {
		return fmt.Errorf("update bundle applied_at: %w", err)
	}
	return nil
}

func (s *PeerStore) RegisterPeer(ctx context.Context, hostname, ip, osType, arch string, hasDocker bool, hasIPSet *bool, agentKey, agentToken, hmacKey string) (int64, error) {
	// Fail closed: the IP is persisted to the peers row, so it must be
	// validated here just like CreatePeer validates on insert. Agent
	// registration presents a single interface address (plain-IP-only at
	// the handler), but the stored peers.ip_address column keeps the
	// CIDR-capable peer contract; /0 is rejected in both cases.
	if ip != "" {
		if err := resolve.ValidatePeerCIDR(ip); err != nil {
			return 0, fmt.Errorf("invalid IP address %q: %w", ic.TruncateString(ip, resolve.MaxLoggedIPLen), err)
		}
	}
	result, err := s.db.ExecContext(ctx,
		`INSERT INTO peers (hostname, ip_address, os_type, arch, has_docker, has_ipset, agent_key, agent_token, hmac_key, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'online')`,
		hostname, ip, osType, arch, hasDocker, hasIPSet, agentKey, agentToken, hmacKey)
	if err != nil {
		return 0, fmt.Errorf("register peer: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("get insert id: %w", err)
	}
	return id, nil
}

// GetPeerWithIP returns the hostname and IP address for a peer by ID.
// Returns sql.ErrNoRows if the peer is not found.
func (s *PeerStore) GetPeerWithIP(ctx context.Context, peerID int) (hostname string, ipAddress string, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT hostname, ip_address FROM peers WHERE id = ?", peerID).Scan(&hostname, &ipAddress)
	if err != nil {
		return "", "", fmt.Errorf("get peer with IP: %w", err)
	}
	return hostname, ipAddress, nil
}

// GetPeerWithAgentVersion returns the hostname, agent version, and is_manual flag for a peer by ID.
// Returns sql.ErrNoRows if the peer is not found.
func (s *PeerStore) GetPeerWithAgentVersion(ctx context.Context, peerID int) (hostname string, agentVersion sql.NullString, isManual bool, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT hostname, agent_version, is_manual FROM peers WHERE id = ?", peerID).Scan(&hostname, &agentVersion, &isManual)
	if err != nil {
		return "", agentVersion, false, fmt.Errorf("get peer with agent version: %w", err)
	}
	return hostname, agentVersion, isManual, nil
}

// ListAgentBasedPeers returns all non-manual (agent-based) peers, ordered by hostname.
// agent_version is included so bulk fan-out can apply the version-skip
// without an N+1 GetPeerWithAgentVersion lookup per peer. arch is included
// so the update fan-out can reject unsupported arches (armv6/other, which
// have no servable self-update binary) as failed_validation instead of a
// dishonest sent that 404s on download.
// The is_manual=0 filter is intentional and is the only place (along with
// PushCurrentRules) where manual peers are excluded: pending visibility
// includes manual peers, but push delivery is agent-only since manual peers
// have no agent to receive the bundle.
func (s *PeerStore) ListAgentBasedPeers(ctx context.Context) ([]PeerView, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, hostname, COALESCE(agent_version, ''), COALESCE(arch, '') FROM peers WHERE is_manual = 0 ORDER BY hostname")
	if err != nil {
		return nil, fmt.Errorf("query agent-based peers: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			log.WarnContext(ctx, "failed to close rows", "error", cerr)
		}
	}()

	var peers []PeerView
	for rows.Next() {
		var p PeerView
		if err := rows.Scan(&p.ID, &p.Hostname, &p.AgentVersion, &p.Arch); err != nil {
			return nil, fmt.Errorf("scan agent-based peer: %w", err)
		}
		peers = append(peers, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rows error: %w", err)
	}
	return ic.EnsureSlice(peers), nil
}

// CheckDeleteConstraints checks whether a peer can be safely deleted.
// It checks:
// 1. If the peer is explicitly a target_id (and type='peer') or source_id (and type='peer')
// 2. If the peer is in a group that is used by a policy
// Returns a *change.DeleteConstraintError containing all policies that reference the peer.
func (s *PeerStore) CheckDeleteConstraints(ctx context.Context, peerID int) error {
	return s.CheckDeleteConstraintsTx(ctx, s.db, peerID)
}

// CheckDeleteConstraintsTx is the transactional variant of
// CheckDeleteConstraints. Delete handlers re-check constraints inside the
// delete transaction so a policy created between the pre-check and the
// commit cannot leave a constrained peer deleted.
func (s *PeerStore) CheckDeleteConstraintsTx(ctx context.Context, q db.Querier, peerID int) error {
	// Check direct peer references in policies
	policies, err := queryRows(ctx, q,
		`SELECT id, name FROM policies
		WHERE ((target_type='peer' AND target_id=?) OR (source_type='peer' AND source_id=?)) AND is_pending_delete = 0 ORDER BY id ASC`,
		[]any{peerID, peerID},
		"peer policies",
		func(rows *sql.Rows) (change.PolicyRef, error) {
			var ref change.PolicyRef
			if err := rows.Scan(&ref.ID, &ref.Name); err != nil {
				return ref, err
			}
			return ref, nil
		},
	)
	if err != nil {
		return fmt.Errorf("failed to query peer policies: %w", err)
	}

	// Check peer via group references in policies
	groupPolicies, err := queryRows(ctx, q, `
		SELECT DISTINCT p.id, p.name FROM policies p
		JOIN group_members gm ON (gm.group_id = p.source_id AND p.source_type='group') OR (gm.group_id = p.target_id AND p.target_type='group')
		WHERE gm.peer_id = ? AND p.is_pending_delete = 0 ORDER BY p.id ASC
	`, []any{peerID},
		"group policies",
		func(rows *sql.Rows) (change.PolicyRef, error) {
			var ref change.PolicyRef
			if err := rows.Scan(&ref.ID, &ref.Name); err != nil {
				return ref, err
			}
			return ref, nil
		},
	)
	if err != nil {
		return fmt.Errorf("failed to query group policies: %w", err)
	}
	policies = append(policies, groupPolicies...)

	if len(policies) > 0 {
		return &change.DeleteConstraintError{
			Message:  "cannot delete peer — it is in use by one or more policies",
			Policies: policies,
		}
	}

	return nil
}

// GetLatestBundleForPeer returns the most recent rule bundle's content, version, and version number for a peer.
// Returns sql.ErrNoRows if no bundle is found.
func (s *PeerStore) GetLatestBundleForPeer(ctx context.Context, peerID int) (rulesContent string, version string, versionNumber int, err error) {
	err = s.db.QueryRowContext(ctx,
		"SELECT rules_content, version, version_number FROM rule_bundles WHERE peer_id = ? ORDER BY id DESC LIMIT 1",
		peerID).Scan(&rulesContent, &version, &versionNumber)
	if err != nil {
		return "", "", 0, fmt.Errorf("get latest bundle for peer: %w", err)
	}
	return rulesContent, version, versionNumber, nil
}

// GetNextBundleVersionNumber computes the next version number for a peer's rule bundle.
// Returns 1 if no bundles exist yet.
func (s *PeerStore) GetNextBundleVersionNumber(ctx context.Context, peerID int) (int, error) {
	var versionNumber int
	err := s.db.QueryRowContext(ctx,
		"SELECT COALESCE(MAX(version_number), 0) + 1 FROM rule_bundles WHERE peer_id = ?",
		peerID).Scan(&versionNumber)
	if err != nil {
		return 0, fmt.Errorf("get next bundle version number: %w", err)
	}
	return versionNumber, nil
}

// CheckPendingChangeExists checks whether a pending change exists for a specific peer and entity.
func (s *PeerStore) CheckPendingChangeExists(ctx context.Context, peerID int, changeType string, changeID int) (bool, error) {
	var exists int
	err := s.db.QueryRowContext(ctx,
		"SELECT 1 FROM pending_changes WHERE peer_id = ? AND change_type = ? AND change_id = ?",
		peerID, changeType, changeID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check pending change exists: %w", err)
	}
	return true, nil
}

// extractSupersededAgentJTI extracts the jti and expiry of a superseded agent
// JWT for revocation. It parses without signature verification because the
// token value comes from our own peers table (not caller input); a missing,
// empty, identical-to-new, or unparsable token yields no revocation. An
// unparsable expiry falls back to now+72h to match the agent token lifetime.
func extractSupersededAgentJTI(oldToken sql.NullString, newToken string) (string, time.Time) {
	fallbackExp := time.Now().UTC().Add(72 * time.Hour)
	if !oldToken.Valid || oldToken.String == "" || oldToken.String == newToken {
		return "", fallbackExp
	}
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	parsed, _, err := parser.ParseUnverified(oldToken.String, jwt.MapClaims{})
	if err != nil {
		return "", fallbackExp
	}
	claims, ok := parsed.Claims.(jwt.MapClaims)
	if !ok {
		return "", fallbackExp
	}
	jti, _ := claims["jti"].(string)
	if jti == "" {
		return "", fallbackExp
	}
	exp := fallbackExp
	switch v := claims["exp"].(type) {
	case float64:
		exp = time.Unix(int64(v), 0).UTC()
	case int64:
		exp = time.Unix(v, 0).UTC()
	}
	return jti, exp
}

// UpdatePeerReRegistration rotates the stored agent token for an existing
// peer and revokes the superseded JWT jti so a stolen pre-rotation token
// cannot remain valid alongside the new one. Revocation is best-effort and
// atomic with the token overwrite: the old jti is inserted into
// revoked_tokens (OR IGNORE for idempotency) in the same transaction.
func (s *PeerStore) UpdatePeerReRegistration(ctx context.Context, peerID int, agentToken, agentVersion string, hasDocker bool, hasIPSet *bool) error {
	var oldToken sql.NullString
	var isManual bool
	err := s.db.QueryRowContext(ctx, "SELECT agent_token, is_manual FROM peers WHERE id = ?", peerID).Scan(&oldToken, &isManual)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("fetch old agent token for revocation: %w", err)
	}
	if err != nil {
		return fmt.Errorf("fetch old agent token for revocation: %w", err)
	}
	// Manual peers have no agent. Refuse to rotate or mint agent credentials
	// for them even if a caller skips the handler-level rejection.
	if isManual {
		return ErrPeerIsManual
	}
	oldJTI, oldExp := extractSupersededAgentJTI(oldToken, agentToken)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin re-registration tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	if _, err := tx.ExecContext(ctx,
		"UPDATE peers SET agent_token = ?, status = 'online', agent_version = ?, has_docker = ?, has_ipset = ? WHERE id = ?",
		agentToken, agentVersion, hasDocker, hasIPSet, peerID); err != nil {
		return fmt.Errorf("update peer re-registration: %w", err)
	}

	if oldJTI != "" {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO revoked_tokens (unique_id, expires_at, token_type) VALUES (?, ?, 'agent')`,
			oldJTI, oldExp.UTC().Format(time.RFC3339)); err != nil {
			return fmt.Errorf("revoke superseded agent token: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit re-registration tx: %w", err)
	}
	committed = true
	return nil
}
