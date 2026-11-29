// Package agents provides agent api handlers.
package agents

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"runic/internal/alerts"
	"runic/internal/api/common"
	"runic/internal/auth"
	runiccommon "runic/internal/common"
	"runic/internal/common/constants"
	runiclog "runic/internal/common/log"
	"runic/internal/db"
	"runic/internal/models"
	"runic/internal/store"
)

type Handler struct {
	PeerStore      *store.PeerStore
	DashboardStore *store.DashboardStore
	AlertService   *alerts.Service
	ImportStore    *store.ImportStore
	TokenStore     *store.TokenStore
	beginner       db.Beginner
}

// NewHandler creates a new agent handler. peerStore handles peer data access, dashboardStore
// handles logs/registration-tokens/secrets, alertService is optional and can be nil.
func NewHandler(peerStore *store.PeerStore, dashboardStore *store.DashboardStore, alertService *alerts.Service, importStore *store.ImportStore, tokenStore *store.TokenStore, beginner db.Beginner) *Handler {
	return &Handler{PeerStore: peerStore, DashboardStore: dashboardStore, AlertService: alertService, ImportStore: importStore, TokenStore: tokenStore, beginner: beginner}
}

type LogEvent struct {
	Timestamp string `json:"timestamp"`
	Direction string `json:"direction"`
	SrcIP     string `json:"src_ip"`
	DstIP     string `json:"dst_ip"`
	Protocol  string `json:"protocol"`
	Action    string `json:"action"`
	SrcPort   int    `json:"src_port"`
	DstPort   int    `json:"dst_port"`
	RawLine   string `json:"raw_line"`
}

var validActions = []string{"ACCEPT", "DROP", "REJECT", "LOG_DROP"}
var validDirections = []string{"IN", "OUT", "FWD"}

var validProtocols = []string{"tcp", "udp", "icmp", "icmpv6", "sctp", "dccp", "udplite", "esp", "ah", "gre", "igmp", "vrrp"}

// maxRawLineBytes caps the stored raw log line at 4KB to bound DB row size.
const maxRawLineBytes = 4096

// maxLogEventsPerRequest caps the number of log events accepted per SubmitLogs
// request so a single 1MB body cannot trigger unbounded inserts and broadcasts.
const maxLogEventsPerRequest = 1000

// maxVersionLen caps version strings (agent version, bundle version) stored
// directly in the peers table.
const maxVersionLen = 255

// maxLoggedIPLen caps the length of an IP value included in log fields so a
// malformed 1MB string cannot bloat logs.
const maxLoggedIPLen = 64

// maxLoggedReasonLen caps the length of a validation reason included in log
// fields so unbounded input cannot bloat logs.
const maxLoggedReasonLen = 256

// validateAllIPs rejects the request when any entry fails the shared
// plain-IP validation. Agent-reported interface addresses (register IP,
// all_ips, heartbeat all_ips) must be plain IPs; CIDR ranges are rejected.
// This is intentionally stricter than peer address fields
// (peers.ip_address, peer_ips, policy overrides), which accept plain-or-CIDR
// via ValidatePeerCIDR. The first invalid entry is reported with
// a truncated value so the response and logs stay bounded. Callers map the
// returned error to 400.
func validateAllIPs(ips []string) error {
	for _, ip := range ips {
		if err := common.ValidatePlainIP(ip); err != nil {
			return fmt.Errorf("invalid IP address in all_ips: %q", runiccommon.TruncateString(ip, maxLoggedIPLen))
		}
	}
	return nil
}

// Validate validates the LogEvent. Empty optional fields are allowed, but if present they must be valid.
// Packet telemetry addresses (src_ip/dst_ip) are plain-IP-only via
// ValidatePlainIP (CIDR rejected), unlike CIDR-capable peer fields via
// ValidatePeerCIDR. Returns (true, "") if valid, or (false, reason) if invalid.
func (e *LogEvent) Validate() (bool, string) {
	if e.Timestamp != "" {
		if _, err := runiccommon.NormalizeFirewallTimestamp(e.Timestamp, time.Now()); err != nil {
			return false, fmt.Sprintf("invalid timestamp: %s", runiccommon.TruncateString(e.Timestamp, maxLoggedReasonLen))
		}
	}
	if e.SrcIP != "" && common.ValidatePlainIP(e.SrcIP) != nil {
		return false, fmt.Sprintf("invalid src_ip: %s", e.SrcIP)
	}
	if e.DstIP != "" && common.ValidatePlainIP(e.DstIP) != nil {
		return false, fmt.Sprintf("invalid dst_ip: %s", e.DstIP)
	}
	if e.Protocol != "" && !slices.Contains(validProtocols, strings.ToLower(e.Protocol)) {
		return false, fmt.Sprintf("invalid protocol: %s", e.Protocol)
	}
	if e.SrcPort < 0 || e.SrcPort > 65535 {
		return false, fmt.Sprintf("src_port out of range: %d", e.SrcPort)
	}
	if e.DstPort < 0 || e.DstPort > 65535 {
		return false, fmt.Sprintf("dst_port out of range: %d", e.DstPort)
	}
	if e.Action != "" && !slices.Contains(validActions, e.Action) {
		return false, fmt.Sprintf("invalid action: %s", e.Action)
	}
	if e.Direction != "" && !slices.Contains(validDirections, e.Direction) {
		return false, fmt.Sprintf("invalid direction: %s", e.Direction)
	}
	if len(e.RawLine) > maxRawLineBytes {
		return false, fmt.Sprintf("raw_line too large: %d bytes (max %d)", len(e.RawLine), maxRawLineBytes)
	}
	return true, ""
}

// filterValidIPs returns only the entries that pass the shared plain-IP
// validation, logging and skipping invalid values so a single malformed
// entry cannot poison the peer_ips table. Agent interface addresses are
// plain-IP-only (CIDR rejected), unlike CIDR-capable peer fields enforced
// via ValidatePeerCIDR in the store. Callers must run validateAllIPs
// first when invalid entries must fail the request with 400; this filter
// remains as a best-effort backstop. Logged values are truncated to keep
// logs bounded.
func filterValidIPs(ips []string) []string {
	valid := make([]string, 0, len(ips))
	for _, ip := range ips {
		if common.ValidatePlainIP(ip) != nil {
			runiclog.Warn("skipping invalid peer IP", "ip", runiccommon.TruncateString(ip, maxLoggedIPLen))
			continue
		}
		valid = append(valid, ip)
	}
	return valid
}

// heartbeatFinalizeCtx returns a detached context for must-succeed heartbeat
// writes that must survive handler timeout or client disconnect. The 5s
// handler deadline races the 5s SQLite busy_timeout, so the final heartbeat
// UPDATE and SyncPeerIPs run detached (values without cancellation) bounded
// by constants.DetachedFinalizeTimeout, shared with PushWorker finalizeCtx
// via common.FinalizeCtxWithTimeout. Retry budget: each Exec can block up
// to 5s in busy_timeout and retries up to db.BusyRetryAttempts (3) with
// backoff, so one operation spans up to ~15s. The 15s bound allows a full
// retry cycle; heartbeat and IP sync each get a fresh detached context so
// the sequential SyncPeerIPs statements cannot starve on a single shared
// deadline.
func heartbeatFinalizeCtx(parent context.Context) (context.Context, context.CancelFunc) {
	return common.FinalizeCtxWithTimeout(parent, constants.DetachedFinalizeTimeout)
}

type SSEBroadcaster interface {
	Register(hostID string) chan string
	Unregister(hostID string)
}

type LogBroadcaster interface {
	Broadcast(event *models.LogEvent)
}

type contextKey string

const (
	sseHubKey contextKey = "sse_hub"
	logHubKey contextKey = "log_hub"
	hostIDKey contextKey = "host_id"
	// agentJTIKey, agentExpKey, and agentTokenKey carry the credential that
	// authenticated an agent request so long-lived SSE streams can re-check it
	// after the handshake.
	agentJTIKey   contextKey = "agent_jti"
	agentExpKey   contextKey = "agent_exp"
	agentTokenKey contextKey = "agent_token"
)

func SSEHubFromContext(ctx context.Context) SSEBroadcaster {
	if h, ok := ctx.Value(sseHubKey).(SSEBroadcaster); ok {
		return h
	}
	return nil
}

func LogHubFromContext(ctx context.Context) LogBroadcaster {
	if h, ok := ctx.Value(logHubKey).(LogBroadcaster); ok {
		return h
	}
	return nil
}

func WithHubs(ctx context.Context, sseHub SSEBroadcaster, logHub LogBroadcaster) context.Context {
	ctx = context.WithValue(ctx, sseHubKey, sseHub)
	ctx = context.WithValue(ctx, logHubKey, logHub)
	return ctx
}

func (h *Handler) AgentAuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		tokenString := auth.ExtractBearerToken(authHeader)
		if tokenString == "" {
			common.RespondError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		if h.DashboardStore == nil {
			runiclog.Error("jwt secret store unavailable")
			common.InternalError(w)
			return
		}

		secretStr, err := h.DashboardStore.GetSecret(r.Context(), "agent_jwt_secret")
		if err != nil {
			runiclog.Error("jwt secret not configured", "error", err)
			common.InternalError(w)
			return
		}
		secret := []byte(secretStr)

		token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
			if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
				return nil, fmt.Errorf("unexpected signing method")
			}
			return secret, nil
		})

		if err != nil || !token.Valid {
			common.RespondError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			common.RespondError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		// Verify type is agent
		if tokenType, ok := claims["type"].(string); !ok || tokenType != "agent" {
			common.RespondError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		sub, ok := claims["sub"].(string)
		if !ok || sub == "" {
			common.RespondError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		// Manual peers have no agent. Reject every agent endpoint for them
		// even if a token was somehow minted (for example legacy imported
		// peers with predictable credentials). A missing peer row is left to
		// the handler so its existing 404 behavior is preserved; a real
		// lookup failure fails closed.
		if strings.HasPrefix(sub, "host-") {
			hostname := strings.TrimPrefix(sub, "host-")
			if hostname != "" {
				_, isManual, lookupErr := h.PeerStore.GetPeerAuthStatusByHostname(r.Context(), hostname)
				if lookupErr != nil {
					if !errors.Is(lookupErr, sql.ErrNoRows) {
						runiclog.Error("failed to check manual peer status", "error", lookupErr)
						common.InternalError(w)
						return
					}
				} else if isManual {
					runiclog.Warn("rejected agent request for manual peer", "hostname", hostname)
					common.RespondError(w, http.StatusUnauthorized, "unauthorized")
					return
				}

				// Bind the presented JWT to the live peer row when a token is
				// stored: a token minted for a peer generation that was deleted
				// and re-created under the same hostname must not authenticate
				// against the replacement. Rows without a stored token keep the
				// legacy behavior and rely on the revocation list below.
				_, storedToken, tokenErr := h.PeerStore.FindPeerByHostname(r.Context(), hostname)
				if tokenErr != nil {
					if !errors.Is(tokenErr, sql.ErrNoRows) {
						runiclog.Error("failed to load live agent token", "error", tokenErr)
						common.InternalError(w)
						return
					}
				} else if storedToken.Valid && storedToken.String != "" &&
					subtle.ConstantTimeCompare([]byte(tokenString), []byte(storedToken.String)) != 1 {
					runiclog.Warn("rejected agent token that does not match the live peer row", "hostname", hostname)
					common.RespondError(w, http.StatusUnauthorized, "unauthorized")
					return
				}
			}
		}

		// Check token revocation via jti (unique token ID). Fail closed to match
		// the convention in internal/auth/auth.go:IsRevoked and
		// internal/api/logs/handlers.go:65: a missing jti, a missing store,
		// or a lookup error must reject the request rather than skip the check.
		jti, ok := claims["jti"].(string)
		if !ok || jti == "" || h.TokenStore == nil {
			runiclog.Error("agent token missing revocation identifier or token store unavailable")
			common.RespondError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		revCtx, cancel := context.WithTimeout(r.Context(), constants.RevocationCheckTimeout)
		defer cancel()
		revoked, checkErr := h.TokenStore.IsTokenRevoked(revCtx, jti)
		if checkErr != nil {
			runiclog.Error("failed to check token revocation", "error", checkErr)
			common.RespondError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if revoked {
			common.RespondError(w, http.StatusUnauthorized, "token has been revoked")
			return
		}

		// Use typed context key to prevent collisions. The jti, expiry, and raw
		// token are recorded so a long-lived agent stream can revalidate the
		// credential on every event and keepalive tick.
		var tokenExpiry time.Time
		if exp, ok := claims["exp"].(float64); ok && exp > 0 {
			tokenExpiry = time.Unix(int64(exp), 0)
		}
		ctx := context.WithValue(r.Context(), hostIDKey, sub)
		ctx = context.WithValue(ctx, agentJTIKey, jti)
		ctx = context.WithValue(ctx, agentExpKey, tokenExpiry)
		ctx = context.WithValue(ctx, agentTokenKey, tokenString)
		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

// agentStreamStillValid re-checks an already-authenticated agent SSE stream's
// credential: the JWT must not be expired or revoked, the peer row must still
// exist, and (when the live row stores an agent token) it must match the token
// presented at handshake. Used on each event and keepalive tick so deletion,
// re-registration, or revocation closes the stream.
func (h *Handler) agentStreamStillValid(ctx context.Context) bool {
	hostID, _ := ctx.Value(hostIDKey).(string)
	jti, _ := ctx.Value(agentJTIKey).(string)
	rawToken, _ := ctx.Value(agentTokenKey).(string)
	expiry, _ := ctx.Value(agentExpKey).(time.Time)
	if hostID == "" || jti == "" || rawToken == "" {
		return false
	}
	if !expiry.IsZero() && !expiry.After(time.Now()) {
		return false
	}
	if h.TokenStore == nil || h.PeerStore == nil {
		return false
	}
	revCtx, cancel := context.WithTimeout(ctx, constants.RevocationCheckTimeout)
	revoked, err := h.TokenStore.IsTokenRevoked(revCtx, jti)
	cancel()
	if err != nil || revoked {
		return false
	}
	hostname := strings.TrimPrefix(hostID, "host-")
	if hostname == "" || hostname == hostID {
		return true
	}
	_, storedToken, err := h.PeerStore.FindPeerByHostname(ctx, hostname)
	if err != nil {
		// A deleted peer (or a lookup failure) must fail closed.
		return false
	}
	if storedToken.Valid && storedToken.String != "" &&
		subtle.ConstantTimeCompare([]byte(rawToken), []byte(storedToken.String)) != 1 {
		return false
	}
	return true
}

func (h *Handler) registerNewPeer(ctx context.Context, input *models.AgentRegisterRequest, w http.ResponseWriter) (int, string, string, string, error) {
	if input.RegistrationToken == "" {
		return 0, "", "", "", common.NewHTTPError(http.StatusUnauthorized, "registration token required")
	}
	if len(input.RegistrationToken) > registrationTokenMaxLen {
		return 0, "", "", "", common.NewHTTPError(http.StatusUnauthorized, "invalid registration token")
	}

	if err := validateAllIPs(input.AllIPs); err != nil {
		return 0, "", "", "", common.NewHTTPError(http.StatusBadRequest, err.Error())
	}

	consumed, err := h.ConsumeRegistrationToken(ctx, input.RegistrationToken, input.Hostname)
	if err != nil {
		return 0, "", "", "", fmt.Errorf("consume token: %w", err)
	}
	if !consumed {
		return 0, "", "", "", common.NewHTTPError(http.StatusUnauthorized, "invalid registration token")
	}

	hmacKey, err := GenerateHMACKey()
	if err != nil {
		return 0, "", "", "", fmt.Errorf("generate HMAC key: %w", err)
	}
	agentToken, err := generateAgentToken(ctx, h.DashboardStore, input.Hostname)
	if err != nil {
		return 0, "", "", "", fmt.Errorf("generate agent token: %w", err)
	}
	agentKey, err := generateAgentKey()
	if err != nil {
		return 0, "", "", "", fmt.Errorf("generate agent key: %w", err)
	}

	peerID, err := h.PeerStore.RegisterPeer(ctx, input.Hostname, input.IP, input.OSType, input.Arch, input.HasDocker, input.HasIPSet, agentKey, agentToken, hmacKey)
	if err != nil {
		return 0, "", "", "", fmt.Errorf("register peer: %w", err)
	}

	if len(input.AllIPs) > 0 {
		if validIPs := filterValidIPs(input.AllIPs); len(validIPs) > 0 {
			if err := h.PeerStore.UpsertPeerIPs(ctx, int(peerID), validIPs, input.IP); err != nil {
				runiclog.Warn("failed to upsert peer IPs during registration", "error", err, "peer_id", peerID)
			}
		}
	}

	return int(peerID), agentToken, hmacKey, agentKey, nil
}

// reRegistrationHMACProofSkew bounds the timestamp skew accepted for HMAC
// re-registration proofs so a captured proof cannot be replayed indefinitely.
const reRegistrationHMACProofSkew = 5 * time.Minute

// agentKeyMaxLen bounds presented agent_key values before DB lookup.
// Production keys are fixed "agent-key-"+32 hex (42 chars); longer values
// are definitely malformed and rejected without DB I/O so a 1MB body cannot
// trigger GetPeerByID plus a large ConstantTimeCompare.
const agentKeyMaxLen = 42

// hmacProofSignatureLen is the hex-encoded HMAC-SHA256 length expected for
// re-registration proofs. Malformed signatures are rejected before DB lookup
// so a 1MB body cannot trigger GetPeerHMACKey plus large hex.DecodeString
// work.
const hmacProofSignatureLen = 64

// registrationTokenMaxLen bounds presented registration_token values before
// any DB I/O. Production tokens are 64 hex chars; longer values are
// definitely malformed and rejected without a lookup so a 1MB body cannot
// trigger peek/consume SELECT/UPDATE work, consistent with agentKeyMaxLen
// and hmacProofSignatureLen.
const registrationTokenMaxLen = 128

// authorizeReRegistration reports whether the caller may re-register the
// existing peer. Non-destructive proofs are tried first (currently-valid
// agent JWT, stored agent_key, HMAC proof) so a valid single-use registration
// token is not wasted when another proof would suffice. A fresh single-use
// registration token is tried last via a non-destructive peek; RegisterAgent
// atomically claims the token with ConsumeRegistrationToken before running
// the re-registration update, so a concurrent second use fails with 401 and
// never reaches the update. It
// returns (authorized, method, error); error is non-nil only for internal
// failures. Authentication failures return (false, "", nil) so the caller can
// respond with the same generic 401 used for unknown hostnames, closing the
// existence oracle. No secret material is ever logged.
func (h *Handler) authorizeReRegistration(ctx context.Context, r *http.Request, input *models.AgentRegisterRequest, existingID int, hostname string) (bool, string, error) {
	if h.verifyBearerReRegistrationProof(ctx, r, hostname, existingID) {
		return true, "bearer", nil
	}
	if input.AgentKey != "" {
		ok, err := h.verifyAgentKeyProof(ctx, input.AgentKey, existingID)
		if err != nil {
			return false, "", err
		}
		if ok {
			return true, "agent_key", nil
		}
	}
	if input.HMACProofSignature != "" && input.HMACProofTimestamp != 0 {
		ok, err := h.verifyHMACReRegistrationProof(ctx, input, hostname, existingID)
		if err != nil {
			return false, "", err
		}
		if ok {
			return true, "hmac_proof", nil
		}
	}
	if input.RegistrationToken != "" {
		valid, err := h.peekRegistrationToken(ctx, input.RegistrationToken)
		if err != nil {
			return false, "", fmt.Errorf("peek registration token: %w", err)
		}
		if valid {
			return true, "registration_token", nil
		}
		// Invalid token: fall through to return false so the caller emits
		// the same 401 used for unknown hostnames.
	}
	return false, "", nil
}

// peekRegistrationToken reports whether a registration token appears usable
// without consuming it. It delegates to DashboardStore.PeekRegistrationToken
// which mirrors the WHERE clause of ConsumeRegistrationToken (unused,
// unrevoked) so authorizeReRegistration can validate without burning the
// single-use token; RegisterAgent atomically claims the token before the
// re-registration update. Oversized values are rejected without DB I/O.
// Fail-closed: store errors propagate as internal errors.
func (h *Handler) peekRegistrationToken(ctx context.Context, token string) (bool, error) {
	if token == "" {
		return false, nil
	}
	if len(token) > registrationTokenMaxLen {
		return false, nil
	}
	if h.DashboardStore == nil {
		return false, fmt.Errorf("peek registration token: dashboard store unavailable")
	}
	valid, err := h.DashboardStore.PeekRegistrationToken(ctx, token)
	if err != nil {
		return false, err
	}
	return valid, nil
}

// verifyBearerReRegistrationProof checks the Authorization header for a
// currently-valid agent JWT scoped to hostname and bound to the live peer row.
// Expired, wrong-subject, wrong-type, missing-jti, revoked, unverifiable, or
// stale-generation tokens are rejected so a stolen or superseded token cannot
// be exchanged for a fresh one. Fail-closed: any store error or missing store
// denies this method without blocking others.
func (h *Handler) verifyBearerReRegistrationProof(ctx context.Context, r *http.Request, hostname string, peerID int) bool {
	tokenString := auth.ExtractBearerToken(r.Header.Get("Authorization"))
	if tokenString == "" {
		return false
	}
	if h.DashboardStore == nil || h.TokenStore == nil {
		return false
	}
	secretStr, err := h.DashboardStore.GetSecret(ctx, "agent_jwt_secret")
	if err != nil || secretStr == "" {
		return false
	}
	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return []byte(secretStr), nil
	})
	if err != nil || !token.Valid {
		return false
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return false
	}
	if typ, ok := claims["type"].(string); !ok || typ != "agent" {
		return false
	}
	sub, ok := claims["sub"].(string)
	if !ok || sub != fmt.Sprintf("host-%s", hostname) {
		return false
	}
	// A token that verifies for this hostname is still insufficient if it
	// belongs to a previous peer generation: deletion revokes its jti, and
	// this live-row comparison also rejects a token that was never revoked
	// but no longer matches the peer's stored credential.
	peer, err := h.PeerStore.GetPeerByID(ctx, peerID)
	if err != nil {
		return false
	}
	if peer.AgentToken.Valid && peer.AgentToken.String != "" &&
		subtle.ConstantTimeCompare([]byte(tokenString), []byte(peer.AgentToken.String)) != 1 {
		return false
	}
	jti, ok := claims["jti"].(string)
	if !ok || jti == "" {
		return false
	}
	revCtx, cancel := context.WithTimeout(ctx, constants.RevocationCheckTimeout)
	defer cancel()
	revoked, err := h.TokenStore.IsTokenRevoked(revCtx, jti)
	if err != nil || revoked {
		return false
	}
	return true
}

// verifyAgentKeyProof compares the presented agent_key against the stored
// value in constant time. Empty stored keys never match. Oversized presented
// values (production keys are fixed 42 chars) are rejected before DB lookup
// so a 1MB body cannot trigger GetPeerByID plus a large ConstantTimeCompare.
func (h *Handler) verifyAgentKeyProof(ctx context.Context, presented string, peerID int) (bool, error) {
	if presented == "" {
		return false, nil
	}
	if len(presented) > agentKeyMaxLen {
		return false, nil
	}
	peer, err := h.PeerStore.GetPeerByID(ctx, peerID)
	if err != nil {
		return false, fmt.Errorf("lookup peer for agent_key proof: %w", err)
	}
	if peer.AgentKey == "" {
		return false, nil
	}
	if len(presented) != len(peer.AgentKey) {
		return false, nil
	}
	if subtle.ConstantTimeCompare([]byte(presented), []byte(peer.AgentKey)) != 1 {
		return false, nil
	}
	return true, nil
}

// verifyHMACReRegistrationProof verifies hex(HMAC-SHA256(stored HMAC key,
// "runic-re-register:<hostname>:<timestamp>")) with a bounded skew window.
// Hex decoding uses hmac.Equal for constant-time comparison. Timestamps
// outside the skew, empty stored keys, and undecodable signatures fail.
// Malformed signatures (non-64-char or non-hex) are rejected before DB lookup
// so a 1MB body cannot trigger GetPeerHMACKey plus large hex.DecodeString
// work.
func (h *Handler) verifyHMACReRegistrationProof(ctx context.Context, input *models.AgentRegisterRequest, hostname string, peerID int) (bool, error) {
	ts := input.HMACProofTimestamp
	sig := input.HMACProofSignature
	if ts == 0 || sig == "" {
		return false, nil
	}
	if len(sig) != hmacProofSignatureLen {
		return false, nil
	}
	sigBytes, err := hex.DecodeString(sig)
	if err != nil {
		return false, nil
	}
	now := time.Now().Unix()
	skew := int64(reRegistrationHMACProofSkew.Seconds())
	if ts < now-skew || ts > now+skew {
		return false, nil
	}
	storedKey, err := h.PeerStore.GetPeerHMACKey(ctx, peerID)
	if err != nil {
		return false, fmt.Errorf("fetch HMAC key for proof: %w", err)
	}
	if storedKey == "" {
		return false, nil
	}
	mac := hmac.New(sha256.New, []byte(storedKey))
	mac.Write([]byte(models.ReRegistrationHMACProofMessage(hostname, ts)))
	expBytes := mac.Sum(nil)
	if !hmac.Equal(sigBytes, expBytes) {
		return false, nil
	}
	return true, nil
}

func (h *Handler) reRegisterExistingPeer(ctx context.Context, input *models.AgentRegisterRequest, existingID int) (string, string, error) {
	if err := validateAllIPs(input.AllIPs); err != nil {
		return "", "", common.NewHTTPError(http.StatusBadRequest, err.Error())
	}

	newToken, err := generateAgentToken(ctx, h.DashboardStore, input.Hostname)
	if err != nil {
		return "", "", fmt.Errorf("generate agent token: %w", err)
	}

	existingHMACKey, err := h.PeerStore.GetPeerHMACKey(ctx, existingID)
	if err != nil {
		return "", "", fmt.Errorf("fetch existing HMAC key: %w", err)
	}

	if err := h.PeerStore.UpdatePeerReRegistration(ctx, existingID, newToken, input.AgentVersion, input.HasDocker, input.HasIPSet); err != nil {
		return "", "", fmt.Errorf("update peer re-registration: %w", err)
	}

	if len(input.AllIPs) > 0 {
		if validIPs := filterValidIPs(input.AllIPs); len(validIPs) > 0 {
			if err := h.PeerStore.UpsertPeerIPs(ctx, existingID, validIPs, input.IP); err != nil {
				runiclog.Warn("failed to upsert peer IPs during re-registration", "error", err, "peer_id", existingID)
			}
		}
	}

	return newToken, existingHMACKey, nil
}

func (h *Handler) RegisterAgent(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB limit

	var input models.AgentRegisterRequest

	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			common.RespondError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		common.RespondError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	sanitizedHostname, modified := models.SanitizeReRegistrationHostname(input.Hostname)
	if modified {
		runiclog.Warn("hostname was sanitized during registration", "original_length", len(input.Hostname), "sanitized_length", len(sanitizedHostname))
	}
	input.Hostname = sanitizedHostname

	sanitizedIP, modified := alerts.SanitizeAlertInput(input.IP, 45)
	if modified {
		runiclog.Warn("ip was sanitized during registration", "original_length", len(input.IP), "sanitized_length", len(sanitizedIP))
	}
	input.IP = sanitizedIP

	if input.Hostname == "" {
		common.RespondError(w, http.StatusBadRequest, "hostname required")
		return
	}

	// Agent register IP contract: single interface address, plain-IP-only
	// (CIDR rejected via ValidatePlainIP). Manual peer ip_address fields
	// accept plain-or-CIDR via ValidatePeerCIDR; agent telemetry must never
	// carry ranges.
	if input.IP != "" && common.ValidatePlainIP(input.IP) != nil {
		common.RespondError(w, http.StatusBadRequest, "invalid IP address")
		return
	}

	// Bound the DB section so a stalled database cannot hold the handler (and
	// its 1MB body) open indefinitely.
	ctx, cancel := runiccommon.WithHandlerTimeout(r.Context())
	defer cancel()

	existingID, isManual, err := h.PeerStore.GetPeerAuthStatusByHostname(ctx, input.Hostname)

	if errors.Is(err, sql.ErrNoRows) {
		_, agentToken, hmacKey, agentKey, err := h.registerNewPeer(ctx, &input, w)
		if err != nil {
			var httpErr *common.HTTPError
			if errors.As(err, &httpErr) {
				common.RespondError(w, httpErr.StatusCode, httpErr.Message)
				return
			}
			runiclog.Error("failed to register new peer", "error", err)
			common.InternalError(w)
			return
		}

		hostID := fmt.Sprintf("host-%s", input.Hostname)
		common.RespondJSON(w, http.StatusCreated, map[string]interface{}{
			"host_id":                hostID,
			"token":                  agentToken,
			"pull_interval_seconds":  86400,
			"current_bundle_version": "",
			"hmac_key":               hmacKey,
			"agent_key":              agentKey,
		})

		if h.AlertService != nil {
			safeHostname, _ := alerts.SanitizeAlertInput(input.Hostname, 0)
			if peerID, getPeerErr := h.PeerStore.GetPeerIDByHostname(ctx, input.Hostname); getPeerErr == nil {
				if err := h.AlertService.TriggerAlert(ctx, &alerts.AlertEvent{
					Type:     alerts.AlertTypeNewPeer,
					PeerID:   peerID,
					PeerName: safeHostname,
					Subject:  fmt.Sprintf("New Peer Registered: %s", safeHostname),
					Metadata: map[string]interface{}{
						"hostname":      safeHostname,
						"ip_address":    input.IP,
						"os_type":       input.OSType,
						"agent_version": input.AgentVersion,
					},
				}); err != nil {
					runiclog.Error("failed to trigger new peer alert", "error", err, "hostname", input.Hostname)
				}
			}
		}
		return
	} else if err != nil {
		runiclog.Error("database error checking hostname error", "error", err)
		common.InternalError(w)
		return
	}

	// Manual peers have no agent, so no re-registration method may succeed
	// for them: bearer, agent_key, HMAC proof, and registration token are
	// all rejected. The rejection happens before the token claim below so a
	// valid single-use registration token is not burned by the attempt. Use
	// the same generic messages as the unknown-host path to avoid turning
	// this guard into an existence oracle.
	if isManual {
		runiclog.Warn("rejected agent re-registration for manual peer", "hostname", input.Hostname, "peer_id", existingID)
		if input.RegistrationToken == "" {
			common.RespondError(w, http.StatusUnauthorized, "registration token required")
		} else {
			common.RespondError(w, http.StatusUnauthorized, "invalid registration token")
		}
		return
	}

	// Existing host: require proof of possession (valid agent JWT, stored
	// agent_key, or HMAC proof) or a fresh single-use registration token.
	// Non-destructive proofs are tried first so a valid token presented
	// alongside a valid proof is preserved; the token method atomically
	// claims the token before the re-registration update below. The HMAC
	// key is only returned to authorized callers; unauthenticated callers
	// use the authenticated rotation flow instead.
	authorized, method, err := h.authorizeReRegistration(ctx, r, &input, existingID, input.Hostname)
	if err != nil {
		runiclog.Error("failed to authorize re-registration", "error", err)
		common.InternalError(w)
		return
	}
	if !authorized {
		// Close the hostname-existence oracle: identical 401 messages to the
		// new-peer path for the same token presence, never revealing whether
		// the hostname exists and never disclosing key material.
		if input.RegistrationToken == "" {
			common.RespondError(w, http.StatusUnauthorized, "registration token required")
		} else {
			common.RespondError(w, http.StatusUnauthorized, "invalid registration token")
		}
		return
	}

	runiclog.Info("agent re-registration authorized", "hostname", input.Hostname, "peer_id", existingID, "method", method)

	// Atomically claim the single-use registration token before the
	// re-registration update so two concurrent requests with the same token
	// cannot both succeed: ConsumeRegistrationToken is a single atomic
	// UPDATE ... WHERE used_at IS NULL AND is_revoked = 0, so the second
	// claim sees zero rows and fails with 401 without reaching the update.
	// Validation runs before the claim so a 400 does not burn the token;
	// a DB failure after a successful claim burns the token and surfaces
	// as 500, requiring a fresh token. Non-destructive methods
	// (bearer/agent_key/hmac_proof) never consume a token, so a valid token
	// presented alongside a valid proof is preserved for future use.
	if method == "registration_token" {
		if len(input.RegistrationToken) > registrationTokenMaxLen {
			common.RespondError(w, http.StatusUnauthorized, "invalid registration token")
			return
		}
		if err := validateAllIPs(input.AllIPs); err != nil {
			common.RespondError(w, http.StatusBadRequest, err.Error())
			return
		}
		consumed, err := h.ConsumeRegistrationToken(ctx, input.RegistrationToken, input.Hostname)
		if err != nil {
			runiclog.Error("failed to consume registration token before re-registration", "error", err, "peer_id", existingID)
			common.InternalError(w)
			return
		}
		if !consumed {
			// Token revoked or concurrently consumed between peek and claim.
			common.RespondError(w, http.StatusUnauthorized, "invalid registration token")
			return
		}
	}

	newToken, existingHMACKey, err := h.reRegisterExistingPeer(ctx, &input, existingID)
	if err != nil {
		var httpErr *common.HTTPError
		if errors.As(err, &httpErr) {
			common.RespondError(w, httpErr.StatusCode, httpErr.Message)
			return
		}
		runiclog.Error("failed to re-register existing peer", "error", err)
		common.InternalError(w)
		return
	}

	hostID := fmt.Sprintf("host-%s", input.Hostname)
	resp := map[string]interface{}{
		"host_id":                hostID,
		"token":                  newToken,
		"pull_interval_seconds":  86400,
		"current_bundle_version": "",
		"hmac_key":               existingHMACKey,
	}
	// Bootstrap old fleet that never received an agent key: return the stored
	// agent key only for a fresh single-use registration token. The HMAC proof
	// path deliberately omits agent_key — possessing the current HMAC key must
	// not disclose the longer-lived agent key (an actor who obtained new HMAC
	// material through rotation could otherwise mint agent tokens).
	if method == "registration_token" {
		if peer, lookupErr := h.PeerStore.GetPeerByID(ctx, existingID); lookupErr != nil {
			runiclog.Error("failed to lookup stored agent key for re-registration bootstrap", "error", lookupErr, "peer_id", existingID)
		} else if peer.AgentKey != "" {
			resp["agent_key"] = peer.AgentKey
		}
	}
	common.RespondJSON(w, http.StatusOK, resp)
}

func (h *Handler) GetBundle(w http.ResponseWriter, r *http.Request) {
	_, serverID, ok := h.getHostIDFromContext(w, r)
	if !ok {
		return
	}

	ifNoneMatch := r.Header.Get("If-None-Match")

	var bundle models.RuleBundleRow
	bundle, err := h.PeerStore.GetLatestBundle(r.Context(), serverID)

	if errors.Is(err, sql.ErrNoRows) {
		common.RespondError(w, http.StatusNotFound, "no bundle found")
		return
	} else if err != nil {
		runiclog.Error("failed to fetch bundle error", "error", err)
		common.InternalError(w)
		return
	}

	w.Header().Set("ETag", bundle.Version)
	if ifNoneMatch == bundle.Version {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	common.RespondJSON(w, http.StatusOK, map[string]interface{}{
		"version":        bundle.Version,
		"version_number": bundle.VersionNumber,
		"rules":          bundle.RulesContent,
		"hmac":           bundle.HMAC,
	})
}

func (h *Handler) Heartbeat(w http.ResponseWriter, r *http.Request) {
	_, serverID, ok := h.getHostIDFromContext(w, r)
	if !ok {
		return
	}

	// Limit request body size to prevent slowloris attacks
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB limit

	var input struct {
		BundleVersionApplied string   `json:"bundle_version_applied"`
		UptimeSeconds        float64  `json:"uptime_seconds"`
		Load1m               float64  `json:"load_1m"`
		AgentVersion         string   `json:"agent_version"`
		HasIPSet             *bool    `json:"has_ipset"`
		AllIPs               []string `json:"all_ips"`
		LastUpdateError      string   `json:"last_update_error"`
	}

	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		if errors.Is(err, io.EOF) {
			// Empty body (e.g., agent smoke test with no payload): treat as
			// zero-value input. Length and IP validation below still applies.
		} else {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				common.RespondError(w, http.StatusRequestEntityTooLarge, "request body too large")
				return
			}
			common.RespondError(w, http.StatusBadRequest, "invalid JSON")
			return
		}
	}

	if len(input.AgentVersion) > maxVersionLen {
		common.RespondError(w, http.StatusBadRequest, fmt.Sprintf("agent_version too large: %d bytes (max %d)", len(input.AgentVersion), maxVersionLen))
		return
	}
	if len(input.BundleVersionApplied) > maxVersionLen {
		common.RespondError(w, http.StatusBadRequest, fmt.Sprintf("bundle_version_applied too large: %d bytes (max %d)", len(input.BundleVersionApplied), maxVersionLen))
		return
	}
	// last_update_error is truncated for logging so an oversized value cannot
	// bloat logs or fail the heartbeat itself.
	lastUpdateErr := runiccommon.TruncateString(input.LastUpdateError, 1024)
	if err := validateAllIPs(input.AllIPs); err != nil {
		common.RespondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Best-effort: record the heartbeat and capture the previously stored
	// agent version. The store pre-reads outside any transaction and issues a
	// single auto-commit UPDATE with SQLITE_BUSY retry, so concurrent writers
	// (OfflineDetector UPDATE peers, SaveBundle INSERT) never meet a
	// lock-upgrade deadlock. Failures here must not fail the heartbeat itself:
	// the handler always answers 200 and the applied bundle version is either
	// recorded via COALESCE(NULLIF) or explicitly logged with peer_id below.
	ctx, cancel := runiccommon.WithHandlerTimeout(r.Context())
	defer cancel()
	// Detached must-succeed write contexts: the 5s handler deadline races the
	// 5s SQLite busy_timeout, so the final heartbeat UPDATE and SyncPeerIPs
	// run detached from request cancellation with their own 15s bounds. Each
	// gets a fresh heartbeatFinalizeCtx (one full BusyRetryAttempts cycle of
	// up to ~15s) so heartbeat contention cannot starve IP sync on a single
	// shared deadline. A nil HasIPSet preserves the stored has_ipset via
	// COALESCE(?, has_ipset), so smoke (POST "{}") and empty heartbeats
	// cannot erase ipset capability.
	writeCtx, writeCancel := heartbeatFinalizeCtx(ctx)
	defer writeCancel()

	prevHostname := ""
	prevVersion := ""
	prevKnown := false
	var heartbeatErr error
	if hostname, ver, known, err := h.PeerStore.UpdatePeerHeartbeatWithPrev(writeCtx, serverID, input.AgentVersion, input.BundleVersionApplied, input.HasIPSet); err != nil {
		heartbeatErr = err
		runiclog.Error("failed to update heartbeat", "error", heartbeatErr, "peer_id", serverID, "bundle_version_applied", input.BundleVersionApplied)
	} else {
		prevHostname = hostname
		if ver.Valid {
			prevVersion = ver.String
		}
		prevKnown = known
		// The applied bundle version is recorded via COALESCE(NULLIF): an
		// empty report preserves the stored value. Log the applied value at
		// debug scope with peer_id when the write succeeds so a missing
		// confirmation is auditable without failing the heartbeat.
		if input.BundleVersionApplied != "" {
			runiclog.Debug("heartbeat: bundle version applied recorded", "peer_id", serverID, "bundle_version_applied", input.BundleVersionApplied)
		}
	}

	// Record agent version changes only (no duplicate spam): when the
	// reported version is non-empty, differs from the stored value, and both
	// the pre-read and the heartbeat update succeeded. This is the
	// confirmation signal for agent self-update fan-out. firewall_logs is
	// firewall traffic only (IN/OUT); Runic activity lives in alert_history,
	// so version changes are logged only and never written to firewall_logs.
	if prevKnown && heartbeatErr == nil && input.AgentVersion != "" && input.AgentVersion != prevVersion {
		runiclog.Info("heartbeat: agent version change recorded", "peer_id", serverID, "hostname", prevHostname, "previous_version", prevVersion, "agent_version", input.AgentVersion)
	}

	if lastUpdateErr != "" {
		runiclog.Warn("heartbeat: agent reported last update error", "peer_id", serverID, "hostname", prevHostname, "error", lastUpdateErr)
	}

	if len(input.AllIPs) > 0 {
		if validIPs := filterValidIPs(input.AllIPs); len(validIPs) > 0 {
			// Fresh budget for IP sync: a new detached context so the
			// multi-statement SyncPeerIPs (each statement retries busy) does
			// not share the heartbeat UPDATE deadline. Best-effort:
			// failures only warn and never fail the heartbeat.
			syncCtx, syncCancel := heartbeatFinalizeCtx(ctx)
			defer syncCancel()
			if primaryIP, err := h.PeerStore.GetPeerPrimaryIP(syncCtx, serverID); err == nil {
				if _, err := h.PeerStore.SyncPeerIPs(syncCtx, serverID, validIPs, primaryIP); err != nil {
					runiclog.Warn("failed to sync peer IPs during heartbeat", "error", err, "peer_id", serverID)
				}
			}
		}
	}

	common.RespondJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

func (h *Handler) SubmitLogs(w http.ResponseWriter, r *http.Request) {
	_, serverID, ok := h.getHostIDFromContext(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB limit

	var input struct {
		Events []LogEvent `json:"events"`
	}

	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			common.RespondError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		common.RespondError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if len(input.Events) > maxLogEventsPerRequest {
		common.RespondError(w, http.StatusBadRequest, fmt.Sprintf("too many events: %d (max %d)", len(input.Events), maxLogEventsPerRequest))
		return
	}

	// Bound the DB section so a stalled logs database cannot hold the
	// handler (and its 1MB body) open indefinitely.
	ctx, cancel := runiccommon.WithHandlerTimeout(r.Context())
	defer cancel()

	peerHostname, err := h.PeerStore.GetPeerHostname(ctx, serverID)
	if err != nil {
		runiclog.Error("failed to lookup peer hostname", "error", err, "peer_id", serverID)
		// Continue with empty hostname - better to insert logs than fail completely
		peerHostname = ""
	}

	accepted := 0
	skipped := 0

	for i := range input.Events {
		ev := &input.Events[i]
		if valid, reason := ev.Validate(); !valid {
			runiclog.Warn("skipping invalid log event", "reason", runiccommon.TruncateString(reason, maxLoggedReasonLen))
			skipped++
			continue
		}

		// Empty timestamps pass Validate but cannot be windowed, so normalize
		// here and skip anything the canonical UTC storage form cannot
		// represent, including values beyond the future skew bound.
		normalizedTimestamp, tsErr := runiccommon.NormalizeFirewallTimestamp(ev.Timestamp, time.Now())
		if tsErr != nil {
			runiclog.Warn("skipping log event with invalid timestamp", "peer_id", serverID, "reason", runiccommon.TruncateString(tsErr.Error(), maxLoggedReasonLen))
			skipped++
			continue
		}

		// Live consumers receive time.Time, so parse the canonical storage form
		// back into the instant it represents. A failure skips the event instead
		// of broadcasting the zero time.
		ts, parseErr := time.ParseInLocation(runiccommon.FirewallTimestampLayout, normalizedTimestamp, time.UTC)
		if parseErr != nil {
			runiclog.Warn("skipping log event with unparseable canonical timestamp", "peer_id", serverID, "reason", runiccommon.TruncateString(parseErr.Error(), maxLoggedReasonLen))
			skipped++
			continue
		}

		// Note: Logs DB schema uses different column names than main DB
		err := h.DashboardStore.InsertFirewallLog(ctx, &store.FirewallLogEntry{
			PeerID:       fmt.Sprintf("%d", serverID),
			PeerHostname: peerHostname,
			Timestamp:    normalizedTimestamp,
			EventType:    ev.Direction,
			SrcIP:        ev.SrcIP,
			DstIP:        ev.DstIP,
			Protocol:     ev.Protocol,
			SrcPort:      ev.SrcPort,
			DstPort:      ev.DstPort,
			Action:       ev.Action,
			RawLine:      ev.RawLine,
		})
		if err != nil {
			runiclog.Error("failed to insert log event", "error", err)
			skipped++
			continue
		}
		accepted++

		event := models.LogEvent{
			PeerID:       serverID,
			PeerHostname: peerHostname,
			Timestamp:    ts,
			Action:       ev.Action,
			SrcIP:        ev.SrcIP,
			DstIP:        ev.DstIP,
			Protocol:     ev.Protocol,
		}
		if hub := LogHubFromContext(r.Context()); hub != nil {
			hub.Broadcast(&event)
		}
	}

	common.RespondJSON(w, http.StatusOK, map[string]interface{}{
		"accepted": accepted,
		"skipped":  skipped,
	})
}

func (h *Handler) ConfirmBundleApplied(w http.ResponseWriter, r *http.Request) {
	_, serverID, ok := h.getHostIDFromContext(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB limit

	var input struct {
		Version   string `json:"version"`
		AppliedAt string `json:"applied_at"`
	}

	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			common.RespondError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		common.RespondError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if strings.TrimSpace(input.Version) == "" {
		common.RespondError(w, http.StatusBadRequest, "version required")
		return
	}
	if len(input.Version) > maxVersionLen {
		common.RespondError(w, http.StatusBadRequest, fmt.Sprintf("version too large: %d bytes (max %d)", len(input.Version), maxVersionLen))
		return
	}

	appliedAt := input.AppliedAt
	if appliedAt == "" {
		appliedAt = time.Now().UTC().Format(time.RFC3339)
	}

	// Wrap both DB calls in a transaction to prevent partial state on crash
	ctx, cancel := runiccommon.WithHandlerTimeout(r.Context())
	defer cancel()
	err := db.RunInTx(ctx, h.beginner, func(ctx context.Context, tx *sql.Tx) error {
		if err := h.PeerStore.UpdateBundleAppliedAtTx(ctx, tx, serverID, input.Version, appliedAt); err != nil {
			return fmt.Errorf("update bundle applied_at: %w", err)
		}
		if err := h.PeerStore.UpdatePeerBundleVersionTx(ctx, tx, serverID, input.Version); err != nil {
			return fmt.Errorf("update peer bundle version: %w", err)
		}
		return nil
	})
	if err != nil {
		runiclog.Error("failed to confirm bundle apply in transaction", "error", err)
		common.InternalError(w)
		return
	}

	common.RespondJSON(w, http.StatusOK, map[string]string{"status": "confirmed"})
}

// MakeHandleSSEventsHandler creates the SSE handler. This is the preferred way to create the SSE handler as it avoids context propagation issues.
func (h *Handler) MakeHandleSSEventsHandler(hub SSEBroadcaster) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hostID, _, ok := h.getHostIDFromContext(w, r)
		if !ok {
			runiclog.Error("makeHandleSSEventsHandler: failed to get host_id from context")
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("Transfer-Encoding", "chunked")

		if hub == nil {
			common.RespondError(w, http.StatusInternalServerError, "SSE hub unavailable")
			return
		}
		ch := hub.Register(hostID)
		defer hub.Unregister(hostID)

		flusher, ok := w.(http.Flusher)
		if !ok {
			common.RespondError(w, http.StatusInternalServerError, "SSE not supported")
			return
		}

		ticker := time.NewTicker(constants.SSEKeepaliveInterval)
		defer ticker.Stop()

		if _, err := fmt.Fprintf(w, ": agent connected\n\n"); err != nil {
			return
		}
		flusher.Flush()

		for {
			select {
			case msg, ok := <-ch:
				if !ok {
					return
				}
				// Revalidate before every delivered event so a credential
				// revoked after the handshake stops receiving agent events.
				if !h.agentStreamStillValid(r.Context()) {
					return
				}
				if _, err := fmt.Fprintf(w, "%s", msg); err != nil {
					return
				}
				flusher.Flush()

			case <-ticker.C:
				// Revalidate on the keepalive tick too, closing streams that
				// went stale while no events were flowing.
				if !h.agentStreamStillValid(r.Context()) {
					return
				}
				if _, err := fmt.Fprintf(w, ": keepalive\n\n"); err != nil {
					return
				}
				flusher.Flush()

			case <-r.Context().Done():
				return
			}
		}
	}
}

func (h *Handler) AgentCheckRotation(w http.ResponseWriter, r *http.Request) {
	hostID, serverID, ok := h.getHostIDFromContext(w, r)
	if !ok {
		return
	}

	rotationToken, err := h.PeerStore.GetPeerRotationToken(r.Context(), serverID)

	if errors.Is(err, sql.ErrNoRows) {
		common.RespondError(w, http.StatusNotFound, "peer not found")
		return
	}
	if err != nil {
		runiclog.Error("failed to check rotation token error", "error", err)
		common.RespondError(w, http.StatusInternalServerError, "database error")
		return
	}

	if !rotationToken.Valid || rotationToken.String == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	common.RespondJSON(w, http.StatusOK, map[string]string{
		"rotation_token": rotationToken.String,
		"host_id":        hostID,
	})
}

// SubmitBackup handles the agent's pre-Runic iptables backup. The agent posts its pre-Runic iptables backup and ipset data for import processing.
func (h *Handler) SubmitBackup(w http.ResponseWriter, r *http.Request) {
	_, serverID, ok := h.getHostIDFromContext(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 10<<20) // 10MB limit (iptables backup can be large)

	var input struct {
		IPTablesBackup string `json:"iptables_backup"`
		IPSetList      string `json:"ipset_list"`
	}

	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			common.RespondError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		common.RespondError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	if input.IPTablesBackup == "" {
		common.RespondError(w, http.StatusBadRequest, "iptables_backup is required")
		return
	}

	ctx := r.Context()

	sessionID, err := h.ImportStore.SubmitBackupSession(ctx, int64(serverID), input.IPTablesBackup, input.IPSetList)
	if err != nil {
		runiclog.Error("failed to submit backup session", "error", err, "peer_id", serverID)
		common.InternalError(w)
		return
	}

	// After the transaction commits, call ParseSession to parse the backup data,
	// This runs outside the transaction to avoid holding locks during parsing.
	if err := h.DashboardStore.ParseBackupSession(ctx, sessionID); err != nil {
		// Log the error but still return 200 — the data is saved, user can retry parse
		runiclog.Warn("parseSession failed after backup submit", "error", err, "session_id", sessionID, "peer_id", serverID)
	}

	common.RespondJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// AgentTestKey handles POST /api/v1/agent/test-key (requires agent JWT auth)
func (h *Handler) AgentTestKey(w http.ResponseWriter, r *http.Request) {
	_, serverID, ok := h.getHostIDFromContext(w, r)
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1MB limit

	var input struct {
		Message   string `json:"message"`
		Signature string `json:"signature"`
	}

	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			common.RespondError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return
		}
		common.RespondError(w, http.StatusBadRequest, "invalid JSON")
		return
	}

	hmacKey, err := h.PeerStore.GetPeerHMACKey(r.Context(), serverID)

	if errors.Is(err, sql.ErrNoRows) {
		common.RespondError(w, http.StatusNotFound, "peer not found")
		return
	}
	if err != nil {
		runiclog.Error("failed to get HMAC key error", "error", err)
		common.RespondError(w, http.StatusInternalServerError, "database error")
		return
	}

	mac := hmac.New(sha256.New, []byte(hmacKey))
	mac.Write([]byte(input.Message))
	expected := hex.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(input.Signature), []byte(expected)) {
		common.RespondError(w, http.StatusUnauthorized, "invalid signature")
		return
	}

	common.RespondJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}
