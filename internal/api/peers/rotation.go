package peers

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"runic/internal/api/common"
	"runic/internal/api/middleware"
	"runic/internal/auth"
	runiccommon "runic/internal/common"
	"runic/internal/db"
)

// Rate limiters for rotation endpoints
var (
	rotateKeyRateLimiter       = middleware.NewRateLimiter(10, time.Minute)
	confirmRotationRateLimiter = middleware.NewRateLimiter(20, time.Minute)
)

func StopRotationRateLimiters() {
	rotateKeyRateLimiter.Stop()
	confirmRotationRateLimiter.Stop()
}

func generateRotationToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func generateHMACKey() (string, error) {
	return runiccommon.GenerateHMACKey()
}

func parseSQLiteDatetime(s string) (time.Time, error) {
	t, err := time.Parse("2006-01-02 15:04:05", s)
	if err == nil {
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

func parseHostID(hostID string) string {
	hostname := hostID
	if len(hostname) > 5 && hostID[:5] == "host-" {
		hostname = hostname[5:]
	}
	return hostname
}

func (h *Handler) RotatePeerKey(w http.ResponseWriter, r *http.Request) {
	// Rotation is admin-only: the replacement HMAC key can be exchanged for an
	// agent token through the HMAC-proof re-registration path, so an editor
	// must never receive new key material. The route is also registered on the
	// admin subrouter; this check keeps the handler safe if that changes.
	if auth.RoleFromContext(r.Context()) != "admin" {
		common.RespondError(w, http.StatusForbidden, "forbidden")
		return
	}

	peerID, err := common.ParseIDParam(r, "id")
	if err != nil {
		common.RespondError(w, http.StatusBadRequest, "invalid peer ID")
		return
	}

	peer, err := h.Store.GetPeerByID(r.Context(), peerID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			common.RespondError(w, http.StatusNotFound, "peer not found")
			return
		}
		common.RespondError(w, http.StatusInternalServerError, "failed to query peer")
		return
	}
	// Manual peers have no agent to consume the replacement key, and the
	// admin response carries HMAC material that must never be issued for
	// them.
	if peer.IsManual {
		common.RespondError(w, http.StatusBadRequest, "cannot rotate keys for a manual peer")
		return
	}

	hostname := peer.Hostname
	rotationToken, _, err := h.Store.GetPeerRotationState(r.Context(), hostname)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			common.RespondError(w, http.StatusNotFound, "peer not found")
			return
		}
		common.RespondError(w, http.StatusInternalServerError, "failed to query peer")
		return
	}

	newHMACKey, err := generateHMACKey()
	if err != nil {
		common.RespondError(w, http.StatusInternalServerError, "failed to generate HMAC key")
		return
	}
	token, err := generateRotationToken()
	if err != nil {
		common.RespondError(w, http.StatusInternalServerError, "failed to generate rotation token")
		return
	}

	if rotationToken != "" {
		lastRotatedAt, err := h.Store.GetHMACKeyLastRotatedAt(r.Context(), peerID)
		if err != nil {
			common.RespondError(w, http.StatusInternalServerError, "failed to query peer rotation state")
			return
		}
		if lastRotatedAt.Valid {
			rotationTime, parseErr := parseSQLiteDatetime(lastRotatedAt.String)
			if parseErr == nil && time.Since(rotationTime) < 5*time.Minute {
				common.RespondJSON(w, http.StatusOK, map[string]interface{}{
					"peer_id":        peerID,
					"hostname":       hostname,
					"rotation_token": rotationToken,
					"message":        "Rotation already in progress. Use the existing rotation token.",
				})
				return
			}
		}
	}

	err = h.Store.StartKeyRotation(r.Context(), hostname, newHMACKey, token)
	if err != nil {
		common.RespondError(w, http.StatusInternalServerError, "failed to update peer")
		return
	}

	slog.Info("HMAC key rotated by admin",
		"peer_id", peerID,
		"hostname", hostname,
		"action", "rotate_key",
	)

	common.RespondJSON(w, http.StatusOK, map[string]interface{}{
		"peer_id":        peerID,
		"hostname":       hostname,
		"new_hmac_key":   newHMACKey,
		"rotation_token": token,
		"rotated_at":     time.Now().UTC().Format(time.RFC3339),
		"message":        "Key rotated successfully. Provide the rotation token to the agent to complete rotation.",
	})
}

// lookupRotationToken validates a rotation token for hostname without
// consuming it. The agent retrieves the replacement key, tests it, and then
// presents the same token to confirm; confirmation consumes the token
// atomically. An expired token is cleared so it cannot be retried.
func (h *Handler) lookupRotationToken(ctx context.Context, hostname, token string) (int, string, bool, error) {
	var peerID64 int64
	var newHMACKey string
	var lastRotatedAt sql.NullString
	err := db.RunInTx(ctx, h.beginner, func(ctx context.Context, tx *sql.Tx) error {
		qerr := tx.QueryRowContext(ctx, `			SELECT id, hmac_key, hmac_key_last_rotated_at FROM peers
			WHERE hostname = ? AND hmac_key_rotation_token = ?
		`, hostname, token).Scan(&peerID64, &newHMACKey, &lastRotatedAt)
		if qerr != nil {
			return qerr
		}
		if lastRotatedAt.Valid {
			rotationTime, parseErr := parseSQLiteDatetime(lastRotatedAt.String)
			if parseErr != nil || time.Since(rotationTime) > 5*time.Minute {
				return common.NewHTTPError(http.StatusUnauthorized, "expired rotation token")
			}
		}
		slog.Info("Agent retrieved new HMAC key",
			"peer_id", peerID64,
			"hostname", hostname,
			"action", "retrieve_key",
		)
		return nil
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, "", false, common.NewHTTPError(http.StatusUnauthorized, "invalid rotation token")
		}
		var httpErr *common.HTTPError
		if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusUnauthorized {
			if clearErr := h.Store.ClearRotationToken(ctx, int(peerID64)); clearErr != nil {
				slog.Warn("failed to clear expired rotation token", "error", clearErr)
			}
			return int(peerID64), "", true, err
		}
		return 0, "", false, err
	}
	return int(peerID64), newHMACKey, false, nil
}

func (h *Handler) AgentRotateKey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var input struct {
		HostID        string `json:"host_id"`
		RotationToken string `json:"rotation_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		common.RespondError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	// Rate limit keyed on RemoteAddrIP (TCP peer, port-stripped),
	// ignoring X-Forwarded-For/X-Real-IP so header rotation cannot yield
	// a fresh bucket per guess and brute-force rotation tokens on direct
	// exposure. See common.RemoteAddrIP and middleware.StrictMiddleware.
	// Paired with stripSpoofableProxyHeaders at the route level (see
	// internal/api) so logging also observes the true peer address.
	if rotateKeyRateLimiter.Check(common.RemoteAddrIP(r)) != nil {
		common.RespondError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	if input.HostID == "" || input.RotationToken == "" {
		common.RespondError(w, http.StatusBadRequest, "host_id and rotation_token are required")
		return
	}

	hostname := parseHostID(input.HostID)
	// Manual peers have no agent and must never receive HMAC material. Answer
	// with the same generic rejection as an unknown token so the endpoint does
	// not disclose which hostnames are manual.
	peer, err := h.Store.GetPeerByHostname(r.Context(), hostname)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		common.RespondError(w, http.StatusInternalServerError, "failed to query peer")
		return
	}
	if err == nil && peer.IsManual {
		common.RespondError(w, http.StatusUnauthorized, "invalid rotation token")
		return
	}

	_, newHMACKey, expired, err := h.lookupRotationToken(r.Context(), hostname, input.RotationToken)
	if err != nil {
		var httpErr *common.HTTPError
		if errors.As(err, &httpErr) {
			common.RespondError(w, httpErr.StatusCode, httpErr.Message)
			return
		}
		common.RespondError(w, http.StatusInternalServerError, "failed to process rotation")
		return
	}
	if expired {
		common.RespondError(w, http.StatusUnauthorized, "expired rotation token")
		return
	}

	common.RespondJSON(w, http.StatusOK, map[string]interface{}{
		"new_hmac_key": newHMACKey,
		"message":      "New key retrieved. Apply it and call /agent/confirm-rotation to complete.",
	})
}

func (h *Handler) AgentConfirmRotation(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var input struct {
		HostID        string `json:"host_id"`
		RotationToken string `json:"rotation_token"`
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
	// Rate limit keyed on RemoteAddrIP (TCP peer, port-stripped),
	// ignoring X-Forwarded-For/X-Real-IP so header rotation cannot yield
	// a fresh bucket per guess and enumerate rotation tokens on direct
	// exposure. See common.RemoteAddrIP and middleware.StrictMiddleware.
	// Paired with stripSpoofableProxyHeaders at the route level (see
	// internal/api) so logging also observes the true peer address.
	if confirmRotationRateLimiter.Check(common.RemoteAddrIP(r)) != nil {
		common.RespondError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	if input.HostID == "" {
		common.RespondError(w, http.StatusBadRequest, "host_id is required")
		return
	}

	hostname := parseHostID(input.HostID)
	// This endpoint is public, so the rotation token is the only credential a
	// caller can present. Verify it before revealing any rotation state:
	// unknown hostnames, manual peers, peers without a rotation, and peers with
	// a missing, wrong, or expired token all receive the same generic
	// rejection, otherwise the endpoint becomes a hostname existence oracle.
	peer, err := h.Store.GetPeerByHostname(r.Context(), hostname)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			common.RespondError(w, http.StatusUnauthorized, "invalid rotation token")
			return
		}
		common.RespondError(w, http.StatusInternalServerError, "failed to query peer")
		return
	}
	if peer.IsManual {
		common.RespondError(w, http.StatusUnauthorized, "invalid rotation token")
		return
	}

	rotationToken, _, err := h.Store.GetPeerRotationState(r.Context(), hostname)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			common.RespondError(w, http.StatusUnauthorized, "invalid rotation token")
			return
		}
		common.RespondError(w, http.StatusInternalServerError, "failed to query peer")
		return
	}
	if rotationToken == "" || rotationToken != input.RotationToken {
		if rotationToken != "" && input.RotationToken != "" {
			slog.Warn("Invalid rotation token provided to confirm-rotation", "hostname", hostname)
		}
		common.RespondError(w, http.StatusUnauthorized, "invalid rotation token")
		return
	}

	// Enforce the same token lifetime as the retrieve path. An expired token is
	// rejected with the same generic response so its age is not observable.
	_, lastRotatedAt, err := h.Store.GetPeerIDAndLastRotatedAt(r.Context(), hostname)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			common.RespondError(w, http.StatusUnauthorized, "invalid rotation token")
			return
		}
		common.RespondError(w, http.StatusInternalServerError, "failed to query peer")
		return
	}
	if lastRotatedAt.Valid {
		rotationTime, parseErr := parseSQLiteDatetime(lastRotatedAt.String)
		if parseErr != nil || time.Since(rotationTime) > 5*time.Minute {
			common.RespondError(w, http.StatusUnauthorized, "invalid rotation token")
			return
		}
	}

	err = h.Store.ConfirmRotation(r.Context(), hostname, input.RotationToken)
	if err != nil {
		// A conditional update that no longer matches means the rotation was
		// consumed or replaced between validation and confirmation; answer
		// with the same generic rejection as any other invalid token.
		if errors.Is(err, sql.ErrNoRows) {
			common.RespondError(w, http.StatusUnauthorized, "invalid rotation token")
			return
		}
		common.RespondError(w, http.StatusInternalServerError, "failed to confirm rotation")
		return
	}
	slog.Info("Agent confirmed HMAC key rotation",
		"hostname", hostname,
		"action", "confirm_rotation",
	)
	common.RespondJSON(w, http.StatusOK, map[string]string{
		"status":  "confirmed",
		"message": "Key rotation completed successfully",
	})
}
