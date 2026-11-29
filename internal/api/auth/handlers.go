// Package auth provides authentication handlers.
package auth

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	"github.com/mattn/go-sqlite3"
	"golang.org/x/crypto/bcrypt"

	"runic/internal/api/common"
	"runic/internal/auth"
	runiccommon "runic/internal/common"
	"runic/internal/common/log"
	"runic/internal/db"
	"runic/internal/models"
	"runic/internal/store"
)

// maxRequestBodyBytes caps the size of request bodies decoded from JSON. 1 MiB
// is comfortably above the largest legitimate auth payload (a username +
// password is typically <100 bytes) and well below the limit at which
// pathological clients can pin server resources.
const maxRequestBodyBytes = 1 << 20

// maxUsernameLength caps a login or setup username to the same DNS-name
// maximum enforced by account creation (store.MaxUsernameLength). Account
// creation stores trimmed names, so a request outside the 1-253 byte range can
// never match a user and must not be used to key the failure store or be
// echoed into logs.
const maxUsernameLength = store.MaxUsernameLength

// dummyPasswordHash is a valid bcrypt hash at the production cost (12). The
// login handler compares the submitted password against it when the username
// does not exist so an unknown-user response takes the same bcrypt time as a
// known-user password failure; without it, response timing enumerates accounts.
const dummyPasswordHash = "$2a$12$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234"

// SetupSecretHeader carries the out-of-band secret that proves a first-run
// setup caller can see the server journal. The TCP peer address alone cannot
// prove this: a reverse proxy running on the server host also connects from
// loopback.
const SetupSecretHeader = "X-Runic-Setup-Secret"

// credentialsRequest is the request body shared by the setup and login
// endpoints. Both endpoints accept only a username and password, so a single
// type avoids a redundant pair of structurally identical structs.
type credentialsRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

var (
	isProduction   bool
	isProductionMu sync.Once

	// errSetupAlreadyCompleted is returned inside the setup transaction when users already exist.
	errSetupAlreadyCompleted = errors.New("setup already completed")
)

// UserStore is defined as an interface here for testability.
type UserStore interface {
	CountUsers(ctx context.Context) (int, error)
	CountUsersTx(ctx context.Context, q db.Querier) (int, error)
	CreateUser(ctx context.Context, q db.Querier, username, passwordHash, email, role string) (int64, error)
	GetCredentials(ctx context.Context, username string) (models.UserCredentials, error)
	GetUserByUsername(ctx context.Context, username string) (models.UserRow, error)
}

// TokenStore is the token-revocation subset of *store.TokenStore used by the
// auth handlers. It is an interface so the fail-closed logout and refresh
// paths can be exercised against a store that returns write errors.
type TokenStore interface {
	RevokeToken(ctx context.Context, uniqueID string, expiresAt time.Time, tokenType string) error
	IsTokenRevoked(ctx context.Context, uniqueID string) (bool, error)
	CleanupExpiredTokens(ctx context.Context) error
}

type Handler struct {
	UserStore UserStore
	// TokenStore records and checks token revocations.
	TokenStore TokenStore
	// DBBeginner supports transactions in HandleSetupPOST.
	DBBeginner db.Beginner
	// SetupSecret is the one-time secret required to create the first
	// administrator. It is printed to the server journal (or supplied through
	// the environment) so that a same-host reverse proxy cannot claim the
	// bootstrap administrator merely by connecting from loopback. An empty
	// value disables first-run setup.
	SetupSecret string
}

func NewHandler(userStore UserStore, tokenStore TokenStore, dbBeginner db.Beginner) *Handler {
	return &Handler{UserStore: userStore, TokenStore: tokenStore, DBBeginner: dbBeginner}
}

// normalizeUsername trims surrounding whitespace and enforces the shared
// 1-maxUsernameLength policy. Account creation stores trimmed names, so an
// unnormalized request can never match a user and must be rejected before it
// keys the failure store.
func normalizeUsername(raw string) (string, bool) {
	username := strings.TrimSpace(raw)
	if username == "" || len(username) > maxUsernameLength {
		return "", false
	}
	return username, true
}

// runDummyPasswordComparison performs the same bcrypt work as a real password
// check so an unknown-user login cannot be distinguished by response timing.
func runDummyPasswordComparison(password []byte) {
	_ = bcrypt.CompareHashAndPassword([]byte(dummyPasswordHash), password)
}

// getIsProduction returns whether the app is running in production mode.
// Uses lazy initialization via sync.Once to avoid init()-order issues.
func getIsProduction() bool {
	isProductionMu.Do(func() {
		isProduction = os.Getenv("GO_ENV") != "development"
	})
	return isProduction
}

// expireRefreshCookieAtPath removes a refresh cookie scoped to path. A browser
// keeps one cookie per name and path, so every path the cookie was ever issued
// under must be expired explicitly; otherwise the stale value survives and can
// shadow the current cookie on requests.
func expireRefreshCookieAtPath(w http.ResponseWriter, path string) {
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshTokenCookieName,
		Value:    "",
		Path:     path,
		HttpOnly: true,
		Secure:   getIsProduction(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

func setAuthCookies(w http.ResponseWriter, access, refresh string) {
	// Expire the legacy path before issuing the current cookie so browsers
	// drop the old value instead of sending it alongside the new one. The
	// access token cookie uses SameSite=Strict to defend against CSRF on
	// state-changing API requests. The refresh token cookie keeps SameSite=Lax
	// because the refresh endpoint is reached cross-tab. The refresh value is a
	// signed JWT carrying unique_id, exp, token_type, users.id, and
	// token_version; refresh validates those claims against the live user row
	// and rotates by revoking the old unique_id, so the cookie's safety rests on
	// HttpOnly plus that server-side binding rather than on an opaque value.
	expireRefreshCookieAtPath(w, legacyRefreshTokenCookiePath)
	http.SetCookie(w, &http.Cookie{
		Name:     "runic_access_token",
		Value:    access,
		Path:     "/",
		HttpOnly: true,
		Secure:   getIsProduction(),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   AccessTokenCookieMaxAge,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshTokenCookieName,
		Value:    refresh,
		Path:     RefreshTokenCookiePath,
		HttpOnly: true,
		Secure:   getIsProduction(),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   RefreshTokenCookieMaxAge,
	})
}

func clearAuthCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     "runic_access_token",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   getIsProduction(),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	// Expire the legacy path first so the canonical path is the last refresh
	// cookie in the response.
	expireRefreshCookieAtPath(w, legacyRefreshTokenCookiePath)
	expireRefreshCookieAtPath(w, RefreshTokenCookiePath)
}

// HandleSetupGET handles the setup check. Returns {"needs_setup": true} if no users exist, false otherwise.
func (h *Handler) HandleSetupGET(w http.ResponseWriter, r *http.Request) {
	if h.UserStore == nil {
		common.RespondError(w, http.StatusInternalServerError, "database not initialized")
		return
	}

	// Rate limit check keyed on RemoteAddrIP (TCP peer, port-stripped),
	// ignoring X-Forwarded-For/X-Real-IP so header rotation cannot bypass
	// the per-IP limit on direct exposure. See common.RemoteAddrIP.
	if err := CheckSetupGetRateLimit(common.RemoteAddrIP(r)); err != nil {
		common.RespondError(w, http.StatusTooManyRequests, err.Error())
		return
	}

	ctx, cancel := runiccommon.WithHandlerTimeout(r.Context())
	defer cancel()

	count, err := h.UserStore.CountUsers(ctx)
	if err != nil {
		common.RespondError(w, http.StatusInternalServerError, "failed to check setup status")
		return
	}

	common.RespondJSON(w, http.StatusOK, map[string]bool{"needs_setup": count == 0})
}

// isLoopbackRemote reports whether the request's TCP peer is a loopback
// address. First-run setup uses it to keep the bootstrap administrator on the
// server's own loopback until an account exists.
func isLoopbackRemote(r *http.Request) bool {
	ip := net.ParseIP(common.RemoteAddrIP(r))
	return ip != nil && ip.IsLoopback()
}

// proxyHeadersPresent reports whether an upstream proxy added forwarding
// headers. A same-host reverse proxy reaches the server from loopback, so these
// headers are the only signal that the caller may not be a local operator.
func proxyHeadersPresent(r *http.Request) bool {
	return r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != ""
}

// setupSecretMatches compares the presented first-run setup secret in constant
// time. An unconfigured secret never matches so first-run setup fails closed.
func (h *Handler) setupSecretMatches(r *http.Request) bool {
	if h.SetupSecret == "" {
		return false
	}
	presented := []byte(r.Header.Get(SetupSecretHeader))
	return subtle.ConstantTimeCompare(presented, []byte(h.SetupSecret)) == 1
}

// HandleSetupPOST handles the initial setup. Returns 403 if users already exist.
func (h *Handler) HandleSetupPOST(w http.ResponseWriter, r *http.Request) {
	if h.UserStore == nil {
		common.RespondError(w, http.StatusInternalServerError, "database not initialized")
		return
	}

	// Setup is a browser form endpoint; reject cross-site submissions so a
	// foreign page cannot bootstrap or reconfigure the instance with the
	// victim's browser. Non-browser clients without Origin/Referer pass.
	if !common.SameOriginRequest(r) {
		common.RespondError(w, http.StatusForbidden, "invalid request origin")
		return
	}

	// Record whether an upstream proxy forwarded this request before removing
	// the spoofable headers: the handler needs the signal, but downstream
	// request logging must observe the true TCP peer.
	proxied := proxyHeadersPresent(r)
	r.Header.Del("X-Forwarded-For")
	r.Header.Del("X-Real-IP")

	// Rate limit check keyed on RemoteAddrIP (TCP peer, port-stripped) to
	// prevent enumeration/abuse. X-Forwarded-For/X-Real-IP are ignored so
	// header rotation cannot bypass the limit on direct exposure.
	// POST has a stricter limit than GET since it creates an admin user.
	if err := CheckSetupPostRateLimit(common.RemoteAddrIP(r)); err != nil {
		common.RespondError(w, http.StatusTooManyRequests, err.Error())
		return
	}

	// Bound the request body to defend against slow-loris / memory-exhaustion
	// attacks where an attacker streams a huge payload. The reader will return
	// an error from Decode once the cap is hit.
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)

	var body credentialsRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		common.RespondError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if body.Username == "" || body.Password == "" {
		common.RespondError(w, http.StatusBadRequest, "username and password are required")
		return
	}
	username, ok := normalizeUsername(body.Username)
	if !ok {
		common.RespondError(w, http.StatusBadRequest, "invalid username")
		return
	}
	body.Username = username
	// bcrypt silently truncates input above 72 bytes; rejecting explicitly is
	// cheaper and avoids a misleading hash that does not match the password
	// the user actually submitted.
	if len(body.Password) > 72 {
		common.RespondError(w, http.StatusBadRequest, "password must be 72 bytes or fewer")
		return
	}

	ctx, cancel := runiccommon.WithHandlerTimeout(r.Context())
	defer cancel()

	// Before the first user exists, a single unauthenticated POST here mints a
	// full administrator. Requiring loopback is not enough: a reverse proxy on
	// the same host also connects from loopback. The caller must additionally
	// present the one-time setup secret printed to the server journal at boot.
	// Requests carrying proxy forwarding headers are rejected unless that
	// secret matches, so a proxied bootstrap attempt cannot claim the instance.
	// Once an account exists the transaction below rejects setup regardless of
	// origin or secret.
	if !isLoopbackRemote(r) || !h.setupSecretMatches(r) {
		count, err := h.UserStore.CountUsers(ctx)
		if err != nil {
			common.RespondError(w, http.StatusInternalServerError, "failed to check setup status")
			return
		}
		if count == 0 {
			loopback := isLoopbackRemote(r)
			if proxied {
				log.WarnContext(ctx, "setup rejected from proxied caller before first user", "remote_addr", common.RemoteAddrIP(r), "loopback", loopback)
			} else {
				log.WarnContext(ctx, "setup rejected before first user", "remote_addr", common.RemoteAddrIP(r), "loopback", loopback)
			}
			common.RespondError(w, http.StatusForbidden, "Setup requires the one-time setup secret from the server journal")
			return
		}
	}

	// Hash password
	hash, err := bcrypt.GenerateFromPassword([]byte(body.Password), 12)
	if err != nil {
		common.RespondError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}

	if err := db.RunInTx(ctx, h.DBBeginner, func(ctx context.Context, tx *sql.Tx) error {
		count, countErr := h.UserStore.CountUsersTx(ctx, tx)
		if countErr != nil {
			return countErr
		}
		if count > 0 {
			return errSetupAlreadyCompleted
		}
		_, createErr := h.UserStore.CreateUser(ctx, tx, body.Username, string(hash), "", "admin")
		if createErr != nil {
			var sqliteErr sqlite3.Error
			if errors.As(createErr, &sqliteErr) && sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique {
				return errSetupAlreadyCompleted
			}
			return createErr
		}
		return nil
	}); err != nil {
		if errors.Is(err, errSetupAlreadyCompleted) {
			common.RespondError(w, http.StatusForbidden, "Setup already completed")
			return
		}
		log.ErrorContext(r.Context(), "failed to complete setup", "error", err)
		common.RespondError(w, http.StatusInternalServerError, "failed to complete setup")
		return
	}

	log.InfoContext(r.Context(), "user created", "username", truncateUsernameForLog(body.Username), "remote_addr", common.RemoteAddrIP(r))

	accessToken, refreshToken, err := h.GenerateTokenPair(ctx, body.Username)
	if err != nil {
		common.RespondError(w, http.StatusInternalServerError, "failed to generate tokens")
		return
	}

	h.RespondWithTokens(w, http.StatusCreated, accessToken, refreshToken, body.Username, true)
}

func (h *Handler) HandleLoginPOST(w http.ResponseWriter, r *http.Request) {
	if h.UserStore == nil {
		common.RespondError(w, http.StatusInternalServerError, "database not initialized")
		return
	}

	// Login is a browser form endpoint; reject a foreign Origin/Referer so a
	// cross-site form POST cannot log the victim into an attacker-controlled
	// account (login CSRF). Non-browser clients without either header pass.
	if !common.SameOriginRequest(r) {
		common.RespondError(w, http.StatusForbidden, "invalid request origin")
		return
	}

	// Bound the request body to defend against slow-loris / memory-exhaustion
	// attacks. See HandleSetupPOST for details.
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)

	var body credentialsRequest
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		common.RespondError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if body.Username == "" || body.Password == "" {
		common.RespondError(w, http.StatusBadRequest, "username and password are required")
		return
	}
	// Normalize and cap the username before it keys the failure store or
	// appears in a log line. Account creation stores trimmed names, so an
	// unnormalized or oversized name can never match a real account.
	username, ok := normalizeUsername(body.Username)
	if !ok {
		common.RespondError(w, http.StatusBadRequest, "invalid username")
		return
	}
	body.Username = username
	// bcrypt silently truncates input above 72 bytes; rejecting explicitly
	// avoids both a misleading hash and an attacker burning CPU on a huge
	// payload before we ever call bcrypt.
	if len(body.Password) > 72 {
		common.RespondError(w, http.StatusBadRequest, "password must be 72 bytes or fewer")
		return
	}

	// Rate limit check keyed on the TCP peer IP (RemoteAddrIP, port-stripped)
	// combined with the normalized username inside CheckAndRecordFailure.
	// Proxy headers are deliberately ignored so rotating
	// X-Forwarded-For/X-Real-IP per guess cannot yield a fresh username:IP
	// bucket and bypass the 5-attempt/15-minute lockout on direct exposure.
	// See common.RemoteAddrIP.
	if err := CheckAndRecordFailure(r.Context(), body.Username, common.RemoteAddrIP(r)); err != nil {
		common.RespondError(w, http.StatusTooManyRequests, err.Error())
		return
	}

	ctx, cancel := runiccommon.WithHandlerTimeout(r.Context())
	defer cancel()

	creds, err := h.UserStore.GetCredentials(ctx, body.Username)
	if err != nil {
		// Burn the same bcrypt cost as a wrong password for a real account so
		// response timing does not reveal whether the username exists.
		runDummyPasswordComparison([]byte(body.Password))
		log.WarnContext(r.Context(), "login failed - unknown user", "username", truncateUsernameForLog(body.Username), "remote_addr", common.RemoteAddrIP(r))
		common.RespondError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(creds.PasswordHash), []byte(body.Password)); err != nil {
		log.WarnContext(r.Context(), "login failed - invalid password", "username", truncateUsernameForLog(body.Username), "remote_addr", common.RemoteAddrIP(r))
		common.RespondError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	RecordSuccess(body.Username)
	log.InfoContext(r.Context(), "user authenticated", "username", truncateUsernameForLog(body.Username), "remote_addr", common.RemoteAddrIP(r))

	accessToken, refreshToken, err := h.GenerateTokenPair(ctx, body.Username)
	if err != nil {
		common.RespondError(w, http.StatusInternalServerError, "failed to generate tokens")
		return
	}

	h.RespondWithTokens(w, http.StatusOK, accessToken, refreshToken, body.Username, true)
}

func (h *Handler) HandleLogoutPOST(w http.ResponseWriter, r *http.Request) {
	// Logout is reachable without the auth middleware and acts on the cookies
	// the browser attaches, so a same-site sibling subdomain or another port
	// could otherwise force the victim's session to be revoked. Reject a
	// foreign Origin/Referer; non-browser clients without either header pass.
	if !common.SameOriginRequest(r) {
		common.RespondError(w, http.StatusForbidden, "invalid request origin")
		return
	}

	// Apply the standard handler timeout so a slow revocation store cannot
	// keep the request open indefinitely.
	ctx, cancel := runiccommon.WithHandlerTimeout(r.Context())
	defer cancel()

	// The refresh cookie is scoped to the auth surface so browsers now send it
	// to logout; its jti must be recorded as revoked even when the access token
	// is already expired and absent from the request context, otherwise a
	// copied refresh token could keep minting sessions after the client-side
	// cookie is cleared. Cookie path matching delivers only the current
	// /api/v1/auth cookie to logout: the legacy /api/v1/auth/refresh cookie can
	// reach the refresh endpoint, which is why that helper still scans both
	// paths, but it never arrives here.
	for _, refreshToken := range refreshTokenCookieValues(r) {
		refreshClaims, err := auth.ValidateToken(refreshToken)
		if err != nil || refreshClaims == nil || refreshClaims.TokenType != auth.TokenTypeRefresh {
			continue
		}
		if err := h.TokenStore.RevokeToken(ctx, refreshClaims.UniqueID, refreshClaims.ExpiresAt.Time, "refresh"); err != nil {
			// Fail closed: clearing the cookies while the refresh jti is still
			// valid would let a copied token keep minting sessions. Keep the
			// cookies and report the failure so the client can retry.
			log.ErrorContext(ctx, "failed to revoke refresh token on logout", "error", err)
			common.RespondError(w, http.StatusInternalServerError, "Failed to revoke token")
			return
		}
	}

	// A valid access token is revoked whenever one is present. The public
	// logout route has no auth middleware, so validate the access cookie and
	// Bearer header here and revoke every token found (a stale cookie must not
	// hide a live Bearer token). Each validated token contributes its own
	// expiry, so the hourly cleanup cannot drop a revocation while a
	// long-lived legacy token is still valid.
	refs := accessTokenRefs(r)
	if len(refs) == 0 {
		// No valid access token — treat logout as an idempotent no-op.
		// Clear any stale auth cookies and return success so clients never
		// enter a refresh loop via this endpoint.
		clearAuthCookies(w)
		common.RespondJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
		return
	}

	// Revoke each access token until its own expiry. A fixed TTL shorter than
	// the token's lifetime would let the hourly cleanup drop the entry while a
	// long-lived legacy token is still valid.
	for _, ref := range refs {
		if err := h.TokenStore.RevokeToken(ctx, ref.uniqueID, ref.expiresAt, "access"); err != nil {
			common.RespondError(w, http.StatusInternalServerError, "Failed to revoke token")
			return
		}
	}

	clearAuthCookies(w)

	common.RespondJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

// refreshTokenCookieValues returns every refresh token cookie value on the
// request. A cookie path change leaves browsers holding the same cookie name
// under multiple paths, and Request.Cookie returns only the first, so callers
// must consider all values and ignore stale ones.
func refreshTokenCookieValues(r *http.Request) []string {
	var values []string
	for _, cookie := range r.Cookies() {
		if cookie.Name == RefreshTokenCookieName && cookie.Value != "" {
			values = append(values, cookie.Value)
		}
	}
	return values
}

// accessTokenRef pairs a validated access token's unique ID with the expiry
// its revocation entry must outlive.
type accessTokenRef struct {
	uniqueID  string
	expiresAt time.Time
}

// accessTokenRefs returns every valid access token presented on the access
// cookie or Authorization header, along with the expiry taken from its
// claims. Logout is reachable without the auth middleware, so it validates
// the tokens itself; both sources are checked because a stale cookie must not
// hide a live Bearer token.
func accessTokenRefs(r *http.Request) []accessTokenRef {
	var refs []accessTokenRef
	seen := make(map[string]struct{}, 2)
	add := func(tokenStr string) {
		if tokenStr == "" {
			return
		}
		claims, err := auth.ValidateToken(tokenStr)
		if err != nil || claims == nil || claims.TokenType != auth.TokenTypeAccess || claims.UniqueID == "" {
			return
		}
		if _, ok := seen[claims.UniqueID]; ok {
			return
		}
		seen[claims.UniqueID] = struct{}{}
		refs = append(refs, accessTokenRef{uniqueID: claims.UniqueID, expiresAt: claims.ExpiresAt.Time})
	}
	if cookie, err := r.Cookie("runic_access_token"); err == nil {
		add(cookie.Value)
	}
	add(auth.ExtractBearerToken(r.Header.Get("Authorization")))
	return refs
}

func (h *Handler) HandleGetMe(w http.ResponseWriter, r *http.Request) {
	common.RespondJSON(w, http.StatusOK, map[string]string{
		"username": auth.UsernameFromContext(r.Context()),
		"role":     auth.RoleFromContext(r.Context()),
	})
}

// HandleRefreshPOST handles token refresh. It validates the refresh token from
// the refresh cookie(s) and issues a new access token if valid.
func (h *Handler) HandleRefreshPOST(w http.ResponseWriter, r *http.Request) {
	if h.UserStore == nil {
		common.RespondError(w, http.StatusInternalServerError, "database not initialized")
		return
	}

	// Refresh acts on the cookie the browser attaches and rotates (revokes)
	// the presented refresh token, so a same-site sibling subdomain or another
	// port could otherwise force rotation on the victim's session. Reject a
	// foreign Origin/Referer; non-browser clients without either header pass.
	if !common.SameOriginRequest(r) {
		common.RespondError(w, http.StatusForbidden, "invalid request origin")
		return
	}

	// Apply the standard handler timeout so a slow revocation lookup cannot
	// stall the request.
	ctx, cancel := runiccommon.WithHandlerTimeout(r.Context())
	defer cancel()

	tokens := refreshTokenCookieValues(r)
	if len(tokens) == 0 {
		common.RespondError(w, http.StatusUnauthorized, "Unauthorized")
		return
	}

	// A browser can present both the legacy-path and current refresh cookies,
	// with the stale one first. Select the first value that passes the full
	// validation chain so an unusable legacy cookie cannot shadow a valid one.
	var (
		claims *auth.Claims
		user   models.UserRow
	)
	for _, refreshToken := range tokens {
		candidateClaims, err := auth.ValidateToken(refreshToken)
		if err != nil || candidateClaims == nil || candidateClaims.TokenType != auth.TokenTypeRefresh {
			continue
		}

		if revoked, err := h.TokenStore.IsTokenRevoked(ctx, candidateClaims.UniqueID); err != nil || revoked {
			continue
		}

		// Resolve the live user before minting anything. A deleted account must
		// not be able to exchange a still-valid refresh JWT for a fresh session,
		// and a password change bumps token_version, which invalidates refresh
		// tokens minted under the previous credential epoch.
		candidateUser, err := h.UserStore.GetUserByUsername(ctx, candidateClaims.Username)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				log.WarnContext(ctx, "refresh rejected - user no longer exists", "username", candidateClaims.Username)
				continue
			}
			log.ErrorContext(ctx, "refresh rejected - user lookup failed", "username", candidateClaims.Username, "error", err)
			common.RespondError(w, http.StatusInternalServerError, "failed to refresh session")
			return
		}
		if candidateUser.TokenVersion != candidateClaims.TokenVersion {
			log.WarnContext(ctx, "refresh rejected - token version revoked", "username", candidateClaims.Username)
			continue
		}
		// Refresh must be bound to the immutable user row: a re-created
		// username has a new users.id, so a pre-deletion refresh token can
		// never mint a session for the replacement account. Tokens minted
		// before identity binding carry no real id and are rejected here.
		if candidateClaims.UserID <= 0 || candidateClaims.UserID != candidateUser.ID {
			log.WarnContext(ctx, "refresh rejected - token identity revoked", "username", candidateClaims.Username)
			continue
		}

		claims = candidateClaims
		user = candidateUser
		break
	}
	if claims == nil {
		common.RespondError(w, http.StatusUnauthorized, "Invalid refresh token")
		return
	}

	accessToken, refreshToken, err := h.generateTokenPairForUser(&user)
	if err != nil {
		common.RespondError(w, http.StatusInternalServerError, "failed to generate tokens")
		return
	}

	// Revoke the old refresh token (rotation) before issuing the replacement.
	// If revocation cannot be recorded, fail closed: returning new cookies
	// would leave the copied old token usable alongside the new session.
	if err := h.TokenStore.RevokeToken(ctx, claims.UniqueID, claims.ExpiresAt.Time, "refresh"); err != nil {
		log.ErrorContext(ctx, "failed to revoke old refresh token during rotation", "error", err)
		common.RespondError(w, http.StatusInternalServerError, "failed to rotate session")
		return
	}

	log.InfoContext(ctx, "token refreshed", "username", claims.Username)

	setAuthCookies(w, accessToken, refreshToken)
	common.RespondJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) RegisterRoutes(r *mux.Router) {
	r.HandleFunc("/me", h.HandleGetMe).Methods("GET")
}
