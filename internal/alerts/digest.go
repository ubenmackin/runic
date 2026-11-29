// Package alerts provides alert and notification functionality.
package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"runic/internal/crypto"
	"runic/internal/db"
	"runic/internal/models"
	"runic/internal/store"

	"runic/internal/common/log"
)

type DigestSummary struct {
	TotalAlerts       int                       `json:"total_alerts"`
	CriticalCount     int                       `json:"critical_count"`
	WarningCount      int                       `json:"warning_count"`
	InfoCount         int                       `json:"info_count"`
	ByType            map[AlertType]int         `json:"by_type"`
	ByTypeAndSeverity map[AlertType]TypeSummary `json:"by_type_and_severity"`
	TimeRange         TimeRange                 `json:"time_range"`
}

type TypeSummary struct {
	Count    int      `json:"count"`
	Severity Severity `json:"severity"`
	Messages []string `json:"messages,omitempty"`
}

type TimeRange struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

type DigestGenerator struct {
	alertStore *store.AlertStore
	database   db.Querier // Kept for utility functions like GetInstanceURL
	smtpHolder
	encryptor *crypto.Encryptor
	logger    *slog.Logger
	stopChan  chan struct{}
	stopOnce  sync.Once
	wg        sync.WaitGroup
}

func NewDigestGenerator(alertStore *store.AlertStore, smtp *SMTPSender, encryptor *crypto.Encryptor) *DigestGenerator {
	return &DigestGenerator{
		alertStore: alertStore,
		smtpHolder: smtpHolder{sender: smtp},
		encryptor:  encryptor,
		logger:     log.L().With("component", "digest_generator"),
		stopChan:   make(chan struct{}),
	}
}

// SetDatabase sets the database for utility functions like GetInstanceURL.
func (g *DigestGenerator) SetDatabase(db db.Querier) {
	g.database = db
}

func (g *DigestGenerator) SetLogger(logger *slog.Logger) {
	g.logger = logger.With("component", "digest_generator")
}

// GenerateDigest generates a digest for the given user. It aggregates alerts from the past 24 hours and creates a summary.
func (g *DigestGenerator) GenerateDigest(userID uint) (*AlertDigest, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	now := time.Now()
	startTime := now.Add(-24 * time.Hour)

	g.logger.Debug("generating digest",
		"user_id", userID,
		"start_time", startTime.Format(time.RFC3339),
		"end_time", now.Format(time.RFC3339),
	)

	alerts, err := g.getAlertsForUser(ctx, userID, startTime, now)
	if err != nil {
		return nil, fmt.Errorf("failed to get alerts for user: %w", err)
	}

	summary := g.buildDigestSummary(alerts, startTime, now)

	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal digest summary: %w", err)
	}

	digest := &models.AlertDigest{
		UserID:     userID,
		DigestDate: now.Format("2006-01-02"),
		AlertCount: summary.TotalAlerts,
		Summary:    string(summaryJSON),
		SentAt:     now,
		CreatedAt:  now,
	}

	if err := g.alertStore.CreateAlertDigest(ctx, digest); err != nil {
		return nil, fmt.Errorf("failed to create alert digest: %w", err)
	}

	g.logger.Info("digest generated",
		"user_id", userID,
		"digest_id", digest.ID,
		"alert_count", digest.AlertCount,
	)

	return digest, nil
}

func (g *DigestGenerator) SendDigest(digest *AlertDigest, userEmail string) error {
	sender := g.GetSMTPSender()
	if sender == nil {
		return fmt.Errorf("SMTP sender not configured")
	}

	if userEmail == "" {
		return fmt.Errorf("user email address is required")
	}

	var summary DigestSummary
	if digest.Summary != "" {
		if err := json.Unmarshal([]byte(digest.Summary), &summary); err != nil {
			return fmt.Errorf("failed to parse digest summary: %w", err)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var instanceURL string
	if g.database != nil {
		instanceURL = GetInstanceURL(ctx, g.database)
	}

	htmlBody := g.generateDigestHTML(digest, &summary, instanceURL)

	subject := fmt.Sprintf("[Runic] Daily Alert Digest - %s", digest.DigestDate)
	if digest.AlertCount == 0 {
		subject = fmt.Sprintf("[Runic] Daily Digest - %s (No Alerts)", digest.DigestDate)
	}

	if err := sender.SendHTML(userEmail, subject, htmlBody); err != nil {
		return fmt.Errorf("failed to send digest email: %w", err)
	}

	g.logger.Info("digest email sent",
		"user_id", digest.UserID,
		"digest_id", digest.ID,
		"email", userEmail,
	)

	return nil
}

func (g *DigestGenerator) RunDaily() {
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()

		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()

		g.logger.Info("daily digest scheduler started")

		for {
			select {
			case <-g.stopChan:
				g.logger.Info("daily digest scheduler stopped")
				return
			case <-ticker.C:
				g.checkAndSendDigests()
			}
		}
	}()
}

func (g *DigestGenerator) Stop() {
	g.stopOnce.Do(func() {
		close(g.stopChan)
	})
	g.wg.Wait()
	g.logger.Info("digest generator stopped")
}

func (g *DigestGenerator) checkAndSendDigests() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	now := time.Now()

	users, err := g.getUsersWithDigestEnabled(ctx)
	if err != nil {
		g.logger.Error("failed to get users with digest enabled", "error", err)
		return
	}

	for _, user := range users {
		tz := LoadTimezoneOrDefaultWithLogger(user.DigestTimezone, g.logger, "user_id", user.UserID)

		userNow := now.In(tz)
		currentDate := userNow.Format("2006-01-02")

		// Parse the user's digest time and compare using time.Time with a 1-minute tolerance.
		// This avoids the fragility of string comparison and handles edge cases like DST
		// transitions where the same clock time may repeat or be skipped.
		digestParsed, err := time.ParseInLocation("15:04", user.DigestTime, tz)
		if err != nil {
			g.logger.Warn("invalid digest time format, skipping",
				"user_id", user.UserID,
				"digest_time", user.DigestTime,
				"error", err,
			)
			continue
		}

		// Build a full time.Time for the digest target on the user's current date.
		digestTarget := time.Date(userNow.Year(), userNow.Month(), userNow.Day(),
			digestParsed.Hour(), digestParsed.Minute(), 0, 0, tz)

		// Allow a ±1 minute tolerance for the time comparison.
		//
		// NOTE: During DST "fall-back" transitions (e.g., 02:00 → 01:00), the
		// same clock time repeats. time.ParseInLocation picks the first occurrence
		// (before the transition), which means the digest may fire twice within
		// the same real-time hour. This is a known edge case with negligible
		// impact — the duplicate is rate-limited by hasDigestBeenSentToday.
		// During DST "spring-forward" transitions, the target time is skipped;
		// the digest silently fires one hour late (the next tick).
		diff := userNow.Sub(digestTarget)
		if diff < -1*time.Minute || diff > 1*time.Minute {
			continue
		}

		g.logger.Debug("checking for digest sends",
			"user_id", user.UserID,
			"user_timezone", tz.String(),
			"user_current_time", userNow.Format("15:04"),
			"user_current_date", currentDate,
			"user_digest_time", user.DigestTime,
		)

		sent, err := g.hasDigestBeenSentToday(ctx, user.UserID, currentDate)
		if err != nil {
			g.logger.Error("failed to check if digest already sent",
				"user_id", user.UserID,
				"error", err,
			)
			continue
		}

		if sent {
			g.logger.Debug("digest already sent today",
				"user_id", user.UserID,
				"date", currentDate,
			)
			continue
		}

		g.sendDigestForUser(ctx, user)
	}
}

func (g *DigestGenerator) sendDigestForUser(ctx context.Context, user *UserNotificationPreferences) {
	email, err := g.getUserEmail(ctx, user.UserID)
	if err != nil {
		g.logger.Error("failed to get user email",
			"user_id", user.UserID,
			"error", err,
		)
		return
	}

	if email == "" {
		g.logger.Warn("user has no email address, skipping digest",
			"user_id", user.UserID,
		)
		return
	}

	digest, err := g.GenerateDigest(user.UserID)
	if err != nil {
		g.logger.Error("failed to generate digest",
			"user_id", user.UserID,
			"error", err,
		)
		return
	}

	if err := g.SendDigest(digest, email); err != nil {
		g.logger.Error("failed to send digest",
			"user_id", user.UserID,
			"digest_id", digest.ID,
			"error", err,
		)
		return
	}

	g.logger.Info("digest sent successfully",
		"user_id", user.UserID,
		"digest_id", digest.ID,
	)
}

// This joins alert_history with alert_rules to get alerts that apply to the user's context.
func (g *DigestGenerator) getAlertsForUser(ctx context.Context, userID uint, startTime, endTime time.Time) ([]AlertHistory, error) {
	// In the future, this could be filtered by user's peers or other context
	query := `
		SELECT id, rule_id, alert_type, peer_id, severity, subject, message, metadata, status, sent_at, error_message, created_at
		FROM alert_history
		WHERE created_at >= ? AND created_at <= ?
		ORDER BY created_at DESC
	`

	rows, err := g.database.QueryContext(ctx, query, startTime, endTime)
	if err != nil {
		return nil, fmt.Errorf("failed to query alerts: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			g.logger.Error("failed to close rows", "error", cerr)
		}
	}()

	var alerts []AlertHistory
	for rows.Next() {
		var h AlertHistory
		if err := rows.Scan(&h.ID, &h.RuleID, &h.AlertType, &h.PeerID, &h.Severity,
			&h.Subject, &h.Message, &h.Metadata, &h.Status, &h.SentAt, &h.ErrorMessage, &h.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan alert: %w", err)
		}
		alerts = append(alerts, h)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating alerts: %w", err)
	}

	return alerts, nil
}

func (g *DigestGenerator) buildDigestSummary(alerts []AlertHistory, startTime, endTime time.Time) DigestSummary {
	summary := DigestSummary{
		TotalAlerts:       len(alerts),
		ByType:            make(map[AlertType]int),
		ByTypeAndSeverity: make(map[AlertType]TypeSummary),
		TimeRange: TimeRange{
			Start: startTime,
			End:   endTime,
		},
	}

	for i := range alerts {
		alert := &alerts[i]
		switch alert.Severity {
		case SeverityCritical:
			summary.CriticalCount++
		case SeverityWarning:
			summary.WarningCount++
		case SeverityInfo:
			summary.InfoCount++
		}

		summary.ByType[alert.AlertType]++

		typeSummary, exists := summary.ByTypeAndSeverity[alert.AlertType]
		if !exists {
			typeSummary = TypeSummary{
				Count:    0,
				Severity: alert.Severity,
				Messages: []string{},
			}
		}
		typeSummary.Count++
		if alert.Message != "" {
			typeSummary.Messages = append(typeSummary.Messages, alert.Message)
		}
		summary.ByTypeAndSeverity[alert.AlertType] = typeSummary
	}

	return summary
}

// Uses terminal aesthetic with dark mode colors and monospace font.
func (g *DigestGenerator) generateDigestHTML(digest *AlertDigest, summary *DigestSummary, instanceURL string) string {
	bodyBg := "#0a0a0a"
	containerBg := "#121212"
	borderColor := "#2d2d2d"
	tableBg := "#0d0d0d"
	textPrimary := "#d1d5db"
	textSecondary := "#e5e7eb"
	textMuted := "#6b7280"
	textDim := "#9ca3af"
	purple := "#a855f7"
	amber := "#d97706"

	var content strings.Builder

	if summary.TotalAlerts == 0 {
		content.WriteString(`
		<p style="color: #6b7280; font-size: 14px; text-align: center; padding: 40px 0;">
			No alerts were recorded in the past 24 hours.
		</p>
		`)
	} else {
		fmt.Fprintf(&content, `
		<div style="margin-bottom: 30px;">
			<h3 style="margin: 0 0 15px 0; color: %s; font-size: 14px; font-weight: bold; text-transform: uppercase; letter-spacing: 1px;">Summary by Severity</h3>
			<table style="width: 100%%; border-collapse: collapse;">
				<tr>
					<td style="padding: 15px; background-color: #1a0a0a; border: 1px solid #3d1515; border-radius: 4px; text-align: center; width: 33.33%%;">
						<div style="font-size: 28px; font-weight: 700; color: #ef4444;">%d</div>
						<div style="font-size: 11px; color: #f87171; text-transform: uppercase; letter-spacing: 1px;">Critical</div>
					</td>
					<td style="padding: 15px; background-color: #1a150a; border: 1px solid #3d2d15; border-radius: 4px; text-align: center; width: 33.33%%;">
						<div style="font-size: 28px; font-weight: 700; color: #d97706;">%d</div>
						<div style="font-size: 11px; color: #fbbf24; text-transform: uppercase; letter-spacing: 1px;">Warning</div>
					</td>
					<td style="padding: 15px; background-color: #0d0d15; border: 1px solid #1f1f3d; border-radius: 4px; text-align: center; width: 33.33%%;">
						<div style="font-size: 28px; font-weight: 700; color: #a855f7;">%d</div>
						<div style="font-size: 11px; color: #c084fc; text-transform: uppercase; letter-spacing: 1px;">Info</div>
					</td>
				</tr>
			</table>
		</div>
		`, textMuted, summary.CriticalCount, summary.WarningCount, summary.InfoCount)

		fmt.Fprintf(&content, `
		<div style="margin-bottom: 30px;">
			<h3 style="margin: 0 0 15px 0; color: %s; font-size: 14px; font-weight: bold; text-transform: uppercase; letter-spacing: 1px;">Alerts by Type</h3>
		`, textMuted)

		for alertType, count := range summary.ByType {
			var typeColor string
			var typeIcon string

			switch alertType {
			case AlertTypePeerOffline:
				typeColor = "#ef4444"
				typeIcon = "&#x1F534;"
			case AlertTypePeerOnline:
				typeColor = "#10b981"
				typeIcon = "&#x1F7E2;"
			case AlertTypeNewPeer:
				typeColor = purple
				typeIcon = "&#x2795;"
			case AlertTypeBundleFailed:
				typeColor = "#f87171"
				typeIcon = "&#x26A0;"
			case AlertTypeBlockedSpike:
				typeColor = amber
				typeIcon = "&#x26A1;"
			case AlertTypeBundleDeployed:
				typeColor = "#22c55e"
				typeIcon = "&#x1F4E6;"
			case AlertTypeBundleNotified:
				typeColor = "#38bdf8"
				typeIcon = "&#x1F4E3;"
			case AlertTypeAgentUpdated:
				typeColor = "#14b8a6"
				typeIcon = "&#x1F504;"
			default:
				typeColor = textMuted
				typeIcon = "&#x1F4CC;"
			}

			fmt.Fprintf(&content, `
			<div style="display: inline-block; margin: 5px; padding: 10px 15px; background-color: #0d0d0d; border: 1px solid #2d2d2d; border-radius: 4px; border-left: 3px solid %s;">
				<span style="font-size: 14px;">%s</span>
				<span style="font-size: 14px; font-weight: 600; color: %s;"> %s</span>
				<span style="font-size: 13px; color: %s;">: %d alert(s)</span>
			</div>
			`, typeColor, typeIcon, typeColor, formatAlertType(alertType), textDim, count)
		}

		content.WriteString(`</div>`)

		// Recent alerts detail (limit to 10 most recent)
		if len(summary.ByTypeAndSeverity) > 0 {
			fmt.Fprintf(&content, `
			<div style="margin-bottom: 20px;">
				<h3 style="margin: 0 0 15px 0; color: %s; font-size: 14px; font-weight: bold; text-transform: uppercase; letter-spacing: 1px;">Alert Types Overview</h3>
				<ul style="margin: 0; padding-left: 20px; color: %s;">
			`, textMuted, textSecondary)

			for alertType, typeSummary := range summary.ByTypeAndSeverity {
				fmt.Fprintf(&content, `
				<li style="margin-bottom: 8px; color: %s;">
					<strong style="color: %s;">%s</strong>: <span style="color: %s;">%d occurrence(s)</span>
				</li>
				`, textSecondary, textSecondary, formatAlertType(alertType), textDim, typeSummary.Count)
			}

			content.WriteString(`
				</ul>
			</div>
			`)
		}
	}

	settingsLink := instanceSettingsLink(instanceURL)

	html := fmt.Sprintf(`
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="dark">
<meta name="supported-color-schemes" content="dark">
<style type="text/css">
/* Force dark mode in email clients */
:root { color-scheme: dark; }
body { background-color: %s !important; }
</style>
</head>
<body style="margin: 0; padding: 40px 20px; background-color: %s; font-family: 'JetBrains Mono', Consolas, 'Courier New', monospace;">
	<table role="presentation" cellspacing="0" cellpadding="0" border="0" width="100%%" style="background-color: %s;">
		<tr>
			<td align="center">
				<table role="presentation" cellspacing="0" cellpadding="0" border="0" width="600" style="background-color: %s; border: 1px solid %s; color: %s; line-height: 1.6;">
					<!-- Header -->
					<tr>
						<td style="padding: 20px;">
							<div style="border-bottom: 1px dashed #4b5563; padding-bottom: 15px; color: %s; font-size: 12px; font-weight: bold; letter-spacing: 2px;">
								[ RUNIC // DAILY DIGEST ]
							</div>
						</td>
					</tr>
					<!-- Digest Badge -->
					<tr>
						<td style="padding: 20px 20px 10px 20px; text-align: center;">
							<span style="display: inline-block; background-color: %s; color: #ffffff; padding: 8px 20px; font-size: 11px; font-weight: bold; text-transform: uppercase; letter-spacing: 2px;">
								%s &bull; %d Alert(s)
							</span>
						</td>
					</tr>
					<!-- Content -->
					<tr>
						<td style="padding: 10px 20px 20px 20px;">
							<h2 style="margin: 0 0 10px 0; color: %s; font-size: 16px; font-weight: bold; text-transform: uppercase; letter-spacing: 1px;">Alert Summary</h2>
							<p style="margin: 0 0 20px 0; color: %s; font-size: 12px;">
								Covering the past 24 hours (%s to %s)
							</p>
							<div style="color: %s; font-size: 13px; line-height: 1.6;">
								%s
							</div>
						</td>
					</tr>
					<!-- Footer -->
					<tr>
						<td style="background-color: %s; border-top: 1px solid %s; padding: 20px; text-align: center;">
							<p style="margin: 0; color: %s; font-size: 11px;">
								This is an automated digest from <span style="color: %s; font-weight: bold;">Runic</span>.
								<br><br>
								<a href="%s" style="color: %s; text-decoration: none; border-bottom: 1px dashed %s; padding-bottom: 2px;">Manage notification preferences</a>
							</p>
						</td>
					</tr>
				</table>
			</td>
		</tr>
	</table>
</body>
</html>
`,
		bodyBg,
		bodyBg,
		bodyBg,
		containerBg,
		borderColor,
		textPrimary,
		purple,
		purple, digest.DigestDate, summary.TotalAlerts,
		textSecondary,
		textMuted,
		summary.TimeRange.Start.Format("Jan 2, 3:04 PM"),
		summary.TimeRange.End.Format("Jan 2, 3:04 PM"),
		textSecondary,
		content.String(),
		tableBg,
		borderColor,
		textMuted,
		purple,
		settingsLink, amber, amber,
	)

	return html
}

func (g *DigestGenerator) getUsersWithDigestEnabled(ctx context.Context) ([]*UserNotificationPreferences, error) {
	if g.database == nil {
		return nil, fmt.Errorf("database not configured")
	}

	query := `
	SELECT id, user_id, quiet_hours_enabled, quiet_hours_start, quiet_hours_end,
		quiet_hours_timezone, digest_enabled, digest_frequency, digest_time, digest_timezone, created_at, updated_at
		FROM user_notification_preferences
		WHERE digest_enabled = 1
	`

	rows, err := g.database.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("failed to query users with digest enabled: %w", err)
	}
	defer func() {
		if cerr := rows.Close(); cerr != nil {
			g.logger.Error("failed to close rows", "error", cerr)
		}
	}()

	var users []*UserNotificationPreferences
	for rows.Next() {
		var prefs UserNotificationPreferences
		if err := rows.Scan(&prefs.ID, &prefs.UserID, &prefs.QuietHoursEnabled,
			&prefs.QuietHoursStart, &prefs.QuietHoursEnd, &prefs.QuietHoursTimezone,
			&prefs.DigestEnabled, &prefs.DigestFrequency, &prefs.DigestTime,
			&prefs.DigestTimezone, &prefs.CreatedAt, &prefs.UpdatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan user preferences: %w", err)
		}
		users = append(users, &prefs)
	}

	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("error iterating user preferences: %w", err)
	}

	return users, nil
}

func (g *DigestGenerator) hasDigestBeenSentToday(ctx context.Context, userID uint, date string) (bool, error) {
	var count int
	err := g.database.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM alert_digests WHERE user_id = ? AND digest_date = ?",
		userID, date,
	).Scan(&count)

	if err != nil {
		return false, fmt.Errorf("failed to check digest sent: %w", err)
	}

	return count > 0, nil
}

func (g *DigestGenerator) getUserEmail(ctx context.Context, userID uint) (string, error) {
	var email sql.NullString
	err := g.database.QueryRowContext(ctx,
		"SELECT email FROM users WHERE id = ?",
		userID,
	).Scan(&email)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", fmt.Errorf("user not found")
		}
		return "", fmt.Errorf("failed to get user email: %w", err)
	}

	if !email.Valid {
		return "", nil
	}

	return email.String, nil
}

func formatAlertType(alertType AlertType) string {
	switch alertType {
	case AlertTypePeerOffline:
		return "Peer Offline"
	case AlertTypePeerOnline:
		return "Peer Online"
	case AlertTypeNewPeer:
		return "New Peer"
	case AlertTypeBundleFailed:
		return "Bundle Failed"
	case AlertTypeBlockedSpike:
		return "Blocked Traffic Spike"
	case AlertTypeBundleDeployed:
		return "Bundle Deployed"
	case AlertTypeBundleNotified:
		return "Bundle Notified"
	case AlertTypeAgentUpdated:
		return "Agent Updated"
	default:
		return string(alertType)
	}
}
