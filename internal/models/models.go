// Package models provides database models.
//
// Persistence strategy documentation:
//   - Models in alert.go use GORM for persistence (gorm:"..." tags, TableName() methods).
//   - Models in models.go, imports.go, logs.go, agent.go, dashboard.go use manual positional
//     SQL scanning via the store layer (no gorm tags, structs scanned in field order).
//   - nullable fields should prefer *T pointer semantics over sql.NullX types for clean JSON output.
package models

import (
	"database/sql"
	"time"
)

// PeerRow is the canonical row representation of a peer in the database.
// Fields that mirror nullable DB columns use sql.Null* types so that Scan
// works for both populated and empty values. The previously dead fields
// (HasIPSet, HMACKey, Description, HMACKeyRotationToken, HMACKeyLastRotatedAt)
// were removed because peerRowColumns never reads them; their values are
// only used by ListPeers via local scan variables that flow into PeerView.
//
// AgentKey and AgentToken are server-side credentials: AgentKey proves
// possession of the stored per-peer key at /api/v1/agent/register and
// AgentToken is the long-lived agent JWT. Both are tagged json:"-" so the raw
// row can never be serialized to an API client (defense in depth on top of
// the peers handlers' explicit sanitized detail DTO).
type PeerRow struct {
	ID            int
	Hostname      string
	IPAddress     string
	OSType        string
	Arch          string
	HasDocker     bool
	AgentKey      string         `json:"-"`
	AgentToken    sql.NullString `json:"-"`
	AgentVersion  sql.NullString
	IsManual      bool
	BundleVersion sql.NullString
	LastHeartbeat sql.NullTime
	Status        string
	CreatedAt     time.Time
}

type GroupRow struct {
	ID              int
	Name            string
	Description     string
	IsSystem        bool
	IsPendingDelete bool
}

type GroupMemberRow struct {
	ID      int
	GroupID int
	PeerID  int
	AddedAt sql.NullTime
}

type ServiceRow struct {
	ID              int    `json:"id"`
	Name            string `json:"name"`
	Ports           string `json:"ports"`
	SourcePorts     string `json:"source_ports"`
	Protocol        string `json:"protocol"`
	Description     string `json:"description"`
	DirectionHint   string `json:"direction_hint"`
	IsSystem        bool   `json:"is_system"`
	NoConntrack     bool   `json:"no_conntrack"`
	IsPendingDelete bool   `json:"is_pending_delete"`
}

type PolicyRow struct {
	ID              int
	Name            string
	Description     string
	SourceID        int
	SourceType      string
	SourceIP        *string
	ServiceID       int
	TargetID        int
	TargetType      string
	TargetIP        *string
	Action          string
	Priority        int
	Enabled         bool
	TargetScope     string
	Direction       string
	IsPendingDelete bool
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// RuleBundleRow represents a stored rule bundle.
// Model uses manual positional SQL scanning (see peer_store.go:GetLatestBundle, db/peers.go:SaveBundle).
type RuleBundleRow struct {
	ID             int          `json:"id"`
	PeerID         int          `json:"peer_id"`
	Version        string       `json:"version"`
	VersionNumber  int          `json:"version_number"`
	RulesContent   string       `json:"rules_content"`
	HMAC           string       `json:"hmac"`
	CreatedAt      time.Time    `json:"created_at"`
	AppliedAt      sql.NullTime `json:"applied_at"`
	FirstAppliedAt sql.NullTime `json:"first_applied_at"`
}

// UserRow intentionally omits the password_hash field from JSON serialization.
// ID is the immutable session identity: user tokens embed it and are rejected
// when the live row's id differs, so deleting an account and re-creating the
// same username can never revive that account's sessions.
// TokenVersion is the user's live session epoch: user tokens embed the version
// they were minted under and are rejected once the stored value differs. It is
// server-side state, so it is excluded from API JSON like credentials.
type UserRow struct {
	ID           int       `json:"id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	Role         string    `json:"role"`
	TokenVersion int       `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

// UserCredentials is returned only by UserStore.GetCredentials and must never be serialized to JSON.
type UserCredentials struct {
	ID           int
	Username     string
	PasswordHash string
}

type CreateBundleParams struct {
	PeerID        int
	Version       string
	VersionNumber int
	RulesContent  string
	HMAC          string
}

type SpecialTargetRow struct {
	ID          int
	Name        string // internal name like "__subnet_broadcast__"
	DisplayName string // user-friendly name like "Subnet Broadcast"
	Description string // optional description
	Address     string // IP address or "computed" for subnet_broadcast
}

type PendingChange struct {
	ID            int    `json:"id"`
	PeerID        int    `json:"peer_id"`
	ChangeType    string `json:"change_type"` // policy, group, service
	ChangeID      int    `json:"change_id"`
	ChangeAction  string `json:"change_action"` // create, update, delete
	ChangeSummary string `json:"change_summary"`
	// CreatedAt is stored as a string here on purpose: the API layer
	// (api/pending/handlers.go) feeds it through common.FormatSQLiteDatetime
	// which expects a string. Changing the type to time.Time would require
	// editing the out-of-scope API handlers, so the string form is preserved.
	CreatedAt string `json:"created_at"`
}

type PendingBundlePreview struct {
	ID           int    `json:"id"`
	PeerID       int    `json:"peer_id"`
	RulesContent string `json:"rules_content"`
	DiffContent  string `json:"diff_content"`
	VersionHash  string `json:"version_hash"`
	CreatedAt    string `json:"created_at"`
}

type ChangeSnapshot struct {
	ID           int    `json:"id"`
	EntityType   string `json:"entity_type"`
	EntityID     int    `json:"entity_id"`
	Action       string `json:"action"`
	SnapshotData string `json:"snapshot_data"`
	CreatedAt    string `json:"created_at"`
}
