package common

import (
	"crypto/tls"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
)

func TestRespondJSON(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		data       interface{}
		wantStatus int
		wantBody   string
	}{
		{
			name:       "success with map",
			status:     http.StatusOK,
			data:       map[string]string{"message": "success"},
			wantStatus: http.StatusOK,
			wantBody:   `{"message":"success"}`,
		},
		{
			name:       "success with struct",
			status:     http.StatusOK,
			data:       struct{ Name string }{Name: "test"},
			wantStatus: http.StatusOK,
			wantBody:   `{"Name":"test"}`,
		},
		{
			name:       "created status",
			status:     http.StatusCreated,
			data:       map[string]int{"id": 42},
			wantStatus: http.StatusCreated,
			wantBody:   `{"id":42}`,
		},
		{
			name:       "empty map",
			status:     http.StatusOK,
			data:       map[string]string{},
			wantStatus: http.StatusOK,
			wantBody:   `{}`,
		},
		{
			name:       "nil payload",
			status:     http.StatusOK,
			data:       nil,
			wantStatus: http.StatusOK,
			wantBody:   `null`,
		},
		{
			name:       "slice of strings",
			status:     http.StatusOK,
			data:       []string{"a", "b", "c"},
			wantStatus: http.StatusOK,
			wantBody:   `["a","b","c"]`,
		},
		{
			name:       "slice of integers",
			status:     http.StatusOK,
			data:       []int{1, 2, 3},
			wantStatus: http.StatusOK,
			wantBody:   `[1,2,3]`,
		},
		{
			name:       "nested map",
			status:     http.StatusOK,
			data:       map[string]interface{}{"outer": map[string]int{"inner": 42}},
			wantStatus: http.StatusOK,
			wantBody:   `{"outer":{"inner":42}}`,
		},
		{
			name:       "boolean value",
			status:     http.StatusOK,
			data:       map[string]bool{"enabled": true},
			wantStatus: http.StatusOK,
			wantBody:   `{"enabled":true}`,
		},
		{
			name:       "bad request status",
			status:     http.StatusBadRequest,
			data:       map[string]string{"error": "invalid input"},
			wantStatus: http.StatusBadRequest,
			wantBody:   `{"error":"invalid input"}`,
		},
		{
			name:       "not found status",
			status:     http.StatusNotFound,
			data:       map[string]string{"error": "resource not found"},
			wantStatus: http.StatusNotFound,
			wantBody:   `{"error":"resource not found"}`,
		},
		{
			name:       "internal server error status",
			status:     http.StatusInternalServerError,
			data:       map[string]string{"error": "internal error"},
			wantStatus: http.StatusInternalServerError,
			wantBody:   `{"error":"internal error"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			RespondJSON(w, tt.status, tt.data)

			if w.Code != tt.wantStatus {
				t.Errorf("RespondJSON() status = %v, want %v", w.Code, tt.wantStatus)
			}

			if ct := w.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("RespondJSON() Content-Type = %v, want application/json", ct)
			}

			if tt.wantBody != "" && strings.TrimSpace(w.Body.String()) != tt.wantBody {
				t.Errorf("RespondJSON() body = %v, want %v", strings.TrimSpace(w.Body.String()), tt.wantBody)
			}

			body := w.Body.String()
			var result interface{}
			if err := json.Unmarshal([]byte(body), &result); err != nil {
				t.Errorf("RespondJSON() body is not valid JSON: %v", err)
			}
		})
	}
}

func TestRespondError(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		msg        string
		wantStatus int
		wantBody   string
	}{
		{
			name:       "bad request error",
			status:     http.StatusBadRequest,
			msg:        "invalid request body",
			wantStatus: http.StatusBadRequest,
			wantBody:   `{"error":"invalid request body"}`,
		},
		{
			name:       "unauthorized error",
			status:     http.StatusUnauthorized,
			msg:        "authentication required",
			wantStatus: http.StatusUnauthorized,
			wantBody:   `{"error":"authentication required"}`,
		},
		{
			name:       "forbidden error",
			status:     http.StatusForbidden,
			msg:        "access denied",
			wantStatus: http.StatusForbidden,
			wantBody:   `{"error":"access denied"}`,
		},
		{
			name:       "not found error",
			status:     http.StatusNotFound,
			msg:        "peer not found",
			wantStatus: http.StatusNotFound,
			wantBody:   `{"error":"peer not found"}`,
		},
		{
			name:       "internal server error",
			status:     http.StatusInternalServerError,
			msg:        "database connection failed",
			wantStatus: http.StatusInternalServerError,
			wantBody:   `{"error":"database connection failed"}`,
		},
		{
			name:       "conflict error",
			status:     http.StatusConflict,
			msg:        "resource already exists",
			wantStatus: http.StatusConflict,
			wantBody:   `{"error":"resource already exists"}`,
		},
		{
			name:       "empty error message",
			status:     http.StatusBadRequest,
			msg:        "",
			wantStatus: http.StatusBadRequest,
			wantBody:   `{"error":""}`,
		},
		{
			name:       "error with special characters",
			status:     http.StatusBadRequest,
			msg:        "error: invalid 'field' \"name\"",
			wantStatus: http.StatusBadRequest,
			wantBody:   `{"error":"error: invalid 'field' \"name\""}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			RespondError(w, tt.status, tt.msg)

			if w.Code != tt.wantStatus {
				t.Errorf("RespondError() status = %v, want %v", w.Code, tt.wantStatus)
			}

			if ct := w.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("RespondError() Content-Type = %v, want application/json", ct)
			}

			var result map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Errorf("RespondError() body is not valid JSON: %v", err)
			}

			if result["error"] != tt.msg {
				t.Errorf("RespondError() error message = %v, want %v", result["error"], tt.msg)
			}
		})
	}
}

func TestParseIDParam(t *testing.T) {
	tests := []struct {
		name      string
		paramName string
		paramVal  string
		wantID    int
		wantErr   bool
	}{
		{
			name:      "valid positive ID",
			paramName: "id",
			paramVal:  "42",
			wantID:    42,
			wantErr:   false,
		},
		{
			name:      "valid ID one",
			paramName: "id",
			paramVal:  "1",
			wantID:    1,
			wantErr:   false,
		},
		{
			name:      "valid large ID",
			paramName: "id",
			paramVal:  "999999",
			wantID:    999999,
			wantErr:   false,
		},
		{
			name:      "invalid non-numeric ID",
			paramName: "id",
			paramVal:  "abc",
			wantID:    0,
			wantErr:   true,
		},
		{
			name:      "invalid negative ID",
			paramName: "id",
			paramVal:  "-1",
			wantID:    -1,
			wantErr:   false, // strconv.Atoi accepts negative numbers
		},
		{
			name:      "invalid empty string",
			paramName: "id",
			paramVal:  "",
			wantID:    0,
			wantErr:   true,
		},
		{
			name:      "invalid float string",
			paramName: "id",
			paramVal:  "3.14",
			wantID:    0,
			wantErr:   true,
		},
		{
			name:      "valid peer_id param",
			paramName: "peer_id",
			paramVal:  "123",
			wantID:    123,
			wantErr:   false,
		},
		{
			name:      "valid group_id param",
			paramName: "group_id",
			paramVal:  "456",
			wantID:    456,
			wantErr:   false,
		},
		{
			name:      "invalid with spaces",
			paramName: "id",
			paramVal:  " 42 ",
			wantID:    0,
			wantErr:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/test", nil)

			vars := map[string]string{tt.paramName: tt.paramVal}
			req = mux.SetURLVars(req, vars)

			id, err := ParseIDParam(req, tt.paramName)

			if tt.wantErr {
				if err == nil {
					t.Errorf("ParseIDParam() expected error, got nil")
				}
			} else {
				if err != nil {
					t.Errorf("ParseIDParam() unexpected error: %v", err)
				}
				if id != tt.wantID {
					t.Errorf("ParseIDParam() id = %v, want %v", id, tt.wantID)
				}
			}
		})
	}
}

func TestParseIDParamMissingParam(t *testing.T) {
	req := httptest.NewRequest("GET", "/test", nil)
	// No mux vars set - simulates missing parameter
	req = mux.SetURLVars(req, map[string]string{})

	id, err := ParseIDParam(req, "missing_id")

	// When parameter is missing, mux.Vars returns empty string, strconv.Atoi("") fails
	if err == nil {
		t.Errorf("ParseIDParam() expected error for missing parameter, got id=%d", id)
	}
}

func TestParseIDParamMultipleVars(t *testing.T) {
	req := httptest.NewRequest("GET", "/peers/123/policies/456", nil)
	vars := map[string]string{
		"peer_id":   "123",
		"policy_id": "456",
	}
	req = mux.SetURLVars(req, vars)

	peerID, err := ParseIDParam(req, "peer_id")
	if err != nil {
		t.Errorf("ParseIDParam(peer_id) unexpected error: %v", err)
	}
	if peerID != 123 {
		t.Errorf("ParseIDParam(peer_id) = %d, want 123", peerID)
	}

	policyID, err := ParseIDParam(req, "policy_id")
	if err != nil {
		t.Errorf("ParseIDParam(policy_id) unexpected error: %v", err)
	}
	if policyID != 456 {
		t.Errorf("ParseIDParam(policy_id) = %d, want 456", policyID)
	}
}

func TestRespondJSONMultipleCalls(t *testing.T) {
	w := httptest.NewRecorder()

	// First call
	RespondJSON(w, http.StatusOK, map[string]string{"first": "1"})
	if w.Code != http.StatusOK {
		t.Errorf("First call status = %d, want %d", w.Code, http.StatusOK)
	}

	// Second call (note: cannot change status code after first WriteHeader)
	w = httptest.NewRecorder()
	RespondJSON(w, http.StatusCreated, map[string]string{"second": "2"})
	if w.Code != http.StatusCreated {
		t.Errorf("Second call status = %d, want %d", w.Code, http.StatusCreated)
	}
}

func TestGetClientIP(t *testing.T) {
	tests := []struct {
		name         string
		remoteAddr   string
		forwardedFor string
		realIP       string
		wantClientIP string
	}{
		{
			name:         "no headers, use RemoteAddr",
			remoteAddr:   "192.0.2.1:12345",
			wantClientIP: "192.0.2.1:12345",
		},
		{
			name:         "X-Forwarded-For takes precedence",
			remoteAddr:   "10.0.0.1:12345",
			forwardedFor: "203.0.113.1, 70.41.3.18",
			wantClientIP: "203.0.113.1",
		},
		{
			name:         "X-Real-IP used when no X-Forwarded-For",
			remoteAddr:   "10.0.0.1:12345",
			realIP:       "198.51.100.7",
			wantClientIP: "198.51.100.7",
		},
		{
			name:         "X-Forwarded-For takes precedence over X-Real-IP",
			remoteAddr:   "10.0.0.1:12345",
			forwardedFor: "203.0.113.1",
			realIP:       "198.51.100.7",
			wantClientIP: "203.0.113.1",
		},
		{
			name:         "X-Forwarded-For with spaces trimmed",
			remoteAddr:   "10.0.0.1:12345",
			forwardedFor: "  203.0.113.1  , 70.41.3.18",
			wantClientIP: "203.0.113.1",
		},
		{
			name:         "empty X-Forwarded-For falls back to X-Real-IP",
			remoteAddr:   "10.0.0.1:12345",
			forwardedFor: "",
			realIP:       "198.51.100.7",
			wantClientIP: "198.51.100.7",
		},
		{
			name:         "whitespace-only X-Forwarded-For falls back to X-Real-IP",
			remoteAddr:   "10.0.0.1:12345",
			forwardedFor: "  ",
			realIP:       "198.51.100.7",
			wantClientIP: "198.51.100.7",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/test", nil)
			r.RemoteAddr = tt.remoteAddr
			if tt.forwardedFor != "" {
				r.Header.Set("X-Forwarded-For", tt.forwardedFor)
			}
			if tt.realIP != "" {
				r.Header.Set("X-Real-IP", tt.realIP)
			}

			got := GetClientIP(r)
			if got != tt.wantClientIP {
				t.Errorf("GetClientIP() = %q, want %q", got, tt.wantClientIP)
			}
		})
	}
}

func TestRemoteAddrIP(t *testing.T) {
	tests := []struct {
		name       string
		remoteAddr string
		xff        string
		realIP     string
		want       string
	}{
		{
			name:       "strips port from RemoteAddr",
			remoteAddr: "192.0.2.1:12345",
			want:       "192.0.2.1",
		},
		{
			name:       "ignores spoofed X-Forwarded-For",
			remoteAddr: "10.0.0.1:443",
			xff:        "203.0.113.9",
			want:       "10.0.0.1",
		},
		{
			name:       "ignores spoofed X-Real-IP",
			remoteAddr: "10.0.0.2:443",
			realIP:     "198.51.100.9",
			want:       "10.0.0.2",
		},
		{
			name:       "bare IP without port passes through",
			remoteAddr: "192.0.2.5",
			want:       "192.0.2.5",
		},
		{
			name:       "oversized value is capped",
			remoteAddr: strings.Repeat("z", 1<<20),
			want:       strings.Repeat("z", maxClientIPLen),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/test", nil)
			r.RemoteAddr = tt.remoteAddr
			if tt.xff != "" {
				r.Header.Set("X-Forwarded-For", tt.xff)
			}
			if tt.realIP != "" {
				r.Header.Set("X-Real-IP", tt.realIP)
			}
			if got := RemoteAddrIP(r); got != tt.want {
				t.Errorf("RemoteAddrIP() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGetClientIP_CapsOversizedHeader(t *testing.T) {
	oversized := strings.Repeat("q", 1<<20)
	r := httptest.NewRequest("GET", "/test", nil)
	r.RemoteAddr = "10.0.0.1:12345"
	r.Header.Set("X-Forwarded-For", oversized)

	got := GetClientIP(r)
	if len(got) > maxClientIPLen {
		t.Fatalf("GetClientIP length = %d, want <= %d", len(got), maxClientIPLen)
	}

	r.Header.Del("X-Forwarded-For")
	r.Header.Set("X-Real-IP", oversized)
	got = GetClientIP(r)
	if len(got) > maxClientIPLen {
		t.Fatalf("GetClientIP (X-Real-IP) length = %d, want <= %d", len(got), maxClientIPLen)
	}
}

func TestSameOriginRequest(t *testing.T) {
	tests := []struct {
		name   string
		host   string
		origin string
		refer  string
		https  bool
		want   bool
	}{
		{name: "no origin or referer is allowed", host: "runic.example", want: true},
		{name: "same origin", host: "runic.example", origin: "https://runic.example", https: true, want: true},
		{name: "same origin with port", host: "runic.example:60443", origin: "https://runic.example:60443", https: true, want: true},
		{name: "default https port normalized", host: "runic.example", origin: "https://runic.example:443", https: true, want: true},
		{name: "http origin on http listener", host: "runic.example", origin: "http://runic.example", want: true},
		{name: "cross-scheme http origin rejected for https instance", host: "runic.example", origin: "http://runic.example", https: true, want: false},
		{name: "cross-scheme https origin rejected for http instance", host: "runic.example", origin: "https://runic.example", want: false},
		{name: "foreign origin", host: "runic.example", origin: "https://evil.example", https: true, want: false},
		{name: "same-site sibling subdomain rejected", host: "runic.home.lan:60443", origin: "https://evil.home.lan:60443", https: true, want: false},
		{name: "foreign origin same host different port", host: "runic.example:60443", origin: "https://runic.example:8443", https: true, want: false},
		{name: "opaque null origin", host: "runic.example", origin: "null", want: false},
		{name: "origin without a scheme is rejected", host: "runic.example", origin: "runic.example", want: false},
		{name: "foreign referer when origin absent", host: "runic.example", refer: "https://evil.example/x", https: true, want: false},
		{name: "same-origin referer when origin absent", host: "runic.example", refer: "https://runic.example/x", https: true, want: true},
		{name: "cross-scheme referer rejected for https instance", host: "runic.example", refer: "http://runic.example/x", https: true, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/api/v1/auth/login", nil)
			if tt.https {
				r.TLS = &tls.ConnectionState{}
			}
			r.Host = tt.host
			if tt.origin != "" {
				r.Header.Set("Origin", tt.origin)
			}
			if tt.refer != "" {
				r.Header.Set("Referer", tt.refer)
			}
			if got := SameOriginRequest(r); got != tt.want {
				t.Errorf("SameOriginRequest() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseUintSafe(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    uint64
		wantErr bool
	}{
		{
			name:    "valid small number",
			input:   "42",
			want:    42,
			wantErr: false,
		},
		{
			name:    "valid number one",
			input:   "1",
			want:    1,
			wantErr: false,
		},
		{
			name:    "zero",
			input:   "0",
			want:    0,
			wantErr: false,
		},
		{
			name:    "max uint64 edge case",
			input:   "18446744073709551615",
			want:    math.MaxUint64,
			wantErr: false,
		},
		{
			name:    "value exceeds max uint64",
			input:   "18446744073709551616",
			want:    0,
			wantErr: true,
		},
		{
			name:    "invalid non-numeric input",
			input:   "abc",
			want:    0,
			wantErr: true,
		},
		{
			name:    "negative input",
			input:   "-1",
			want:    0,
			wantErr: true,
		},
		{
			name:    "empty string",
			input:   "",
			want:    0,
			wantErr: true,
		},
		{
			name:    "float string",
			input:   "3.14",
			want:    0,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseUintSafe(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Errorf("ParseUintSafe(%q) expected error, got nil", tt.input)
				}
			} else {
				if err != nil {
					t.Errorf("ParseUintSafe(%q) unexpected error: %v", tt.input, err)
				}
				if got != tt.want {
					t.Errorf("ParseUintSafe(%q) = %v, want %v", tt.input, got, tt.want)
				}
			}
		})
	}
}
