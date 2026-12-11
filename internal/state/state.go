// Package state keeps the sign-in between runs in one JSON file (mode 0600).
package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// State is everything kept between runs. The OAuth access token is not kept:
// it is only needed once, to get the VPN token.
type State struct {
	AppID          string    `json:"app_id"`
	VPNToken       string    `json:"vpn_token,omitempty"`
	LicenseStatus  string    `json:"license_status,omitempty"`
	TokenExpires   string    `json:"vpn_token_expires,omitempty"`
	ProxyUsername  string    `json:"proxy_username,omitempty"`
	ProxyPassword  string    `json:"proxy_password,omitempty"`
	ProxyFetchedAt time.Time `json:"proxy_fetched_at,omitempty"`
	ProxyExpiresIn int64     `json:"proxy_expires_in_sec,omitempty"`
}

// DefaultPath is <user config dir>/adguard-tt-export/state.json.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "adguard-tt-export", "state.json"), nil
}

// Load reads the file; a missing file gives an empty state.
func Load(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Save writes the file atomically with mode 0600.
func (s *State) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// NewAppID returns 16 random lower-case hex digits.
func NewAppID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ProxyRemaining is how long the saved proxy password still lives.
func (s *State) ProxyRemaining(now time.Time) time.Duration {
	if s.ProxyPassword == "" || s.ProxyFetchedAt.IsZero() {
		return 0
	}
	return s.ProxyFetchedAt.Add(time.Duration(s.ProxyExpiresIn) * time.Second).Sub(now)
}

// ClearSignIn forgets the account but keeps the app id.
func (s *State) ClearSignIn() {
	*s = State{AppID: s.AppID}
}
