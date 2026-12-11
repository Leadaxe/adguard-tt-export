// Package adguard talks to the AdGuard VPN account API: device-code sign-in,
// the VPN token, proxy credentials and the list of locations.
package adguard

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultAPIBase  = "https://api.adguard.io"
	DefaultAuthBase = "https://auth.adguard.io"
	ClientID        = "adguard-vpn-cli"
	userAgent       = "adguard-tt-export"
)

// Client is a thin HTTP client for the AdGuard endpoints.
type Client struct {
	APIBase  string
	AuthBase string
	HTTP     *http.Client
	// PollInterval is used when the server gives no interval (and in tests).
	PollInterval time.Duration
}

func New() *Client {
	return &Client{
		APIBase:  DefaultAPIBase,
		AuthBase: DefaultAuthBase,
		HTTP:     &http.Client{Timeout: 20 * time.Second},

		PollInterval: 5 * time.Second,
	}
}

// APIError is a non-2xx answer from the server.
type APIError struct {
	Op     string
	Status int
	Code   string // OAuth "error" field, when present
	Body   string
}

func (e *APIError) Error() string {
	body := e.Body
	if len(body) > 300 {
		body = body[:300] + "…"
	}
	if e.Code != "" {
		return fmt.Sprintf("%s: HTTP %d: %s", e.Op, e.Status, e.Code)
	}
	return fmt.Sprintf("%s: HTTP %d: %s", e.Op, e.Status, strings.TrimSpace(body))
}

// IsAuth reports whether err means the token was refused (revoked, expired licence).
func IsAuth(err error) bool {
	var e *APIError
	return errors.As(err, &e) && (e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden)
}

func (c *Client) do(ctx context.Context, op string, req *http.Request, out any) error {
	req = req.WithContext(ctx)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("%s: read: %w", op, err)
	}
	if resp.StatusCode >= 400 {
		e := &APIError{Op: op, Status: resp.StatusCode, Body: string(data)}
		var oe struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &oe) == nil {
			e.Code = oe.Error
		}
		return e
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s: decode: %w", op, err)
	}
	return nil
}

// DeviceAuth is the answer of /oauth/device_authorization (RFC 8628).
type DeviceAuth struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

func (c *Client) StartDeviceLogin(ctx context.Context) (*DeviceAuth, error) {
	form := url.Values{"client_id": {ClientID}, "response_type": {"device_code"}}
	req, _ := http.NewRequest(http.MethodPost, c.AuthBase+"/oauth/device_authorization", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var out DeviceAuth
	if err := c.do(ctx, "device authorization", req, &out); err != nil {
		return nil, err
	}
	if out.DeviceCode == "" {
		return nil, errors.New("device authorization: no device_code in the answer")
	}
	return &out, nil
}

// OAuthToken is the answer of /oauth/token.
type OAuthToken struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

// ErrPending means the user has not confirmed the device yet.
var ErrPending = errors.New("authorization pending")

// ErrSlowDown means the server asks to poll less often.
var ErrSlowDown = errors.New("slow down")

// PollDeviceLogin asks once whether the user confirmed the device.
func (c *Client) PollDeviceLogin(ctx context.Context, deviceCode string) (*OAuthToken, error) {
	form := url.Values{
		"grant_type":  {"device_code"},
		"device_code": {deviceCode},
		"client_id":   {ClientID},
	}
	req, _ := http.NewRequest(http.MethodPost, c.AuthBase+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(ClientID+":")))
	var out OAuthToken
	err := c.do(ctx, "token", req, &out)
	var ae *APIError
	if errors.As(err, &ae) {
		switch ae.Code {
		case "authorization_pending":
			return nil, ErrPending
		case "slow_down":
			return nil, ErrSlowDown
		}
	}
	if err != nil {
		return nil, err
	}
	if out.AccessToken == "" {
		return nil, errors.New("token: no access_token in the answer")
	}
	return &out, nil
}

// WaitDeviceLogin polls until the user confirms, the code expires or ctx ends.
func (c *Client) WaitDeviceLogin(ctx context.Context, da *DeviceAuth) (*OAuthToken, error) {
	interval := time.Duration(da.Interval) * time.Second
	if interval <= 0 {
		interval = c.PollInterval
	}
	expires := time.Duration(da.ExpiresIn) * time.Second
	if expires <= 0 {
		expires = 15 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, expires)
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			return nil, errors.New("sign-in was not confirmed in time")
		case <-time.After(interval):
		}
		tok, err := c.PollDeviceLogin(ctx, da.DeviceCode)
		switch {
		case err == nil:
			return tok, nil
		case errors.Is(err, ErrPending):
		case errors.Is(err, ErrSlowDown):
			interval += 5 * time.Second
		default:
			return nil, err
		}
	}
}

// License is the answer of /account/api/1.0/products/licenses/vpn.json.
type License struct {
	Token         string       `json:"token"`
	LicenseStatus string       `json:"license_status"`
	Tokens        []LicenseTok `json:"tokens"`
}

type LicenseTok struct {
	Token          string `json:"token"`
	LicenseStatus  string `json:"license_status"`
	TimeExpiresISO string `json:"time_expires_iso"`
	TimeExpiresSec int64  `json:"time_expires_sec"`
}

// Primary returns the entry of Tokens that matches Token, or the first one.
func (l *License) Primary() LicenseTok {
	for _, t := range l.Tokens {
		if t.Token == l.Token {
			return t
		}
	}
	if len(l.Tokens) > 0 {
		return l.Tokens[0]
	}
	return LicenseTok{Token: l.Token, LicenseStatus: l.LicenseStatus}
}

func (c *Client) VPNLicense(ctx context.Context, accessToken string) (*License, error) {
	req, _ := http.NewRequest(http.MethodGet, c.APIBase+"/account/api/1.0/products/licenses/vpn.json", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	var out License
	if err := c.do(ctx, "vpn licence", req, &out); err != nil {
		return nil, err
	}
	if out.Token == "" {
		out.Token = out.Primary().Token
	}
	if out.Token == "" {
		return nil, errors.New("vpn licence: no VPN token in the answer (no AdGuard VPN on this account?)")
	}
	return &out, nil
}

// ProxyCredentials is result of /api/v1/proxy_credentials.
type ProxyCredentials struct {
	Username     string `json:"username"`
	Credentials  string `json:"credentials"`
	ExpiresInSec int64  `json:"expires_in_sec"`
}

func (c *Client) ProxyCredentials(ctx context.Context, appID, vpnToken string) (*ProxyCredentials, error) {
	q := url.Values{"app_id": {appID}, "token": {vpnToken}}
	req, _ := http.NewRequest(http.MethodPost, c.APIBase+"/api/v1/proxy_credentials?"+q.Encode(), nil)
	var out struct {
		Result ProxyCredentials `json:"result"`
	}
	if err := c.do(ctx, "proxy credentials", req, &out); err != nil {
		return nil, err
	}
	if out.Result.Username == "" || out.Result.Credentials == "" {
		return nil, errors.New("proxy credentials: username or password missing in the answer")
	}
	return &out.Result, nil
}

// Location is one entry of /api/v2/locations/{platform}.
type Location struct {
	ID             string     `json:"id"`
	CountryName    string     `json:"country_name"`
	CountryCode    string     `json:"country_code"`
	CityName       string     `json:"city_name"`
	PremiumOnly    bool       `json:"premium_only"`
	Virtual        bool       `json:"virtual"`
	Endpoints      []Endpoint `json:"endpoints"`
	RelayEndpoints []Endpoint `json:"relay_endpoints"`
}

type Endpoint struct {
	DomainName       string `json:"domain_name"`
	ServerName       string `json:"server_name"`
	RemoteIdentifier string `json:"remote_identifier"`
	IPv4Address      string `json:"ipv4_address"`
	AltIPv4Address   string `json:"alt_ipv4_address"`
	IPv6Address      string `json:"ipv6_address"`
	PremiumOnly      bool   `json:"premium_only"`
}

func (c *Client) Locations(ctx context.Context, platform, appID, vpnToken, language string) ([]Location, error) {
	q := url.Values{"app_id": {appID}, "token": {vpnToken}, "language": {language}}
	req, _ := http.NewRequest(http.MethodGet, c.APIBase+"/api/v2/locations/"+url.PathEscape(platform)+"?"+q.Encode(), nil)
	var out struct {
		Locations []Location `json:"locations"`
	}
	if err := c.do(ctx, "locations", req, &out); err != nil {
		return nil, err
	}
	return out.Locations, nil
}
