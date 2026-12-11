package adguard

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// fakeServer imitates the AdGuard endpoints with the shapes the client reads.
func fakeServer(t *testing.T) *httptest.Server {
	t.Helper()
	var polls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth/device_authorization", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("client_id") != ClientID || r.PostForm.Get("response_type") != "device_code" {
			http.Error(w, `{"error":"invalid_request"}`, 400)
			return
		}
		w.Write([]byte(`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://auth.example/device_code","verification_uri_complete":"https://auth.example/device_code?user_code=ABCD-EFGH","expires_in":600,"interval":0}`))
	})
	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte(ClientID+":"))
		if r.Header.Get("Authorization") != want || r.PostForm.Get("device_code") != "dc1" || r.PostForm.Get("grant_type") != "device_code" {
			http.Error(w, `{"error":"invalid_client"}`, 401)
			return
		}
		if polls.Add(1) < 3 {
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"authorization_pending"}`))
			return
		}
		w.Write([]byte(`{"access_token":"at1","token_type":"bearer","expires_in":2592000}`))
	})
	mux.HandleFunc("GET /account/api/1.0/products/licenses/vpn.json", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer at1" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"token":"vt1","license_status":"VALID","tokens":[{"token":"vt0"},{"token":"vt1","license_status":"VALID","time_expires_iso":"2030-12-24T00:00:00Z","time_expires_sec":1924905600}]}`))
	})
	mux.HandleFunc("POST /api/v1/proxy_credentials", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("token") != "vt1" || q.Get("app_id") != "app1" {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"result":{"username":"vt1","credentials":"pw1","expires_in_sec":604800}}`))
	})
	mux.HandleFunc("GET /api/v2/locations/android", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("token") != "vt1" || q.Get("language") != "en" {
			w.WriteHeader(403)
			return
		}
		w.Write([]byte(`{"locations":[{"id":"Z2JfbG9uZG9u","country_code":"GB","country_name":"United Kingdom","city_name":"London","premium_only":false,"virtual":false,"endpoints":[{"domain_name":"a.example","remote_identifier":"x.adguard.io","ipv4_address":"203.0.113.10","alt_ipv4_address":null,"ipv6_address":null}],"relay_endpoints":[]}]}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func testClient(srv *httptest.Server) *Client {
	c := New()
	c.APIBase, c.AuthBase = srv.URL, srv.URL
	c.PollInterval = 5 * time.Millisecond
	return c
}

func TestFullFlow(t *testing.T) {
	srv := fakeServer(t)
	c := testClient(srv)
	ctx := context.Background()

	da, err := c.StartDeviceLogin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if da.UserCode != "ABCD-EFGH" {
		t.Fatalf("user code %q", da.UserCode)
	}
	tok, err := c.WaitDeviceLogin(ctx, da)
	if err != nil {
		t.Fatal(err)
	}
	lic, err := c.VPNLicense(ctx, tok.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if lic.Token != "vt1" || lic.Primary().TimeExpiresISO != "2030-12-24T00:00:00Z" {
		t.Fatalf("licence %+v", lic)
	}
	pc, err := c.ProxyCredentials(ctx, "app1", lic.Token)
	if err != nil {
		t.Fatal(err)
	}
	if pc.Credentials != "pw1" || pc.ExpiresInSec != 604800 {
		t.Fatalf("creds %+v", pc)
	}
	locs, err := c.Locations(ctx, "android", "app1", lic.Token, "en")
	if err != nil {
		t.Fatal(err)
	}
	if len(locs) != 1 || locs[0].Endpoints[0].IPv4Address != "203.0.113.10" {
		t.Fatalf("locations %+v", locs)
	}
}

func TestRefusedTokenIsAuthError(t *testing.T) {
	c := testClient(fakeServer(t))
	_, err := c.ProxyCredentials(context.Background(), "app1", "revoked")
	if !IsAuth(err) {
		t.Fatalf("want auth error, got %v", err)
	}
}

func TestDeniedSignInStops(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		w.Write([]byte(`{"error":"access_denied"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := testClient(srv)
	_, err := c.WaitDeviceLogin(context.Background(), &DeviceAuth{DeviceCode: "x", ExpiresIn: 5})
	if err == nil {
		t.Fatal("want error")
	}
}
