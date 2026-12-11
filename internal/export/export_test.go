package export

import (
	"encoding/json"
	"testing"

	"github.com/Leadaxe/adguard-tt-export/internal/adguard"
)

func locs() []adguard.Location {
	return []adguard.Location{
		{CountryCode: "nl", CityName: "Amsterdam", Endpoints: []adguard.Endpoint{
			{DomainName: "nl1.example", IPv4Address: "198.51.100.1", IPv6Address: "2001:db8::1"},
			{ServerName: "nl2.example", AltIPv4Address: "198.51.100.2"},
			{DomainName: "", IPv4Address: "198.51.100.3"}, // no name: skipped
		}, RelayEndpoints: []adguard.Endpoint{{DomainName: "nlr.example", IPv4Address: "198.51.100.9"}}},
		{CountryCode: "GB", CityName: "London", PremiumOnly: true, Endpoints: []adguard.Endpoint{
			{DomainName: "gb.example", IPv4Address: "203.0.113.10"},
		}},
	}
}

func TestBuildDefaults(t *testing.T) {
	out := Build(locs(), "u", "p", Options{})
	if len(out) != 3 {
		t.Fatalf("want 3 outbounds, got %d: %+v", len(out), out)
	}
	// sorted by country: GB first
	if out[0].Tag != "🇬🇧 London" || out[0].Server != "203.0.113.10" {
		t.Fatalf("first %+v", out[0])
	}
	if out[1].Tag != "🇳🇱 Amsterdam" || out[2].Tag != "🇳🇱 Amsterdam 2" {
		t.Fatalf("tags %q %q", out[1].Tag, out[2].Tag)
	}
	if out[2].Server != "198.51.100.2" || out[2].TLS.ServerName != "nl2.example" {
		t.Fatalf("fallbacks not used: %+v", out[2])
	}
	o := out[0]
	if o.Type != "trusttunnel" || o.ServerPort != 443 || o.Username != "u" || o.Password != "p" ||
		!o.TLS.Enabled || !o.TLS.Insecure || o.TLS.ServerName != "gb.example" {
		t.Fatalf("outbound %+v", o)
	}
}

func TestBuildOptions(t *testing.T) {
	out := Build(locs(), "u", "p", Options{Relay: true, IPv6: true, SkipPremium: true, Countries: map[string]bool{"NL": true}})
	var tags []string
	for _, o := range out {
		tags = append(tags, o.Tag)
	}
	want := []string{"🇳🇱 Amsterdam", "🇳🇱 Amsterdam IPv6", "🇳🇱 Amsterdam 2", "🇳🇱 Amsterdam relay"}
	if len(tags) != len(want) {
		t.Fatalf("tags %q", tags)
	}
	for i := range want {
		if tags[i] != want[i] {
			t.Fatalf("tags %q, want %q", tags, want)
		}
	}
}

func TestJSONShape(t *testing.T) {
	out := Build(locs()[1:], "u", "p", Options{})
	data, _ := json.Marshal(out[0])
	want := `{"type":"trusttunnel","tag":"🇬🇧 London","server":"203.0.113.10","server_port":443,"username":"u","password":"p","tls":{"enabled":true,"server_name":"gb.example","insecure":true}}`
	if string(data) != want {
		t.Fatalf("json\n got %s\nwant %s", data, want)
	}
}
