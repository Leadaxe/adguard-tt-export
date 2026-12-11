// Package export turns AdGuard VPN locations into sing-box TrustTunnel outbounds.
package export

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Leadaxe/adguard-tt-export/internal/adguard"
)

// Options select what goes into the output.
type Options struct {
	Countries   map[string]bool // upper-case ISO codes; empty = all
	Relay       bool            // also emit relay endpoints
	IPv6        bool            // also emit IPv6 endpoints
	SkipPremium bool            // drop premium-only locations
}

// TLS is the sing-box outbound TLS block.
type TLS struct {
	Enabled    bool   `json:"enabled"`
	ServerName string `json:"server_name"`
	Insecure   bool   `json:"insecure"`
}

// Outbound is a sing-box `trusttunnel` outbound (sing-box-lx).
type Outbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	TLS        TLS    `json:"tls"`
}

// Flag returns the regional-indicator flag for a two-letter country code.
func Flag(cc string) string {
	cc = strings.ToUpper(cc)
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return "🏳"
	}
	return string(rune(0x1F1E6+int(cc[0]-'A'))) + string(rune(0x1F1E6+int(cc[1]-'A')))
}

type target struct {
	server, sni string
	relay, v6   bool
}

func targets(ep adguard.Endpoint, relay, ipv6 bool) []target {
	sni := ep.DomainName
	if sni == "" {
		sni = ep.ServerName
	}
	if sni == "" {
		return nil
	}
	var out []target
	v4 := ep.IPv4Address
	if v4 == "" {
		v4 = ep.AltIPv4Address
	}
	if v4 != "" {
		out = append(out, target{server: v4, sni: sni, relay: relay})
	}
	if ipv6 && ep.IPv6Address != "" {
		out = append(out, target{server: ep.IPv6Address, sni: sni, relay: relay, v6: true})
	}
	return out
}

// Build makes one outbound per usable endpoint address. Tags are unique;
// locations are sorted by country code, then city.
func Build(locs []adguard.Location, username, password string, o Options) []Outbound {
	locs = append([]adguard.Location(nil), locs...)
	sort.SliceStable(locs, func(i, j int) bool {
		a, b := strings.ToUpper(locs[i].CountryCode), strings.ToUpper(locs[j].CountryCode)
		if a != b {
			return a < b
		}
		return locs[i].CityName < locs[j].CityName
	})
	used := map[string]bool{}
	var out []Outbound
	for _, loc := range locs {
		cc := strings.ToUpper(loc.CountryCode)
		if len(o.Countries) > 0 && !o.Countries[cc] {
			continue
		}
		if o.SkipPremium && loc.PremiumOnly {
			continue
		}
		var ts []target
		for _, ep := range loc.Endpoints {
			if o.SkipPremium && ep.PremiumOnly {
				continue
			}
			ts = append(ts, targets(ep, false, o.IPv6)...)
		}
		if o.Relay {
			for _, ep := range loc.RelayEndpoints {
				if o.SkipPremium && ep.PremiumOnly {
					continue
				}
				ts = append(ts, targets(ep, true, o.IPv6)...)
			}
		}
		city := strings.TrimSpace(loc.CityName)
		if city == "" {
			city = strings.TrimSpace(loc.CountryName)
		}
		if city == "" {
			city = cc
		}
		base := Flag(cc) + " " + city
		if loc.Virtual {
			base += " (virtual)"
		}
		for _, t := range ts {
			tag := base
			if t.relay {
				tag += " relay"
			}
			if t.v6 {
				tag += " IPv6"
			}
			if used[tag] {
				for n := 2; ; n++ {
					cand := fmt.Sprintf("%s %d", tag, n)
					if !used[cand] {
						tag = cand
						break
					}
				}
			}
			used[tag] = true
			out = append(out, Outbound{
				Type:       "trusttunnel",
				Tag:        tag,
				Server:     t.server,
				ServerPort: 443,
				Username:   username,
				Password:   password,
				TLS:        TLS{Enabled: true, ServerName: t.sni, Insecure: true},
			})
		}
	}
	return out
}
