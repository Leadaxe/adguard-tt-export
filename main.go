// adguard-tt-export signs in to an AdGuard VPN account and prints the account's
// locations as sing-box TrustTunnel outbounds (JSON), ready to import into
// sing-box-lx based clients such as L×Box.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"github.com/Leadaxe/adguard-tt-export/internal/adguard"
	"github.com/Leadaxe/adguard-tt-export/internal/export"
	"github.com/Leadaxe/adguard-tt-export/internal/state"
)

var version = "dev"

// refreshBefore: a saved proxy password with less than this left is renewed.
const refreshBefore = 12 * time.Hour

const usage = `adguard-tt-export — AdGuard VPN locations as sing-box TrustTunnel outbounds

Usage:
  adguard-tt-export [export] [flags]   sign in if needed, print the outbounds JSON
  adguard-tt-export login              sign in again (opens the browser)
  adguard-tt-export status             show the saved sign-in, without secrets
  adguard-tt-export logout             forget the saved sign-in
  adguard-tt-export version

Export flags:
`

type opts struct {
	out       string
	format    string
	countries string
	relay     bool
	ipv6      bool
	premium   bool
	lang      string
	platform  string
	appID     string
	refresh   bool
	noBrowser bool
	statePath string
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cmd := "export"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}

	var o opts
	fs := flag.NewFlagSet("adguard-tt-export", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, usage)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.out, "o", "", "write the JSON to this file instead of stdout")
	fs.StringVar(&o.format, "format", "config", "config = {\"outbounds\": [...]}, array = bare [...]")
	fs.StringVar(&o.countries, "countries", "", "only these country codes, comma-separated (e.g. DE,NL,FI)")
	fs.BoolVar(&o.relay, "relay", false, "also add the relay (backup) addresses")
	fs.BoolVar(&o.ipv6, "ipv6", false, "also add IPv6 addresses")
	fs.BoolVar(&o.premium, "premium", false, "also export premium-only locations (paid account); by default only free ones")
	fs.StringVar(&o.lang, "lang", "en", "language of country and city names")
	fs.StringVar(&o.platform, "platform", "android", "platform asked for in the locations request")
	fs.StringVar(&o.appID, "app-id", os.Getenv("ADGUARD_APP_ID"), "application id (16 hex digits); random on first run if empty")
	fs.BoolVar(&o.refresh, "refresh", false, "ask for a new proxy password even if the saved one is still valid")
	fs.BoolVar(&o.noBrowser, "no-browser", false, "do not open the browser, only print the sign-in link")
	fs.StringVar(&o.statePath, "state", "", "state file (default: user config dir)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if o.statePath == "" {
		p, err := state.DefaultPath()
		if err != nil {
			return err
		}
		o.statePath = p
	}
	st, err := state.Load(o.statePath)
	if err != nil {
		return fmt.Errorf("read %s: %w", o.statePath, err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	c := adguard.New()

	switch cmd {
	case "export":
		return doExport(ctx, c, st, o)
	case "login":
		ensureAppID(st, o)
		return signIn(ctx, c, st, o)
	case "status":
		return doStatus(st, o)
	case "logout":
		st.ClearSignIn()
		if err := st.Save(o.statePath); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Signed out.")
		return nil
	case "version":
		fmt.Println(version)
		return nil
	case "help":
		fs.Usage()
		return nil
	default:
		fs.Usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
}

func ensureAppID(st *state.State, o opts) {
	if o.appID != "" {
		st.AppID = strings.ToLower(strings.TrimSpace(o.appID))
	}
	if st.AppID == "" {
		st.AppID = state.NewAppID()
	}
}

func signIn(ctx context.Context, c *adguard.Client, st *state.State, o opts) error {
	da, err := c.StartDeviceLogin(ctx)
	if err != nil {
		return err
	}
	link := da.VerificationURIComplete
	if link == "" {
		link = da.VerificationURI
	}
	fmt.Fprintln(os.Stderr, "Sign in to your AdGuard account and confirm this device:")
	fmt.Fprintln(os.Stderr, "  ", link)
	if da.UserCode != "" {
		fmt.Fprintln(os.Stderr, "   code:", da.UserCode)
	}
	if !o.noBrowser {
		if err := openBrowser(link); err != nil {
			fmt.Fprintln(os.Stderr, "   (could not open the browser, open the link by hand)")
		}
	}
	fmt.Fprintln(os.Stderr, "Waiting for confirmation… (Ctrl+C to cancel)")
	tok, err := c.WaitDeviceLogin(ctx, da)
	if err != nil {
		return err
	}
	lic, err := c.VPNLicense(ctx, tok.AccessToken)
	if err != nil {
		return err
	}
	p := lic.Primary()
	st.VPNToken = lic.Token
	st.LicenseStatus = firstNonEmpty(p.LicenseStatus, lic.LicenseStatus)
	st.TokenExpires = p.TimeExpiresISO
	st.ProxyUsername, st.ProxyPassword, st.ProxyFetchedAt, st.ProxyExpiresIn = "", "", time.Time{}, 0
	if err := st.Save(o.statePath); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Signed in. Licence: %s.\n", orDash(st.LicenseStatus))
	return nil
}

// withAuth runs f; if the server refuses the saved token, signs in again once and retries.
func withAuth(ctx context.Context, c *adguard.Client, st *state.State, o opts, f func() error) error {
	err := f()
	if err == nil || !adguard.IsAuth(err) {
		return err
	}
	fmt.Fprintln(os.Stderr, "The saved sign-in was refused:", err)
	if err := signIn(ctx, c, st, o); err != nil {
		return err
	}
	return f()
}

func doExport(ctx context.Context, c *adguard.Client, st *state.State, o opts) error {
	ensureAppID(st, o)
	if err := st.Save(o.statePath); err != nil {
		return err
	}
	if st.VPNToken == "" {
		if err := signIn(ctx, c, st, o); err != nil {
			return err
		}
	}

	if o.refresh || st.ProxyRemaining(time.Now()) < refreshBefore {
		err := withAuth(ctx, c, st, o, func() error {
			pc, err := c.ProxyCredentials(ctx, st.AppID, st.VPNToken)
			if err != nil {
				return err
			}
			st.ProxyUsername, st.ProxyPassword = pc.Username, pc.Credentials
			st.ProxyFetchedAt, st.ProxyExpiresIn = time.Now().UTC(), pc.ExpiresInSec
			return st.Save(o.statePath)
		})
		if err != nil {
			return err
		}
	}

	var locs []adguard.Location
	err := withAuth(ctx, c, st, o, func() error {
		var err error
		locs, err = c.Locations(ctx, o.platform, st.AppID, st.VPNToken, o.lang)
		return err
	})
	if err != nil {
		return err
	}

	eo := export.Options{Relay: o.relay, IPv6: o.ipv6, SkipPremium: !o.premium}
	if o.countries != "" {
		eo.Countries = map[string]bool{}
		for _, cc := range strings.Split(o.countries, ",") {
			if cc = strings.ToUpper(strings.TrimSpace(cc)); cc != "" {
				eo.Countries[cc] = true
			}
		}
	}
	obs := export.Build(locs, st.ProxyUsername, st.ProxyPassword, eo)
	if len(obs) == 0 {
		return fmt.Errorf("no servers to export (%d locations in the answer; check -countries, or add -premium for paid locations)", len(locs))
	}

	var payload any = map[string]any{"outbounds": obs}
	if o.format == "array" {
		payload = obs
	} else if o.format != "config" {
		return fmt.Errorf("unknown -format %q (config or array)", o.format)
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	var w io.Writer = os.Stdout
	if o.out != "" {
		if err := os.WriteFile(o.out, data, 0o600); err != nil {
			return err
		}
	} else if _, err := w.Write(data); err != nil {
		return err
	}
	left := st.ProxyRemaining(time.Now()).Round(time.Hour)
	fmt.Fprintf(os.Stderr, "%d servers from %d locations. The password is valid for about %s; run again before then.\n",
		len(obs), len(locs), humanDuration(left))
	if o.out != "" {
		fmt.Fprintln(os.Stderr, "Saved to", o.out)
	}
	return nil
}

func doStatus(st *state.State, o opts) error {
	fmt.Println("State file:      ", o.statePath)
	fmt.Println("App id:          ", orDash(st.AppID))
	if st.VPNToken == "" {
		fmt.Println("Signed in:        no")
		return nil
	}
	fmt.Println("Signed in:        yes")
	fmt.Println("Licence:         ", orDash(st.LicenseStatus))
	fmt.Println("VPN token until: ", orDash(st.TokenExpires))
	if st.ProxyPassword == "" {
		fmt.Println("Proxy password:   not fetched yet")
		return nil
	}
	fmt.Println("Proxy password:   valid for", humanDuration(st.ProxyRemaining(time.Now()).Round(time.Minute)),
		fmt.Sprintf("(lifetime %s)", humanDuration(time.Duration(st.ProxyExpiresIn)*time.Second)))
	same := "no"
	if st.ProxyUsername == st.VPNToken {
		same = "yes"
	}
	fmt.Println("Proxy username is the VPN token:", same)
	return nil
}

func openBrowser(u string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	return cmd.Start()
}

func humanDuration(d time.Duration) string {
	if d <= 0 {
		return "0 (expired)"
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh", hours)
	default:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}
