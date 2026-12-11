[English](README.md) · [Русский](README.ru.md)

# adguard-tt-export

Sign in to your AdGuard VPN account once and get its locations as sing-box
`trusttunnel` outbounds (JSON), ready to import into [L×Box](https://github.com/Leadaxe/LxBox)
or any other sing-box-lx based client. By default only the free locations are exported;
`-premium` adds the paid ones.

Unofficial tool, not affiliated with AdGuard. It needs your own AdGuard VPN account.

## macOS: install and run

Open Terminal and paste:

```bash
curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/install.sh | bash
```

The script downloads the tool to `~/.local/bin`, then runs it:

1. The browser opens the AdGuard sign-in page. Sign in and confirm the device.
2. The servers are saved to `~/Desktop/adguard-servers.json` and copied to the clipboard.
3. Paste them into L×Box.

The proxy password lives **7 days**. Run the same command again when the servers stop
working: no browser this time, the sign-in is remembered.

Linux works the same way. Windows: download `adguard-tt-export_windows_amd64.exe` from
[Releases](https://github.com/Leadaxe/adguard-tt-export/releases) and run it in a terminal.

## Python version

[`python/adguard_tt_export.py`](python/adguard_tt_export.py) does the same in one file: Python 3.9 or newer (the one built into macOS works),
standard library only, nothing to install. Commands, flags, output and the saved sign-in are the same as
in the Go version (the two share the state file).

macOS and Linux, without saving the script (it is fetched on every run, the sign-in is kept):

```bash
curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/python/adguard_tt_export.py | python3 - -o ~/Desktop/adguard-servers.json
```

Flags go after `python3 -`, for example `| python3 - -countries DE,NL -o ~/Desktop/adguard-servers.json`.

Or download the script once and run it from the file:

```bash
curl -fsSLO https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/python/adguard_tt_export.py
python3 adguard_tt_export.py -o ~/Desktop/adguard-servers.json
```

Windows (PowerShell, Python from python.org):

```powershell
curl.exe -fsSLO https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/python/adguard_tt_export.py
py adguard_tt_export.py -o adguard-servers.json
```

Other commands: `python3 adguard_tt_export.py status`, `login`, `logout`; flags: `-h`.
Tests: `python3 -m unittest discover -s python`.

## Usage

```
adguard-tt-export [export] [flags]   sign in if needed, print the outbounds JSON
adguard-tt-export login              sign in again
adguard-tt-export status             show the saved sign-in, without secrets
adguard-tt-export logout             forget the saved sign-in
```

| Flag | Meaning |
|---|---|
| `-o FILE` | write to a file instead of stdout |
| `-countries DE,NL,FI` | only these countries |
| `-premium` | also export premium-only locations (paid account); by default only the free ones |
| `-relay` | also add the relay (backup) addresses |
| `-ipv6` | also add IPv6 addresses |
| `-format array` | bare `[...]` instead of `{"outbounds": [...]}` |
| `-lang de` | language of country and city names (default `en`) |
| `-platform NAME` | platform in the locations request (default `android`) |
| `-refresh` | ask for a new password now |
| `-app-id HEX` | application id; a random one is made on first run |
| `-no-browser` | only print the sign-in link |

With the installer, pass flags after `bash -s --`:

```bash
curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/install.sh | bash -s -- -countries DE,NL
```

## Output

One outbound per server address:

```json
{
  "type": "trusttunnel",
  "tag": "🇬🇧 London",
  "server": "203.0.113.10",
  "server_port": 443,
  "username": "…",
  "password": "…",
  "tls": { "enabled": true, "server_name": "…", "insecure": true }
}
```

`insecure` is needed because the server certificate is issued for a different name than the
one sent in SNI, and sing-box has one name for both.

## How it works

1. Device sign-in (OAuth 2.0 device flow) at `auth.adguard.io`: the tool shows a link, you
   confirm it in the browser.
2. The VPN token of the account is fetched once and saved. It lives as long as the licence.
3. Each run: a proxy username and password for the VPN token (renewed when less than 12 hours
   are left), and the list of locations.

### Where the sign-in is kept

One file, shared by the Go and the Python version:

| System | File |
|---|---|
| macOS | `~/Library/Application Support/adguard-tt-export/state.json` |
| Linux | `~/.config/adguard-tt-export/state.json` (or `$XDG_CONFIG_HOME/adguard-tt-export/state.json`) |
| Windows | `%APPDATA%\adguard-tt-export\state.json` |

It holds the `app_id`, the VPN token with its status and expiry, and the proxy username and password
with the time they were fetched and their lifetime. The OAuth token is not kept. The file is not
encrypted; it is readable only by your user (mode `600`). `-state FILE` uses another file.
`logout` removes the token, username and password and keeps only the `app_id`; deleting the file
works too.

The list of locations depends on the IP address the tool is run from.

## API endpoints

Source: https://github.com/MiaM1ku/adguard-vpn-mihomo/blob/9a965e3a4f6b4c0e8256ed1153fada3b65b3a412/adg2mihomo/client.py

The addresses and parameters come from that file and are implemented in
[`internal/adguard/client.go`](internal/adguard/client.go). All requests send
`User-Agent: adguard-tt-export` and `Accept: application/json`. Any HTTP status of 400 or more is an error.

| # | Method and URL | Parameters | Headers | Response fields | On error |
|---|---|---|---|---|---|
| 1 | `POST https://auth.adguard.io/oauth/device_authorization` | form: `client_id=adguard-vpn-cli`, `response_type=device_code` | `Content-Type: application/x-www-form-urlencoded` | `device_code`, `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in`, `interval` | Stops with the HTTP status. An answer without `device_code` is also an error. |
| 2 | `https://auth.adguard.io/device_code?user_code=…` (page for the user, opened in the browser) | query: `user_code` | none | none (HTML page) | The tool opens `verification_uri_complete`, or `verification_uri` if it is empty. If the browser does not open, it prints the link to open by hand. |
| 3 | `POST https://auth.adguard.io/oauth/token` | form: `grant_type=device_code`, `device_code`, `client_id=adguard-vpn-cli` | `Authorization: Basic base64("adguard-vpn-cli:")`, `Content-Type: application/x-www-form-urlencoded` | `access_token`, `token_type`, `expires_in` | `authorization_pending` and `slow_down` mean "keep waiting": polling continues every `interval` seconds (5 s if absent), `slow_down` adds 5 s. Other errors stop the sign-in. The wait ends after `expires_in` seconds (15 min if absent). |
| 4 | `GET https://api.adguard.io/account/api/1.0/products/licenses/vpn.json` | none | `Authorization: Bearer <access_token>` | `token`, `license_status`, `tokens[]` (`token`, `license_status`, `time_expires_iso`, `time_expires_sec`) | Stops with the HTTP status. No VPN token in the answer: error "no AdGuard VPN on this account?". |
| 5 | `POST https://api.adguard.io/api/v1/proxy_credentials` | query: `app_id`, `token=<VPN token>`; no body | none | `result.username`, `result.credentials`, `result.expires_in_sec` | HTTP 401 or 403: the saved sign-in is dropped, the tool signs in again once and repeats the request. Other errors stop. Empty `username` or `credentials` is an error. |
| 6 | `GET https://api.adguard.io/api/v2/locations/{platform}` | query: `app_id`, `token=<VPN token>`, `language` | none | `locations[]`: `id`, `country_name`, `country_code`, `city_name`, `premium_only`, `virtual`, `latitude`, `longitude`, `ping_bonus`, `endpoints[]` and `relay_endpoints[]` (`domain_name`, `server_name`, `remote_identifier`, `ipv4_address`, `alt_ipv4_address`, `ipv6_address`, `premium_only`) | Same as request 5: 401 or 403 leads to one repeated sign-in, other errors stop. No servers after filtering: error. |

### Lifetimes

| Value | Lifetime |
|---|---|
| OAuth token (`access_token`) | about 30 days; needed once, to fetch the VPN token |
| VPN token | until the end of the licence |
| Proxy password | 7 days (604800 s); the tool requests a new one when less than 12 hours are left |

### Checked on a real account (11 December 2026)

- The server accepts a random `app_id`.
- `result.username` is 32 hex characters, a separate value, not the VPN token.
- The password is 16 characters.
- The username and password are the same for all servers.
- The answer held 101 main addresses in 73 locations.
- `relay_endpoints` was empty in every location.
- `domain_name` holds real host names like `m9009-…adguard.io` and `dtpt-…adguard.io`.
