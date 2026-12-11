#!/usr/bin/env python3
"""adguard-tt-export (Python version).

Signs in to an AdGuard VPN account and prints its locations as sing-box
TrustTunnel outbounds (JSON). Standard library only, Python 3.9+.
Same commands, flags and state file as the Go version.
"""

import argparse
import base64
import datetime as dt
import json
import os
import secrets
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

API_BASE = os.environ.get("ADGUARD_TT_API_BASE", "https://api.adguard.io")
AUTH_BASE = os.environ.get("ADGUARD_TT_AUTH_BASE", "https://auth.adguard.io")
CLIENT_ID = "adguard-vpn-cli"
USER_AGENT = "adguard-tt-export"
REFRESH_BEFORE = 12 * 3600  # renew the proxy password when less than this is left
POLL_INTERVAL = float(os.environ.get("ADGUARD_TT_POLL_INTERVAL", "5"))
VERSION = "dev-python"


def log(*a):
    print(*a, file=sys.stderr)


# ---------------------------------------------------------------- HTTP

class APIError(Exception):
    def __init__(self, op, status, body):
        self.op, self.status, self.body = op, status, body
        self.code = ""
        try:
            self.code = json.loads(body).get("error") or ""
        except Exception:
            pass
        text = self.code or body.strip()[:300]
        super().__init__(f"{op}: HTTP {status}: {text}")

    @property
    def is_auth(self):
        return self.status in (401, 403)


_SSL_CONTEXT = None


def ssl_context():
    """Default CA store; if it is empty (python.org builds on macOS ship none),
    use certifi when installed, else the macOS system root certificates."""
    global _SSL_CONTEXT
    if _SSL_CONTEXT is not None:
        return _SSL_CONTEXT
    ctx = ssl.create_default_context()
    if not ctx.cert_store_stats().get("x509_ca"):
        try:
            import certifi  # optional
            ctx.load_verify_locations(certifi.where())
        except Exception:
            if sys.platform == "darwin":
                try:
                    pem = subprocess.run(
                        ["/usr/bin/security", "find-certificate", "-a", "-p",
                         "/System/Library/Keychains/SystemRootCertificates.keychain"],
                        capture_output=True, text=True, check=True).stdout
                    ctx.load_verify_locations(cadata=pem)
                except Exception:
                    pass
    _SSL_CONTEXT = ctx
    return ctx


def request(op, method, url, form=None, headers=None):
    data = None
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    hdrs.update(headers or {})
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    elif method == "POST":
        data = b""
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20, context=ssl_context() if url.startswith("https:") else None) as resp:
            body = resp.read()
    except urllib.error.HTTPError as e:
        raise APIError(op, e.code, e.read().decode("utf-8", "replace")) from None
    except urllib.error.URLError as e:
        raise RuntimeError(f"{op}: {e.reason}") from None
    return json.loads(body) if body else {}


def start_device_login():
    da = request("device authorization", "POST", AUTH_BASE + "/oauth/device_authorization",
                 form={"client_id": CLIENT_ID, "response_type": "device_code"})
    if not da.get("device_code"):
        raise RuntimeError("device authorization: no device_code in the answer")
    return da


def wait_device_login(da):
    interval = float(da.get("interval") or 0) or POLL_INTERVAL
    deadline = time.time() + (int(da.get("expires_in") or 0) or 900)
    basic = base64.b64encode((CLIENT_ID + ":").encode()).decode()
    while time.time() < deadline:
        time.sleep(interval)
        try:
            tok = request("token", "POST", AUTH_BASE + "/oauth/token",
                          form={"grant_type": "device_code", "device_code": da["device_code"],
                                "client_id": CLIENT_ID},
                          headers={"Authorization": "Basic " + basic})
        except APIError as e:
            if e.code == "authorization_pending":
                continue
            if e.code == "slow_down":
                interval += 5
                continue
            raise
        if not tok.get("access_token"):
            raise RuntimeError("token: no access_token in the answer")
        return tok
    raise RuntimeError("sign-in was not confirmed in time")


def vpn_license(access_token):
    lic = request("vpn licence", "GET", API_BASE + "/account/api/1.0/products/licenses/vpn.json",
                  headers={"Authorization": "Bearer " + access_token})
    tokens = lic.get("tokens") or []
    primary = next((t for t in tokens if t.get("token") == lic.get("token")), tokens[0] if tokens else {})
    token = lic.get("token") or primary.get("token")
    if not token:
        raise RuntimeError("vpn licence: no VPN token in the answer (no AdGuard VPN on this account?)")
    return token, primary.get("license_status") or lic.get("license_status") or "", primary.get("time_expires_iso") or ""


def proxy_credentials(app_id, vpn_token):
    q = urllib.parse.urlencode({"app_id": app_id, "token": vpn_token})
    res = request("proxy credentials", "POST", API_BASE + "/api/v1/proxy_credentials?" + q).get("result") or {}
    if not res.get("username") or not res.get("credentials"):
        raise RuntimeError("proxy credentials: username or password missing in the answer")
    return res


def locations(platform, app_id, vpn_token, language):
    q = urllib.parse.urlencode({"app_id": app_id, "token": vpn_token, "language": language})
    url = API_BASE + "/api/v2/locations/" + urllib.parse.quote(platform, safe="") + "?" + q
    return request("locations", "GET", url).get("locations") or []


# ---------------------------------------------------------------- export

def flag(cc):
    cc = (cc or "").upper()
    if len(cc) != 2 or not cc.isascii() or not cc.isalpha():
        return "🏳"
    return chr(0x1F1E6 + ord(cc[0]) - 65) + chr(0x1F1E6 + ord(cc[1]) - 65)


def _targets(ep, relay, ipv6):
    sni = ep.get("domain_name") or ep.get("server_name") or ""
    if not sni:
        return []
    out = []
    v4 = ep.get("ipv4_address") or ep.get("alt_ipv4_address")
    if v4:
        out.append((v4, sni, relay, False))
    if ipv6 and ep.get("ipv6_address"):
        out.append((ep["ipv6_address"], sni, relay, True))
    return out


def build(locs, username, password, countries=None, relay=False, ipv6=False, skip_premium=True):
    """One outbound per usable address; tags unique; sorted by country, then city."""
    locs = sorted(locs, key=lambda l: ((l.get("country_code") or "").upper(), l.get("city_name") or ""))
    used, out = set(), []
    for loc in locs:
        cc = (loc.get("country_code") or "").upper()
        if countries and cc not in countries:
            continue
        if skip_premium and loc.get("premium_only"):
            continue
        ts = []
        groups = [(loc.get("endpoints") or [], False)]
        if relay:
            groups.append((loc.get("relay_endpoints") or [], True))
        for eps, is_relay in groups:
            for ep in eps:
                if skip_premium and ep.get("premium_only"):
                    continue
                ts += _targets(ep, is_relay, ipv6)
        city = (loc.get("city_name") or "").strip() or (loc.get("country_name") or "").strip() or cc
        base = flag(cc) + " " + city + (" (virtual)" if loc.get("virtual") else "")
        for server, sni, is_relay, v6 in ts:
            tag = base + (" relay" if is_relay else "") + (" IPv6" if v6 else "")
            if tag in used:
                n = 2
                while f"{tag} {n}" in used:
                    n += 1
                tag = f"{tag} {n}"
            used.add(tag)
            out.append({
                "type": "trusttunnel", "tag": tag, "server": server, "server_port": 443,
                "username": username, "password": password,
                "tls": {"enabled": True, "server_name": sni, "insecure": True},
            })
    return out


# ---------------------------------------------------------------- state

def default_state_path():
    if sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Application Support")
    elif os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "adguard-tt-export", "state.json")


def load_state(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def save_state(path, st):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({k: v for k, v in st.items() if v not in ("", None, 0)}, f, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def _parse_time(s):
    # Go writes RFC 3339 with up to 9 fraction digits and "Z".
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    if "." in s:
        head, rest = s.split(".", 1)
        frac, tz = rest[:-6], rest[-6:]
        s = head + "." + frac[:6].ljust(6, "0") + tz
    try:
        return dt.datetime.fromisoformat(s)
    except ValueError:
        return None


def proxy_remaining(st):
    t = _parse_time(st.get("proxy_fetched_at"))
    if not st.get("proxy_password") or t is None:
        return 0
    return t.timestamp() + int(st.get("proxy_expires_in_sec") or 0) - time.time()


def human(sec):
    if sec <= 0:
        return "0 (expired)"
    d, h, m = int(sec // 86400), int(sec % 86400 // 3600), int(sec % 3600 // 60)
    return f"{d}d {h}h" if d else (f"{h}h" if h else f"{m}m")


# ---------------------------------------------------------------- commands

def sign_in(st, args):
    da = start_device_login()
    link = da.get("verification_uri_complete") or da.get("verification_uri")
    log("Sign in to your AdGuard account and confirm this device:")
    log("  ", link)
    if da.get("user_code"):
        log("   code:", da["user_code"])
    if not args.no_browser:
        try:
            webbrowser.open(link)
        except Exception:
            log("   (could not open the browser, open the link by hand)")
    log("Waiting for confirmation… (Ctrl+C to cancel)")
    tok = wait_device_login(da)
    token, status, expires = vpn_license(tok["access_token"])
    st.update(vpn_token=token, license_status=status, vpn_token_expires=expires,
              proxy_username="", proxy_password="", proxy_fetched_at="", proxy_expires_in_sec=0)
    save_state(args.state, st)
    log(f"Signed in. Licence: {status or '—'}.")


def with_auth(st, args, fn):
    try:
        return fn()
    except APIError as e:
        if not e.is_auth:
            raise
        log("The saved sign-in was refused:", e)
    sign_in(st, args)
    return fn()


def ensure_app_id(st, args):
    if args.app_id:
        st["app_id"] = args.app_id.strip().lower()
    if not st.get("app_id"):
        st["app_id"] = secrets.token_hex(8)


def cmd_export(st, args):
    ensure_app_id(st, args)
    save_state(args.state, st)
    if not st.get("vpn_token"):
        sign_in(st, args)

    if args.refresh or proxy_remaining(st) < REFRESH_BEFORE:
        def fetch():
            pc = proxy_credentials(st["app_id"], st["vpn_token"])
            st.update(proxy_username=pc["username"], proxy_password=pc["credentials"],
                      proxy_fetched_at=dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z"),
                      proxy_expires_in_sec=int(pc.get("expires_in_sec") or 0))
            save_state(args.state, st)
        with_auth(st, args, fetch)

    locs = with_auth(st, args, lambda: locations(args.platform, st["app_id"], st["vpn_token"], args.lang))
    countries = {c.strip().upper() for c in args.countries.split(",") if c.strip()} if args.countries else None
    obs = build(locs, st["proxy_username"], st["proxy_password"], countries=countries,
                relay=args.relay, ipv6=args.ipv6, skip_premium=not args.premium)
    if not obs:
        raise RuntimeError(f"no servers to export ({len(locs)} locations in the answer; "
                           "check -countries, or add -premium for paid locations)")
    payload = obs if args.format == "array" else {"outbounds": obs}
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if args.o:
        fd = os.open(args.o, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    log(f"{len(obs)} servers from {len(locs)} locations. "
        f"The password is valid for about {human(proxy_remaining(st))}; run again before then.")
    if args.o:
        log("Saved to", args.o)


def cmd_status(st, args):
    print("State file:      ", args.state)
    print("App id:          ", st.get("app_id") or "—")
    if not st.get("vpn_token"):
        print("Signed in:        no")
        return
    print("Signed in:        yes")
    print("Licence:         ", st.get("license_status") or "—")
    print("VPN token until: ", st.get("vpn_token_expires") or "—")
    if not st.get("proxy_password"):
        print("Proxy password:   not fetched yet")
        return
    print("Proxy password:   valid for", human(proxy_remaining(st)),
          f"(lifetime {human(int(st.get('proxy_expires_in_sec') or 0))})")
    print("Proxy username is the VPN token:", "yes" if st.get("proxy_username") == st.get("vpn_token") else "no")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    cmd = "export"
    if argv and not argv[0].startswith("-"):
        cmd = argv.pop(0)

    p = argparse.ArgumentParser(prog="adguard_tt_export.py",
                                description="AdGuard VPN locations as sing-box TrustTunnel outbounds. "
                                            "Commands: export (default), login, status, logout, version.")
    p.add_argument("-o", default="", help="write the JSON to this file instead of stdout")
    p.add_argument("-format", default="config", choices=["config", "array"],
                   help='config = {"outbounds": [...]}, array = bare [...]')
    p.add_argument("-countries", default="", help="only these country codes, comma-separated (e.g. DE,NL,FI)")
    p.add_argument("-relay", action="store_true", help="also add the relay (backup) addresses")
    p.add_argument("-ipv6", action="store_true", help="also add IPv6 addresses")
    p.add_argument("-premium", action="store_true",
                   help="also export premium-only locations (paid account); by default only free ones")
    p.add_argument("-lang", default="en", help="language of country and city names")
    p.add_argument("-platform", default="android", help="platform asked for in the locations request")
    p.add_argument("-app-id", dest="app_id", default=os.environ.get("ADGUARD_APP_ID", ""),
                   help="application id (16 hex digits); random on first run if empty")
    p.add_argument("-refresh", action="store_true", help="ask for a new proxy password now")
    p.add_argument("-no-browser", dest="no_browser", action="store_true",
                   help="do not open the browser, only print the sign-in link")
    p.add_argument("-state", default="", help="state file (default: user config dir)")
    args = p.parse_args(argv)
    args.state = args.state or default_state_path()
    st = load_state(args.state)

    if cmd == "export":
        cmd_export(st, args)
    elif cmd == "login":
        ensure_app_id(st, args)
        sign_in(st, args)
    elif cmd == "status":
        cmd_status(st, args)
    elif cmd == "logout":
        save_state(args.state, {"app_id": st.get("app_id", "")})
        log("Signed out.")
    elif cmd == "version":
        print(VERSION)
    else:
        p.print_help(sys.stderr)
        raise RuntimeError(f"unknown command {cmd!r}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as e:  # noqa: BLE001
        log("error:", e)
        sys.exit(1)
