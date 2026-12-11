[English](#english) · [Русский](#русский)

# adguard-tt-export

## English

Sign in to your AdGuard VPN account once and get all its locations as sing-box
`trusttunnel` outbounds (JSON), ready to import into [L×Box](https://github.com/Leadaxe/LxBox)
or any other sing-box-lx based client.

Unofficial tool, not affiliated with AdGuard. It needs your own AdGuard VPN account.

### macOS: install and run

Open Terminal and paste:

```bash
curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/install.sh | bash
```

The script downloads the tool to `~/.local/bin`, then runs it:

1. The browser opens the AdGuard sign-in page. Sign in and confirm the device.
2. The servers are saved to `~/Desktop/adguard-servers.json` and copied to the clipboard.
3. Paste them into L×Box.

The proxy password lives about **7 days**. Run the same command again when the servers stop
working: no browser this time, the sign-in is remembered.

Linux works the same way. Windows: download `adguard-tt-export_windows_amd64.exe` from
[Releases](https://github.com/Leadaxe/adguard-tt-export/releases) and run it in a terminal.

### Usage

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
| `-no-premium` | skip premium-only locations (free account) |
| `-relay` | also add the relay (backup) addresses |
| `-ipv6` | also add IPv6 addresses |
| `-format array` | bare `[...]` instead of `{"outbounds": [...]}` |
| `-lang de` | language of country and city names (default `en`) |
| `-refresh` | ask for a new password now |
| `-app-id HEX` | application id; a random one is made on first run |
| `-no-browser` | only print the sign-in link |

With the installer, pass flags after `bash -s --`:

```bash
curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/install.sh | bash -s -- -countries DE,NL
```

### Output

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

### How it works

1. Device sign-in (OAuth 2.0 device flow) at `auth.adguard.io`: the tool shows a link, you
   confirm it in the browser.
2. The VPN token of the account is fetched once and saved. It lives as long as the licence.
3. Each run: a proxy username and password for the VPN token (renewed when less than 12 hours
   are left), and the list of locations.

The sign-in is kept in `state.json` in the user config directory
(`~/Library/Application Support/adguard-tt-export/` on macOS), readable only by you.
`adguard-tt-export logout` removes the sign-in from it.

The list of locations depends on the IP address you run the tool from.

---

## Русский

Один раз входите в свой аккаунт AdGuard VPN и получаете все его локации как узлы sing-box
`trusttunnel` (JSON), готовые для [L×Box](https://github.com/Leadaxe/LxBox) и других
клиентов на sing-box-lx.

Неофициальная утилита, к AdGuard отношения не имеет. Нужен свой аккаунт AdGuard VPN.

### macOS: установка и запуск

Откройте Терминал и вставьте:

```bash
curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/install.sh | bash
```

Скрипт скачает утилиту в `~/.local/bin` и запустит её:

1. В браузере откроется вход AdGuard. Войдите и подтвердите устройство.
2. Серверы сохранятся в `~/Desktop/adguard-servers.json` и скопируются в буфер обмена.
3. Вставьте их в L×Box.

Пароль прокси живёт около **7 дней**. Когда серверы перестанут работать, запустите ту же команду
ещё раз: браузер больше не нужен, вход запомнен.

На Linux — так же. Windows: скачайте `adguard-tt-export_windows_amd64.exe` из
[Releases](https://github.com/Leadaxe/adguard-tt-export/releases) и запустите в терминале.

Флаги — в таблице выше. Только Германия и Нидерланды:

```bash
curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/install.sh | bash -s -- -countries DE,NL
```

Вход хранится в `~/Library/Application Support/adguard-tt-export/state.json`, файл доступен
только вам. `adguard-tt-export logout` стирает из него вход. Список локаций зависит от IP-адреса, с
которого запущена утилита.
