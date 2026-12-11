[English](README.md) · [Русский](README.ru.md)

# adguard-tt-export

Один раз входите в свой аккаунт AdGuard VPN и получаете его локации как узлы sing-box
`trusttunnel` (JSON), готовые для [L×Box](https://github.com/Leadaxe/LxBox) и других
клиентов на sing-box-lx. По умолчанию выгружаются только бесплатные локации, платные добавляет
флаг `-premium`.

Неофициальная утилита, к AdGuard отношения не имеет. Нужен свой аккаунт AdGuard VPN.

## macOS: установка и запуск

Откройте Терминал и вставьте:

```bash
curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/install.sh | bash
```

Скрипт скачает утилиту в `~/.local/bin` и запустит её:

1. В браузере откроется вход AdGuard. Войдите и подтвердите устройство.
2. Серверы сохранятся в `~/Desktop/adguard-servers.json` и скопируются в буфер обмена.
3. Вставьте их в L×Box.

Пароль прокси живёт **7 дней**. Когда серверы перестанут работать, запустите ту же команду
ещё раз: браузер не нужен, вход запомнен.

На Linux — так же. Windows: скачайте `adguard-tt-export_windows_amd64.exe` из
[Releases](https://github.com/Leadaxe/adguard-tt-export/releases) и запустите в терминале.

## Версия на Python

[`python/adguard_tt_export.py`](python/adguard_tt_export.py) делает то же самое одним файлом: нужен Python 3.9
или новее (подходит встроенный в macOS), только стандартная библиотека, ставить ничего не нужно. Команды, флаги, вывод и сохранённый вход
те же, что у версии на Go (файл входа у них общий).

macOS и Linux, без сохранения скрипта (он скачивается при каждом запуске, вход сохраняется):

```bash
curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/python/adguard_tt_export.py | python3 - -o ~/Desktop/adguard-servers.json
```

Флаги пишутся после `python3 -`, например `| python3 - -countries DE,NL -o ~/Desktop/adguard-servers.json`.

Или скачать скрипт один раз и запускать из файла:

```bash
curl -fsSLO https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/python/adguard_tt_export.py
python3 adguard_tt_export.py -o ~/Desktop/adguard-servers.json
```

Windows (PowerShell, Python с python.org):

```powershell
curl.exe -fsSLO https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/python/adguard_tt_export.py
py adguard_tt_export.py -o adguard-servers.json
```

Остальные команды: `python3 adguard_tt_export.py status`, `login`, `logout`; флаги: `-h`.
Тесты: `python3 -m unittest discover -s python`.

## Запуск и флаги

```
adguard-tt-export [export] [flags]   войти при необходимости, вывести JSON узлов
adguard-tt-export login              войти заново
adguard-tt-export status             показать сохранённый вход, без секретов
adguard-tt-export logout             забыть сохранённый вход
```

| Флаг | Значение |
|---|---|
| `-o FILE` | записать в файл вместо stdout |
| `-countries DE,NL,FI` | только эти страны |
| `-premium` | выгрузить и платные локации (премиум); по умолчанию только бесплатные |
| `-relay` | добавить также резервные (relay) адреса |
| `-ipv6` | добавить также адреса IPv6 |
| `-format array` | голый `[...]` вместо `{"outbounds": [...]}` |
| `-lang de` | язык названий стран и городов (по умолчанию `en`) |
| `-platform NAME` | платформа в запросе локаций (по умолчанию `android`) |
| `-refresh` | запросить новый пароль сейчас |
| `-app-id HEX` | идентификатор приложения; при первом запуске создаётся случайный |
| `-no-browser` | только напечатать ссылку для входа |

С установщиком флаги передают после `bash -s --`:

```bash
curl -fsSL https://raw.githubusercontent.com/Leadaxe/adguard-tt-export/main/install.sh | bash -s -- -countries DE,NL
```

## Формат вывода

Один узел на каждый адрес сервера:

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

`insecure` нужен, потому что сертификат сервера выдан на другое имя, чем отправляемое в SNI, а в
sing-box для обоих одно имя.

## Как это работает

1. Вход по коду устройства (OAuth 2.0 device flow) на `auth.adguard.io`: утилита показывает
   ссылку, вы подтверждаете её в браузере.
2. VPN-токен аккаунта запрашивается один раз и сохраняется. Он живёт, пока действует лицензия.
3. При каждом запуске: логин и пароль прокси для VPN-токена (обновляются, когда осталось меньше
   12 часов) и список локаций.

### Где хранится вход

Один файл, общий для версий на Go и на Python:

| Система | Файл |
|---|---|
| macOS | `~/Library/Application Support/adguard-tt-export/state.json` |
| Linux | `~/.config/adguard-tt-export/state.json` (или `$XDG_CONFIG_HOME/adguard-tt-export/state.json`) |
| Windows | `%APPDATA%\adguard-tt-export\state.json` |

В нём лежат `app_id`, VPN-токен со статусом и сроком, логин и пароль прокси со временем получения и
сроком. Токен OAuth не хранится. Файл не зашифрован, читать его может только ваша учётная запись
(права `600`). Флаг `-state FILE` задаёт другой файл. `logout` стирает токен, логин и пароль и
оставляет только `app_id`; можно и просто удалить файл.

Список локаций зависит от IP-адреса, с которого запущена утилита.

## Адреса API

Источник: https://github.com/MiaM1ku/adguard-vpn-mihomo/blob/9a965e3a4f6b4c0e8256ed1153fada3b65b3a412/adg2mihomo/client.py

Адреса и параметры взяты из этого файла и реализованы в
[`internal/adguard/client.go`](internal/adguard/client.go). Все запросы отправляют
`User-Agent: adguard-tt-export` и `Accept: application/json`. Любой HTTP-статус 400 и выше считается ошибкой.

| № | Метод и URL | Параметры | Заголовки | Поля ответа | При ошибке |
|---|---|---|---|---|---|
| 1 | `POST https://auth.adguard.io/oauth/device_authorization` | форма: `client_id=adguard-vpn-cli`, `response_type=device_code` | `Content-Type: application/x-www-form-urlencoded` | `device_code`, `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in`, `interval` | Останавливается с HTTP-статусом. Ответ без `device_code` тоже ошибка. |
| 2 | `https://auth.adguard.io/device_code?user_code=…` (страница для пользователя, открывается в браузере) | query: `user_code` | нет | нет (HTML-страница) | Утилита открывает `verification_uri_complete`, а если он пуст — `verification_uri`. Если браузер не открылся, печатает ссылку, чтобы открыть вручную. |
| 3 | `POST https://auth.adguard.io/oauth/token` | форма: `grant_type=device_code`, `device_code`, `client_id=adguard-vpn-cli` | `Authorization: Basic base64("adguard-vpn-cli:")`, `Content-Type: application/x-www-form-urlencoded` | `access_token`, `token_type`, `expires_in` | `authorization_pending` и `slow_down` значат «ждать дальше»: опрос идёт каждые `interval` секунд (5 с, если не указан), `slow_down` добавляет 5 с. Остальные ошибки прерывают вход. Ожидание кончается через `expires_in` секунд (15 мин, если не указано). |
| 4 | `GET https://api.adguard.io/account/api/1.0/products/licenses/vpn.json` | нет | `Authorization: Bearer <access_token>` | `token`, `license_status`, `tokens[]` (`token`, `license_status`, `time_expires_iso`, `time_expires_sec`) | Останавливается с HTTP-статусом. Нет VPN-токена в ответе: ошибка «no AdGuard VPN on this account?». |
| 5 | `POST https://api.adguard.io/api/v1/proxy_credentials` | query: `app_id`, `token=<VPN-токен>`; без тела | нет | `result.username`, `result.credentials`, `result.expires_in_sec` | HTTP 401 или 403: сохранённый вход сбрасывается, утилита один раз входит заново и повторяет запрос. Прочие ошибки останавливают работу. Пустые `username` или `credentials` — ошибка. |
| 6 | `GET https://api.adguard.io/api/v2/locations/{platform}` | query: `app_id`, `token=<VPN-токен>`, `language` | нет | `locations[]`: `id`, `country_name`, `country_code`, `city_name`, `premium_only`, `virtual`, `latitude`, `longitude`, `ping_bonus`, `endpoints[]` и `relay_endpoints[]` (`domain_name`, `server_name`, `remote_identifier`, `ipv4_address`, `alt_ipv4_address`, `ipv6_address`, `premium_only`) | Как в запросе 5: 401 или 403 ведут к одному повторному входу, прочие ошибки останавливают. Нет серверов после фильтра: ошибка. |

### Сроки жизни

| Значение | Срок |
|---|---|
| OAuth-токен (`access_token`) | около 30 дней; нужен один раз, чтобы получить VPN-токен |
| VPN-токен | до конца лицензии |
| Пароль прокси | 7 дней (604800 с); утилита запрашивает новый, когда осталось меньше 12 часов |

### Проверено на настоящем аккаунте (11 декабря 2026)

- Сервер принимает случайный `app_id`.
- `result.username` — 32 hex-знака, отдельное значение, не VPN-токен.
- Пароль — 16 знаков.
- Логин и пароль общие для всех серверов.
- В ответе было 101 основной адрес в 73 локациях.
- `relay_endpoints` пришёл пустым у всех локаций.
- `domain_name` — настоящие имена вида `m9009-…adguard.io` и `dtpt-…adguard.io`.
