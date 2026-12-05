<p align="center">
  <img src="docs/banner.svg" alt="AzadNet" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Go" src="https://img.shields.io/badge/Go-1.24-00ADD8">
  <img alt="Platforms" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey">
  <img alt="Material 3" src="https://img.shields.io/badge/UI-Material%203-65558F">
</p>

# AzadNet

**Encrypted internet access through your own Cloudflare Worker and Telegram bot.**
One binary, a two-minute setup wizard, and a Material 3 interface in English and Persian.
No accounts to create, no servers to rent — the two tokens you bring are yours.

```
Your apps ──► AzadNet (local SOCKS5)
                 │  AES-256-GCM sealed frames over WSS
                 ▼
        Your Cloudflare Worker  ──►  the open internet
        (deployed by the app)        (Cloudflare TCP sockets)
```

> English · [فارسی](#فارسی)

## What it does

- **Deploys its own relay for you.** Paste a Cloudflare API token — the app creates
  and deploys a Worker into your account and saves its URL. The token only has
  `Workers Scripts: Edit`; a pre-filled dashboard link ticks the scopes for you.
- **Gates access with your Telegram bot.** The bot token is mixed into your
  installation's encryption key; the bot sends you connection alerts.
- **End-to-end encrypts everything** between your device and your Worker with
  AES-256-GCM (HKDF-derived keys, HMAC-authenticated requests). Cloudflare's
  edge only carries ciphertext it cannot read.
- **One click to connect.** A local SOCKS5 proxy tunnels every TCP connection
  through the Worker's Cloudflare-grade network.

## Quick start

1. Download the archive for your OS from
   [Releases](https://github.com/idqcin842/azadnet/releases/latest), unpack it
   into an empty folder and run `azadnet` (Windows: `azadnet.exe`).
2. The setup page opens in your browser. It walks you through:
   - creating a Cloudflare API token (a **pre-filled link** ticks the only
     permission needed: *Account · Workers Scripts · Edit*),
   - creating a Telegram bot with [@BotFather](https://t.me/BotFather),
   - deploying the relay (automatic — one click),
   - linking the bot (press `/start` in your bot, then press the button).
3. Press **Connect** and point your browser at the local SOCKS5 proxy
   (`127.0.0.1:1080`).

Build from source (Go 1.24+, no dependencies):

```shell
git clone https://github.com/idqcin842/azadnet
cd azadnet
go build -o azadnet ./cmd/azadnet
./azadnet
```

## Security model

| Layer | Protection |
|---|---|
| At rest (this device) | Tokens and keys sealed with AES-256-GCM under a per-install key file (`0600`) |
| In transit (device → Worker) | TLS 1.2+ **plus** end-to-end AES-256-GCM; requests HMAC-SHA256 authenticated with a 5-minute timestamp window |
| At the Worker | Holds only the derived PSK needed to relay TCP; the bot token is never stored there |
| Outbound | Only Cloudflare's allowed TCP ports (80/443/53/…); no open relay — every request must authenticate |
| UI | Binds to loopback only; rejects non-local Host headers (DNS-rebinding guard) |

Read [SECURITY.md](SECURITY.md) for details and how to report issues.

## Limits (honest ones)

- Cloudflare Workers TCP sockets may only connect to
  [certain ports](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/) —
  80, 443, 53 and other web ports. Great for browsing; not for gaming or SMTP.
- UDP is not supported (no QUIC/HTTP3, no plain DNS over UDP — use DNS over TCP).
- The free Workers plan (100k requests/day) is enough for personal browsing.
- Telegram rate limits apply to bot calls (alerts/linking only — the tunnel
  itself does not go through Telegram).

## Legal and acceptable use

AzadNet is a censorship-circumvention tool. In some countries using such tools
may be restricted — know your local laws. Do not use AzadNet for anything
illegal. Your Cloudflare account and Telegram bot are yours; abuse them and
Cloudflare/Telegram may act against the account, not against this project.

## Development

```
cmd/azadnet/          the app (UI server + tunnel + SOCKS5)
internal/xrf/         wire frames (type · sid · len · payload)
internal/xcrypto/     HKDF + AES-256-GCM + HMAC request auth
internal/xws/         dependency-free WebSocket client (RFC 6455 subset)
internal/tunnel/      session multiplexer over one sealed socket
internal/socks5/      SOCKS5 server (RFC 1928 CONNECT)
internal/cfapi/       Cloudflare API client (verify · accounts · deploy)
internal/botapi/      Telegram Bot API client (direct or via relay)
internal/store/       encrypted config storage
worker/               the Cloudflare Worker (ES module) + protocol tests
web/                  Material 3 UI (EN + فارسی), no external assets
```

Tests: `go test ./...` and `node --test worker/`. Both run in CI on every push.

---

# فارسی

**دسترسی رمزنگاری‌شده به اینترنت، از طریق Worker کلودفلر و ربات تلگرام خودتان.**
یک برنامه، ویزارد راه‌اندازی دو دقیقه‌ای، و رابط Material 3 به انگلیسی و فارسی.
بدون ثبت‌نام و بدون اجاره سرور — فقط دو توکن متعلق به خودتان.

## امکانات

- **استقرار خودکار رله:** توکن کلودفلر را وارد کنید — برنامه خودش Worker را در
  حساب شما می‌سازد و مستقر می‌کند. لینک آماده، مجوزهای لازم (فقط Workers Scripts ·
  Edit) را خودکار تیک می‌زند.
- **کلید امنیتی ربات تلگرام:** توکن ربات در کلید رمزنگاری نصب شما دخیل است و
  ربات، هشدار اتصال می‌فرستد.
- **رمزنگاری سرتاسری:** همه داده‌ها بین دستگاه شما و Worker با AES-256-GCM مهر و
  موم می‌شود.
- **اتصال با یک کلیک:** پروکسی SOCKS5 محلی از طریق شبکه کلودفلر وصل می‌شود.

## شروع سریع

باینری را از [بخش ریلیز](https://github.com/idqcin842/azadnet/releases/latest)
دانلود و اجرا کنید؛ صفحه راه‌اندازی خودکار باز می‌شود و قدم‌به‌قدم راهنمایی
می‌کند. بعد از اتصال، برنامه‌ها را به `127.0.0.1:1080` وصل کنید.

## ⚠️ هشدارها

- توکن‌ها را هرگز با کسی به اشتراک نگذارید؛ برنامه آن‌ها را رمزشده نگه می‌دارد.
- استفاده از ابزارهای دور زدن فیلترینگ ممکن است در کشور شما محدود باشد —
  قوانین محلی را بررسی کنید.
- محدودیت‌های پلن رایگان کلودفلر (۱۰۰ هزار ریکوئست در روز) را در نظر بگیرید.
