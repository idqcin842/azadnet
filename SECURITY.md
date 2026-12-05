# Security

## Threat model

AzadNet's goal: an observer on your network sees only ordinary HTTPS traffic to
Cloudflare; the destinations you visit are visible only to your own Worker.

| Attacker | What they see / can do | Mitigation |
|---|---|---|
| Local network / ISP | TLS flows to Cloudflare IPs | Traffic looks like a normal website visit; E2E payload is opaque |
| Cloudflare edge | Sealed frames, IP metadata | AES-256-GCM E2E; PSK is derived per-install and embedded only in *your* worker |
| Someone with your Worker URL | Nothing useful | Every request needs HMAC-SHA256 auth derived from your PSK |
| Someone with your Cloudflare token | Can deploy/modify Workers in your account | Token scope is *Workers Scripts: Edit* only — revoke it after setup if you want |
| Someone with your bot token | Controls your bot (sends messages as it) | Never stored in the Worker; sealed at rest on your device; used to derive the install key |
| Malware on your device | Everything | Out of scope — protect your device |

## Design notes

- **Key hierarchy.** `psk = HKDF-SHA256(random32 ‖ SHA256(botToken), info="psk-v1")`;
  from it: `frame-v1` (AES-256-GCM key) and `auth-v1` (HMAC key). The Worker
  receives only the derived `psk` at deploy time, never the bot token.
- **Request authentication.** `HMAC-SHA256(authKey, ts + "." + hex(sha256(body)))`
  with a ±5 minute timestamp window; compared in constant time.
- **WebSocket handshake auth.** Same MAC over an empty body via query parameters.
- **No open relay.** Unauthenticated requests get `401`. The Telegram relay
  accepts only well-formed bot tokens and only forwards to `api.telegram.org`.
- **Storage.** `config.json` holds tokens only as AES-256-GCM sealed blobs; the
  key lives in `secret.key` with `0600` permissions in the data directory.
- **Loopback UI.** The web UI binds to `127.0.0.1` and rejects requests with
  foreign `Host` headers (DNS-rebinding guard).
- **Dependency-free Go core.** `go.mod` has zero third-party requirements, which
  keeps the supply chain auditable.

## Known limitations

- The Worker script (in *your* account) contains the derived PSK. Anyone with
  Cloudflare API/dashboard access to your account can read it and relay traffic.
  Use a strong Cloudflare account password + 2FA.
- The data-directory key file protects against offline casual inspection, not
  against an attacker with full access to your user account on the device.
  (OS keychain integration is on the roadmap.)
- Traffic analysis: an observer can see *when* you use the tunnel and how much
  data moves, just not where it goes.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository, or contact the
maintainer. Do not file public issues for exploitable bugs.
