# Changelog

## 0.1.0 - 2026-12-15

- K&H Payment Gateway eAPI v1.0 client: `Init`, `ProcessURL`, `Status`, `Close`, `Reverse`, `Refund`, `Echo`, `EchoGet`, `VerifyReturn`.
- RSA SHA-256 request signing; verification of every 200 answer and return callback against the embedded official K&H sandbox and production keys.
- Local validation of minor units, HUF whole forints, cart, `orderNo`, `ttlSec`, lengths and the `|` delimiter.
- `PaymentStatus` for the ten lifecycle states, multi-account `Manager`, `laravelkh` package for `go.laravel.com v0.3.0`.
