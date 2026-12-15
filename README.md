# K&H Payment Gateway for Go and Laravel Go

[![CI](https://github.com/Appforge-Solution/laravel-go-kh-payment/actions/workflows/ci.yml/badge.svg)](https://github.com/Appforge-Solution/laravel-go-kh-payment/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/Appforge-Solution/laravel-go-kh-payment.svg)](https://pkg.go.dev/github.com/Appforge-Solution/laravel-go-kh-payment)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27%2B-00ADD8.svg)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Accept card payments through the **K&H Payment Gateway** (K&H Pénzforgalmi Szolgáltató, `khpos.hu`, eAPI v1.0) from Go. The core package uses only the standard library (`crypto/rsa`, `crypto/sha256`, `net/http`). The `laravelkh` package registers it with [Laravel Go](https://go.laravel.com) `v0.3.0`.

- Requests are signed with your merchant key (RSA PKCS#1 v1.5, SHA-256) over the exact pipe-delimited `TEXT_TO_SIGN` of the specification.
- Every HTTP 200 answer and every return callback is verified against the **embedded official K&H public key** (sandbox and production) before any field is trusted.
- Local validation: minor units, whole forints for HUF (`201 Ft = 20100`), cart of 1–2 lines adding up to the total, `orderNo`, `ttlSec`, field lengths and the `|` delimiter.
- `Init`, `ProcessURL`, `Status`, `Close` (capture, partial), `Reverse`, `Refund` (full or partial), `Echo`, `EchoGet`, `VerifyReturn`, and a typed `PaymentStatus` for all ten states.
- One `Manager` for several terminals (HUF, EUR, USD). Private keys print as `[redacted]` in `fmt` and `log/slog`.

```sh
go get github.com/Appforge-Solution/laravel-go-kh-payment
```

## Laravel Go

```go
import (
	laravel "go.laravel.com"
	"github.com/Appforge-Solution/laravel-go-kh-payment/laravelkh"
)

app, err := laravel.New(laravel.Options{Packages: []laravel.Package{laravelkh.New()}})
```

```dotenv
KH_PAYMENT_SANDBOX=true
KH_PAYMENT_HUF_MERCHANT_ID=
KH_PAYMENT_HUF_PRIVATE_KEY=/run/secrets/kh_huf.key   # or PEM text, "\n" escapes work
KH_PAYMENT_EUR_MERCHANT_ID=
KH_PAYMENT_EUR_PRIVATE_KEY=
KH_PAYMENT_USD_MERCHANT_ID=
KH_PAYMENT_USD_PRIVATE_KEY=
# optional: KH_PAYMENT_ACCOUNT (default), KH_PAYMENT_GATEWAY_PUBLIC_KEY, KH_PAYMENT_BASE_URL,
# KH_PAYMENT_ACCOUNTS=webshop2 with KH_PAYMENT_WEBSHOP2_MERCHANT_ID / _PRIVATE_KEY / _CURRENCY
```

Explicit false-like values (`false`, `0`, `no`, `off`) select `https://api.khpos.hu/api/v1.0`; anything else stays on sandbox. Blank accounts are skipped; a half-configured account stops the application at boot. In a handler, job or command, resolve the manager with `laravelkh.From(ctx)`.

## Quickstart

```go
kh := laravelkh.From(ctx) // or khpayment.NewManager(khpayment.ManagerConfig{...})

payment, err := kh.Init(ctx, khpayment.PaymentRequest{
	OrderNo:      "1042",          // numeric, max 10 digits
	Currency:     "HUF",
	TotalAmount:  1_999_000,       // minor units: 19 990 Ft
	Cart:         []khpayment.CartItem{{Name: "Order 1042", Quantity: 1, Amount: 1_999_000}},
	ReturnURL:    "https://shop.example.org/payments/kh/return",
	MerchantData: "1042",          // Base64-encoded for you
})
if err != nil { return err }
if !payment.OK() { return fmt.Errorf("declined: %s", payment.ResultMessage) }
// persist payment.PayID, then redirect the browser:
huf, err := kh.ForCurrency("HUF")
if err != nil { return err }
redirectURL, err := huf.ProcessURL(payment.PayID)
```

`CartItem.Amount` is the line total. Other fields: `ReturnMethod` (`POST` default, `GET`), `Language` (`hu` default), `TTLSec` (300–1800), `AuthorizeOnly` (capture later with `Close`), `PayMethod` (`card`, `card#LVP`), `CustomPayment` + `CustomExpiry` (pay-by-link), optional 3-D Secure metadata in `Customer` and `Order`.

### Return callback

```go
func returnHandler(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil { http.Error(w, "bad request", 400); return }
	result, err := kh.VerifyReturn(r.Form) // GET query and POST form both work
	if err != nil { http.Error(w, "invalid callback", 400); return }
	// Confirm server-side before fulfilling:
	status, err := huf.Status(r.Context(), result.PayID)
	if err == nil && status.IsPaid() { /* fulfill once */ }
}
```

### Capture, reverse, refund

```go
huf.Close(ctx, payID, 0)          // capture in full; >0 captures less (minor units)
huf.Reverse(ctx, payID)           // cancel before settlement
huf.Refund(ctx, payID, 500_000)   // partial refund; 0 refunds in full
huf.Echo(ctx)                     // key, clock and gateway check
```

## Standalone Go

```go
client, err := khpayment.New(khpayment.Config{
	MerchantID:  "M1TEST1234",
	PrivateKey:  "/run/secrets/kh_huf.key", // PEM text or path; PKCS#1 or PKCS#8, unencrypted
	Currency:    "HUF",
	Environment: khpayment.Sandbox,
})
```

`GatewayPublicKey` overrides the embedded key (for example after a K&H key rotation), `HTTPClient` and `Now` are injectable for tests.

## Payment states

| Value | Constant | Helpers |
| --- | --- | --- |
| 1 | `StatusInitiated` | `IsPending` |
| 2 | `StatusInProgress` | `IsPending` |
| 3 | `StatusCancelled` | `IsFailed` |
| 4 | `StatusConfirmed` | `IsPaid`, `CanClose`, `CanReverse` |
| 5 | `StatusReversed` | `IsFailed` |
| 6 | `StatusDenied` | `IsFailed` |
| 7 | `StatusWaitingForSettlement` | `IsPaid`, `CanReverse` |
| 8 | `StatusSettled` | `IsPaid`, `CanRefund` |
| 9 | `StatusRefundProcessing` | `IsPending` |
| 10 | `StatusReturned` | `IsRefunded`, `CanRefund` |

Note that `Status` omits amount and currency — persist expected amounts locally and call `Close` on state-4 authorizations before expecting settlement.

## Errors

Use `errors.Is` with `ErrValidation` (nothing sent), `ErrConfiguration`, `ErrInvalidSignature`, `ErrInvalidResponse` (malformed or another `payId`), `ErrTransport` (outcome unknown: query `Status` before retrying) and `ErrAPI`. `errors.As` with `*khpayment.APIError` exposes `HTTPStatus`, `ResultCode` and `ResultMessage` of unsigned non-200 answers. A 200 answer with `ResultCode != 0` (for example a declined init, state 6) is returned, not an error.

## Protocol notes

- `dttm` is `YYYYMMDDHHMMSS` in Europe/Budapest time (`time/tzdata` is embedded, so minimal containers work).
- GET operations carry the signature in path segments escaped per RFC 3986 (`@` → `%40`, `+` → `%2B`).
- Return callback signature order: `payId|dttm|resultCode|resultMessage|paymentStatus|authCode|merchantData|statusDetail`, absent fields skipped.
- Embedded keys: `keys/sandbox.pub` (SHA-256 of DER `222c8c9b…f411`), `keys/production.pub` (`016d9e8e…7c29`), from the official [K&H repository](https://github.com/khpos/Payment-gateway_EN/tree/main/keys).

## Development

```sh
go test -race ./... && go vet ./... && test -z "$(gofmt -l .)"
```

Tests generate throwaway RSA-2048 keys and run a local fake gateway. No real merchant keys are used.

## AI coding agents

```sh
npx skills add Appforge-Solution/laravel-go-kh-payment
```

See [`skills/laravel-go-kh-payment/SKILL.md`](skills/laravel-go-kh-payment/SKILL.md) and [`llms.txt`](llms.txt).

## More AppForge open source

- K&H Payment Gateway for [PHP / Laravel](https://github.com/Appforge-Solution/laravel-kh-payment) and [Rust / Laravel for Rust](https://github.com/Appforge-Solution/laravel-rust-kh-payment)
- OTP SimplePay: [PHP / Laravel](https://github.com/Appforge-Solution/laravel-simplepay), [Go](https://github.com/Appforge-Solution/laravel-go-simplepay), [Rust](https://github.com/Appforge-Solution/laravel-rust-simplepay)
- CIB payment gateway: [PHP / Laravel](https://github.com/Appforge-Solution/laravel-cib-payment), [Go](https://github.com/Appforge-Solution/laravel-go-cib-payment), [Rust](https://github.com/Appforge-Solution/laravel-rust-cib-payment)
- Hungarian parcel carriers (GLS, MPL, Foxpost, Packeta): [PHP / Laravel](https://github.com/Appforge-Solution/laravel-hu-carriers), [Go](https://github.com/Appforge-Solution/laravel-go-hu-carriers), [Rust](https://github.com/Appforge-Solution/laravel-rust-hu-carriers)
- [EU Omnibus prior-price rules](https://github.com/Appforge-Solution/eu-omnibus-pricing) · [eMAG Marketplace for WooCommerce](https://github.com/Appforge-Solution/emag-marketplace-woocommerce)

This is an independent open-source client, not an official K&H Bank product. Protocol reference: [K&H Payment Gateway wiki](https://github.com/khpos/Payment-gateway_EN/wiki).

[MIT license](LICENSE) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

---

<sub>Maintained by [AppForge Solution Kft.](https://appforge.hu) — custom enterprise ERP, e-commerce, and production AI engineering in Budapest & the EU.</sub>
