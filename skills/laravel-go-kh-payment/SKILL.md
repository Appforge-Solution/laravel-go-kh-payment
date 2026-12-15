---
name: laravel-go-kh-payment
description: Integrate K&H Payment Gateway (khpos.hu eAPI v1.0) card payments into Go or Laravel Go (go.laravel.com v0.3.0) applications with github.com/Appforge-Solution/laravel-go-kh-payment. Use for checkout redirects, signed return callbacks, payment status, capture (Close), reversal, refunds and multi-currency merchant accounts.
---

# Wire K&H Payment Gateway into a Go service

Read the order model, how amounts are stored, the checkout handler and the fulfillment step first, and reuse them. Develop against the sandbox with a fake gateway (`httptest.Server` plus `BaseURL` and `GatewayPublicKey` overrides). Live payments, captures, reversals and refunds need explicit authorization from the user.

## Setup

- `go get github.com/Appforge-Solution/laravel-go-kh-payment`.
- Laravel Go: add `laravelkh.New()` to `laravel.Options.Packages`; resolve with `laravelkh.From(ctx)`. Set `KH_PAYMENT_<HUF|EUR|USD>_MERCHANT_ID` and `KH_PAYMENT_<…>_PRIVATE_KEY` (PEM or secret file path) in the secret store. Leave `KH_PAYMENT_SANDBOX` unset until production keys are activated.
- Standalone: `khpayment.New(khpayment.Config{MerchantID: id, PrivateKey: path, Currency: "HUF"})`.
- Never commit keys, print them or paste them into tests. Full API: `llms.txt` in the module.

## Checkout

- Amounts are minor units (`int64`). HUF needs whole forints: 201 Ft → `20100`. Compute on the server from the stored order.
- `OrderNo` is numeric, ≤10 digits. The cart has 1–2 lines whose `Amount` (line totals) sum to `TotalAmount`; names ≤20 characters without `|`.
- Call `Init`, check `OK()`, persist `PayID`, then redirect the browser to `ProcessURL(PayID)` of the same account (`ForCurrency`).
- Use `AuthorizeOnly: true` only when goods ship later, then `Close(ctx, payID, 0)` (or a smaller amount) while the status is `StatusConfirmed`.

## Return handler

1. Accept GET and POST on one route (cancellations come back with GET); skip CSRF for it.
2. `r.ParseForm()`, then `manager.VerifyReturn(r.Form)`. Respond 400 on `ErrInvalidSignature` / `ErrInvalidResponse` and change nothing.
3. Load the order by `PayID`, confirm with `Status`, fulfill only when `IsPaid()`, once, inside a DB transaction with a uniqueness guard.

## Operations and errors

- `Reverse` for states 4/7 before settlement; `Refund(ctx, payID, amount)` for settled payments (0 = full).
- `*APIError` (`ErrAPI`) is an unsigned non-200 answer: diagnostics only. `ErrTransport` means the outcome is unknown: call `Status` before retrying any write.

## Tests

Generate RSA-2048 keys with `rsa.GenerateKey` in the test, serve signed JSON from an `httptest.Server` (signature over `payId|dttm|resultCode|resultMessage|paymentStatus[|authCode]` with the fake gateway key), and pass `BaseURL`, `GatewayPublicKey` and a fixed `Now`. Never use real merchant keys.
