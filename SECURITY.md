# Security

Report vulnerabilities privately through the repository's [Security tab](https://github.com/Appforge-Solution/laravel-go-kh-payment/security/advisories/new). If private reporting is unavailable, contact [AppForge Solution Kft.](https://appforge.hu) to arrange a private channel. Include the affected version, impact and a minimal reproduction with synthetic keys and data. Keep reports private until a fix is released.

Never send merchant private keys, production signatures, card data or customer records. If a private key was exposed, generate a new pair with the K&H keygen, activate it in K&H POS 24 and retire the old one.

## Deployment checklist

- Load `KH_PAYMENT_*_PRIVATE_KEY` from a secret store or a mounted secret file. `Config`, `Client` and their `slog` values print `[redacted]` instead of key material; do not log the raw environment.
- Sandbox is the default. Set `KH_PAYMENT_SANDBOX=false` (or `Environment: khpayment.Production`) only with production keys.
- Keep the clock in sync (NTP): the gateway rejects stale `dttm` values.
- Treat the browser return as a signal. Confirm with `Status` before fulfilling, match `payId`, amount and currency with the stored order (note that `payment/status` omits amount and currency, so persist expected totals locally), and fulfill once inside a transaction. For two-step (`AuthorizeOnly: true`) payments, state `4` (`StatusConfirmed`) authorizes funds only and requires `Close` before settlement.
- Non-200 answers (`*APIError`) are unsigned: never change payment state from them alone. After `ErrTransport`, query `Status` before retrying a write.
- Override `GatewayPublicKey` only with a key obtained from K&H over a trusted channel. Restrict `BaseURL` overrides to trusted configuration.
