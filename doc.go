// Package khpayment is a client for the K&H Payment Gateway (K&H Pénzforgalmi
// Szolgáltató, khpos.hu) eAPI v1.0.
//
// Every request is signed with the merchant's RSA key (PKCS#1 v1.5, SHA-256)
// over the pipe-delimited TEXT_TO_SIGN defined by the specification. Every
// HTTP 200 answer and every browser return callback is verified against the
// official K&H public key, which is embedded for the sandbox and production
// environments, before any field is trusted.
//
// Amounts are minor units (hundredths) everywhere. HUF accepts whole forints
// only, so 201 Ft is 20100.
//
// The package uses only the Go standard library. The laravelkh subpackage
// registers a [*Manager] with Laravel Go (go.laravel.com).
package khpayment
