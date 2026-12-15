package khpayment

import (
	_ "embed"
)

// Official K&H gateway public keys from github.com/khpos/Payment-gateway_EN/keys.
// SHA-256 of the DER encoding: sandbox 222c8c9b…f411, production 016d9e8e…7c29.
var (
	//go:embed keys/sandbox.pub
	sandboxPublicKey string
	//go:embed keys/production.pub
	productionPublicKey string
)

// Environment selects the gateway host and the embedded gateway public key.
type Environment int

const (
	// Sandbox is the integration environment, api.sandbox.khpos.hu.
	Sandbox Environment = iota
	// Production is the live environment, api.khpos.hu.
	Production
)

// Base URLs of the eAPI v1.0.
const (
	// SandboxURL is the K&H integration endpoint for eAPI v1.0.
	SandboxURL = "https://api.sandbox.khpos.hu/api/v1.0"
	// ProductionURL is the live K&H endpoint for eAPI v1.0.
	ProductionURL = "https://api.khpos.hu/api/v1.0"
)

// BaseURL returns the eAPI v1.0 base URL of the environment.
func (e Environment) BaseURL() string {
	if e == Production {
		return ProductionURL
	}
	return SandboxURL
}

// PublicKeyPEM returns the embedded K&H gateway public key of the environment.
func (e Environment) PublicKeyPEM() string {
	if e == Production {
		return productionPublicKey
	}
	return sandboxPublicKey
}

// String returns the environment name used in logs.
func (e Environment) String() string {
	if e == Production {
		return "production"
	}
	return "sandbox"
}
