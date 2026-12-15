// Package laravelkh registers a K&H Payment Gateway manager with Laravel Go.
//
// Environment variables (all optional, blank accounts are skipped):
//
//	KH_PAYMENT_SANDBOX=true                 # only false selects production
//	KH_PAYMENT_ACCOUNT=huf                  # default account; empty = first configured
//	KH_PAYMENT_GATEWAY_PUBLIC_KEY=          # override of the embedded K&H key
//	KH_PAYMENT_BASE_URL=                    # API base URL override
//	KH_PAYMENT_HUF_MERCHANT_ID=M1...        # also EUR and USD
//	KH_PAYMENT_HUF_PRIVATE_KEY=/run/secrets/kh_huf.key
//	KH_PAYMENT_ACCOUNTS=webshop2            # extra named accounts:
//	KH_PAYMENT_WEBSHOP2_MERCHANT_ID / _PRIVATE_KEY / _CURRENCY
package laravelkh

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	khpayment "github.com/Appforge-Solution/laravel-go-kh-payment"
	laravel "go.laravel.com"
	"go.laravel.com/config"
)

type provider struct{}

// New returns a package for laravel.Options.Packages.
func New() laravel.Package { return provider{} }

// From resolves the application's manager in a handler, job or command.
func From(ctx context.Context) *khpayment.Manager {
	return laravel.ServicesOf[*khpayment.Manager](ctx)
}

var validName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Register loads K&H account settings and binds the payment manager to Laravel.
func (provider) Register(app *laravel.Registrar) error {
	cfg, err := Load(app.Env())
	if err != nil {
		return err
	}
	if err := app.Env().Err(); err != nil {
		return err
	}
	manager, err := khpayment.NewManager(cfg)
	if err != nil {
		return err
	}
	app.Services(manager)
	return nil
}

// Load reads the manager configuration from the Laravel Go environment.
// A half-configured account (merchant ID without key or the reverse) fails.
func Load(env *config.Env) (khpayment.ManagerConfig, error) {
	environment := khpayment.Sandbox
	if !env.Bool("KH_PAYMENT_SANDBOX", true) {
		environment = khpayment.Production
	}
	cfg := khpayment.ManagerConfig{Default: strings.ToLower(env.String("KH_PAYMENT_ACCOUNT", ""))}
	names := []string{"huf", "eur", "usd"}
	for _, name := range env.List("KH_PAYMENT_ACCOUNTS") {
		name = strings.ToLower(strings.TrimSpace(name))
		if !validName.MatchString(name) || containsName(names, name) {
			return cfg, fmt.Errorf("%w: KH_PAYMENT_ACCOUNTS: invalid or duplicate account name", khpayment.ErrConfiguration)
		}
		names = append(names, name)
	}
	for _, name := range names {
		prefix := "KH_PAYMENT_" + strings.ToUpper(name) + "_"
		merchantID := strings.TrimSpace(env.String(prefix+"MERCHANT_ID", ""))
		privateKey := strings.TrimSpace(env.String(prefix+"PRIVATE_KEY", ""))
		if merchantID == "" && privateKey == "" {
			continue
		}
		if merchantID == "" || privateKey == "" {
			missing := prefix + "MERCHANT_ID"
			if privateKey == "" {
				missing = prefix + "PRIVATE_KEY"
			}
			return cfg, fmt.Errorf("%w: %s is missing", khpayment.ErrConfiguration, missing)
		}
		currency := env.String(prefix+"CURRENCY", "")
		if containsName([]string{"huf", "eur", "usd"}, name) {
			currency = strings.ToUpper(name)
		}
		cfg.Accounts = append(cfg.Accounts, khpayment.Config{
			Name:             name,
			MerchantID:       merchantID,
			PrivateKey:       privateKey,
			Currency:         currency,
			Environment:      environment,
			GatewayPublicKey: env.String("KH_PAYMENT_GATEWAY_PUBLIC_KEY", ""),
			BaseURL:          env.String("KH_PAYMENT_BASE_URL", ""),
		})
	}
	return cfg, nil
}

func containsName(names []string, name string) bool {
	for _, n := range names {
		if n == name {
			return true
		}
	}
	return false
}
