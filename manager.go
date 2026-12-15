package khpayment

import (
	"context"
	"crypto/rsa"
	"net/url"
	"strings"
)

// ManagerConfig lists merchant accounts, typically one vPOS terminal per currency.
type ManagerConfig struct {
	Default  string   // default account name; "" selects the first account
	Accounts []Config // each needs a unique Name
}

// Manager holds several merchant accounts behind one entry point. It is safe for concurrent use.
type Manager struct {
	order    []string
	clients  map[string]*Client
	fallback string
}

// NewManager builds a client per account. Any invalid account fails the whole manager.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	m := &Manager{clients: make(map[string]*Client, len(cfg.Accounts)), fallback: cfg.Default}
	for _, account := range cfg.Accounts {
		client, err := New(account)
		if err != nil {
			return nil, err
		}
		if _, exists := m.clients[client.name]; exists {
			return nil, fail(ErrConfiguration, "duplicate account name %q", client.name)
		}
		m.clients[client.name] = client
		m.order = append(m.order, client.name)
	}
	return m, nil
}

// Accounts returns the configured account names in configuration order.
func (m *Manager) Accounts() []string { return append([]string(nil), m.order...) }

// Account returns the named account; "" returns the default account.
func (m *Manager) Account(name string) (*Client, error) {
	if name == "" {
		name = m.fallback
	}
	if name == "" && len(m.order) > 0 {
		name = m.order[0]
	}
	if client, ok := m.clients[name]; ok {
		return client, nil
	}
	if name == "" {
		return nil, fail(ErrConfiguration, "no K&H merchant account is configured")
	}
	return nil, fail(ErrConfiguration, "K&H merchant account %q is not configured", name)
}

// Default returns the default account.
func (m *Manager) Default() (*Client, error) { return m.Account("") }

// ForCurrency returns the first account bound to currency (HUF, EUR or USD).
func (m *Manager) ForCurrency(currency string) (*Client, error) {
	currency = strings.ToUpper(strings.TrimSpace(currency))
	for _, name := range m.order {
		if m.clients[name].currency == currency {
			return m.clients[name], nil
		}
	}
	return nil, fail(ErrConfiguration, "no K&H merchant account is configured for %s", currency)
}

// Init routes payment/init to the account of the request's currency, falling
// back to the default account.
func (m *Manager) Init(ctx context.Context, req PaymentRequest) (*PaymentResult, error) {
	client, err := m.ForCurrency(req.currency())
	if err != nil {
		if client, err = m.Default(); err != nil {
			return nil, err
		}
	}
	return client.Init(ctx, req)
}

// VerifyReturn verifies a return callback for any configured account. One
// shared return URL works: the bank signs every account's callbacks with the
// gateway key of the environment.
func (m *Manager) VerifyReturn(params url.Values) (*PaymentResult, error) {
	if len(m.order) == 0 {
		return nil, fail(ErrConfiguration, "no K&H merchant account is configured")
	}
	keys := make([]*rsa.PublicKey, 0, len(m.order))
	for _, name := range m.order {
		keys = append(keys, m.clients[name].gateway)
	}
	return verifyReturn(params, keys)
}
