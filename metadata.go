package khpayment

import (
	"slices"
	"strings"
)

// Customer is optional purchase metadata that helps 3-D Secure risk scoring.
// Fields map to the eAPI "customer" object; empty values are omitted.
type Customer struct {
	Name        string // at most 45 characters
	Email       string // at most 100 characters
	HomePhone   string
	WorkPhone   string
	MobilePhone string // for example +36.301234567
	Account     *CustomerAccount
	Login       *CustomerLogin
}

// CustomerAccount describes the payer's account in the shop. Dates are ISO 8601.
type CustomerAccount struct {
	CreatedAt    string
	ChangedAt    string
	ChangedPwdAt string
	OrderHistory *int
	PaymentsDay  *int
	PaymentsYear *int
	OneclickAdds *int
	Suspicious   *bool
}

// CustomerLogin describes how the payer logged in (auth: guest, account, federated, …).
type CustomerLogin struct {
	Auth     string
	AuthAt   string
	AuthData string
}

// Order is optional order metadata for 3-D Secure.
type Order struct {
	Type            string // purchase, balance, prepaid, cash, check
	Availability    string // now, preorder or a date
	Delivery        string // shipping, shipping_verified, instore, digital, ticket, other
	DeliveryMode    string // 0 electronic, 1 same day, 2 next day, 3 later
	DeliveryEmail   string
	NameMatch       *bool
	AddressMatch    *bool
	Billing         *Address
	Shipping        *Address
	ShippingAddedAt string
	Reorder         *bool
	GiftCards       *GiftCards
	TrxUsage        string
}

// Address is a billing or shipping address. Country is ISO 3166-1 alpha-3 (HUN).
type Address struct {
	Address1 string
	Address2 string
	Address3 string
	City     string
	Zip      string
	State    string
	Country  string
}

// GiftCards summarizes gift or prepaid cards in the purchase.
type GiftCards struct {
	TotalAmount *int64
	Currency    string
	Quantity    *int
}

var (
	allowedLoginAuth    = []string{"guest", "account", "federated", "issuer", "thirdparty", "fido", "fido_signed", "api"}
	allowedOrderType    = []string{"purchase", "balance", "prepaid", "cash", "check"}
	allowedDelivery     = []string{"shipping", "shipping_verified", "instore", "digital", "ticket", "other"}
	allowedDeliveryMode = []string{"0", "1", "2", "3"}
	allowedTrxUsage     = []string{"default", "cash", "crypto", "quasiCash", "gaming", "gambling"}
)

type textItem struct {
	key, value string
	max        int
}

func addTexts(o *object, prefix string, items ...textItem) error {
	for _, item := range items {
		if item.value == "" {
			continue
		}
		if item.value != strings.TrimSpace(item.value) {
			return fail(ErrValidation, "%s.%s must not have leading or trailing whitespace", prefix, item.key)
		}
		if err := checkText(item.value, prefix+"."+item.key, item.max, false); err != nil {
			return err
		}
		o.add(item.key, item.value)
	}
	return nil
}

func addBoundedInt(o *object, path, key string, value *int, minVal, maxVal int) error {
	if value == nil {
		return nil
	}
	if *value < minVal || *value > maxVal {
		return fail(ErrValidation, "%s.%s must be between %d and %d", path, key, minVal, maxVal)
	}
	o.add(key, int64(*value))
	return nil
}

func checkEmail(value, field string) error {
	if value == "" {
		return nil
	}
	at := strings.IndexByte(value, '@')
	if at <= 0 || at != strings.LastIndexByte(value, '@') || at == len(value)-1 || strings.ContainsAny(value, " \t\r\n") {
		return fail(ErrValidation, "%s must be a valid email address", field)
	}
	domain := value[at+1:]
	dot := strings.IndexByte(domain, '.')
	if dot <= 0 || dot == len(domain)-1 {
		return fail(ErrValidation, "%s must be a valid email address", field)
	}
	return nil
}

func checkEnum(value, field string, allowed []string) error {
	if value != "" && !slices.Contains(allowed, value) {
		return fail(ErrValidation, "%s is not a documented eAPI value", field)
	}
	return nil
}

func addBool(o *object, key string, value *bool) {
	if value != nil {
		o.add(key, *value)
	}
}

func (c *Customer) object() (object, error) {
	var o object
	if err := checkEmail(c.Email, "customer.email"); err != nil {
		return nil, err
	}
	if err := addTexts(&o, "customer",
		textItem{"name", c.Name, 45}, textItem{"email", c.Email, 100}, textItem{"homePhone", c.HomePhone, 20},
		textItem{"workPhone", c.WorkPhone, 20}, textItem{"mobilePhone", c.MobilePhone, 20}); err != nil {
		return nil, err
	}
	if a := c.Account; a != nil {
		var account object
		if err := addTexts(&account, "customer.account",
			textItem{"createdAt", a.CreatedAt, 30}, textItem{"changedAt", a.ChangedAt, 30}, textItem{"changedPwdAt", a.ChangedPwdAt, 30}); err != nil {
			return nil, err
		}
		if err := addBoundedInt(&account, "customer.account", "orderHistory", a.OrderHistory, 0, 9999); err != nil {
			return nil, err
		}
		if err := addBoundedInt(&account, "customer.account", "paymentsDay", a.PaymentsDay, 0, 999); err != nil {
			return nil, err
		}
		if err := addBoundedInt(&account, "customer.account", "paymentsYear", a.PaymentsYear, 0, 999); err != nil {
			return nil, err
		}
		if err := addBoundedInt(&account, "customer.account", "oneclickAdds", a.OneclickAdds, 0, 999); err != nil {
			return nil, err
		}
		addBool(&account, "suspicious", a.Suspicious)
		if len(account) > 0 {
			o.add("account", account)
		}
	}
	if l := c.Login; l != nil {
		if err := checkEnum(l.Auth, "customer.login.auth", allowedLoginAuth); err != nil {
			return nil, err
		}
		var login object
		if err := addTexts(&login, "customer.login",
			textItem{"auth", l.Auth, 20}, textItem{"authAt", l.AuthAt, 30}, textItem{"authData", l.AuthData, 2048}); err != nil {
			return nil, err
		}
		if len(login) > 0 {
			o.add("login", login)
		}
	}
	return o, nil
}

func (a *Address) object(prefix string) (object, error) {
	var o object
	if err := addTexts(&o, prefix,
		textItem{"address1", a.Address1, 50}, textItem{"address2", a.Address2, 50}, textItem{"address3", a.Address3, 50},
		textItem{"city", a.City, 50}, textItem{"zip", a.Zip, 16}, textItem{"state", a.State, 6}, textItem{"country", a.Country, 3}); err != nil {
		return nil, err
	}
	if len(o) > 0 {
		for _, req := range []struct{ key, val string }{
			{"address1", a.Address1}, {"city", a.City}, {"zip", a.Zip}, {"country", a.Country},
		} {
			if req.val == "" {
				return nil, fail(ErrValidation, "%s.%s is required when address is provided", prefix, req.key)
			}
		}
	}
	return o, nil
}

func (r *Order) object() (object, error) {
	for _, check := range []struct {
		val, field string
		allowed    []string
	}{
		{r.Type, "order.type", allowedOrderType},
		{r.Delivery, "order.delivery", allowedDelivery},
		{r.DeliveryMode, "order.deliveryMode", allowedDeliveryMode},
		{r.TrxUsage, "order.trxUsage", allowedTrxUsage},
	} {
		if err := checkEnum(check.val, check.field, check.allowed); err != nil {
			return nil, err
		}
	}
	if err := checkEmail(r.DeliveryEmail, "order.deliveryEmail"); err != nil {
		return nil, err
	}
	var o object
	if err := addTexts(&o, "order",
		textItem{"type", r.Type, 20}, textItem{"availability", r.Availability, 30}, textItem{"delivery", r.Delivery, 20},
		textItem{"deliveryMode", r.DeliveryMode, 1}, textItem{"deliveryEmail", r.DeliveryEmail, 100}); err != nil {
		return nil, err
	}
	addBool(&o, "nameMatch", r.NameMatch)
	addBool(&o, "addressMatch", r.AddressMatch)
	for _, a := range []struct {
		key     string
		address *Address
	}{{"billing", r.Billing}, {"shipping", r.Shipping}} {
		if a.address == nil {
			continue
		}
		address, err := a.address.object("order." + a.key)
		if err != nil {
			return nil, err
		}
		if len(address) > 0 {
			o.add(a.key, address)
		}
	}
	if err := addTexts(&o, "order", textItem{"shippingAddedAt", r.ShippingAddedAt, 30}); err != nil {
		return nil, err
	}
	addBool(&o, "reorder", r.Reorder)
	if g := r.GiftCards; g != nil {
		var cards object
		if g.TotalAmount != nil {
			if *g.TotalAmount < 0 {
				return nil, fail(ErrValidation, "order.giftcards.totalAmount must be non-negative")
			}
			cards.add("totalAmount", *g.TotalAmount)
		}
		if g.Currency != "" {
			cur, err := normalizeCurrency(g.Currency)
			if err != nil {
				return nil, err
			}
			cards.add("currency", cur)
		}
		if err := addBoundedInt(&cards, "order.giftcards", "quantity", g.Quantity, 1, 99); err != nil {
			return nil, err
		}
		if len(cards) > 0 {
			o.add("giftcards", cards)
		}
	}
	if err := addTexts(&o, "order", textItem{"trxUsage", r.TrxUsage, 20}); err != nil {
		return nil, err
	}
	return o, nil
}
