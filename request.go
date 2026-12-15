package khpayment

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	supportedCurrencies = []string{"HUF", "EUR", "USD"}
	supportedLanguages  = []string{"hu", "en", "de", "fr", "cs", "it", "ja", "pl", "pt", "ro", "ru", "sk", "es", "tr", "vi", "hr", "sl", "sv"}
)

// SupportedCurrencies returns a copy of the ISO currencies accepted by the gateway.
func SupportedCurrencies() []string { return slices.Clone(supportedCurrencies) }

// SupportedLanguages returns a copy of the language codes accepted by the gateway page.
func SupportedLanguages() []string { return slices.Clone(supportedLanguages) }

// CartItem is one cart line. Amount is the line total in minor units, not a unit price.
type CartItem struct {
	Name        string // at most 20 characters
	Quantity    int    // at least 1
	Amount      int64  // line total, minor units
	Description string // optional, at most 40 characters
}

// PaymentRequest describes a payment/init call. All amounts are minor units:
// 201 Ft is 20100, 10.50 EUR is 1050.
type PaymentRequest struct {
	OrderNo       string     // numeric, at most 10 digits; appears on the bank statement
	TotalAmount   int64      // minor units; HUF must be a multiple of 100
	Currency      string     // HUF (default), EUR or USD
	ReturnURL     string     // absolute http(s) URL, at most 300 characters
	ReturnMethod  string     // POST (default, recommended) or GET
	Cart          []CartItem // 1–2 lines adding up to TotalAmount
	AuthorizeOnly bool       // closePayment=false: capture later with Close
	PayMethod     string     // card (default) or card#LVP
	CustomPayment bool       // pay-by-link (payOperation customPayment)
	CustomExpiry  time.Time  // optional expiry of a custom payment (max 60 days)
	Language      string     // hu (default) or another supported language
	TTLSec        int        // optional payment lifetime, 300–1800 seconds
	MerchantData  string     // raw data returned on the return URL; Base64-encoded by the client
	Customer      *Customer  // optional 3-D Secure purchase metadata
	Order         *Order     // optional 3-D Secure order metadata
}

var orderNoPattern = regexp.MustCompile(`^[0-9]{1,10}$`)

func normalizeCurrency(currency string) (string, error) {
	c := strings.ToUpper(strings.TrimSpace(currency))
	if !slices.Contains(supportedCurrencies, c) {
		return "", fail(ErrValidation, "currency must be HUF, EUR or USD")
	}
	return c, nil
}

// checkAmount enforces minor units and whole forints for HUF.
func checkAmount(amount int64, currency, name string, allowZero bool) error {
	if amount < 0 || (!allowZero && amount == 0) {
		return fail(ErrValidation, "%s must be positive (minor units)", name)
	}
	if currency == "HUF" && amount%100 != 0 {
		return fail(ErrValidation, "%s is in minor units and HUF accepts whole forints only: use a multiple of 100 (201 Ft = 20100)", name)
	}
	return nil
}

// checkText rejects "|" (the TEXT_TO_SIGN delimiter), control characters,
// invalid UTF-8 and over-long values.
func checkText(value, name string, max int, required bool) error {
	if required && strings.TrimSpace(value) == "" {
		return fail(ErrValidation, "%s is required", name)
	}
	if !utf8.ValidString(value) {
		return fail(ErrValidation, "%s must be valid UTF-8", name)
	}
	if max > 0 && utf8.RuneCountInString(value) > max {
		return fail(ErrValidation, "%s must be at most %d characters", name, max)
	}
	if strings.ContainsRune(value, '|') {
		return fail(ErrValidation, "%s must not contain the \"|\" character", name)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fail(ErrValidation, "%s must not contain control characters", name)
		}
	}
	return nil
}

var payIDPattern = regexp.MustCompile(`^[A-Za-z0-9@._-]{1,64}$`)

func checkPayID(payID string) error {
	if !payIDPattern.MatchString(payID) {
		return fail(ErrValidation, "payId must be the identifier returned by payment/init")
	}
	return nil
}

func (r PaymentRequest) currency() string {
	if r.Currency == "" {
		return "HUF"
	}
	return strings.ToUpper(strings.TrimSpace(r.Currency))
}

func orDefault(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

// payload validates the request and returns the body without signature, in TEXT_TO_SIGN order.
func (r PaymentRequest) payload(merchantID, dttm string, now time.Time) (object, error) {
	currency, err := normalizeCurrency(r.currency())
	if err != nil {
		return nil, err
	}
	if !orderNoPattern.MatchString(r.OrderNo) {
		return nil, fail(ErrValidation, "orderNo must be numeric with at most 10 digits")
	}
	if err := checkAmount(r.TotalAmount, currency, "totalAmount", false); err != nil {
		return nil, err
	}
	if err := checkReturnURL(r.ReturnURL); err != nil {
		return nil, err
	}
	returnMethod := strings.ToUpper(orDefault(r.ReturnMethod, "POST"))
	if returnMethod != "POST" && returnMethod != "GET" {
		return nil, fail(ErrValidation, "returnMethod must be POST or GET")
	}
	payMethod := orDefault(r.PayMethod, "card")
	if payMethod != "card" && payMethod != "card#LVP" {
		return nil, fail(ErrValidation, "payMethod must be card or card#LVP")
	}
	language := strings.ToLower(orDefault(r.Language, "hu"))
	if !slices.Contains(supportedLanguages, language) {
		return nil, fail(ErrValidation, "language is not supported by the gateway")
	}
	if r.TTLSec != 0 && (r.TTLSec < 300 || r.TTLSec > 1800) {
		return nil, fail(ErrValidation, "ttlSec must be between 300 and 1800")
	}
	if len(r.Cart) < 1 || len(r.Cart) > 2 {
		return nil, fail(ErrValidation, "cart must contain 1 or 2 items")
	}
	cart := make([]object, 0, len(r.Cart))
	var sum int64
	for i, item := range r.Cart {
		prefix := "cart[" + strconv.Itoa(i) + "]"
		if err := checkText(item.Name, prefix+".name", 20, true); err != nil {
			return nil, err
		}
		if item.Quantity < 1 {
			return nil, fail(ErrValidation, "%s.quantity must be at least 1", prefix)
		}
		if err := checkAmount(item.Amount, currency, prefix+".amount", true); err != nil {
			return nil, err
		}
		if err := checkText(item.Description, prefix+".description", 40, false); err != nil {
			return nil, err
		}
		line := object{{"name", item.Name}, {"quantity", int64(item.Quantity)}, {"amount", item.Amount}}
		line.addString("description", item.Description)
		cart = append(cart, line)
		sum += item.Amount
	}
	if sum != r.TotalAmount {
		return nil, fail(ErrValidation, "the cart amounts (%d) must add up to totalAmount (%d)", sum, r.TotalAmount)
	}
	payOperation := "payment"
	if r.CustomPayment {
		payOperation = "customPayment"
	}

	body := object{
		{"merchantId", merchantID},
		{"orderNo", r.OrderNo},
		{"dttm", dttm},
		{"payOperation", payOperation},
		{"payMethod", payMethod},
		{"totalAmount", r.TotalAmount},
		{"currency", currency},
		{"closePayment", !r.AuthorizeOnly},
		{"returnUrl", r.ReturnURL},
		{"returnMethod", returnMethod},
		{"cart", cart},
	}
	if r.Customer != nil {
		customer, err := r.Customer.object()
		if err != nil {
			return nil, err
		}
		if len(customer) > 0 {
			body.add("customer", customer)
		}
	}
	if r.Order != nil {
		order, err := r.Order.object()
		if err != nil {
			return nil, err
		}
		if len(order) > 0 {
			body.add("order", order)
		}
	}
	if r.MerchantData != "" {
		encoded := base64.StdEncoding.EncodeToString([]byte(r.MerchantData))
		if len(encoded) > 255 {
			return nil, fail(ErrValidation, "merchantData must be at most 255 characters after Base64 encoding")
		}
		body.add("merchantData", encoded)
	}
	body.add("language", language)
	if r.TTLSec != 0 {
		body.add("ttlSec", int64(r.TTLSec))
	}
	if r.CustomPayment && !r.CustomExpiry.IsZero() {
		if !r.CustomExpiry.After(now) || r.CustomExpiry.After(now.Add(60*24*time.Hour)) {
			return nil, fail(ErrValidation, "customExpiry must be in the future and at most 60 days ahead")
		}
		body.add("customExpiry", FormatDTTM(r.CustomExpiry))
	}
	return body, nil
}

func checkReturnURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || raw == "" || utf8.RuneCountInString(raw) > 300 || u.Host == "" ||
		(u.Scheme != "http" && u.Scheme != "https") {
		return fail(ErrValidation, "returnUrl must be an absolute http(s) URL of at most 300 characters")
	}
	return checkText(raw, "returnUrl", 300, true)
}
