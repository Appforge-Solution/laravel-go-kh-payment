package khpayment

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // Europe/Budapest must resolve in minimal containers
)

// Config describes one merchant account (vPOS terminal / gateway ID).
// String, GoString and LogValue redact the private key.
type Config struct {
	Name             string      // account name in a Manager; defaults to "default"
	MerchantID       string      // vPOS terminal / gateway ID, e.g. M1TEST1234
	PrivateKey       string      // unencrypted PEM (PKCS#1 or PKCS#8), "\n"-escaped PEM, or a file path
	Currency         string      // optional: HUF, EUR or USD; Init rejects other currencies
	Environment      Environment // Sandbox (zero value) or Production
	GatewayPublicKey string      // optional override of the embedded K&H key (PEM or path)
	BaseURL          string      // optional API base URL override (https; http only for loopback)
	HTTPClient       *http.Client
	Now              func() time.Time
}

// String formats the account settings with the private key redacted.
func (c Config) String() string {
	return fmt.Sprintf("khpayment.Config{Name:%q MerchantID:%q Currency:%q Environment:%s PrivateKey:[redacted]}", c.Name, c.MerchantID, c.Currency, c.Environment)
}

// GoString redacts the private key in %#v.
func (c Config) GoString() string { return c.String() }

// LogValue redacts the private key in log/slog output.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", c.Name), slog.String("merchant_id", c.MerchantID),
		slog.String("currency", c.Currency), slog.String("environment", c.Environment.String()),
		slog.String("private_key", "[redacted]"))
}

// Client talks to the gateway for one merchant account. It is safe for concurrent use.
type Client struct {
	name        string
	merchantID  string
	currency    string
	environment Environment
	baseURL     string
	key         *rsa.PrivateKey
	gateway     *rsa.PublicKey
	http        *http.Client
	now         func() time.Time
}

var merchantIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)

// New validates the configuration and parses the keys once.
func New(cfg Config) (*Client, error) {
	name := orDefault(cfg.Name, "default")
	if !merchantIDPattern.MatchString(cfg.MerchantID) {
		return nil, fail(ErrConfiguration, "account %q: merchant ID must be the vPOS terminal / gateway ID", name)
	}
	c := &Client{name: name, merchantID: cfg.MerchantID, environment: cfg.Environment, http: cfg.HTTPClient, now: cfg.Now}
	if strings.TrimSpace(cfg.Currency) != "" {
		currency, err := normalizeCurrency(cfg.Currency)
		if err != nil {
			return nil, fail(ErrConfiguration, "account %q: currency must be HUF, EUR or USD", name)
		}
		c.currency = currency
	}
	base, err := checkBaseURL(orDefault(strings.TrimSpace(cfg.BaseURL), cfg.Environment.BaseURL()))
	if err != nil {
		return nil, fmt.Errorf("account %q: %w", name, err)
	}
	c.baseURL = base
	if c.key, err = ParsePrivateKey(cfg.PrivateKey); err != nil {
		return nil, fmt.Errorf("account %q: %w", name, err)
	}
	if c.gateway, err = ParsePublicKey(orDefault(strings.TrimSpace(cfg.GatewayPublicKey), cfg.Environment.PublicKeyPEM())); err != nil {
		return nil, fmt.Errorf("account %q: %w", name, err)
	}
	if c.http == nil {
		c.http = &http.Client{Timeout: 30 * time.Second}
	}
	if c.now == nil {
		c.now = time.Now
	}
	return c, nil
}

func checkBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	if err != nil || u.Host == "" {
		return "", fail(ErrConfiguration, "base URL is invalid")
	}
	host := u.Hostname()
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !loopback) {
		return "", fail(ErrConfiguration, "base URL must use https (http is allowed only for loopback hosts)")
	}
	return strings.TrimRight(raw, "/"), nil
}

// Name returns the account name.
func (c *Client) Name() string { return c.name }

// MerchantID returns the vPOS terminal / gateway ID.
func (c *Client) MerchantID() string { return c.merchantID }

// Currency returns the account's currency, or "" when unrestricted.
func (c *Client) Currency() string { return c.currency }

// Environment returns Sandbox or Production.
func (c *Client) Environment() Environment { return c.environment }

// BaseURL returns the API base URL in use.
func (c *Client) BaseURL() string { return c.baseURL }

// String identifies the client and environment without exposing the private key.
func (c *Client) String() string {
	return fmt.Sprintf("khpayment.Client{Name:%q MerchantID:%q Environment:%s PrivateKey:[redacted]}", c.name, c.merchantID, c.environment)
}

// GoString redacts the private key in %#v.
func (c *Client) GoString() string { return c.String() }

// LogValue redacts the private key in log/slog output.
func (c *Client) LogValue() slog.Value {
	return slog.GroupValue(slog.String("name", c.name), slog.String("merchant_id", c.merchantID), slog.String("private_key", "[redacted]"))
}

var budapest = mustLocation("Europe/Budapest")

func mustLocation(name string) *time.Location {
	loc, err := time.LoadLocation(name)
	if err != nil {
		panic(err)
	}
	return loc
}

// FormatDTTM formats t as YYYYMMDDHHMMSS in Europe/Budapest time (CET/CEST).
func FormatDTTM(t time.Time) string { return t.In(budapest).Format("20060102150405") }

func validDTTM(value string) bool {
	if len(value) != 14 {
		return false
	}
	parsed, err := time.ParseInLocation("20060102150405", value, budapest)
	return err == nil && parsed.Format("20060102150405") == value
}

func (c *Client) dttm() string { return FormatDTTM(c.now()) }

// Init calls payment/init. A 200 answer may still carry a declined payment
// (state 6): check OK on the result.
func (c *Client) Init(ctx context.Context, req PaymentRequest) (*PaymentResult, error) {
	currency, err := normalizeCurrency(req.currency())
	if err != nil {
		return nil, err
	}
	if c.currency != "" && currency != c.currency {
		return nil, fail(ErrValidation, "account %q accepts %s payments only", c.name, c.currency)
	}
	now := c.now()
	body, err := req.payload(c.merchantID, FormatDTTM(now), now)
	if err != nil {
		return nil, err
	}
	fields, err := c.call(ctx, http.MethodPost, "/payment/init", body)
	if err != nil {
		return nil, err
	}
	return paymentResult(fields, "", false)
}

// ProcessURL returns the signed payment/process URL. Redirect the payer's
// browser to it right after Init.
func (c *Client) ProcessURL(payID string) (string, error) {
	if err := checkPayID(payID); err != nil {
		return "", err
	}
	return c.signedURL("/payment/process", c.merchantID, payID, c.dttm())
}

// Status calls payment/status.
func (c *Client) Status(ctx context.Context, payID string) (*PaymentResult, error) {
	if err := checkPayID(payID); err != nil {
		return nil, err
	}
	u, err := c.signedURL("/payment/status", c.merchantID, payID, c.dttm())
	if err != nil {
		return nil, err
	}
	fields, err := c.send(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	return paymentResult(fields, payID, false)
}

// Close calls payment/close to capture an authorized payment. totalAmount 0
// captures the full amount; a positive value (minor units) captures less.
func (c *Client) Close(ctx context.Context, payID string, totalAmount int64) (*PaymentResult, error) {
	return c.put(ctx, "/payment/close", payID, "totalAmount", totalAmount)
}

// Reverse calls payment/reverse to cancel an authorized payment before settlement.
func (c *Client) Reverse(ctx context.Context, payID string) (*PaymentResult, error) {
	return c.put(ctx, "/payment/reverse", payID, "", 0)
}

// Refund calls payment/refund. amount 0 refunds in full; a positive value
// (minor units) requests a partial refund.
func (c *Client) Refund(ctx context.Context, payID string, amount int64) (*PaymentResult, error) {
	return c.put(ctx, "/payment/refund", payID, "amount", amount)
}

func (c *Client) put(ctx context.Context, path, payID, amountField string, amount int64) (*PaymentResult, error) {
	if err := checkPayID(payID); err != nil {
		return nil, err
	}
	body := object{{"merchantId", c.merchantID}, {"payId", payID}, {"dttm", c.dttm()}}
	if amountField != "" && amount != 0 {
		if c.currency == "" {
			return nil, fail(ErrValidation, "bind a currency to the account before sending partial %s amounts", amountField)
		}
		if err := checkAmount(amount, c.currency, amountField, false); err != nil {
			return nil, err
		}
		body.add(amountField, amount)
	}
	fields, err := c.call(ctx, http.MethodPut, path, body)
	if err != nil {
		return nil, err
	}
	return paymentResult(fields, payID, false)
}

// Echo calls POST /echo: it proves the merchant key, the clock and the gateway key line up.
func (c *Client) Echo(ctx context.Context) (*EchoResult, error) {
	fields, err := c.call(ctx, http.MethodPost, "/echo", object{{"merchantId", c.merchantID}, {"dttm", c.dttm()}})
	if err != nil {
		return nil, err
	}
	return echoResult(fields)
}

// EchoGet calls GET /echo/{merchantId}/{dttm}/{signature}.
func (c *Client) EchoGet(ctx context.Context) (*EchoResult, error) {
	u, err := c.signedURL("/echo", c.merchantID, c.dttm())
	if err != nil {
		return nil, err
	}
	fields, err := c.send(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	return echoResult(fields)
}

// VerifyReturn verifies the browser redirect back to the return URL. Pass the
// POST form or the GET query as received, for example r.Form after r.ParseForm().
func (c *Client) VerifyReturn(params url.Values) (*PaymentResult, error) {
	return verifyReturn(params, []*rsa.PublicKey{c.gateway})
}

// pathEscape escapes everything except RFC 3986 unreserved characters, so
// "@", "+", "/" and "=" in payId and the Base64 signature are always encoded.
func pathEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '.' || ch == '_' || ch == '~' {
			b.WriteByte(ch)
		} else {
			fmt.Fprintf(&b, "%%%02X", ch)
		}
	}
	return b.String()
}

func (c *Client) signedURL(path string, segments ...string) (string, error) {
	signature, err := sign(TextToSign(segments...), c.key)
	if err != nil {
		return "", err
	}
	escaped := make([]string, 0, len(segments)+1)
	for _, s := range append(segments, signature) {
		escaped = append(escaped, pathEscape(s))
	}
	return c.baseURL + path + "/" + strings.Join(escaped, "/"), nil
}

func (c *Client) call(ctx context.Context, method, path string, body object) (map[string]string, error) {
	signature, err := sign(body.textToSign(), c.key)
	if err != nil {
		return nil, err
	}
	body.add("signature", signature)
	payload, err := body.MarshalJSON()
	if err != nil {
		return nil, fail(ErrValidation, "cannot encode the request")
	}
	return c.send(ctx, method, c.baseURL+path, payload)
}

// responseFields are the signed items of payment answers, in TEXT_TO_SIGN order.
var responseFields = []string{"payId", "dttm", "resultCode", "resultMessage", "paymentStatus", "authCode", "customerCode", "merchantData", "statusDetail"}

// returnFields are the signed items of the return redirect, in TEXT_TO_SIGN order.
var returnFields = []string{"payId", "dttm", "resultCode", "resultMessage", "paymentStatus", "authCode", "merchantData", "statusDetail"}

func (c *Client) send(ctx context.Context, method, target string, body []byte) (map[string]string, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return nil, fail(ErrTransport, "cannot build the request")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *c.http
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrTransport, ctxErr)
		}
		return nil, fail(ErrTransport, "%s request to %s failed", method, c.baseURL)
	}
	defer res.Body.Close()
	const maxResponseBytes = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fail(ErrTransport, "reading the answer failed")
	}
	if len(raw) > maxResponseBytes {
		return nil, fail(ErrInvalidResponse, "the gateway answer exceeds 1 MiB limit")
	}
	var data map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	jsonErr := dec.Decode(&data)
	if jsonErr == nil {
		var trailing any
		if dec.Decode(&trailing) != io.EOF {
			jsonErr = fail(ErrInvalidResponse, "unexpected trailing content after JSON object")
		}
	}
	if res.StatusCode != http.StatusOK {
		apiErr := &APIError{HTTPStatus: res.StatusCode}
		if jsonErr == nil {
			if n, ok := data["resultCode"].(json.Number); ok {
				if code, err := strconv.Atoi(n.String()); err == nil {
					apiErr.ResultCode = &code
				}
			}
			if msg, ok := data["resultMessage"].(string); ok {
				if len(msg) > 500 {
					msg = msg[:500]
				}
				apiErr.ResultMessage = msg
			}
		}
		return nil, apiErr
	}
	if jsonErr != nil || data == nil {
		return nil, fail(ErrInvalidResponse, "the gateway answer is not a JSON object")
	}
	signature, _ := data["signature"].(string)
	if signature == "" {
		return nil, fail(ErrInvalidSignature, "the gateway answer is not signed")
	}
	fields := make(map[string]string, len(responseFields))
	values := make([]string, 0, len(responseFields))
	for _, name := range responseFields {
		value, present := data[name]
		if !present || value == nil {
			continue
		}
		var text string
		switch v := value.(type) {
		case string:
			if strings.ContainsRune(v, '|') {
				return nil, fail(ErrInvalidResponse, "the gateway field %s must not contain \"|\"", name)
			}
			text = v
		case json.Number:
			if _, err := strconv.ParseInt(v.String(), 10, 64); err != nil {
				return nil, fail(ErrInvalidResponse, "the gateway field %s is not an integer", name)
			}
			text = v.String()
		default:
			return nil, fail(ErrInvalidResponse, "the gateway field %s has an unexpected type", name)
		}
		fields[name] = text
		values = append(values, text)
	}
	if !verify(TextToSign(values...), signature, c.gateway) {
		return nil, fail(ErrInvalidSignature, "the gateway answer signature is invalid")
	}
	return fields, nil
}

func verifyReturn(params url.Values, keys []*rsa.PublicKey) (*PaymentResult, error) {
	fields := make(map[string]string, len(returnFields))
	values := make([]string, 0, len(returnFields))
	for _, name := range returnFields {
		list, present := params[name]
		if !present {
			continue
		}
		if len(list) != 1 {
			return nil, fail(ErrInvalidResponse, "return parameter %s must appear once", name)
		}
		if strings.ContainsRune(list[0], '|') {
			return nil, fail(ErrInvalidResponse, "return parameter %s must not contain \"|\"", name)
		}
		fields[name] = list[0]
		values = append(values, list[0])
	}
	sigs := params["signature"]
	if len(sigs) > 1 {
		return nil, fail(ErrInvalidResponse, "return parameter signature must appear once")
	}
	signature := ""
	if len(sigs) == 1 {
		signature = sigs[0]
	}
	if signature == "" {
		return nil, fail(ErrInvalidSignature, "the return callback is not signed")
	}
	for _, required := range []string{"payId", "dttm", "resultCode", "resultMessage"} {
		if _, ok := fields[required]; !ok {
			return nil, fail(ErrInvalidResponse, "return parameter %s is missing", required)
		}
	}
	text := TextToSign(values...)
	for _, key := range keys {
		if verify(text, signature, key) {
			return paymentResult(fields, "", true)
		}
	}
	return nil, fail(ErrInvalidSignature, "the return callback signature is invalid")
}

// PaymentResult is a signature-verified answer of a payment operation or a return callback.
type PaymentResult struct {
	PayID         string
	DTTM          string
	ResultCode    int
	ResultMessage string
	PaymentStatus PaymentStatus // 0 when the gateway sent none
	AuthCode      string
	CustomerCode  string
	StatusDetail  string
	MerchantData  string            // decoded from Base64 on return callbacks
	Raw           map[string]string // the verified fields as received
}

// OK reports resultCode 0.
func (r *PaymentResult) OK() bool { return r.ResultCode == 0 }

// IsPaid reports resultCode 0 and an authorized card payment (states 4, 7, 8).
func (r *PaymentResult) IsPaid() bool { return r.OK() && r.PaymentStatus.IsPaid() }

// EchoResult is a signature-verified echo answer.
type EchoResult struct {
	DTTM          string
	ResultCode    int
	ResultMessage string
}

// OK reports resultCode 0.
func (r *EchoResult) OK() bool { return r.ResultCode == 0 }

var digits = regexp.MustCompile(`^[0-9]{1,9}$`)

func intField(fields map[string]string, name string, required bool) (int, error) {
	value, ok := fields[name]
	if !ok {
		if required {
			return 0, fail(ErrInvalidResponse, "the gateway field %s is missing", name)
		}
		return 0, nil
	}
	if !digits.MatchString(value) {
		return 0, fail(ErrInvalidResponse, "the gateway field %s is not a number", name)
	}
	return strconv.Atoi(value)
}

func commonFields(fields map[string]string) (string, int, string, error) {
	dttm, ok := fields["dttm"]
	if !ok || !validDTTM(dttm) {
		return "", 0, "", fail(ErrInvalidResponse, "the gateway field dttm is missing or not YYYYMMDDHHMMSS")
	}
	code, err := intField(fields, "resultCode", true)
	if err != nil {
		return "", 0, "", err
	}
	message, ok := fields["resultMessage"]
	if !ok {
		return "", 0, "", fail(ErrInvalidResponse, "the gateway field resultMessage is missing")
	}
	return dttm, code, message, nil
}

func paymentResult(fields map[string]string, expectedPayID string, decodeMerchantData bool) (*PaymentResult, error) {
	payID, ok := fields["payId"]
	if !ok || checkPayID(payID) != nil {
		return nil, fail(ErrInvalidResponse, "the gateway field payId is missing or invalid")
	}
	if expectedPayID != "" && payID != expectedPayID {
		return nil, fail(ErrInvalidResponse, "the gateway answered for a different payId")
	}
	dttm, code, message, err := commonFields(fields)
	if err != nil {
		return nil, err
	}
	status, err := intField(fields, "paymentStatus", false)
	if err != nil {
		return nil, err
	}
	result := &PaymentResult{
		PayID: payID, DTTM: dttm, ResultCode: code, ResultMessage: message, PaymentStatus: PaymentStatus(status),
		AuthCode: fields["authCode"], CustomerCode: fields["customerCode"], StatusDetail: fields["statusDetail"],
		MerchantData: fields["merchantData"], Raw: fields,
	}
	if decodeMerchantData && result.MerchantData != "" {
		decoded, err := base64.StdEncoding.DecodeString(result.MerchantData)
		if err != nil {
			result.MerchantData = ""
		} else {
			result.MerchantData = string(decoded)
		}
	}
	return result, nil
}

func echoResult(fields map[string]string) (*EchoResult, error) {
	dttm, code, message, err := commonFields(fields)
	if err != nil {
		return nil, err
	}
	return &EchoResult{DTTM: dttm, ResultCode: code, ResultMessage: message}, nil
}
