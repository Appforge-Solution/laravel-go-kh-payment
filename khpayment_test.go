package khpayment

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTextToSignMatchesTheOfficialExamples(t *testing.T) {
	testKeys(t)
	req := PaymentRequest{
		OrderNo: "5547", TotalAmount: 123400, Currency: "HUF", ReturnURL: "https://shop.example.com/return", Language: "cs",
		Cart: []CartItem{{Name: "Wireless headphones", Quantity: 1, Amount: 123400}, {Name: "Shipping", Quantity: 1, Amount: 0, Description: "DPL"}},
	}
	fixedPayloadNow := time.Date(2022, 1, 25, 12, 15, 59, 0, time.UTC)
	body, err := req.payload("M1MIPS0000", "20220125131559", fixedPayloadNow)
	if err != nil {
		t.Fatal(err)
	}
	want := "M1MIPS0000|5547|20220125131559|payment|card|123400|HUF|true|https://shop.example.com/return|POST|Wireless headphones|1|123400|Shipping|1|0|DPL|cs"
	if got := body.textToSign(); got != want {
		t.Fatalf("text to sign\n got %s\nwant %s", got, want)
	}

	yes := true
	req.MerchantData = "order=5547"
	req.Customer = &Customer{
		Name: "Jan Novák", Email: "jan.novak@example.com", MobilePhone: "+420.800300300",
		Account: &CustomerAccount{CreatedAt: "2022-01-12T12:10:37+01:00", ChangedAt: "2022-01-15T15:10:12+01:00"},
		Login:   &CustomerLogin{Auth: "account", AuthAt: "2022-01-25T13:10:03+01:00"},
	}
	req.Order = &Order{Type: "purchase", Availability: "now", Delivery: "shipping", DeliveryMode: "1", AddressMatch: &yes,
		Billing: &Address{Address1: "Karlova 1", City: "Praha", Zip: "11000", Country: "CZE"}}
	body, err = req.payload("M1MIPS0000", "20220125131559", fixedPayloadNow)
	if err != nil {
		t.Fatal(err)
	}
	want = "M1MIPS0000|5547|20220125131559|payment|card|123400|HUF|true|https://shop.example.com/return|POST|Wireless headphones|1|123400|Shipping|1|0|DPL|Jan Novák|jan.novak@example.com|+420.800300300|2022-01-12T12:10:37+01:00|2022-01-15T15:10:12+01:00|account|2022-01-25T13:10:03+01:00|purchase|now|shipping|1|true|Karlova 1|Praha|11000|CZE|" +
		base64.StdEncoding.EncodeToString([]byte("order=5547")) + "|cs"
	if got := body.textToSign(); got != want {
		t.Fatalf("nested text to sign\n got %s\nwant %s", got, want)
	}
	raw, _ := body.MarshalJSON()
	if !strings.Contains(string(raw), `"name":"Jan Novák"`) || !strings.HasPrefix(string(raw), `{"merchantId":"M1MIPS0000","orderNo":"5547"`) {
		t.Fatalf("unexpected JSON %s", raw)
	}
	if TextToSign("M1MIPS0000", "7624c5e60252@HA", "20220125131615") != "M1MIPS0000|7624c5e60252@HA|20220125131615" {
		t.Fatal("PUT text to sign")
	}
}

func TestEmbeddedGatewayKeysAreTheOfficialOnes(t *testing.T) {
	want := map[Environment]string{
		Sandbox:    "222c8c9b4dfc3fcdeb6038d2e26a0c5bd12e5723a4b8b92041d7400ac527f411",
		Production: "016d9e8ea22646daa0dd53e5760caba225e80c9bdad818293a0119abef727c29",
	}
	for env, fingerprint := range want {
		block, _ := pem.Decode([]byte(env.PublicKeyPEM()))
		if block == nil {
			t.Fatalf("%s: no PEM", env)
		}
		sum := sha256.Sum256(block.Bytes)
		if hex.EncodeToString(sum[:]) != fingerprint {
			t.Fatalf("%s fingerprint %x", env, sum)
		}
		key, err := ParsePublicKey(env.PublicKeyPEM())
		if err != nil || key.N.BitLen() != 2048 {
			t.Fatalf("%s: %v", env, err)
		}
	}
	if Sandbox.BaseURL() != "https://api.sandbox.khpos.hu/api/v1.0" || Production.BaseURL() != "https://api.khpos.hu/api/v1.0" {
		t.Fatal("base URLs")
	}
}

func TestDTTMIsBudapestTime(t *testing.T) {
	if got := FormatDTTM(time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)); got != "20260701140000" {
		t.Fatal("summer", got)
	}
	if got := FormatDTTM(time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)); got != "20261215130000" {
		t.Fatal("winter", got)
	}
	if !validDTTM("20220125131559") || validDTTM("20221325131559") || validDTTM("2022012513155") {
		t.Fatal("validation")
	}
}

func testRequest() PaymentRequest {
	return PaymentRequest{
		OrderNo: "1042", TotalAmount: 1_999_000, Currency: "HUF",
		Cart:         []CartItem{{Name: "Order 1042", Quantity: 1, Amount: 1_999_000, Description: "Webshop order"}},
		ReturnURL:    "https://shop.example.org/payments/kh/return",
		MerchantData: "order:1042",
	}
}

func TestInitSignsTheRequestAndVerifiesTheAnswer(t *testing.T) {
	g := newGateway(t)
	g.signed(kv{"payId", "ff41e84b7e33@HA"}, kv{"dttm", "20261215130001"}, kv{"resultCode", 0}, kv{"resultMessage", "OK"}, kv{"paymentStatus", 1})
	req := testRequest()
	req.TTLSec = 900
	result, err := g.client("HUF").Init(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if result.PayID != "ff41e84b7e33@HA" || !result.OK() || result.PaymentStatus != StatusInitiated || result.IsPaid() {
		t.Fatalf("result %+v", result)
	}
	call := g.last()
	if call.Method != http.MethodPost || call.Path != "/payment/init" {
		t.Fatal(call.Method, call.Path)
	}
	md := base64.StdEncoding.EncodeToString([]byte("order:1042"))
	want := "M1TEST1234|1042|" + testDTTM + "|payment|card|1999000|HUF|true|https://shop.example.org/payments/kh/return|POST|Order 1042|1|1999000|Webshop order|" + md + "|hu|900"
	if !merchantSigned(want, call.Body["signature"].(string)) {
		t.Fatal("request signature does not cover the expected text")
	}
	if !strings.HasPrefix(call.Raw, `{"merchantId":"M1TEST1234","orderNo":"1042","dttm":"`+testDTTM+`","payOperation":"payment","payMethod":"card","totalAmount":1999000,"currency":"HUF","closePayment":true,`) {
		t.Fatalf("JSON order %s", call.Raw)
	}
}

func TestDeclinedInitAndCustomPayment(t *testing.T) {
	g := newGateway(t)
	g.signed(kv{"payId", "7624c5e60252@HA"}, kv{"dttm", "20220125131601"}, kv{"resultCode", 110}, kv{"resultMessage", "Currency parameter USD not allowed"}, kv{"paymentStatus", 6})
	g.signed(kv{"payId", "ff41e84b7e33@HA"}, kv{"dttm", "20261215130001"}, kv{"resultCode", 0}, kv{"resultMessage", "OK"}, kv{"paymentStatus", 1}, kv{"customerCode", "E61EC8"})
	client := g.client("HUF")
	declined, err := client.Init(context.Background(), testRequest())
	if err != nil || declined.OK() || declined.PaymentStatus != StatusDenied {
		t.Fatalf("declined %+v %v", declined, err)
	}
	req := testRequest()
	req.MerchantData, req.AuthorizeOnly, req.PayMethod, req.CustomPayment = "", true, "card#LVP", true
	req.CustomExpiry = time.Date(2027, 1, 10, 10, 0, 0, 0, time.UTC)
	result, err := client.Init(context.Background(), req)
	if err != nil || result.CustomerCode != "E61EC8" {
		t.Fatalf("custom %+v %v", result, err)
	}
	want := "M1TEST1234|1042|" + testDTTM + "|customPayment|card#LVP|1999000|HUF|false|https://shop.example.org/payments/kh/return|POST|Order 1042|1|1999000|Webshop order|hu|20270110110000"
	if !merchantSigned(want, g.last().Body["signature"].(string)) {
		t.Fatal("custom payment signature")
	}
}

func signatureFromPath(t *testing.T, path, prefix string) string {
	t.Helper()
	if !strings.HasPrefix(path, prefix) {
		t.Fatalf("path %s does not start with %s", path, prefix)
	}
	escaped := strings.TrimPrefix(path, prefix)
	if strings.ContainsAny(escaped, "+/=") {
		t.Fatalf("signature segment not fully escaped: %s", escaped)
	}
	signature, err := url.PathUnescape(escaped)
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

func TestProcessURLAndStatus(t *testing.T) {
	g := newGateway(t)
	client := g.client("HUF")
	processURL, err := client.ProcessURL("ff41e84b7e33@HA")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(processURL)
	sig := signatureFromPath(t, u.EscapedPath(), "/payment/process/M1TEST1234/ff41e84b7e33%40HA/"+testDTTM+"/")
	if !merchantSigned("M1TEST1234|ff41e84b7e33@HA|"+testDTTM, sig) {
		t.Fatal("process signature")
	}
	if len(g.calls) != 0 {
		t.Fatal("process must not call the gateway")
	}

	g.signed(kv{"payId", "ff41e84b7e33@HA"}, kv{"dttm", "20261215130001"}, kv{"resultCode", 0}, kv{"resultMessage", "OK"}, kv{"paymentStatus", 4}, kv{"authCode", "F7A23E"})
	status, err := client.Status(context.Background(), "ff41e84b7e33@HA")
	if err != nil || !status.IsPaid() || status.AuthCode != "F7A23E" || !status.PaymentStatus.CanClose() {
		t.Fatalf("status %+v %v", status, err)
	}
	call := g.last()
	sig = signatureFromPath(t, call.Path, "/payment/status/M1TEST1234/ff41e84b7e33%40HA/"+testDTTM+"/")
	if call.Method != http.MethodGet || !merchantSigned("M1TEST1234|ff41e84b7e33@HA|"+testDTTM, sig) {
		t.Fatal("status signature")
	}
}

func TestCloseReverseRefundEcho(t *testing.T) {
	g := newGateway(t)
	client := g.client("HUF")
	ctx := context.Background()
	base := []kv{{"payId", "ff41e84b7e33@HA"}, {"dttm", "20261215130001"}, {"resultCode", 0}, {"resultMessage", "OK"}}
	answer := func(extra ...kv) { g.signed(append(append([]kv{}, base...), extra...)...) }

	answer(kv{"paymentStatus", 7}, kv{"authCode", "F7A23E"})
	if r, err := client.Close(ctx, "ff41e84b7e33@HA", 0); err != nil || r.PaymentStatus != StatusWaitingForSettlement {
		t.Fatal(r, err)
	}
	call := g.last()
	if call.Method != http.MethodPut || call.Path != "/payment/close" || len(call.Body) != 4 ||
		!merchantSigned("M1TEST1234|ff41e84b7e33@HA|"+testDTTM, call.Body["signature"].(string)) {
		t.Fatalf("close %+v", call)
	}
	answer(kv{"paymentStatus", 7})
	if _, err := client.Close(ctx, "ff41e84b7e33@HA", 1_000_000); err != nil {
		t.Fatal(err)
	}
	if !merchantSigned("M1TEST1234|ff41e84b7e33@HA|"+testDTTM+"|1000000", g.last().Body["signature"].(string)) {
		t.Fatal("partial close signature")
	}
	answer(kv{"paymentStatus", 5})
	if r, err := client.Reverse(ctx, "ff41e84b7e33@HA"); err != nil || r.PaymentStatus != StatusReversed || g.last().Path != "/payment/reverse" {
		t.Fatal(r, err)
	}
	answer(kv{"paymentStatus", 8}, kv{"authCode", "F7A23E"})
	if _, err := client.Refund(ctx, "ff41e84b7e33@HA", 50_000); err != nil {
		t.Fatal(err)
	}
	if call := g.last(); call.Path != "/payment/refund" || call.Body["amount"].(json.Number).String() != "50000" ||
		!merchantSigned("M1TEST1234|ff41e84b7e33@HA|"+testDTTM+"|50000", call.Body["signature"].(string)) {
		t.Fatalf("refund %+v", call)
	}

	g.signed(kv{"dttm", "20261215130001"}, kv{"resultCode", 0}, kv{"resultMessage", "OK"})
	if r, err := client.Echo(ctx); err != nil || !r.OK() {
		t.Fatal(r, err)
	}
	if call := g.last(); call.Method != http.MethodPost || call.Path != "/echo" || !merchantSigned("M1TEST1234|"+testDTTM, call.Body["signature"].(string)) {
		t.Fatalf("echo %+v", call)
	}
	g.signed(kv{"dttm", "20261215130001"}, kv{"resultCode", 0}, kv{"resultMessage", "OK"})
	if r, err := client.EchoGet(ctx); err != nil || !r.OK() {
		t.Fatal(r, err)
	}
	if call := g.last(); call.Method != http.MethodGet || !merchantSigned("M1TEST1234|"+testDTTM, signatureFromPath(t, call.Path, "/echo/M1TEST1234/"+testDTTM+"/")) {
		t.Fatal("echo GET signature")
	}
}

func TestUntrustedAnswersAreRejected(t *testing.T) {
	g := newGateway(t)
	client := g.client("HUF")
	ctx := context.Background()
	fields := []kv{{"payId", "ff41e84b7e33@HA"}, {"dttm", "20261215130001"}, {"resultCode", 0}, {"resultMessage", "OK"}, {"paymentStatus", 1}}

	g.reply(http.StatusOK, signedAnswer(attackerKey, fields...))
	if _, err := client.Status(ctx, "ff41e84b7e33@HA"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatal("foreign key accepted:", err)
	}
	g.reply(http.StatusOK, strings.Replace(signedAnswer(gatewayKey, fields...), `"paymentStatus":1`, `"paymentStatus":4`, 1))
	if _, err := client.Status(ctx, "ff41e84b7e33@HA"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatal("tampered answer accepted:", err)
	}
	g.reply(http.StatusOK, `{"payId":"ff41e84b7e33@HA","dttm":"20261215130001","resultCode":0,"resultMessage":"OK","paymentStatus":4}`)
	if _, err := client.Status(ctx, "ff41e84b7e33@HA"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatal("unsigned answer accepted:", err)
	}
	g.signed(kv{"payId", "aaaaaaaaaaaa@HA"}, kv{"dttm", "20261215130001"}, kv{"resultCode", 0}, kv{"resultMessage", "OK"}, kv{"paymentStatus", 4})
	if _, err := client.Status(ctx, "ff41e84b7e33@HA"); !errors.Is(err, ErrInvalidResponse) {
		t.Fatal("answer for another payment accepted:", err)
	}
	g.reply(http.StatusForbidden, `{"resultCode":110,"resultMessage":"Invalid dttm, accepting only current, received 20211229101112"}`)
	_, err := client.Status(ctx, "ff41e84b7e33@HA")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !errors.Is(err, ErrAPI) || apiErr.HTTPStatus != 403 || apiErr.ResultCode == nil || *apiErr.ResultCode != 110 {
		t.Fatalf("expected APIError, got %v", err)
	}
	g.reply(http.StatusServiceUnavailable, `<html>maintenance</html>`)
	if _, err := client.Echo(ctx); !errors.As(err, &apiErr) || apiErr.ResultCode != nil || apiErr.HTTPStatus != 503 {
		t.Fatal(err)
	}
}

func TestInvalidRequestsNeverReachTheGateway(t *testing.T) {
	g := newGateway(t)
	client := g.client("HUF")
	cases := map[string]func(*PaymentRequest){
		"HUF fillér": func(r *PaymentRequest) { r.TotalAmount, r.Cart[0].Amount = 20150, 20150 },
		"HUF cart fillér": func(r *PaymentRequest) {
			r.TotalAmount = 20100
			r.Cart = []CartItem{{"A", 1, 20050, ""}, {"B", 1, 50, ""}}
		},
		"zero total":       func(r *PaymentRequest) { r.TotalAmount = 0 },
		"cart sum":         func(r *PaymentRequest) { r.TotalAmount = 2_000_000 },
		"empty cart":       func(r *PaymentRequest) { r.Cart = nil },
		"three items":      func(r *PaymentRequest) { r.Cart = append(r.Cart, CartItem{"B", 1, 0, ""}, CartItem{"C", 1, 0, ""}) },
		"long name":        func(r *PaymentRequest) { r.Cart[0].Name = strings.Repeat("é", 21) },
		"long description": func(r *PaymentRequest) { r.Cart[0].Description = strings.Repeat("x", 41) },
		"pipe name":        func(r *PaymentRequest) { r.Cart[0].Name = "A|B" },
		"pipe description": func(r *PaymentRequest) { r.Cart[0].Description = "x|y" },
		"pipe customer":    func(r *PaymentRequest) { r.Customer = &Customer{Name: "A|B"} },
		"quantity":         func(r *PaymentRequest) { r.Cart[0].Quantity = 0 },
		"order number":     func(r *PaymentRequest) { r.OrderNo = "12345678901" },
		"non numeric":      func(r *PaymentRequest) { r.OrderNo = "A-1" },
		"currency":         func(r *PaymentRequest) { r.Currency = "CZK" },
		"ttl low":          func(r *PaymentRequest) { r.TTLSec = 299 },
		"ttl high":         func(r *PaymentRequest) { r.TTLSec = 1801 },
		"return url":       func(r *PaymentRequest) { r.ReturnURL = "ftp://example.org" },
		"return method":    func(r *PaymentRequest) { r.ReturnMethod = "PUT" },
		"language":         func(r *PaymentRequest) { r.Language = "xx" },
		"merchant data":    func(r *PaymentRequest) { r.MerchantData = strings.Repeat("x", 200) },
		"other currency":   func(r *PaymentRequest) { r.Currency, r.TotalAmount, r.Cart[0].Amount = "EUR", 1050, 1050 },
		"expiry past": func(r *PaymentRequest) {
			r.CustomPayment = true
			r.CustomExpiry = fixedNow().Add(-time.Minute)
		},
		"expiry > 60d": func(r *PaymentRequest) {
			r.CustomPayment = true
			r.CustomExpiry = fixedNow().Add(61 * 24 * time.Hour)
		},
		"bad metadata email": func(r *PaymentRequest) { r.Customer = &Customer{Email: "not-an-email"} },
		"bad address": func(r *PaymentRequest) {
			r.Order = &Order{Billing: &Address{Address1: "Main 1"}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			req := testRequest()
			req.Cart = append([]CartItem(nil), req.Cart...)
			mutate(&req)
			if _, err := client.Init(context.Background(), req); !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation, got %v", err)
			}
		})
	}
	if _, err := client.Close(context.Background(), "ff41e84b7e33@HA", 10050); !errors.Is(err, ErrValidation) || !strings.Contains(err.Error(), "201 Ft = 20100") {
		t.Fatal(err)
	}
	if _, err := client.Refund(context.Background(), "ff41e84b7e33@HA", -1); !errors.Is(err, ErrValidation) {
		t.Fatal(err)
	}
	if _, err := client.Status(context.Background(), "bad|id"); !errors.Is(err, ErrValidation) {
		t.Fatal(err)
	}
	if len(g.calls) != 0 {
		t.Fatalf("%d requests reached the gateway", len(g.calls))
	}
}

func returnParams(fields ...[2]string) url.Values {
	values := url.Values{}
	texts := make([]string, 0, len(fields))
	for _, f := range fields {
		values.Set(f[0], f[1])
		texts = append(texts, f[1])
	}
	values.Set("signature", signWith(gatewayKey, TextToSign(texts...)))
	return values
}

func TestVerifyReturn(t *testing.T) {
	g := newGateway(t)
	client := g.client("HUF")
	md := base64.StdEncoding.EncodeToString([]byte("order:1042"))
	params := returnParams([2]string{"payId", "ff41e84b7e33@HA"}, [2]string{"dttm", "20220125131610"}, [2]string{"resultCode", "0"},
		[2]string{"resultMessage", "OK"}, [2]string{"paymentStatus", "7"}, [2]string{"authCode", "F7A23E"}, [2]string{"merchantData", md})

	// Round trip through a real query string, as the browser sends it.
	parsed, _ := url.ParseQuery(params.Encode())
	result, err := client.VerifyReturn(parsed)
	if err != nil || !result.IsPaid() || result.MerchantData != "order:1042" || result.PaymentStatus != StatusWaitingForSettlement {
		t.Fatalf("%+v %v", result, err)
	}
	spaced := url.Values{}
	for k, v := range params {
		spaced[k] = append([]string(nil), v...)
	}
	spaced.Set("signature", strings.ReplaceAll(params.Get("signature"), "+", " "))
	if _, err := client.VerifyReturn(spaced); err != nil {
		t.Fatal("space-decoded signature:", err)
	}

	cancelled := returnParams([2]string{"payId", "ff41e84b7e33@HA"}, [2]string{"dttm", "20220125131610"}, [2]string{"resultCode", "0"},
		[2]string{"resultMessage", "OK"}, [2]string{"paymentStatus", "3"})
	if r, err := client.VerifyReturn(cancelled); err != nil || !r.PaymentStatus.IsFailed() || r.IsPaid() {
		t.Fatal(r, err)
	}

	tampered := url.Values{}
	for k, v := range params {
		tampered[k] = append([]string(nil), v...)
	}
	tampered.Set("statusDetail", "INJECTED")
	if _, err := client.VerifyReturn(tampered); !errors.Is(err, ErrInvalidSignature) {
		t.Fatal("injected field accepted:", err)
	}
	tampered.Del("statusDetail")
	tampered.Set("paymentStatus", "4")
	if _, err := client.VerifyReturn(tampered); !errors.Is(err, ErrInvalidSignature) {
		t.Fatal("tampered status accepted:", err)
	}
	tampered.Del("signature")
	if _, err := client.VerifyReturn(tampered); !errors.Is(err, ErrInvalidSignature) {
		t.Fatal("unsigned accepted:", err)
	}
	missing := returnParams([2]string{"payId", "ff41e84b7e33@HA"}, [2]string{"resultCode", "0"}, [2]string{"resultMessage", "OK"})
	if _, err := client.VerifyReturn(missing); !errors.Is(err, ErrInvalidResponse) {
		t.Fatal("incomplete callback accepted:", err)
	}
	duplicated := returnParams([2]string{"payId", "ff41e84b7e33@HA"}, [2]string{"dttm", "20220125131610"}, [2]string{"resultCode", "0"}, [2]string{"resultMessage", "OK"})
	duplicated.Add("payId", "other@HA")
	if _, err := client.VerifyReturn(duplicated); !errors.Is(err, ErrInvalidResponse) {
		t.Fatal("duplicated parameter accepted:", err)
	}
	dupSig := returnParams([2]string{"payId", "ff41e84b7e33@HA"}, [2]string{"dttm", "20220125131610"}, [2]string{"resultCode", "0"}, [2]string{"resultMessage", "OK"})
	dupSig.Add("signature", dupSig.Get("signature"))
	if _, err := client.VerifyReturn(dupSig); !errors.Is(err, ErrInvalidResponse) {
		t.Fatal("duplicated signature accepted:", err)
	}
	pipeInValue := returnParams([2]string{"payId", "ff41e84b7e33@HA"}, [2]string{"dttm", "20220125131610"}, [2]string{"resultCode", "0"}, [2]string{"resultMessage", "OK|INJECTED"})
	if _, err := client.VerifyReturn(pipeInValue); !errors.Is(err, ErrInvalidResponse) {
		t.Fatal("pipe delimiter in callback value accepted:", err)
	}
}

func TestManagerScopesAccounts(t *testing.T) {
	g := newGateway(t)
	account := func(name, id, currency string) Config {
		return Config{Name: name, MerchantID: id, PrivateKey: pkcs8PEM(merchantKey), Currency: currency,
			GatewayPublicKey: publicPEM(gatewayKey), BaseURL: g.server.URL, Now: fixedNow}
	}
	m, err := NewManager(ManagerConfig{Accounts: []Config{account("huf", "M1HUF00001", "HUF"), account("eur", "M1EUR00001", "EUR")}})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(m.Accounts()) != "[huf eur]" {
		t.Fatal(m.Accounts())
	}
	if c, _ := m.Default(); c.MerchantID() != "M1HUF00001" {
		t.Fatal("default")
	}
	if c, _ := m.ForCurrency("eur"); c.MerchantID() != "M1EUR00001" {
		t.Fatal("currency")
	}
	if _, err := m.ForCurrency("USD"); !errors.Is(err, ErrConfiguration) {
		t.Fatal(err)
	}
	if _, err := m.Account("usd"); !errors.Is(err, ErrConfiguration) {
		t.Fatal(err)
	}
	g.signed(kv{"payId", "ff41e84b7e33@HA"}, kv{"dttm", "20261215130001"}, kv{"resultCode", 0}, kv{"resultMessage", "OK"}, kv{"paymentStatus", 1})
	req := testRequest()
	req.Currency, req.TotalAmount, req.Cart[0].Amount = "EUR", 1050, 1050
	if _, err := m.Init(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if g.last().Body["merchantId"] != "M1EUR00001" {
		t.Fatal("EUR payment not routed to the EUR terminal")
	}
	params := returnParams([2]string{"payId", "ff41e84b7e33@HA"}, [2]string{"dttm", "20220125131610"}, [2]string{"resultCode", "0"}, [2]string{"resultMessage", "OK"}, [2]string{"paymentStatus", "4"})
	if r, err := m.VerifyReturn(params); err != nil || r.PaymentStatus != StatusConfirmed {
		t.Fatal(r, err)
	}
	if _, err := NewManager(ManagerConfig{Accounts: []Config{account("huf", "M1HUF00001", "HUF"), account("huf", "M1HUF00002", "HUF")}}); !errors.Is(err, ErrConfiguration) {
		t.Fatal("duplicate accepted")
	}
}

func TestConfigurationAndRedaction(t *testing.T) {
	testKeys(t)
	pemKey := privatePEM(merchantKey)
	secretPart := strings.Split(pemKey, "\n")[3]

	dir := t.TempDir()
	path := filepath.Join(dir, "merchant.key")
	if err := os.WriteFile(path, []byte(pemKey), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"pem": pemKey, "escaped": strings.ReplaceAll(pemKey, "\n", `\n`), "path": path, "pkcs8": pkcs8PEM(merchantKey)} {
		cfg := Config{MerchantID: "M1TEST1234", PrivateKey: value}
		client, err := New(cfg)
		if err != nil {
			t.Fatal(name, err)
		}
		if client.BaseURL() != SandboxURL || client.Environment() != Sandbox {
			t.Fatal("sandbox must be the default")
		}
		var logged strings.Builder
		slog.New(slog.NewTextHandler(&logged, nil)).Info("cfg", "config", cfg, "client", client)
		for _, dump := range []string{fmt.Sprintf("%v %+v %#v %s", cfg, cfg, cfg, cfg), fmt.Sprintf("%v %+v %#v", client, client, client), logged.String()} {
			if strings.Contains(dump, secretPart) || !strings.Contains(dump, "[redacted]") {
				t.Fatalf("%s: private key leaked or not redacted: %s", name, dump)
			}
		}
	}
	if c, err := New(Config{MerchantID: "M1TEST1234", PrivateKey: pemKey, Environment: Production}); err != nil || c.BaseURL() != ProductionURL {
		t.Fatal("production", err)
	}
	if _, err := New(Config{MerchantID: "M1TEST1234", PrivateKey: "not-a-key-and-not-a-file"}); !errors.Is(err, ErrConfiguration) || strings.Contains(err.Error(), "not-a-key") {
		t.Fatal(err)
	}
	encrypted := "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00000000000000000000000000000000\n\nAAAA\n-----END RSA PRIVATE KEY-----\n"
	if _, err := New(Config{MerchantID: "M1TEST1234", PrivateKey: encrypted}); !errors.Is(err, ErrConfiguration) {
		t.Fatal(err)
	}
	if _, err := New(Config{MerchantID: "M1TEST1234", PrivateKey: pemKey, BaseURL: "http://api.example.org"}); !errors.Is(err, ErrConfiguration) {
		t.Fatal("plain http accepted")
	}
	if _, err := New(Config{MerchantID: "M1|TEST", PrivateKey: pemKey}); !errors.Is(err, ErrConfiguration) {
		t.Fatal("bad merchant ID accepted")
	}
	der, _ := x509.MarshalPKIXPublicKey(&merchantKey.PublicKey)
	if _, err := ParsePrivateKey(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))); !errors.Is(err, ErrConfiguration) {
		t.Fatal("public key accepted as private")
	}
}

func TestPaymentStatus(t *testing.T) {
	paid := 0
	for s := StatusInitiated; s <= StatusReturned; s++ {
		if !s.Valid() || strings.HasPrefix(s.String(), "Unknown") {
			t.Fatal(s)
		}
		if s.IsPaid() {
			paid++
		}
	}
	if paid != 3 || PaymentStatus(11).Valid() || StatusWaitingForSettlement.String() != "Waiting for settlement" ||
		!StatusDenied.IsFailed() || !StatusInProgress.IsPending() || !StatusRefundProcessing.IsPending() ||
		StatusRefundProcessing.IsRefunded() || !StatusReturned.IsRefunded() ||
		!StatusSettled.CanRefund() || !StatusReturned.CanRefund() || StatusWaitingForSettlement.CanRefund() {
		t.Fatal("status helpers")
	}
}
