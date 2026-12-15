package laravelkh_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	khpayment "github.com/Appforge-Solution/laravel-go-kh-payment"
	"github.com/Appforge-Solution/laravel-go-kh-payment/laravelkh"
	laravel "go.laravel.com"
	"go.laravel.com/config"
)

func key(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// oneLine mimics a PEM pasted into a single-line environment variable.
func oneLine(block *pem.Block) string {
	return strings.ReplaceAll(string(pem.EncodeToMemory(block)), "\n", `\n`)
}

func baseEnv(extra map[string]string) *config.Env {
	vars := map[string]string{"APP_ENV": "testing", "CACHE_STORE": "memory", "SESSION_DRIVER": "memory", "LOG_CHANNEL": "stderr"}
	for k, v := range extra {
		vars[k] = v
	}
	return config.NewEnv(vars)
}

func TestPackageRegistersTheManager(t *testing.T) {
	merchant, gateway := key(t), key(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ MerchantID, Dttm, Signature string }
		if r.URL.Path != "/echo" || json.NewDecoder(r.Body).Decode(&body) != nil || body.MerchantID != "M1EUR00001" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		digest := sha256.Sum256([]byte(body.MerchantID + "|" + body.Dttm))
		raw, _ := base64.StdEncoding.DecodeString(body.Signature)
		if rsa.VerifyPKCS1v15(&merchant.PublicKey, crypto.SHA256, digest[:], raw) != nil {
			t.Error("request not signed with the configured merchant key")
		}
		answer := "20261215130001|0|OK"
		d := sha256.Sum256([]byte(answer))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, gateway, crypto.SHA256, d[:])
		fmt.Fprintf(w, `{"dttm":"20261215130001","resultCode":0,"resultMessage":"OK","signature":%q}`, base64.StdEncoding.EncodeToString(sig))
	}))
	defer server.Close()

	pub, _ := x509.MarshalPKIXPublicKey(&gateway.PublicKey)
	env := baseEnv(map[string]string{
		"KH_PAYMENT_EUR_MERCHANT_ID":      "M1EUR00001",
		"KH_PAYMENT_EUR_PRIVATE_KEY":      oneLine(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(merchant)}),
		"KH_PAYMENT_ACCOUNTS":             "webshop2",
		"KH_PAYMENT_WEBSHOP2_MERCHANT_ID": "M1WEB00002",
		"KH_PAYMENT_WEBSHOP2_PRIVATE_KEY": oneLine(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(merchant)}),
		"KH_PAYMENT_WEBSHOP2_CURRENCY":    "usd",
		"KH_PAYMENT_GATEWAY_PUBLIC_KEY":   oneLine(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}),
		"KH_PAYMENT_BASE_URL":             server.URL,
	})
	app, err := laravel.New(laravel.Options{Env: env, Packages: []laravel.Package{laravelkh.New()}})
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	ctx := app.Context(t.Context())
	manager := laravelkh.From(ctx)
	if manager == nil || manager != laravel.ServicesOf[*khpayment.Manager](app.Context(t.Context())) {
		t.Fatal("manager not registered as a singleton")
	}
	if fmt.Sprint(manager.Accounts()) != "[eur webshop2]" {
		t.Fatal(manager.Accounts())
	}
	usd, err := manager.ForCurrency("USD")
	if err != nil || usd.MerchantID() != "M1WEB00002" || usd.Environment() != khpayment.Sandbox {
		t.Fatal(usd, err)
	}
	client, err := manager.Default()
	if err != nil {
		t.Fatal(err)
	}
	if result, err := client.Echo(ctx); err != nil || !result.OK() {
		t.Fatal(result, err)
	}
}

func TestProductionAndFailClosed(t *testing.T) {
	merchant := key(t)
	keyPEM := oneLine(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(merchant)})
	cfg, err := laravelkh.Load(baseEnv(map[string]string{"KH_PAYMENT_SANDBOX": "false", "KH_PAYMENT_HUF_MERCHANT_ID": "M1HUF00001", "KH_PAYMENT_HUF_PRIVATE_KEY": keyPEM}))
	if err != nil || len(cfg.Accounts) != 1 || cfg.Accounts[0].Environment != khpayment.Production || cfg.Accounts[0].Currency != "HUF" {
		t.Fatalf("%v %v", cfg, err)
	}
	m, err := khpayment.NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := m.Default(); c.BaseURL() != khpayment.ProductionURL {
		t.Fatal("production URL")
	}

	_, err = laravel.New(laravel.Options{Env: baseEnv(map[string]string{"KH_PAYMENT_USD_MERCHANT_ID": "M1USD00001"}), Packages: []laravel.Package{laravelkh.New()}})
	if !errors.Is(err, khpayment.ErrConfiguration) || !strings.Contains(err.Error(), "KH_PAYMENT_USD_PRIVATE_KEY") {
		t.Fatalf("expected a missing key error, got %v", err)
	}
	_, err = laravel.New(laravel.Options{Env: baseEnv(map[string]string{"KH_PAYMENT_ACCOUNTS": "huf"}), Packages: []laravel.Package{laravelkh.New()}})
	if err == nil || !strings.Contains(err.Error(), "KH_PAYMENT_ACCOUNTS") {
		t.Fatalf("expected a duplicate account error, got %v", err)
	}
	app, err := laravel.New(laravel.Options{Env: baseEnv(nil), Packages: []laravel.Package{laravelkh.New()}})
	if err != nil {
		t.Fatal("an unconfigured application must still boot:", err)
	}
	defer app.Close()
	if _, err := laravelkh.From(app.Context(t.Context())).Default(); !errors.Is(err, khpayment.ErrConfiguration) {
		t.Fatal(err)
	}
}
