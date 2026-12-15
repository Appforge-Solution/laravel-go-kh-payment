package khpayment

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Ephemeral RSA-2048 key pairs generated per test run. No real merchant key is used.
var (
	keysOnce    sync.Once
	merchantKey *rsa.PrivateKey
	gatewayKey  *rsa.PrivateKey
	attackerKey *rsa.PrivateKey
)

func testKeys(t testing.TB) {
	t.Helper()
	keysOnce.Do(func() {
		for _, k := range []**rsa.PrivateKey{&merchantKey, &gatewayKey, &attackerKey} {
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				panic(err)
			}
			*k = key
		}
	})
}

func privatePEM(key *rsa.PrivateKey) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
}

func pkcs8PEM(key *rsa.PrivateKey) string {
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func publicPEM(key *rsa.PrivateKey) string {
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func signWith(key *rsa.PrivateKey, text string) string {
	digest := sha256.Sum256([]byte(text))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func merchantSigned(text, signature string) bool {
	return verify(text, signature, &merchantKey.PublicKey)
}

// kv is an ordered JSON field for gateway answers.
type kv struct {
	k string
	v any
}

// signedAnswer renders a gateway JSON answer signed over the values in order.
func signedAnswer(key *rsa.PrivateKey, fields ...kv) string {
	var o object
	values := make([]string, 0, len(fields))
	for _, f := range fields {
		switch v := f.v.(type) {
		case int:
			o.add(f.k, int64(v))
			values = append(values, strconv.Itoa(v))
		default:
			o.add(f.k, v)
			values = append(values, v.(string))
		}
	}
	o.add("signature", signWith(key, TextToSign(values...)))
	body, _ := o.MarshalJSON()
	return string(body)
}

type recorded struct {
	Method string
	Path   string // escaped path
	Body   map[string]any
	Raw    string
}

type fakeGateway struct {
	t       *testing.T
	server  *httptest.Server
	mu      sync.Mutex
	answers []func(w http.ResponseWriter)
	calls   []recorded
}

func newGateway(t *testing.T) *fakeGateway {
	testKeys(t)
	g := &fakeGateway{t: t}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		rec := recorded{Method: r.Method, Path: r.URL.EscapedPath(), Raw: string(raw)}
		if len(raw) > 0 {
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.UseNumber()
			_ = dec.Decode(&rec.Body)
		}
		g.mu.Lock()
		g.calls = append(g.calls, rec)
		var answer func(http.ResponseWriter)
		if len(g.answers) > 0 {
			answer, g.answers = g.answers[0], g.answers[1:]
		}
		g.mu.Unlock()
		if answer == nil {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"resultCode":900,"resultMessage":"Internal error"}`)
			return
		}
		answer(w)
	}))
	t.Cleanup(g.server.Close)
	return g
}

func (g *fakeGateway) reply(status int, body string) *fakeGateway {
	g.answers = append(g.answers, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
	return g
}

func (g *fakeGateway) signed(fields ...kv) *fakeGateway {
	return g.reply(http.StatusOK, signedAnswer(gatewayKey, fields...))
}

func (g *fakeGateway) last() recorded {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls[len(g.calls)-1]
}

const testDTTM = "20261215130000"

func fixedNow() time.Time { return time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC) }

func (g *fakeGateway) client(currency string) *Client {
	g.t.Helper()
	c, err := New(Config{
		MerchantID: "M1TEST1234", PrivateKey: privatePEM(merchantKey), Currency: currency,
		GatewayPublicKey: publicPEM(gatewayKey), BaseURL: g.server.URL, Now: fixedNow,
	})
	if err != nil {
		g.t.Fatal(err)
	}
	return c
}
