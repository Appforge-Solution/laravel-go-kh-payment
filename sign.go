package khpayment

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"strings"
)

// TextToSign joins values with "|". Callers pass only present values, in
// specification order, so absent optional items leave no empty slot and no
// trailing delimiter.
func TextToSign(values ...string) string { return strings.Join(values, "|") }

func sign(text string, key *rsa.PrivateKey) (string, error) {
	digest := sha256.Sum256([]byte(text))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fail(ErrConfiguration, "signing failed")
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

func verify(text, signature string, key *rsa.PublicKey) bool {
	// "+" in an unencoded query string arrives as a space after form decoding.
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(signature, " ", "+"))
	if err != nil || len(raw) == 0 {
		return false
	}
	digest := sha256.Sum256([]byte(text))
	return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], raw) == nil
}

// readPEM accepts PEM text, PEM with literal "\n" escapes (single-line
// environment variables) or a file path. Errors never include the value.
func readPEM(value, label string) (*pem.Block, error) {
	value = strings.TrimSpace(value)
	if !strings.Contains(value, "-----BEGIN") {
		if value == "" {
			return nil, fail(ErrConfiguration, "%s is empty", label)
		}
		data, err := os.ReadFile(value)
		if err != nil {
			return nil, fail(ErrConfiguration, "%s must be PEM text or a readable file path", label)
		}
		value = string(data)
	} else if !strings.Contains(value, "\n") {
		value = strings.ReplaceAll(value, `\n`, "\n")
	}
	block, _ := pem.Decode([]byte(value))
	if block == nil {
		return nil, fail(ErrConfiguration, "%s is not valid PEM", label)
	}
	return block, nil
}

// ParsePrivateKey reads an unencrypted RSA private key (PKCS#1 "RSA PRIVATE
// KEY" or PKCS#8 "PRIVATE KEY") from PEM text or a file path.
func ParsePrivateKey(value string) (*rsa.PrivateKey, error) {
	const label = "merchant private key"
	block, err := readPEM(value, label)
	if err != nil {
		return nil, err
	}
	if block.Headers["Proc-Type"] != "" || block.Type == "ENCRYPTED PRIVATE KEY" {
		return nil, fail(ErrConfiguration, "%s is encrypted; store it decrypted in a secret store", label)
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fail(ErrConfiguration, "%s is not a valid PKCS#1 RSA key", label)
		}
		return key, nil
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fail(ErrConfiguration, "%s is not a valid PKCS#8 key", label)
		}
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fail(ErrConfiguration, "%s must be an RSA key", label)
		}
		return key, nil
	}
	return nil, fail(ErrConfiguration, "%s has unsupported PEM type", label)
}

// ParsePublicKey reads an RSA public key ("PUBLIC KEY" or "RSA PUBLIC KEY")
// from PEM text or a file path.
func ParsePublicKey(value string) (*rsa.PublicKey, error) {
	const label = "gateway public key"
	block, err := readPEM(value, label)
	if err != nil {
		return nil, err
	}
	switch block.Type {
	case "PUBLIC KEY":
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fail(ErrConfiguration, "%s is not a valid public key", label)
		}
		key, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return nil, fail(ErrConfiguration, "%s must be an RSA key", label)
		}
		return key, nil
	case "RSA PUBLIC KEY":
		key, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, fail(ErrConfiguration, "%s is not a valid PKCS#1 public key", label)
		}
		return key, nil
	}
	return nil, fail(ErrConfiguration, "%s has unsupported PEM type", label)
}
