package a402

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func testKeyPair(t *testing.T) (*rsa.PrivateKey, *rsa.PublicKey) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	return priv, &priv.PublicKey
}

func signForTest(t *testing.T, priv *rsa.PrivateKey, content string) string {
	t.Helper()
	d := sha256.Sum256([]byte(content))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, d[:])
	if err != nil {
		t.Fatalf("sign test content: %v", err)
	}
	return base64.StdEncoding.EncodeToString(sig)
}

// signContent excludes sign/sign_type/empty values, sorts keys and joins k=v&k=v.
func signContentForTest(params map[string]string) string {
	return signContent(params)
}

// Form 1: official SDK signs the raw bytes of the <method>_response object.
func TestVerifyResponseOfficialRawFormat(t *testing.T) {
	priv, pub := testKeyPair(t)
	c := &Client{PublicKey: pub}
	const key = "alipay_aipay_agent_payment_verify_response"
	inner := `{"msg":"Success","amount":"0.99","code":"10000","out_trade_no":"O1","trade_no":"T1","resource_id":"R1","active":true}`
	body := `{"` + key + `":` + inner + `,"sign":"` + signForTest(t, priv, inner) + `"}`
	var env map[string]any
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatal(err)
	}
	if err := c.verifyResponse([]byte(body), env, key); err != nil {
		t.Fatalf("official raw format rejected: %v", err)
	}
}

// Form 2: gateway signs getSignContent-style concatenation of other top-level fields.
func TestVerifyResponseGetSignContentFormat(t *testing.T) {
	priv, pub := testKeyPair(t)
	c := &Client{PublicKey: pub}
	const key = "alipay_aipay_agent_payment_verify_response"
	inner := `{"code":"10000","active":true}`
	content := "app_id=2021000000000000" // sorted k=v of fields excluding sign/response
	body := `{"` + key + `":` + inner + `,"app_id":"2021000000000000","sign":"` + signForTest(t, priv, content) + `"}`
	var env map[string]any
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatal(err)
	}
	if err := c.verifyResponse([]byte(body), env, key); err != nil {
		t.Fatalf("getSignContent format rejected: %v", err)
	}
}

// Form 2 with several top-level fields: getSignContent signs the unquoted
// VALUES in key-sorted order (app_id=...&charset=...&version=...), not the
// raw JSON bytes with quotes. A tampered top-level field must be rejected.
func TestVerifyResponseGetSignContentUnquotesValues(t *testing.T) {
	priv, pub := testKeyPair(t)
	c := &Client{PublicKey: pub}
	const key = "alipay_x_response"
	inner := `{"code":"10000"}`
	content := "app_id=2021000000000000&charset=utf-8&version=1.0"
	body := `{"` + key + `":` + inner +
		`,"version":"1.0","charset":"utf-8","app_id":"2021000000000000",` +
		`"sign":"` + signForTest(t, priv, content) + `"}`
	var env map[string]any
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatal(err)
	}
	if err := c.verifyResponse([]byte(body), env, key); err != nil {
		t.Fatalf("getSignContent multi-field rejected: %v", err)
	}

	tampered := strings.Replace(body, `"charset":"utf-8"`, `"charset":"gbk"`, 1)
	if tampered == body {
		t.Fatal("test setup: tamper target not found")
	}
	var env2 map[string]any
	if err := json.Unmarshal([]byte(tampered), &env2); err != nil {
		t.Fatal(err)
	}
	if err := c.verifyResponse([]byte(tampered), env2, key); err == nil {
		t.Fatal("SECURITY FAILURE: tampered top-level field passed verification")
	}
}

// Tampering with any signed field must break verification.
func TestVerifyResponseRejectsTamperedBody(t *testing.T) {
	priv, pub := testKeyPair(t)
	c := &Client{PublicKey: pub}
	const key = "alipay_aipay_agent_payment_verify_response"
	inner := `{"code":"10000","active":true,"amount":"0.99"}`
	signed := signForTest(t, priv, inner)
	tamperedInner := `{"code":"10000","active":true,"amount":"0.01"}` // price changed
	body := `{"` + key + `":` + tamperedInner + `,"sign":"` + signed + `"}`
	var env map[string]any
	json.Unmarshal([]byte(body), &env)
	if err := c.verifyResponse([]byte(body), env, key); err == nil {
		t.Fatal("SECURITY FAILURE: tampered amount passed signature verification")
	}
}

// sign_type downgrade to RSA/SHA1 must be rejected outright.
func TestVerifyResponseRejectsSignTypeDowngrade(t *testing.T) {
	priv, pub := testKeyPair(t)
	c := &Client{PublicKey: pub}
	const key = "alipay_x_response"
	inner := `{"code":"10000"}`
	body := `{"` + key + `":` + inner + `,"sign_type":"RSA","sign":"` + signForTest(t, priv, inner) + `"}`
	var env map[string]any
	json.Unmarshal([]byte(body), &env)
	err := c.verifyResponse([]byte(body), env, key)
	if err == nil || !strings.Contains(err.Error(), "sign_type") {
		t.Fatalf("expected sign_type rejection, got %v", err)
	}
}

// Missing signature must fail closed.
func TestVerifyResponseRejectsMissingSignature(t *testing.T) {
	_, pub := testKeyPair(t)
	c := &Client{PublicKey: pub}
	const key = "alipay_x_response"
	body := `{"` + key + `":{"code":"10000"}}`
	var env map[string]any
	json.Unmarshal([]byte(body), &env)
	if err := c.verifyResponse([]byte(body), env, key); err == nil {
		t.Fatal("SECURITY FAILURE: response with no signature accepted")
	}
}

// Payment-Proof header oversize is rejected before any parse work.
func TestParsePaymentProofRejectsOversize(t *testing.T) {
	if _, err := ParsePaymentProof(strings.Repeat("A", 24*1024+1)); err == nil {
		t.Fatal("expected oversize Payment-Proof header to be rejected")
	}
}

// Sanity: signContent excludes sign/sign_type and empty values, sorted.
func TestSignContentRules(t *testing.T) {
	got := signContentForTest(map[string]string{
		"b": "2", "sign": "X", "sign_type": "RSA2", "a": "1", "empty": "",
	})
	if got != "a=1&b=2" {
		t.Fatalf("signContent = %q, want a=1&b=2", got)
	}
}
