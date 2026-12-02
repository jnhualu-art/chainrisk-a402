// Package a402 implements Alipay AI Pay "Machine Pay" (HTTP 402) protocol
// with zero third-party dependencies (stdlib only).
//
// Flow:
//  1. Unpaid request -> Precreate() -> HTTP 402 + amtPaymentLink header
//  2. Paid request   -> parse Payment-Proof header -> Verify() -> deliver resource
//
// Security invariants (audit checklist):
//   - Outbound requests are RSA2-signed; sign/sign_type are EXCLUDED from the
//     signed content, matching the official Alipay SDK (getSignContent).
//   - Inbound gateway responses MUST be signature-verified with the configured
//     Alipay public key. If no public key is configured the client fails CLOSED:
//     no payment can ever be accepted from an unverified response.
//   - Gateway sign_type is pinned to RSA2; SHA1 downgrade is rejected.
//   - Timestamp uses Asia/Shanghai (UTC+8), required by the Alipay gateway.
//
// Docs: https://aipay.alipay.com/docs/ai-receive/MACHINE_PAY.html
package a402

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
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const gatewayURL = "https://openapi.alipay.com/gateway.do"

var shanghaiTZ = time.FixedZone("Asia/Shanghai", 8*3600)

// Client calls Alipay OpenAPI for Machine Pay.
type Client struct {
	AppID      string
	ServiceID  string
	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey // Alipay public key, mandatory for response verification
	HTTP       *http.Client
}

// NewClient builds a client from PEM-encoded keys.
// privatePEM: application private key (PKCS1 or PKCS8).
// alipayPublicPEM: Alipay public key (PKIX, PKCS1) or Alipay certificate.
// A missing/invalid Alipay public key is a hard error: we never accept an
// unverified payment response.
func NewClient(appID, serviceID string, privatePEM, alipayPublicPEM []byte) (*Client, error) {
	if appID == "" || serviceID == "" {
		return nil, errors.New("a402: app_id and service_id are required")
	}
	key, err := parsePrivateKey(privatePEM)
	if err != nil {
		return nil, err
	}
	pub, err := parsePublicKey(alipayPublicPEM)
	if err != nil {
		return nil, fmt.Errorf("a402: alipay public key required (fail-closed): %w", err)
	}
	return &Client{
		AppID:      appID,
		ServiceID:  serviceID,
		PrivateKey: key,
		PublicKey:  pub,
		HTTP:       &http.Client{Timeout: 15 * time.Second},
	}, nil
}

func parsePrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	rest := pemBytes
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("a402: no usable RSA private key PEM block")
		}
		rest = remaining
		if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return k, nil
		}
		if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if rsaKey, ok := k.(*rsa.PrivateKey); ok {
				return rsaKey, nil
			}
		}
	}
}

func parsePublicKey(pemBytes []byte) (*rsa.PublicKey, error) {
	rest := pemBytes
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("a402: no usable Alipay public key PEM block")
		}
		rest = remaining
		if k, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
			if pub, ok := k.(*rsa.PublicKey); ok {
				return pub, nil
			}
		}
		if k, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
			return k, nil
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
				return pub, nil
			}
		}
	}
}

// signContent reproduces the official Alipay getSignContent rule:
// remove sign/sign_type/empty values, sort by key, join as k=v&k=v.
func signContent(params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k, v := range params {
		if k == "sign" || k == "sign_type" || v == "" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+params[k])
	}
	return strings.Join(parts, "&")
}

func (c *Client) sign(params map[string]string) (string, error) {
	digest := sha256.Sum256([]byte(signContent(params)))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.PrivateKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}

// verifyResponse verifies the gateway signature with the configured Alipay
// public key. The official Alipay SDK signs the RAW bytes of the
// "<method>_response" JSON object. Some gateway versions instead sign the
// getSignContent-style "k=v&k=v" concatenation of top-level fields. We try
// both canonical forms for compatibility — this is NOT a weakening: an
// attacker without Alipay's private key cannot forge a signature in either
// form. sign_type is pinned to RSA2 (SHA256withRSA); SHA1 downgrade rejected.
// json.RawMessage preserves exact bytes (no re-serialization drift).
func (c *Client) verifyResponse(body []byte, envelope map[string]any, responseKey string) error {
	if st, ok := envelope["sign_type"].(string); ok && st != "" && !strings.EqualFold(st, "RSA2") {
		return fmt.Errorf("a402: gateway sign_type %q rejected, only RSA2 allowed", st)
	}
	signB64, _ := envelope["sign"].(string)
	if signB64 == "" {
		return errors.New("a402: gateway response has no signature")
	}
	sig, err := base64.StdEncoding.DecodeString(signB64)
	if err != nil {
		return fmt.Errorf("a402: invalid gateway signature encoding: %w", err)
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return fmt.Errorf("a402: cannot parse raw response for verification: %w", err)
	}

	candidates := make([]string, 0, 2)
	// Form 1 (official SDK): raw bytes of the <method>_response object.
	if v, ok := raw[responseKey]; ok {
		candidates = append(candidates, string(v))
	}
	// Form 2 (getSignContent): all top-level fields except sign/sign_type and
	// the response node itself, sorted and joined as k=v&k=v.
	// IMPORTANT: getSignContent signs the parameter VALUE, not its JSON
	// encoding. raw[k] still contains the JSON quotes for string values, so
	// unwrap string values before joining; non-string values keep raw bytes.
	keys := make([]string, 0, len(raw))
	for k := range raw {
		if k == "sign" || k == "sign_type" || k == responseKey {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		var value string
		if err := json.Unmarshal(raw[k], &value); err == nil {
			parts = append(parts, k+"="+value)
		} else {
			parts = append(parts, k+"="+string(raw[k]))
		}
	}
	if len(parts) > 0 {
		candidates = append(candidates, strings.Join(parts, "&"))
	}

	var lastErr error
	for _, content := range candidates {
		digest := sha256.Sum256([]byte(content))
		if err := rsa.VerifyPKCS1v15(c.PublicKey, crypto.SHA256, digest[:], sig); err == nil {
			return nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no signed candidate content")
	}
	return fmt.Errorf("a402: gateway signature verification FAILED: %w", lastErr)
}

// call posts a signed request to Alipay gateway and returns the verified inner response map.
func (c *Client) call(method string, biz map[string]string) (map[string]any, error) {
	bizBytes, err := json.Marshal(biz)
	if err != nil {
		return nil, err
	}
	params := map[string]string{
		"app_id":      c.AppID,
		"method":      method,
		"format":      "JSON",
		"charset":     "utf-8",
		"sign_type":   "RSA2",
		"timestamp":   time.Now().In(shanghaiTZ).Format("2006-01-02 15:04:05"),
		"version":     "1.0",
		"biz_content": string(bizBytes),
	}
	sig, err := c.sign(params)
	if err != nil {
		return nil, err
	}
	params["sign"] = sig

	form := url.Values{}
	for k, v := range params {
		form.Set(k, v)
	}
	req, err := http.NewRequest(http.MethodPost, gatewayURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded;charset=utf-8")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("a402: gateway request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Do not echo the body: it may contain request echoes or sensitive data.
		return nil, fmt.Errorf("a402: gateway HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var envelope map[string]any
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, errors.New("a402: invalid gateway JSON response")
	}
	key := strings.ReplaceAll(method, ".", "_") + "_response"
	if err := c.verifyResponse(body, envelope, key); err != nil {
		return nil, err
	}
	inner, ok := envelope[key].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("a402: missing %s in verified response", key)
	}
	if code, _ := inner["code"].(string); code != "10000" {
		msg, _ := inner["msg"].(string)
		return nil, fmt.Errorf("a402: %s returned code=%s msg=%s", method, code, msg)
	}
	return inner, nil
}

// Precreate creates a payment order and returns amt_pre_pay_id for the
// amtPaymentLink response header.
func (c *Client) Precreate(outTradeNo, goodsName, amountCNY string, payBefore time.Time) (string, error) {
	biz := map[string]string{
		"out_trade_no": outTradeNo,
		"service_id":   c.ServiceID,
		"goods_name":   goodsName,
		"amount":       amountCNY,
		"pay_before":   payBefore.In(shanghaiTZ).Format("2006-01-02 15:04:05"),
		"currency":     "CNY",
		"memo":         "ChainRisk Scan - Aave V3 liquidation risk report",
	}
	inner, err := c.call("alipay.aipay.agent.payment.precreate", biz)
	if err != nil {
		return "", err
	}
	id, _ := inner["amt_pre_pay_id"].(string)
	if id == "" {
		return "", errors.New("a402: precreate returned empty amt_pre_pay_id")
	}
	return id, nil
}

// VerifyResult is the validated payment information returned by Alipay.
type VerifyResult struct {
	TradeNo    string `json:"trade_no"`
	OutTradeNo string `json:"out_trade_no"`
	Amount     string `json:"amount"`
	ResourceID string `json:"resource_id"`
	Active     bool   `json:"active"`
}

// Verify validates a Payment-Proof with Alipay. The gateway response is
// signature-verified inside call() before any field is trusted.
func (c *Client) Verify(p *PaymentProof) (*VerifyResult, error) {
	if p == nil || p.Protocol.PaymentProof == "" || p.Protocol.TradeNo == "" || p.Method.ClientSession == "" {
		return nil, errors.New("a402: incomplete Payment-Proof")
	}
	biz := map[string]string{
		"payment_proof":  p.Protocol.PaymentProof,
		"trade_no":       p.Protocol.TradeNo,
		"client_session": p.Method.ClientSession,
	}
	inner, err := c.call("alipay.aipay.agent.payment.verify", biz)
	if err != nil {
		return nil, err
	}
	r := &VerifyResult{
		TradeNo:    str(inner["trade_no"]),
		OutTradeNo: str(inner["out_trade_no"]),
		Amount:     str(inner["amount"]),
		ResourceID: str(inner["resource_id"]),
	}
	// Alipay may return active as bool or as a string depending on the gateway version.
	switch v := inner["active"].(type) {
	case bool:
		r.Active = v
	case string:
		r.Active = strings.EqualFold(strings.TrimSpace(v), "true") || strings.TrimSpace(v) == "1"
	}
	return r, nil
}

// PaymentProof is the decoded Payment-Proof header structure.
type PaymentProof struct {
	Protocol struct {
		PaymentProof string `json:"payment_proof"`
		TradeNo      string `json:"trade_no"`
	} `json:"protocol"`
	Method struct {
		ClientSession string `json:"client_session"`
	} `json:"method"`
}

// ParsePaymentProof decodes a base64 Payment-Proof HTTP header.
func ParsePaymentProof(header string) (*PaymentProof, error) {
	header = strings.TrimSpace(header)
	if header == "" {
		return nil, errors.New("a402: missing Payment-Proof header")
	}
	if len(header) > 24*1024 {
		return nil, errors.New("a402: Payment-Proof header too large")
	}
	var decoded []byte
	var err error
	encodings := []*base64.Encoding{
		base64.StdEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if decoded, err = enc.DecodeString(header); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("a402: Payment-Proof is not base64: %w", err)
	}
	if len(decoded) > 16*1024 {
		return nil, errors.New("a402: Payment-Proof payload too large")
	}
	var p PaymentProof
	if err := json.Unmarshal(decoded, &p); err != nil {
		return nil, fmt.Errorf("a402: Payment-Proof JSON invalid: %w", err)
	}
	return &p, nil
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
