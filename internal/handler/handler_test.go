package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testAddr = "0x2bb82504fd8435c98dd4df2be09047f4b77e193e"

// TestDemoURLParamCannotBypass proves that ?demo=1 is inert when the operator
// has not enabled DemoMode. With no payment client configured, the request must
// be refused (503) and must NEVER return a report or a demo flag.
func TestDemoURLParamCannotBypass(t *testing.T) {
	h := New(Config{DemoMode: false, A402: nil, Aave: nil})
	req := httptest.NewRequest(http.MethodGet,
		"/v1/liquidation-risk?address="+testAddr+"&demo=1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 with payment unconfigured, got %d; body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `"demo":true`) || strings.Contains(rec.Body.String(), "healthFactor") {
		t.Fatalf("SECURITY FAILURE: ?demo=1 returned a report without DemoMode; body=%s", rec.Body.String())
	}
}

// TestDemoModeIsServerSideOptIn proves that the demo path only exists when the
// server explicitly sets DemoMode=true, and that such reports are marked.
func TestDemoModeIsServerSideOptIn(t *testing.T) {
	h := New(Config{DemoMode: true, A402: nil, Aave: nil})
	req := httptest.NewRequest(http.MethodGet, "/v1/liquidation-risk?address="+testAddr, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 in demo mode, got %d: %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if got["demo"] != true {
		t.Fatalf("demo report must be marked demo=true, got %v", got["demo"])
	}
	if _, ok := got["healthFactor"]; !ok {
		t.Fatalf("demo report missing healthFactor: %s", rec.Body.String())
	}
}

// TestPaymentBinding prevents a payment made for one address from being used
// to unlock a report for another address.
func TestPaymentBinding(t *testing.T) {
	s := newOrderStore()
	s.add("ORDER-1", testAddr)

	if s.consume("ORDER-1", "TRADE-1", "0x0000000000000000000000000000000000000001") {
		t.Fatal("SECURITY FAILURE: payment for address A unlocked a report for address B")
	}
	if s.consume("ORDER-UNKNOWN", "TRADE-1", testAddr) {
		t.Fatal("SECURITY FAILURE: unknown order was accepted")
	}
	if !s.consume("ORDER-1", "TRADE-1", testAddr) {
		t.Fatal("valid payment should be accepted")
	}
	if s.consume("ORDER-1", "TRADE-1", testAddr) {
		t.Fatal("SECURITY FAILURE: same trade_no was accepted twice")
	}
}

func TestAmountEqual(t *testing.T) {
	cases := []struct {
		got, want string
		ok        bool
	}{
		{"0.99", "0.99", true},
		{"0.990", "0.99", true},
		{" 0.99 ", priceCNY, true},
		{"0.98", "0.99", false},
		{"1.99", "0.99", false},
		{"", "0.99", false},
		{"abc", "0.99", false},
	}
	for _, c := range cases {
		if got := amountEqual(c.got, c.want); got != c.ok {
			t.Errorf("amountEqual(%q, %q) = %v, want %v", c.got, c.want, got, c.ok)
		}
	}
}

func TestMethodAndAddressValidation(t *testing.T) {
	h := New(Config{DemoMode: true})

	post := httptest.NewRequest(http.MethodPost, "/v1/liquidation-risk?address="+testAddr, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, post)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST, got %d", rec.Code)
	}

	bad := httptest.NewRequest(http.MethodGet, "/v1/liquidation-risk?address=not-an-address", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, bad)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad address, got %d", rec2.Code)
	}
}

// TestCORSNoWildcard ensures a wildcard origin is never emitted: combined with
// the Payment-Proof header it would let any site read a victim's proof.
func TestCORSNoWildcard(t *testing.T) {
	h := New(Config{DemoMode: true, AllowedOrigins: []string{"https://example.com"}})
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("SECURITY FAILURE: CORS leaked to unlisted origin: %q", got)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/health", nil)
	req2.Header.Set("Origin", "https://example.com")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if got := rec2.Header().Get("Access-Control-Allow-Origin"); got != "https://example.com" {
		t.Fatalf("expected allowlisted origin, got %q", got)
	}
}
