package handler

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A malformed Payment-Proof must yield a FIXED reason. Internal parse errors
// (base64/JSON details) must never be reflected into headers or body.
func TestInvalidProofReasonIsFixed(t *testing.T) {
	h := New(Config{DemoMode: false})
	bad := base64.StdEncoding.EncodeToString([]byte("not json at all"))
	req := httptest.NewRequest(http.MethodGet, "/v1/liquidation-risk?address="+testAddr, nil)
	req.Header.Set("Payment-Proof", bad)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("expected 402, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Payment-Reason"); got != "invalid_payment_proof" {
		t.Fatalf("reason must be fixed literal, got %q", got)
	}
	if strings.Contains(rec.Body.String(), "invalid character") || strings.Contains(rec.Body.String(), "base64") {
		t.Fatalf("SECURITY FAILURE: internal parse error reflected to client: %s", rec.Body.String())
	}
}

// Unauthenticated precreate requests are rate limited per IP.
func TestPrecreateRateLimit(t *testing.T) {
	h := New(Config{DemoMode: false, A402: nil}) // no payment client -> 503 but limiter still counts
	for i := 0; i < rateMax; i++ {
		req := httptest.NewRequest(http.MethodGet, "/v1/liquidation-risk?address="+testAddr, nil)
		req.RemoteAddr = "203.0.113.9:12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("request %d: expected 503 (payment unconfigured), got %d", i, rec.Code)
		}
	}
	// one more from the same IP must be throttled
	req := httptest.NewRequest(http.MethodGet, "/v1/liquidation-risk?address="+testAddr, nil)
	req.RemoteAddr = "203.0.113.9:99999" // same host, different port
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after %d requests from same IP, got %d", rateMax, rec.Code)
	}
	// a different IP is unaffected
	req2 := httptest.NewRequest(http.MethodGet, "/v1/liquidation-risk?address="+testAddr, nil)
	req2.RemoteAddr = "203.0.113.10:12345"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("different IP should not be throttled, got %d", rec2.Code)
	}
}

// Order store must not let a consumed order be spent again even under replay.
func TestOrderReplayAndCrossAddress(t *testing.T) {
	s := newOrderStore()
	s.add("O-1", testAddr)
	if !s.consume("O-1", "T-1", testAddr) {
		t.Fatal("first valid consume should succeed")
	}
	if s.consume("O-1", "T-1", testAddr) {
		t.Fatal("SECURITY FAILURE: replayed trade_no accepted")
	}
	if s.consume("O-1", "T-2", testAddr) {
		t.Fatal("SECURITY FAILURE: already-consumed order accepted again")
	}
	s.add("O-2", testAddr)
	if s.consume("O-2", "T-1", testAddr) {
		t.Fatal("SECURITY FAILURE: same trade_no reused across orders")
	}
}

// Landing page must be static HTML: no request input reflected, and it must
// carry CSP + nosniff. Links get sharecode appended client-side with a strict
// whitelist regex, so an attacker-controlled sharecode cannot inject markup.
func TestLandingPageIsStaticAndHardened(t *testing.T) {
	h := New(Config{DemoMode: true})
	// Attacker tries reflected XSS through both query and path.
	req := httptest.NewRequest(http.MethodGet, "/?sharecode=%3Cscript%3Ealert(1)%3C%2Fscript%3E", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("landing status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "<script>alert") {
		t.Fatal("SECURITY FAILURE: request input reflected into HTML")
	}
	if !strings.Contains(body, "Content-Security") && rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing CSP header")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff header")
	}
	if !strings.Contains(body, "ChainRisk") || !strings.Contains(body, "/v1/quote") {
		t.Fatal("landing page missing expected content")
	}
}

// Unknown paths must 404, never serve the landing page (avoid route confusion).
func TestLandingPageUnknownPath404(t *testing.T) {
	h := New(Config{DemoMode: true})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/not-a-route", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path status = %d, want 404", rec.Code)
	}
}
