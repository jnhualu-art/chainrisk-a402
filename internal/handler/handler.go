package handler

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"chainrisk-a402/internal/a402"
	"chainrisk-a402/internal/aave"
	"chainrisk-a402/internal/risk"
)

var addrRe = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)

const (
	priceCNY   = "0.99" // per scan, well under Alipay's 50 CNY cap
	goodsName  = "ChainRisk Scan - Aave V3 Liquidation Risk Report"
	orderTTL   = 30 * time.Minute // pending order lifetime; precreate pay_before is 15m
	receiptTTL = 24 * time.Hour   // consumed trade numbers kept for replay defense
	rateWindow = time.Minute
	rateMax    = 10 // max unauthenticated precreate requests per client IP / window
)

// Config for the paid handler.
type Config struct {
	A402           *a402.Client
	Aave           *aave.Client
	DemoMode       bool     // explicit server-side opt-in; ?demo=1 is inert unless true
	AllowedOrigins []string // empty = no CORS headers (same-origin only)
}

// orderStore binds each precreated out_trade_no to the address that requested
// it, and records consumed Alipay trade numbers. This prevents:
//   - replaying one payment proof for a different address or user
//   - reusing the same trade_no twice
type orderStore struct {
	mu        sync.Mutex
	pending   map[string]pendingOrder
	used      map[string]time.Time
	lastSweep time.Time
}

type pendingOrder struct {
	address   string
	createdAt time.Time
}

func newOrderStore() *orderStore {
	return &orderStore{
		pending:   make(map[string]pendingOrder),
		used:      make(map[string]time.Time),
		lastSweep: time.Now(),
	}
}

func (s *orderStore) sweep(now time.Time) {
	if now.Sub(s.lastSweep) < 5*time.Minute {
		return
	}
	for k, v := range s.pending {
		if now.Sub(v.createdAt) > orderTTL {
			delete(s.pending, k)
		}
	}
	for k, t := range s.used {
		if now.Sub(t) > receiptTTL {
			delete(s.used, k)
		}
	}
	s.lastSweep = now
}

func (s *orderStore) add(outTradeNo, address string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.sweep(now)
	s.pending[outTradeNo] = pendingOrder{address: address, createdAt: now}
}

// consume accepts a payment only if the verified out_trade_no belongs to a
// live pending order for this exact address and the trade_no was never used.
func (s *orderStore) consume(outTradeNo, tradeNo, address string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.sweep(now)
	o, ok := s.pending[outTradeNo]
	if !ok || o.address != address || now.Sub(o.createdAt) > orderTTL {
		return false
	}
	if tradeNo == "" {
		return false
	}
	if _, seen := s.used[tradeNo]; seen {
		return false
	}
	delete(s.pending, outTradeNo)
	s.used[tradeNo] = now
	return true
}

// rateLimiter is a fixed-window per-IP limiter for the UNAUTHENTICATED
// precreate path. It stops a single caller from exhausting the Alipay
// precreate quota or growing the pending-order map without bound.
// RemoteAddr (not X-Forwarded-For) is used so the key cannot be spoofed.
type rateLimiter struct {
	mu        sync.Mutex
	buckets   map[string]bucket
	lastSweep time.Time
}

type bucket struct {
	count int
	start time.Time
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{buckets: make(map[string]bucket), lastSweep: time.Now()}
}

func (rl *rateLimiter) allow(ip string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if now.Sub(rl.lastSweep) > 10*time.Minute {
		for k, b := range rl.buckets {
			if now.Sub(b.start) > 2*rateWindow {
				delete(rl.buckets, k)
			}
		}
		rl.lastSweep = now
	}
	b, ok := rl.buckets[ip]
	if !ok || now.Sub(b.start) >= rateWindow {
		rl.buckets[ip] = bucket{count: 1, start: now}
		return true
	}
	if b.count >= rateMax {
		return false
	}
	b.count++
	rl.buckets[ip] = b
	return true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// amountEqual compares decimal amounts exactly (avoids "0.99" vs "0.990" issues).
func amountEqual(got, want string) bool {
	g, ok1 := new(big.Rat).SetString(strings.TrimSpace(got))
	w, ok2 := new(big.Rat).SetString(strings.TrimSpace(want))
	return ok1 && ok2 && g.Cmp(w) == 0
}

// New returns the HTTP handler with A402 payment gate + optional CORS.
func New(cfg Config) http.Handler {
	mux := http.NewServeMux()
	orders := newOrderStore()
	rates := newRateLimiter()

	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status": "ok", "service": "ChainRisk Scan (Machine Pay / A402)",
		})
	})

	// Public price quote — lets a client discover cost before paying.
	mux.HandleFunc("/v1/quote", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"price_cny":  priceCNY,
			"currency":   "CNY",
			"goods_name": goodsName,
			"endpoint":   "/v1/liquidation-risk?address=0x...",
		})
	})

	mux.HandleFunc("/v1/liquidation-risk", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		address := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("address")))
		if !addrRe.MatchString(address) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid address, expected 0x + 40 hex chars",
			})
			return
		}

		// Demo path is available ONLY when the server operator explicitly enables
		// DemoMode. ?demo=1 alone can never bypass payment in production.
		if cfg.DemoMode {
			report := risk.Compute(address, demoReserves())
			writeJSON(w, http.StatusOK, withDemoFlag(report))
			return
		}

		// Step 2: user paid -> verify Payment-Proof
		if proofHeader := r.Header.Get("Payment-Proof"); proofHeader != "" {
			proof, err := a402.ParsePaymentProof(proofHeader)
			if err != nil {
				log.Printf("invalid Payment-Proof: %v", err)
				write402(w, "", "invalid_payment_proof") // fixed reason: never echo internals
				return
			}
			if cfg.A402 == nil {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{
					"error": "payment not configured",
				})
				return
			}
			res, err := cfg.A402.Verify(proof)
			if err != nil {
				// Do not echo raw gateway errors to clients: they can leak internals.
				log.Printf("payment verification failed: %v", err)
				writeJSON(w, http.StatusBadGateway, map[string]string{
					"error": "payment verification failed",
				})
				return
			}
			if !res.Active {
				write402(w, "", "payment_inactive")
				return
			}
			if !amountEqual(res.Amount, priceCNY) {
				write402(w, "", "amount_mismatch")
				return
			}
			// resource_id identifies the purchased resource. The official guide
			// requires it to match the resource being delivered. This service has
			// a single resource (the risk report), so an empty/missing id is
			// rejected fail-closed instead of silently accepted.
			if res.ResourceID == "" {
				log.Printf("payment rejected: empty resource_id, trade_no=%s", res.TradeNo)
				write402(w, "", "payment_resource_invalid")
				return
			}
			// Fetch real on-chain data BEFORE consuming the receipt. If the
			// subgraph is down, the proof stays unconsumed so the user can retry
			// with the same (already paid) proof instead of losing their money.
			report, err := buildPaidReport(cfg.Aave, address)
			if err != nil {
				log.Printf("paid report build failed: %v", err)
				writeJSON(w, http.StatusBadGateway, map[string]string{
					"error": "on-chain data unavailable; please retry with the same proof",
				})
				return
			}
			if !orders.consume(res.OutTradeNo, res.TradeNo, address) {
				writeJSON(w, http.StatusConflict, map[string]string{
					"error": "payment not bound to this address or already consumed",
				})
				return
			}
			log.Printf("payment accepted: trade_no=%s out_trade_no=%s amount=%s resource_id=%s",
				res.TradeNo, res.OutTradeNo, res.Amount, res.ResourceID)
			writeJSON(w, http.StatusOK, report)
			return
		}

		// Step 1: unpaid -> precreate + 402 (rate-limited to protect quota/memory)
		if !rates.allow(clientIP(r), time.Now()) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error": "too many requests, please slow down",
			})
			return
		}
		if cfg.A402 == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "payment not configured; operator can set DEMO_MODE=1 for offline demo",
			})
			return
		}
		outTradeNo := newOrderID(address)
		if outTradeNo == "" {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "cannot generate order id"})
			return
		}
		prePayID, err := cfg.A402.Precreate(outTradeNo, goodsName, priceCNY, time.Now().Add(15*time.Minute))
		if err != nil {
			log.Printf("precreate failed: %v", err)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "precreate failed"})
			return
		}
		orders.add(outTradeNo, address)
		write402(w, prePayID, "payment_required")
	})

	return cors(mux, cfg.AllowedOrigins)
}

// buildPaidReport fetches real on-chain data. No demo fallback on the paid path.
func buildPaidReport(client *aave.Client, address string) (*risk.RiskReport, error) {
	if client == nil {
		return nil, fmt.Errorf("aave client not configured")
	}
	reserves, err := client.GetUserReserves(address)
	if err != nil {
		return nil, err
	}
	return risk.Compute(address, reserves), nil
}

func withDemoFlag(r *risk.RiskReport) map[string]any {
	b, _ := json.Marshal(r)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["demo"] = true
	return m
}

func newOrderID(address string) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		// Fail closed: never issue a predictable order id.
		return ""
	}
	return "CHAINRISK-" + time.Now().In(time.FixedZone("Asia/Shanghai", 8*3600)).Format("20060102150405") +
		"-" + hex.EncodeToString(b) + "-" + address[2:8]
}

func write402(w http.ResponseWriter, prePayID string, reason string) {
	w.Header().Set("Content-Type", "application/json")
	if prePayID != "" {
		w.Header().Set("amtPaymentLink", prePayID)
	}
	// reason is always one of a fixed set of literals; never derived from
	// attacker input or internal error strings (header-injection / info leak).
	w.Header().Set("X-Payment-Reason", reason)
	w.WriteHeader(http.StatusPaymentRequired)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":          reason,
		"price_cny":      priceCNY,
		"currency":       "CNY",
		"amt_pre_pay_id": prePayID,
		"hint":           "pay via Alipay AI Pay, then retry with Payment-Proof header",
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// demoReserves returns a realistic Aave V3 position for offline demo.
func demoReserves() []aave.UserReserve {
	ethPrice := struct {
		PriceInEth string `json:"priceInEth"`
	}{PriceInEth: "1.0"}
	usdcPrice := struct {
		PriceInEth string `json:"priceInEth"`
	}{PriceInEth: "0.0005"}
	return []aave.UserReserve{
		{
			UsageAsCollateralEnabledOnUser: true,
			CurrentATokenBalance:           "2000000000000000000",
			Reserve: aave.Reserve{
				Symbol: "WETH", Name: "Wrapped Ether", Decimals: "18",
				LiquidationThreshold: "8500", UsageAsCollateralEnabled: true, Price: ethPrice,
			},
		},
		{
			UsageAsCollateralEnabledOnUser: false,
			CurrentVariableDebt:            "1500000000",
			Reserve: aave.Reserve{
				Symbol: "USDC", Name: "USD Coin", Decimals: "6",
				LiquidationThreshold: "0", Price: usdcPrice,
			},
		},
	}
}

// cors only emits headers for explicitly allowed origins. Wildcard + a
// Payment-Proof header would let any site read a victim's payment proof.
func cors(next http.Handler, allowed []string) http.Handler {
	allowSet := make(map[string]struct{}, len(allowed))
	for _, o := range allowed {
		o = strings.TrimSpace(o)
		if o != "" {
			allowSet[o] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if _, ok := allowSet[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Payment-Proof")
				w.Header().Set("Access-Control-Expose-Headers", "amtPaymentLink, X-Payment-Reason")
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
