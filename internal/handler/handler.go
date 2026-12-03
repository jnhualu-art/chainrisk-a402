package handler

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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

	// Landing page: purely static HTML. The sharecode is appended client-side
	// from location.search so the server never reflects request input into HTML.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'")
		_, _ = io.WriteString(w, landingHTML)
	})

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

// landingHTML is a constant: no user input is ever interpolated into it.
// Links append the current ?sharecode=... at click time (see inline script),
// which keeps the server-side handler free of any reflection.
const landingHTML = `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ChainRisk Scan · 链上清算风险 API</title>
<style>
:root{--bg:#0b1020;--panel:#141d33;--bd:#263554;--ac:#38bdf8;--ac2:#a78bfa;--fg:#e8f1ff;--mut:#93a4c4;--gr:#34d399}
*{box-sizing:border-box;margin:0;padding:0}
body{background:radial-gradient(ellipse at 15% 0%,#38bdf818,transparent 55%),radial-gradient(ellipse at 85% 100%,#a78bfa18,transparent 55%),var(--bg);color:var(--fg);font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;min-height:100vh;padding:48px 20px}
.wrap{max-width:920px;margin:0 auto}
.badge{display:inline-flex;align-items:center;gap:8px;background:#34d3991f;border:1px solid #34d39966;color:var(--gr);border-radius:999px;padding:6px 14px;font-size:13px;font-weight:600}
h1{font-size:clamp(30px,5vw,52px);margin:20px 0 12px;letter-spacing:-1px}
h1 span{color:var(--ac)}
.sub{color:var(--mut);font-size:clamp(15px,2vw,19px);line-height:1.7;max-width:720px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin:32px 0}
.card{background:linear-gradient(145deg,#17233c,#101a2e);border:1px solid var(--bd);border-radius:14px;padding:20px}
.card .k{color:var(--mut);font-size:13px;margin-bottom:8px}
.card .v{font-size:24px;font-weight:700}
.card .v small{font-size:14px;color:var(--mut);font-weight:400}
h2{font-size:20px;margin:28px 0 12px;color:var(--ac2)}
.ep{display:flex;align-items:center;gap:12px;background:#101a2e;border:1px solid var(--bd);border-radius:10px;padding:13px 16px;margin-bottom:8px;flex-wrap:wrap}
.m{font-family:monospace;font-size:12px;font-weight:700;color:#06121f;background:var(--gr);border-radius:5px;padding:3px 8px}
.ep a{font-family:monospace;color:var(--ac);font-size:14px;text-decoration:none;word-break:break-all}
.ep a:hover{text-decoration:underline}
.ep .d{color:var(--mut);font-size:13px;margin-left:auto}
pre{background:#0a1120;border:1px solid var(--bd);border-radius:10px;padding:16px;color:#b8d4ff;font-size:13px;line-height:1.6;overflow:auto;font-family:Consolas,monospace}
.links{display:flex;gap:16px;flex-wrap:wrap;margin-top:10px}
.links a{color:var(--ac2);text-decoration:none;font-size:14px}
.links a:hover{text-decoration:underline}
footer{margin-top:40px;padding-top:20px;border-top:1px solid var(--bd);color:var(--mut);font-size:12px;line-height:1.7}
</style></head><body><div class="wrap">
<span class="badge">● Machine Pay / A402 · HTTP 402 原生付费</span>
<h1>ChainRisk <span>Scan</span></h1>
<p class="sub">用 AI Agent 一句话查询任意钱包的清算风险。请求接口 → 收到 HTTP 402 与明码标价 → 授权付款 → 携带凭证取回 Aave V3 实时风险报告。一次一付，不用注册订阅。</p>
<div class="cards">
<div class="card"><div class="k">单价</div><div class="v">¥0.99 <small>/ 次</small></div></div>
<div class="card"><div class="k">数据源</div><div class="v">Aave V3 <small>链上实时</small></div></div>
<div class="card"><div class="k">支付</div><div class="v">支付宝 AI 付 <small>Machine Pay</small></div></div>
</div>
<h2>可用接口（点击直接调用）</h2>
<div class="ep"><span class="m">GET</span><a href="/health" data-link>/health</a><span class="d">服务健康检查</span></div>
<div class="ep"><span class="m">GET</span><a href="/v1/quote" data-link>/v1/quote</a><span class="d">获取明码标价</span></div>
<div class="ep"><span class="m">GET</span><a href="/v1/liquidation-risk?address=0x2bb82504fd8435c98dd4df2be09047f4b77e193e" data-link>/v1/liquidation-risk?address=0x...</a><span class="d">清算风险报告</span></div>
<h2>响应示例</h2>
<pre>{"healthFactor":"2.267","liquidationPriceDropPct":"55.88%","status":"Safe",
 "recommendation":"健康因子充足，短期内无清算风险。","demo":true}</pre>
<div class="links">
<a href="https://github.com/jnhualu-art/chainrisk-a402" target="_blank" rel="noopener">📦 GitHub 仓库</a>
<a href="https://raw.githubusercontent.com/jnhualu-art/chainrisk-a402/demo-video/ChainRisk-Scan-demo.webm" target="_blank" rel="noopener">🎬 90 秒演示视频</a>
</div>
<footer>当前为演示部署（DEMO_MODE=1），报告带 <code>demo:true</code> 标记，不产生真实扣款。<br>生产部署需配置 service_id 并关闭 DEMO_MODE，未付款请求返回 402 Payment Required。</footer>
</div>
<script>
// Append the platform's sharecode to same-origin links so clicks stay authorized.
var q = new URLSearchParams(location.search).get('sharecode');
if (q && /^[A-Za-z0-9]{1,64}$/.test(q)) {
  document.querySelectorAll('a[data-link]').forEach(function(a){
    var u = new URL(a.getAttribute('href'), location.href);
    u.searchParams.set('sharecode', q);
    a.href = u.toString();
  });
}
</script>
</body></html>`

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
