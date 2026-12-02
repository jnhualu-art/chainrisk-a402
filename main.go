package main

import (
	"bufio"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"chainrisk-a402/internal/a402"
	"chainrisk-a402/internal/aave"
	"chainrisk-a402/internal/handler"
)

func loadEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		if os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}

func envBool(name string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	return v == "1" || v == "true" || v == "yes"
}

func main() {
	loadEnv(".env")

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	demoMode := envBool("DEMO_MODE")
	var payClient *a402.Client
	appID := os.Getenv("ALIPAY_APP_ID")
	serviceID := os.Getenv("ALIPAY_SERVICE_ID")
	keyPEM := os.Getenv("ALIPAY_PRIVATE_KEY_PEM")
	pubPEM := os.Getenv("ALIPAY_PUBLIC_KEY_PEM")
	if appID != "" && serviceID != "" && keyPEM != "" && pubPEM != "" {
		keyPEM = strings.ReplaceAll(keyPEM, "\\n", "\n")
		pubPEM = strings.ReplaceAll(pubPEM, "\\n", "\n")
		c, err := a402.NewClient(appID, serviceID, []byte(keyPEM), []byte(pubPEM))
		if err != nil {
			log.Fatalf("A402 client init failed: %v", err)
		}
		payClient = c
		log.Printf("Machine Pay enabled (response signature verification ON): app_id=%s service_id=%s", appID, serviceID)
	} else if !demoMode {
		log.Fatal("payment not configured: set ALIPAY_APP_ID/SERVICE_ID/PRIVATE_KEY_PEM/PUBLIC_KEY_PEM, or set DEMO_MODE=1 for offline demo")
	}

	var origins []string
	if raw := os.Getenv("ALLOWED_ORIGINS"); raw != "" {
		for _, o := range strings.Split(raw, ",") {
			origins = append(origins, strings.TrimSpace(o))
		}
	}

	client := aave.NewClient()
	if subgraphURL := strings.TrimSpace(os.Getenv("AAVE_SUBGRAPH_URL")); subgraphURL != "" {
		client.URL = subgraphURL
	}
	h := handler.New(handler.Config{
		A402:           payClient,
		Aave:           client,
		DemoMode:       demoMode,
		AllowedOrigins: origins,
	})

	addr := ":" + port
	fmt.Printf("ChainRisk Scan ready -> http://localhost%s\n", addr)
	if demoMode {
		fmt.Printf("DEMO MODE: /v1/liquidation-risk?address=0x... (no payment, marked demo=true)\n")
		fmt.Printf("WARNING: demo mode must never be enabled for a real paid deployment.\n")
	} else {
		fmt.Printf("Paid API: http://localhost%s/v1/liquidation-risk?address=0x...\n", addr)
	}
	log.Fatal(http.ListenAndServe(addr, h))
}
