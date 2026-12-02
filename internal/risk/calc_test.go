package risk

import (
	"testing"

	"chainrisk-a402/internal/aave"
)

func TestCompute_Basic(t *testing.T) {
	reserves := []aave.UserReserve{
		{
			UsageAsCollateralEnabledOnUser: true,
			CurrentATokenBalance:           "1000000000000000000", // 1 WETH
			CurrentVariableDebt:            "0",
			CurrentStableDebt:              "0",
			Reserve: aave.Reserve{
				Symbol:                   "WETH",
				Decimals:                 "18",
				LiquidationThreshold:     "8500",
				UsageAsCollateralEnabled: true,
				Price: struct {
					PriceInEth string "json:\"priceInEth\""
				}{PriceInEth: "1.0"},
			},
		},
		{
			UsageAsCollateralEnabledOnUser: false,
			CurrentATokenBalance:           "0",
			CurrentVariableDebt:            "1000000000", // 1000 USDC
			CurrentStableDebt:              "0",
			Reserve: aave.Reserve{
				Symbol:               "USDC",
				Decimals:             "6",
				LiquidationThreshold: "0",
				Price: struct {
					PriceInEth string "json:\"priceInEth\""
				}{PriceInEth: "0.0005"},
			},
		},
	}

	r := Compute("0xtest", reserves)
	if r.HealthFactorNum < 1.69 || r.HealthFactorNum > 1.71 {
		t.Fatalf("expected HF ~1.70, got %s", r.HealthFactor)
	}
	if r.Status != "Moderate" {
		t.Fatalf("expected Moderate, got %s", r.Status)
	}
	t.Logf("HF=%s drop=%s status=%s", r.HealthFactor, r.LiquidationPriceDropPct, r.Status)
}

func TestCompute_NoDebt(t *testing.T) {
	reserves := []aave.UserReserve{
		{
			UsageAsCollateralEnabledOnUser: true,
			CurrentATokenBalance:           "1000000000000000000",
			CurrentVariableDebt:            "0",
			CurrentStableDebt:              "0",
			Reserve: aave.Reserve{
				Symbol:                   "WETH",
				Decimals:                 "18",
				LiquidationThreshold:     "8500",
				UsageAsCollateralEnabled: true,
				Price: struct {
					PriceInEth string "json:\"priceInEth\""
				}{PriceInEth: "1.0"},
			},
		},
	}
	r := Compute("0xtest", reserves)
	if r.HasDebt {
		t.Fatal("expected no debt")
	}
	if r.HealthFactor != "∞" {
		t.Fatalf("expected ∞, got %s", r.HealthFactor)
	}
}
