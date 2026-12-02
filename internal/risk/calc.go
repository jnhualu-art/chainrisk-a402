package risk

import (
	"fmt"
	"math/big"
	"strconv"
	"time"

	"chainrisk-a402/internal/aave"
)

// Position 是单资产维度的风险明细。
type Position struct {
	Asset                string `json:"asset"`
	IsCollateral         bool   `json:"isCollateral"`
	CollateralValueETH   string `json:"collateralValueETH"`
	DebtValueETH         string `json:"debtValueETH"`
	LiquidationThreshold string `json:"liquidationThreshold"`
}

// RiskReport 是给用户的清算风险报告。
type RiskReport struct {
	Address                 string     `json:"address"`
	HasDebt                 bool       `json:"hasDebt"`
	HealthFactor            string     `json:"healthFactor"`
	HealthFactorNum         float64    `json:"healthFactorNum"`
	LiquidationPriceDropPct string     `json:"liquidationPriceDropPct"`
	Status                  string     `json:"status"`
	Recommendation          string     `json:"recommendation"`
	Positions               []Position `json:"positions"`
	FetchedAt               string     `json:"fetchedAt"`
}

// pow10 返回 10^n 的 big.Float。
func pow10(n int) *big.Float {
	return new(big.Float).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil))
}

// Compute 根据用户在 Aave 的持仓计算清算风险。
// 健康因子 HF = Σ(抵押价值 × 清算阈值) / Σ(债务价值)；所有价值以 ETH 计价。
// 触发清算所需的统一价格跌幅 = (1 - 1/HF) × 100%。
func Compute(address string, reserves []aave.UserReserve) *RiskReport {
	weightedCollateral := new(big.Float) // Σ 抵押价值 × 清算阈值
	collateralValue := new(big.Float)    // Σ 抵押价值
	debtTotal := new(big.Float)          // Σ 债务价值

	report := &RiskReport{Address: address, FetchedAt: time.Now().UTC().Format(time.RFC3339)}

	for _, ur := range reserves {
		dec, err := strconv.Atoi(ur.Reserve.Decimals)
		if err != nil || dec <= 0 {
			dec = 18
		}
		price, ok := new(big.Float).SetString(ur.Reserve.Price.PriceInEth)
		if !ok {
			price = new(big.Float)
		}

		// 抵押价值。SetString 失败会返回 nil，必须兜底，否则 big.Float 运算会 panic。
		bal, okBal := new(big.Float).SetString(ur.CurrentATokenBalance)
		if !okBal || bal == nil {
			bal = new(big.Float)
		}
		normBal := new(big.Float).Quo(bal, pow10(dec))
		collVal := new(big.Float).Mul(normBal, price)

		isCollateral := ur.UsageAsCollateralEnabledOnUser && ur.Reserve.UsageAsCollateralEnabled
		ltPct, _ := strconv.Atoi(ur.Reserve.LiquidationThreshold) // 基点

		pos := Position{Asset: ur.Reserve.Symbol, IsCollateral: isCollateral}

		if isCollateral {
			ltF := new(big.Float).Quo(big.NewFloat(float64(ltPct)), big.NewFloat(10000))
			weighted := new(big.Float).Mul(collVal, ltF)
			weightedCollateral.Add(weightedCollateral, weighted)
			collateralValue.Add(collateralValue, collVal)
			pos.LiquidationThreshold = fmt.Sprintf("%.0f%%", float64(ltPct)/100)
		}
		pos.CollateralValueETH = trim(collVal)

		// 债务价值
		varD, okVar := new(big.Float).SetString(ur.CurrentVariableDebt)
		if !okVar || varD == nil {
			varD = new(big.Float)
		}
		stableD, okStable := new(big.Float).SetString(ur.CurrentStableDebt)
		if !okStable || stableD == nil {
			stableD = new(big.Float)
		}
		debt := new(big.Float).Add(varD, stableD)
		normDebt := new(big.Float).Quo(debt, pow10(dec))
		debtVal := new(big.Float).Mul(normDebt, price)
		debtTotal.Add(debtTotal, debtVal)
		pos.DebtValueETH = trim(debtVal)

		report.Positions = append(report.Positions, pos)
	}

	report.HasDebt = debtTotal.Sign() > 0

	if debtTotal.Sign() == 0 {
		// 没有债务：永远不会被清算
		report.HealthFactor = "∞"
		report.HealthFactorNum = 999
		report.LiquidationPriceDropPct = "N/A"
		report.Status = "Safe"
		report.Recommendation = "该地址在 Aave 无借贷负债，不存在清算风险。"
		return report
	}

	hf, _ := new(big.Float).Quo(weightedCollateral, debtTotal).Float64()
	report.HealthFactorNum = hf
	report.HealthFactor = fmt.Sprintf("%.3f", hf)

	if hf > 0 {
		drop := (1 - 1/hf) * 100
		if drop < 0 {
			drop = 0
		}
		report.LiquidationPriceDropPct = fmt.Sprintf("%.2f%%", drop)
	} else {
		report.LiquidationPriceDropPct = "0.00%"
	}

	switch {
	case hf >= 2:
		report.Status = "Safe"
		report.Recommendation = "健康因子充足，短期内无清算风险。可保持当前仓位。"
	case hf >= 1.5:
		report.Status = "Moderate"
		report.Recommendation = "仓位偏健康，但建议预留缓冲，行情剧烈波动时关注健康因子。"
	case hf >= 1.1:
		report.Status = "Risky"
		report.Recommendation = "已接近清算线，建议尽快补充抵押或偿还部分债务以降低风险。"
	default:
		report.Status = "Critical"
		report.Recommendation = "极度危险，随时可能被清算。请立即补充抵押或偿还债务。"
	}
	return report
}

// trim 把 big.Float 精简为最多 6 位小数的字符串。
func trim(f *big.Float) string {
	// 用 200 位精度转字符串，再截断到 6 位小数
	prev := f.Prec()
	f.SetPrec(200)
	s := f.Text('f', 6)
	f.SetPrec(prev)
	return s
}
