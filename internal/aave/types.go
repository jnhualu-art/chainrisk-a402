package aave

// GraphResponse 是 Aave V3 subgraph GraphQL 查询的返回结构（只取需要的字段）。
type GraphResponse struct {
	Data struct {
		UserReserves []UserReserve `json:"userReserves"`
	} `json:"data"`
	// Subgraph can return HTTP 200 with a GraphQL errors array and empty data.
	// Treating that as "no positions" would hand a paying user a false report.
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// UserReserve 表示某个用户在某个储备资产上的持仓（抵押 + 债务）。
type UserReserve struct {
	ID                             string  `json:"id"`
	UsageAsCollateralEnabledOnUser bool    `json:"usageAsCollateralEnabledOnUser"`
	CurrentATokenBalance           string  `json:"currentATokenBalance"`
	CurrentVariableDebt            string  `json:"currentVariableDebt"`
	CurrentStableDebt              string  `json:"currentStableDebt"`
	Reserve                        Reserve `json:"reserve"`
}

// Reserve 表示借贷池中的一个资产及其风险参数。
type Reserve struct {
	ID                       string `json:"id"`
	Symbol                   string `json:"symbol"`
	Name                     string `json:"name"`
	Decimals                 string `json:"decimals"`
	LiquidationThreshold     string `json:"liquidationThreshold"` // 基点，如 8500 = 85%
	LoanToValue              string `json:"loanToValue"`
	UsageAsCollateralEnabled bool   `json:"usageAsCollateralEnabled"`
	Price                    struct {
		PriceInEth string `json:"priceInEth"` // 1 个 token 的 ETH 价格（BigDecimal 字符串）
	} `json:"price"`
}
