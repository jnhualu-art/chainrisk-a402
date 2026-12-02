package aave

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// SubgraphURL 是 Aave V3 官方 subgraph（以太坊主网）。
const SubgraphURL = "https://api.thegraph.com/subgraphs/name/aave/protocol-v3"

// query 拉取指定用户在 Aave V3 的所有持仓（抵押 + 债务），含储备风险参数与价格。
const query = `
query($user: String!) {
  userReserves(where: { user: $user }) {
    id
    usageAsCollateralEnabledOnUser
    currentATokenBalance
    currentVariableDebt
    currentStableDebt
    reserve {
      id
      symbol
      name
      decimals
      liquidationThreshold
      loanToValue
      usageAsCollateralEnabled
      price {
        priceInEth
      }
    }
  }
}
`

// Client 封装对 Aave subgraph 的访问。
type Client struct {
	URL  string
	HTTP *http.Client
}

// NewClient 创建默认客户端。
func NewClient() *Client {
	return &Client{
		URL:  SubgraphURL,
		HTTP: &http.Client{Timeout: 20 * time.Second},
	}
}

// GetUserReserves 返回指定地址的持仓列表。
func (c *Client) GetUserReserves(address string) ([]UserReserve, error) {
	body := map[string]interface{}{
		"query":     query,
		"variables": map[string]string{"user": address},
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest(http.MethodPost, c.URL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("subgraph request failed: %w", err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("subgraph returned %d: %s", resp.StatusCode, string(raw))
	}

	var g GraphResponse
	if err := json.Unmarshal(raw, &g); err != nil {
		return nil, fmt.Errorf("decode subgraph response: %w", err)
	}
	if len(g.Errors) > 0 {
		msg := g.Errors[0].Message
		return nil, fmt.Errorf("subgraph GraphQL error: %s", msg)
	}
	return g.Data.UserReserves, nil
}
