# ChainRisk Scan · 链上清算风险扫描

> PAYATHON 2026 · **Machine Pay（AI 按量付费 / A402）** 参赛作品
> 输入一个钱包地址，¥0.99 获得一份 Aave V3 清算风险报告（健康因子、清算价、逐资产明细、处置建议）。

## 一句话介绍

**用 AI Agent 一句话查询任意钱包的清算风险，HTTP 402 自动付费，报告即时交付。**

## 解决什么问题

DeFi 借贷者最怕的是"不知不觉被清算"——健康因子跌破 1 就直接损失抵押品。现有工具要么要注册登录、要么按月的订阅费太贵、要么数据不透明。ChainRisk Scan 把风险查询做成一个**按次付费的 API**：

- **对人**：付 ¥0.99 查一次，不用注册、不用订阅
- **对 Agent**：原生支持 HTTP 402 协议，Agent 发现价格 → 自动付款 → 携带凭证取报告，全程无需人工
- **对评审**：从"发现 → 使用 → 付款 → 交付"完整闭环，每一笔都是真实支付宝交易

## 产品形态

```
用户 / AI Agent
   │ GET /v1/liquidation-risk?address=0x...
   ▼
ChainRisk Scan（本服务）
   │ 未付款 → 调支付宝预下单 → 402 Payment Required
   │          amtPaymentLink: <预下单号>
   ▼
支付宝 AI 付 · Machine Pay（A402 协议）
   │ 用户授权付款 ¥0.99
   ▼
用户 / AI Agent
   │ 携带 Payment-Proof 请求头重试
   ▼
ChainRisk Scan
   │ 调支付宝 verify 接口验签 + 防重放
   │ 复用 Aave V3 持仓 → 计算健康因子
   ▼
报告：健康因子 / 清算跌幅 / 逐资产明细 / 处置建议
```

## 技术亮点

- **原生 A402（HTTP 402）**：严格按支付宝 Machine Pay 协议实现，零第三方依赖，用 Go 标准库手写 RSA2 签名
- **响应验签 fail-closed**：每一笔网关响应都用支付宝公钥做 RSA2 验签；未配置公钥时服务拒绝启动，不存在"跳过验签直接认支付"的路径
- **防重放 / 防串用**：预下单 `out_trade_no` 与请求地址绑定，`trade_no` 24h 去重，金额用 `big.Rat` 精确比对，一笔付款只能换一份报告、且只能给请求它的地址
- **真实链上数据**：Aave V3 subgraph 拉取持仓，大数运算走 `math/big` 保证精度；付费链路取数失败返回 502，**绝不把演示数据冒充真实报告交付给付款用户**
- **演示隔离**：演示只在服务端显式设置 `DEMO_MODE=1` 时开启，返回结果带 `demo=true`；URL 参数 `?demo=1` 无法绕过付费

## 目录结构

```
chainrisk-a402/
├── main.go                        # 服务入口，加载 .env 初始化 A402 客户端
├── go.mod                         # 零外部依赖
├── .env.example                   # 支付宝配置模板
├── internal/
│   ├── a402/client.go             # A402 协议：预下单、验签、Payment-Proof 解析、RSA2 签名
│   ├── aave/                      # Aave V3 subgraph 客户端（复用现成引擎）
│   ├── risk/                      # 健康因子计算 + 单元测试
│   ├── handler/handler.go         # 402 网关 + 付费交付 + 防重放 + 限流
│   ├── handler/handler_test.go    # 安全测试（demo 绕过 / 支付绑定 / CORS 等）
│   ├── handler/handler_security_test.go # 错误不反射 / 限流 / 重放串用
│   └── a402/client_test.go        # 验签格式兼容 / 篡改 / 降级 / 限长
├── web/index.html                 # 演示前端（HF 红黄绿 + 逐资产明细）
└── README.md
```

## 本地运行

```bash
# 1. 复制配置
cp .env.example .env
# 2a. 离线演示：在 .env 设 DEMO_MODE=1，无需支付宝配置
# 2b. 真实付费：填入 app_id / service_id / 应用私钥 / 支付宝公钥（见下方）
# 3. 运行
go run .
# 4. 演示（DEMO_MODE=1 时；返回结果含 "demo":true）
curl 'http://localhost:8080/v1/liquidation-risk?address=0x...'
# 5. 真实付费 API（DEMO_MODE=0；未付款会拿到 402 + amtPaymentLink 头）
curl -i 'http://localhost:8080/v1/liquidation-risk?address=0x...'
# 6. 自检（无需支付宝配置）
go test ./...
```

## 开通 Machine Pay（关键步骤）

1. 登录 [支付宝 AI 付开放平台](https://aipay.alipay.com)
2. 进入 **Machine Pay 产品页 → 一站式接入**，签约入驻（个人开发者可申请）
3. 拿到 `app_id`、按量付费 `service_id`、**应用 RSA 私钥**和**支付宝 RSA 公钥**（两个密钥都要，缺公钥服务会拒绝启动）
4. 填入 `.env`，或用官方一键命令让 Agent 帮你接入：
   ```
   npx -y @alipay/alipay-aipay@latest install
   ```
5. 沙箱测试通过后切换到生产，把服务部署到公网（需要 HTTPS）
6. 若前端单独域名部署，在 `ALLOWED_ORIGINS` 里显式列出该域名（不要填 `*`）

官方接入文档：https://aipay.alipay.com/docs/ai-receive/MACHINE_PAY.html

## 部署

- 任意支持 Go 的主机 / 云函数，需 HTTPS（Agent 支付回调要求）
- 开放 `GET /v1/liquidation-risk`、`GET /v1/quote`、`GET /health`
- CORS 默认同源；跨域需在 `ALLOWED_ORIGINS` 显式白名单，不会发送 `Access-Control-Allow-Origin: *`
- 上线前确认 `DEMO_MODE=0`（泄露演示数据通路会直接破坏付费闭环）

## 安全设计（供审计核对）

| 检查项 | 实现 |
|---|---|
| 请求签名 | RSA2 / SHA256withRSA，按官方 `getSignContent` 规则排除 `sign`、`sign_type` 与空值后排序拼接 |
| 响应验签 | 每个网关响应用支付宝公钥验签；同时兼容官方 `xxx_response` raw 签名与 getSignContent 拼接两种格式；`sign_type` 锁定 RSA2（拒绝 SHA1 降级）；验签失败或公钥缺失即拒绝，fail-closed |
| 时间 | 请求时间戳与 `pay_before` 使用 Asia/Shanghai (UTC+8) |
| 支付绑定 | 预下单号 ↔ 请求地址绑定；`trade_no` 24h 去重；`resource_id` 缺失/为空硬拒绝；订单 30 分钟过期并周期清理 |
| 金额 | `math/big.Rat` 精确比较，避免字符串格式差异 |
| 交付顺序 | 先拉真实链上数据成功、再消费支付凭证——取数失败时凭证不核销，用户可用同一凭证重试 |
| 限流 | 未付费预下单按客户端 IP 限流（10 次/分钟，用 RemoteAddr 不可伪造），防打爆支付宝配额与内存耗尽 |
| 演示隔离 | 仅服务端 `DEMO_MODE=1` 开启；`?demo=1` 无效；演示报告带 `demo=true` |
| 付费交付 | 链上取数失败返回 502，不用演示数据兜底 |
| 错误处理 | 402 reason 只用固定字面量，Payment-Proof 解析错误只写日志不回显；header/payload 限长（24KB/16KB）；不回显网关错误体与私钥相关内容 |
| 前端 | 外部数据用 `textContent` 渲染，不用 `innerHTML`，避免 XSS |

### 安全测试（共 19 项，`go test ./...` 全绿）

| 文件 | 覆盖 |
|---|---|
| `a402/client_test.go` | 验签两种格式均可通过（含 getSignContent 去 JSON 引号 + 多字段排序）、篡改金额/顶层字段必被拒、sign_type 降级被拒、缺签名被拒、超长凭证被拒、签名内容规则 |
| `handler/handler_test.go` | demo URL 绕过、demo 标记、支付绑定、金额精确比较、方法/地址校验、CORS 无通配符 |
| `handler/handler_security_test.go` | 无效凭证 reason 固定不反射、IP 限流、重放与跨地址串用 |

## 演示视频脚本（≤90 秒）

| 时间 | 画面 | 旁白 |
|---|---|---|
| 0-10s | 首页 + 输入地址 | "这是 ChainRisk Scan，输入钱包地址查清算风险" |
| 10-25s | 点查询 → 显示 402 响应头 | "Agent 请求资源，服务返回 402 和价格 ¥0.99" |
| 25-45s | 支付宝确认付款动画 | "用户授权，支付宝 AI 付完成按量付费" |
| 45-60s | 携带凭证重试 → 报告出现 | "Agent 带着 Payment-Proof 取回报告" |
| 60-80s | 健康因子红色 + 逐资产明细 | "健康因子 0.88，距离清算仅 12% 跌幅，建议立即补仓" |
| 80-90s | 结尾卡 | "ChainRisk Scan · Machine Pay · 用一次付一次" |

## 真实付费用户

- 找 2-3 位朋友用支付宝真实付款 ¥0.99（**严禁刷量/虚假交易**，官方会取消资格）
- 保留支付宝交易记录截图（脱敏）作为商业化证据

## 评审要点对应

| 维度 | 权重 | 本作品 |
|---|---|---|
| 产品完整度 | 30% | 完整 A402 流程 + 前端报告 + demo 双模式 |
| 支付集成度 | 25% | 原生 HTTP 402，发现→付款→验签→交付全链路 |
| 商业化成熟度 | 25% | 按次真实付费，有真实用户 |
| 作品影响力 | 20% | 详情页展示 + 视频 |

## 赛道

**Machine Pay（AI 按量付费）** · 最佳探索奖 ¥10,000
