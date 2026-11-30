---
name: hunt-cors
description: CORS 误配：Origin 反射/null/后缀匹配/凭据组合四类打；能带凭据读敏感数据才算洞。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt CORS

## Crown jewels
- 返回 PII/token/session 数据的 API + `Access-Control-Allow-Credentials: true`
- 内网/云元数据端点的宽松 ACAO

## Hard evidence gate
- ACAO 反射 ≠ 可利用：必须 ACAC:true 且端点真返回敏感数据
- `Access-Control-Allow-Origin: *` 且无凭据只算低危信息
- 必须用 attacker Origin 实测响应头，不是猜配置

## Methodology
1. 发 `Origin: https://evil.com` 看 ACAO 是否反射
2. `Origin: null`、`https://evil.target.com`、`https://target.com.evil.com`、前置/后置匹配
3. 配合 ACAC:true 时用 `withCredentials` 读响应
4. 测试端点：用户资料、密钥列表、内部配置、token refresh
5. 复杂请求看 preflight：allowed-headers/methods 是否放开 state-changing 动词

## Evidence
- ACAO/ACAC 头组合、能跨域读到的敏感字段
