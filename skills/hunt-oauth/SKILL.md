---
name: hunt-oauth
description: OAuth/OIDC 攻击：redirect_uri 全变形、state CSRF、code 泄漏、implicit 残留、PKCE 绕过；目标是 ATO 不是参数反射。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt OAuth

## Crown jewels
- redirect_uri 校验不严 → code/token 外泄 → 账户接管
- state 缺失/不校验 → OAuth login CSRF → 受害者绑到攻击者账户
- implicit flow 残留、code 复用、token 泄漏到 referer

## Hard evidence gate
- 需要端到端把 code/token 导到你控制的域并完成账户接管路径推演；仅"参数可改"不算洞
- state CSRF 要证明受害者 session 能被绑到攻击者身份

## Methodology
1. redirect_uri 变形集：子域后缀、路径穿越、@ 混淆、编码斜杠、参数污染、缺省匹配
2. 先找合法域上的 open redirect 当跳板（接 hunt-open-redirect）
3. state：置空、复用、可预测值三试
4. nonce/response_type/scope 变形；`response_mode=fragment/query` 混用
5. 回调落地页看 token 是否进 referer/日志/第三方脚本
6. SAML/OIDC 互转端点单独查（接 hunt-saml）

## Evidence
- 完整重放路径、泄漏的 code/token、账户绑定证明
