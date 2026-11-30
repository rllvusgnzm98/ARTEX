---
name: hunt-ato
description: 账户接管链：reset 投毒、token 生命周期、session 固定、OAuth 错配、XSS+CSRF 合成全链。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt ATO (Account Takeover)

## Crown jewels
- 密码重置：token 弱熵/复用/不绑定用户/泄漏到 referer
- Session：固定化、改密不失效、跨设备同 session
- OAuth/SSO：redirect_uri 绕过、state CSRF、implicit token（接 hunt-oauth/saml）
- XSS+CSRF 合成（hunt-xss + hunt-csrf）→ 邮箱/密码改绑

## Hard evidence gate
- 需要完整链：从初始缺陷到拿他人会话/改凭据；每一步断链都要记 inconclusive
- 只靠理论可达不算 confirmed，需要有真实受害者视角证据

## Methodology
1. Reset 链：token 结构、生命周期、绑定、Host 拼链（接 hunt-host-header）
2. Session 链：登录/改密/登出后 session 失效矩阵
3. OAuth 错配：redirect_uri/state/nonce（接 hunt-oauth）
4. 改邮箱/手机号流程：是否要求当前密码、是否有回跳确认
5. XSS/CSRF 合成：先打 XSS 再借道改凭据
6. JWT/session 伪造（接 hunt-jwt-crypto）

## Evidence
- 完整攻击链步骤、受害者视角凭据/会话变更
