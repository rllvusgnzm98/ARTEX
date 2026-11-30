---
name: hunt-mfa-bypass
description: MFA 绕过：响应篡改、跳步、竞态爆破、备份码、账户恢复链全测。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt MFA Bypass

## Crown jewels
- 响应/状态码篡改跳过验证页
- 多步登录流程直接访问已认证资源（跳步）
- 6 位码无 rate limit → 竞态/爆破
- 备份码弱熵/复用、remember-device 信任位
- 账户恢复/客服重置链路绕过 MFA

## Hard evidence gate
- 要证明未持第二因子也能登入到已认证会话；提示页显示不算

## Methodology
1. 提交任意码改响应：`"success":false→true`、`403→200`
2. 跳步：验证页 URL 之后直接请求 dashboard/API
3. 爆破：6 位码并发提交看锁定/限流；接 hunt-race-condition
4. 备份码/恢复流程/SMS 重发逻辑缺陷
5. remember device：伪造 cookie/设备指纹信任位
6. OAuth/SSO 登录与本地 MFA 不一致

## Evidence
- 无第二因子拿到的已认证会话、爆破成功率/锁定期
