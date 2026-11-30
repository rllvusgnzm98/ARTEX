---
name: hunt-host-header
description: Host 头攻击：密码重置投毒、缓存投毒、路由绕过、SSRF 转化；必须证明被注入的 host 进了可信链路。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt Host Header

## Crown jewels
- 密码重置邮件用 Host 拼重置链接 → token 投毒接管
- 内部虚拟主机路由：Host 切换直接访问内部应用
- 缓存投毒：Host/X-Forwarded-Host 进缓存 key 或回显页面
- 绕过 WAF：Host 换成 IP/内部名直接打源站

## Hard evidence gate
- 反射 Host 值不算洞：要证明 Host 进了信任决策（reset link、路由、缓存、CORS、链接生成）
- 重置投毒需能拿到指向你域名的 reset 链接证据

## Methodology
1. 变形集：`X-Forwarded-Host`、`X-Host`、`X-Forwarded-Server`、`Host:port`、`Host@evil`、双 Host 头、绝对 URI
2. reset 投毒：发 forgot-password，看邮件链接域名是否可注
3. 内部路由：Host 换内网域/localhost/IP 访问源站虚拟主机
4. 缓存：Host 注入 → 回显缓存页命中他人会话
5. 拼链接面：mailer、PDF、导出生成的绝对 URL

## Evidence
- 注进可信链路的 Host 值、被劫持链接/路由、缓存污染命中
