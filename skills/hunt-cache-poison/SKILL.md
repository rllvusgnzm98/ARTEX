---
name: hunt-cache-poison
description: Web 缓存投毒：unkeyed 参数/header 找反射→污染缓存页；需要自己域名回显+他人命中污染版本才算洞。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt Cache Poisoning / Deception

## Crown jewels
- CDN 前置的高流量页面、静态化 API 响应
- unkeyed 输入进缓存页面反射（XSS/重定向/链接劫持）
- cache deception：伪静态路径让用户响应被缓存后你读回

## Hard evidence gate
- 需要两步验证：①污染响应被缓存（无缓存 buster 时干净会话拿到你注入的页面）②他人访问命中污染版本
- 仅自己请求内反射不算投毒

## Methodology
1. 找 unkeyed 输入：`X-Forwarded-Host/Scheme`、`User-Agent`、cookie 外参数、URL 尾部、编码路径
2. 看 cache key：`Age`、`CF-Cache-Status`、`X-Cache` 判断缓存层
3. 反射注入 → 缓存 → 干净会话验证污染
4. Deception：`/profile/settings.css` 之类伪静态路径让缓存存下你的 session 响应
5. Cloaking/规则差异：静态扩展、点号、编码差异触发缓存错配

## Evidence
- 缓存命中状态、污染页内容、受害者命中路径
