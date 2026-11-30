---
name: hunt-open-redirect
description: 开放重定向：参数变形+编码混淆全试；单独价值低，主要当 OAuth/SSRF/XSS 跳板计入影响链。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt Open Redirect

## Crown jewels
- OAuth redirect_uri 白名单域内（直接升级 ATO 链）
- 登录后回跳、logout、share/link preview、url=next/return/continue 参数
- javascript: 协议跳转（接 XSS）

## Hard evidence gate
- 单纯 302 到 attacker.com 价值有限：必须给出下游利用链（OAuth token 外泄、凭据钓鱼、XSS scheme）
- 过滤提示页（confirm interstitial）拦截的不算可利用

## Methodology
1. 参数枚举：redirect、return_to、next、continue、url、target、dest、r
2. 变形集：`//evil.com`、`/\evil.com`、`https://legit.com.evil.com`、`evil.com%2f@legit.com`、unicode 点、编码多次
3. 白名单绕过：后缀匹配、子域欺骗、正则回溯、`#`/`?` 截断
4. 协议切换：`javascript:`、`data:`（若浏览器跟跳）
5. 链入 OAuth：先确认 redirect_uri 白名单覆盖该域，再把 open redirect 当 exfil 跳板

## Evidence
- 302 Location、下游利用链说明、白名单规则弱点
