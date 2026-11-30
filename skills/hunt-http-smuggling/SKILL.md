---
name: hunt-http-smuggling
description: HTTP 请求走私：CL.TE/TE.CL/TE.TE 和 H2 降级变体；先指纹识别前端/后端组合，投毒有受害者影响才升 confirmed。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt HTTP Smuggling

## Crown jewels
- CDN/反代+源站组合（Cloudflare/Nginx/HAProxy→app）
- H2 前端 + HTTP/1.1 后端（H2.CL/H2.TE 降级）
- 可接管他人会话的 collector gadget（web cache + smuggle 合成）

## Hard evidence gate
- 计时差异和 404 只能当 inconclusive；确认需要受害者请求被劫持/投毒缓存命中或队列中毒的可复现影响
- 测试必须限速，smuggling 误伤真实用户风险高——按 RoE 先在低频/隔离资源验证

## Methodology
1. 指纹识别：front 是否 CDN/HTTP2、后端是否 HTTP/1.1 keep-alive
2. CL.TE：前端按 CL 后端按 TE，塞 `0\r\n\r\nX`
3. TE.CL 反之；TE.TE 混淆头（`Transfer-Encoding : chunked` 变体）
4. H2.CL/H2.TE：HTTP/2 伪头里塞 `content-length`/`transfer-encoding` 触发降级不一致
5. 命中后先无害回显探针，确认可走私再构 collector（捕获后续用户请求/cookie）

## Evidence
- 走私回显、受害者队列影响、缓存污染命中日志
