---
name: content-discovery-wordlist
description: 内容发现字典策略：按应用指纹、业务词、备份/调试/管理面生成小规模上下文字典，控制请求预算并记录负结果覆盖。
---

# Content Discovery Wordlist

- 不用通用大字典盲扫；先从页面路径、robots、sitemap、API 文档、JS 路由和业务名词生成 50-300 条候选。
- 分层执行：明显存在的静态资源 → 低风险 GET → 需鉴权/写操作仅登记，不主动试探。
- 对共享 CDN/WAF 边缘降频；同一 subject+method 已 negative 不重复。
- 输出 coverage_update：dimension=external_surface，method=content_discovery，区分 negative/inconclusive/blocked。
