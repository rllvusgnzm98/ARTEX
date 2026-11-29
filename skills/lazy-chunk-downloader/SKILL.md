---
name: lazy-chunk-downloader
description: 按需下载前端 lazy chunk/source map：只抓manifest、路由和动态import引用的脚本，避免全量爬站；记录hash和覆盖状态。
---

# Lazy Chunk Downloader

- 先读页面 HTML、asset manifest、webpack/runtime manifest、router 配置和动态 import。
- 只下载与目标业务路径相关的 chunk；对请求次数与响应大小设置上限。
- 每个文件记录 sha256、来源 URL、保存路径；用 artifact_register 标 worker_created/platform_created。
- 失败下载记 inconclusive，不把“抓不到 chunk”写成“端点不存在”。
- 交给 js-endpoint-extraction 或本地静态分析继续提取 API。
