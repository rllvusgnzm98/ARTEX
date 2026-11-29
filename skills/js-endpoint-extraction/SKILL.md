---
name: js-endpoint-extraction
description: 前端 JS/API 端点提取：从页面脚本、source map、chunk manifest 中抽取路由、API、参数与鉴权线索，优先去重并按业务价值排序。
---

# JS Endpoint Extraction

1. 下载页面 HTML、脚本清单与 source map；保存到当前意图目录。
2. 提取 fetch/axios/XHR 调用、路由常量、GraphQL operation、表单 action 与硬编码路径。
3. 按 host/path/method 去重，标注证据文件和上下文行号。
4. 对候选端点只做低频、低风险验证；授权边界外资产登记 pending_scope，不直接请求。
5. 输出覆盖项与事实：已测、排除、未决、下一步端点。
