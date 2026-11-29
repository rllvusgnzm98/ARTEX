---
name: jshero
description: 前端 JS 静态审计：提取敏感字符串、凭据模式、危险 sink、API 路由和客户端校验绕过点；所有发现必须保留文件与行号证据。
---

# JS Hero

使用静态分析优先，不做高频请求：

1. 搜索 secrets/token/key/password/signature/client_id 等模式。
2. 定位 dangerouslySetInnerHTML、postMessage、eval、Function、动态 script、Storage 读写。
3. 提取 API baseURL、fetch/axios 调用、GraphQL 查询名、权限判断和隐藏路由。
4. 每条候选输出 file:line、snippet、confidence；低置信项标 inconclusive。
5. 将真实命中写 record_fact，关键文件用 artifact_register 登记来源。

辅助模式表：`${SKILL_DIR}/scripts/secrets_patterns.json`
