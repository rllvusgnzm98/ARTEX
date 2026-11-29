---
name: api-surface-recon
description: API 面侦察：从OpenAPI、GraphQL、gRPC-Web、移动端接口、JS端点和历史流量合并API清单，按认证、对象ID、角色和敏感操作建模测试面。
---

# API Surface Recon

1. 合并来源：代理流量、JS 提取、OpenAPI/Swagger、GraphQL introspection、gRPC-Web descriptor、移动端接口。
2. 按 endpoint + method + auth state + object id + role 建立唯一测试主体。
3. 优先做元数据/只读验证；改变状态的调用必须落在授权范围内。
4. 每条 endpoint 标 tested/negative/inconclusive/blocked/confirmed，避免重复探测。
5. 对有漏洞迹象的端点记录 hypothesis 和最便宜下一测。
