---
name: hunt-graphql
description: GraphQL 攻击：introspection、batching/alias 爆破、嵌套 DoS、mutation 权限、field suggestion 全打。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt GraphQL

## Crown jewels
- Introspection 泄露 schema：所有 query/mutation/type/field
- Batching/alias 暴力枚举（rate limit 绕过）
- Mutation 缺授权：改他人数据/角色
- Nested query DoS、field suggestion 挖隐藏字段

## Hard evidence gate
- introspection 开启本身低危：要拿到敏感字段或越权 mutation 结果
- batching 绕过限流需证明同一请求内多次成功执行敏感操作

## Methodology
1. introspection 全量拉 schema；关了就用 field suggestion（打错字段名看提示）
2. 逐 query/mutation 测授权：不带 token、换低权 token、改对象 ID（接 hunt-idor）
3. alias/batching：一个请求 100 个 alias 打敏感操作或枚举
4. 嵌套深度/cost 分析缺失 → DoS 面
5. persisted query/APQ、GET 传 query、csrf 突变面
6. subscription/websocket 传输单独查（接 hunt-websocket）

## Evidence
- schema、越权响应、批量成功计数
