---
name: hunt-idor
description: IDOR/BOLA 狩猎：对象 ID + 双会话验证，纵向横向都测；200+他人数据才算确认，403/401 是负结果不是侥幸。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt IDOR

## Crown jewels
- 返回 PII/财务/凭据的对象端点：`/users/{id}`、`/orders/{id}`、`/api/v1/accounts/{id}`
- 导态变更端点：改权限、转移所有权、邀请、导出
- GraphQL node(id) / 批量查询、移动端深链参数

## Hard evidence gate
- 必须用两个账户验证：A 的资源 ID 用 B 的会话访问，返回 A 数据才算 confirmed
- 单会话"换了 ID 也通"不算数（可能是你自己的其他资源）
- 状态变更型 IDOR 先做只读对象验证；需要写时确认授权覆盖再动

## Methodology
1. 枚举对象标识：数字 ID、UUID、slug、复合键、间接引用（文件名、hash）
2. JS/API 响应里捞隐藏对象引用
3. 每个端点测：GET 读、PUT/PATCH 改、DELETE 删、POST 子资源
4. 换编码混淆：base64、hash 前缀、数组/对象包裹、GUID 大小写
5. 批量枚举只在授权内做增量±N，别扫全库

## Evidence
- 记录：两账号凭证角色、请求对、返回差异（长度/字段/PII）
- coverage 记 confirmed；403/404/脱敏返回记 negative
