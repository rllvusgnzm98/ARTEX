---
name: hunt-nosqli
description: NoSQLi：Mongo operator 注入、数组/对象参数变形、$where/$ne/$regex 面全试。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt NoSQL Injection

## Crown jewels
- 登录/找回密码：用户字段数组注入 `{"$ne":null}`、`{"$regex":"^a"}`
- API filter/sort 参数直接进查询对象
- `$where`/JS 执行面（老 Mongo 允许服务端 JS）

## Hard evidence gate
- 必须看到行为差异（绕过登录/枚举出数据）；错误信息含 operator 名不算

## Methodology
1. 参数变形：`user[$ne]=x`、`user[$gt]=`、`user[$regex]=.*`、数组 `user[]=x`
2. JSON body 直接换对象：`{"user":{"$ne":""}}`
3. 认证绕过：username=admin & password[$ne]=x
4. 枚举：regex 逐字符提取（`{"$regex":"^a"}` 布尔差异）
5. 时间面（服务端 JS `$where: sleep()`）

## Evidence
- 绕过的认证/返回数据、operator 差异响应
