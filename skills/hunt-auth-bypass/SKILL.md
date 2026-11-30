---
name: hunt-auth-bypass
description: 认证绕过：响应篡改、状态码欺骗、逻辑缺陷、token 生命周期、默认凭据多路试。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt Auth Bypass

## Crown jewels
- 服务端信任客户端字段：`isAdmin`、`role`、`authenticated`、`X-User-Id`
- 3xx/4xx 响应混淆（302→200、内容已渲染）
- 多步流程跳步、状态机缺陷
- 默认凭据/安装残留/调试开关

## Hard evidence gate
- 必须拿到未授权的功能或数据；界面显示 admin 但接口仍 403 不算

## Methodology
1. 响应篡改：改 `401→200`、`"success":false→true`、角色字段
2. 直接访问内部 URL/参数：`?admin=1`、`?debug=1`、隐藏端点
3. 跳步：流程第 1 步后直接请求第 3 步
4. Token 生命周期：过期/登出/改密后旧 token 是否仍有效
5. 默认凭据 + 未改的安装向导/seed 账户
6. 竞态：密码重置/验证码并发（接 hunt-race-condition）

## Evidence
- 未授权访问的功能/数据、篡改前后的响应差异
