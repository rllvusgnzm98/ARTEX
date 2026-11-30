---
name: hunt-csrf
description: CSRF 狩猎：状态变更端点逐一过，token/SameSite/Referer/Content-Type 四层校验逐层拆。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt CSRF

## Crown jewels
- 密码/邮箱/手机号变更、2FA 关闭、API key 生成、权限变更、支付操作

## Hard evidence gate
- 需要真实跨站请求触发成功；同站 Referer 成功不算
- GET 型状态变更本身即缺陷，但仍需证明能被 img/script 自动触发

## Methodology
1. 列状态变更端点，逐一做跨站 PoC
2. 防御层拆解：token 缺失/不校验/复用/可预测、SameSite=None+Secure 缺失、Referer 后缀检查、JSON→form 内容类型降级
3. login CSRF / logout CSRF 单独测（绑账户/强制登出链）
4. JSON API：text/plain 或 form-encoded 能否被服务端接受
5. Flashless/CORS 无关的触发面：img、form auto-submit、meta refresh

## Evidence
- 跨站触发的成功请求、受害者视角状态差异
