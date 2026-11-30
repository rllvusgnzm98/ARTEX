---
name: hunt-source-leak
description: 源码/配置泄漏：.git/.env/DS_Store/swagger/actuator/backup 文件全枚举；拿到密钥/内部逻辑才算洞。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt Source / Config Leak

## Crown jewels
- `/.git/`（HEAD/config/index → git-dumper 还原）、`/.svn/`、`/.hg/`
- `/.env`、`/config.*`、`/.DS_Store`、备份文件 `*.bak *.old *.swp *~ *.sql *.zip`
- Spring actuator（`/actuator/env/heapdump/beans`）、Swagger/OpenAPI、GraphQL playground
- 源码里的硬编码密钥、内部 API、调试端点

## Hard evidence gate
- 看到 200 不算洞：要拿到可还原源码、密钥、内部端点清单或可利用逻辑
- .git 要真的还原出提交内容（git-dumper 或手动 object 重建）

## Methodology
1. 每个域根跑泄漏面清单（.git/.env/actuator/swagger/backup 扩展）
2. JS 源码 map：`.map` 文件还原原始 TS 源码和内部注释
3. 泄漏文件里 grep：`api_key|secret|password|BEGIN.*PRIVATE|aws_|slack|stripe`
4. 拿到的密钥验证可用性（谨慎：只读验证不消耗额度/不动数据）
5. 从还原代码里找隐藏端点/内部函数继续接对应 hunt-*

## Evidence
- 还原的源码/配置、有效密钥类型、暴露的内部面
