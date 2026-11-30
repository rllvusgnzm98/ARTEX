---
name: evidence-hygiene
description: 证据卫生：每条结论挂可归因证据节点，区分目标原生与我方制品，禁止文字描述冒充证据。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Evidence Hygiene

## 原则
- 每条 finding/hypothesis 必须有可归因 evidence node，不是自然语言断言
- 分三类来源：target_native（服务器返回/回调/OOB）、worker_created（我们的脚本/文件/后门）、platform_created（系统生成）
- worker_created/platform_created 只能当过程事实，不能证明目标属性
- 回调/OOB 必须能归因到具体参数/payload，归因不清的证据不算数

## 禁止的证据
- "服务器返回 500 错误" ≠ 有漏洞
- "报错信息里出现了我的输入" ≠ 服务器执行了它
- "响应慢了一点" ≠ 盲打成功
- "代码里有这个函数" ≠ 入口可达

## 闭环
- 证据 → fact/finding 节点 → objective_evidence → goal coverage
- 结束时写 artifact_register + handoff_update，别让证据散在 trace 里

## OPSEC 命名纪律
- 目标侧创建的任何对象（账户/服务/文件/目录/webshell 路径/计划任务）禁止出现 artex 字样或可关联本平台的命名
- 命名融入目标环境风格：Windows=svc_/system 风格，Linux=.cache/.systemd 风格，web 路径=images/assets/static 常见目录
- artifact_register 登记时检查一遍命名，发现违规命名优先改名或清理重建
