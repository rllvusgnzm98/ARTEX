---
name: opsec-safe-postex
description: OPSEC 安全后渗透：最小化落盘、控制持久化与凭据访问、登记每条痕迹、验证清理并保留残余风险，适用于企业红队与敏感生产环境。
---

# OPSEC Safe Post-ex

- 动作前检查 engagement_policy：persistence、credential_access、data_access、cleanup_required。
- 优先内存/只读/短生命周期；禁止默认创建计划任务、服务、账号或长期监听。
- 每个痕迹调用 artifact_register：origin=worker_created，cleanup_state=pending/removed/failed。
- 敏感数据只采最小样本；不要把整库/凭据 dump 当常规证据。
- 在书面授权的 Windows 终端防御评估或紫队演练中，先按 `edr-bypass-re` 盘点四类遥测面（用户态 ntdll inline hook、内核回调、ETW 提供者、AMSI）基线，再在隔离实验机分层评估检测覆盖与残余风险，严禁在未授权主机执行规避测试。
- 结束时 handoff 写 cleanup_items、unresolved_blockers、report_ready 状态和残余风险。
