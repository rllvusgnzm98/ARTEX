---
name: triage-validation
description: 上报前验证：复现步骤最小化、影响声明不夸大、scope/RoE 复检、隐藏前提列清，避免 N/A 返工。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Triage Validation

## 上报前清单
1. 复现步骤从干净会话走一遍，最小化到必要步骤
2. 影响声明和证据严格对齐：能读到什么、能改什么、影响谁
3. 必要条件列清：需要什么权限/前置状态/用户交互
4. 非预期行为 vs 设计行为：检查文档/历史报告是否同类被拒
5. scope 复检：资产在 task_scope 内、方法在 RoE 内、snapshot 当时授权
6. 写清假设：哪些是 verified、哪些是推断

## 反例教训（会拿 N/A 的写法）
- 错误信息回显 URL 当作 SSRF
- 单会话换 ID 成功当作 IDOR
- Self-XSS 无影响链报 stored
- 参数可改但无下游影响
- "理论上可以"没有端到端验证

## 收口
- 每条 finding 配 coverage confirmed + objective_evidence 锚点
- 有 OOB/回调的留回调证据给 triager 复验
