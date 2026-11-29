---
name: objective-evidence-triage
description: 目标证据闭合：把任务目标拆成 proof_type、证据链、范围、来源与置信度，校验 artifact provenance，区分目标原生证据与我方制品，驱动 prove_goal/report_ready。
---

# Objective Evidence Triage

1. 将目标映射到 proof_of_access/control/impact、data_access、code_execution、domain_control、scope_coverage、report_ready 等 proof_type。
2. 每条 objective evidence 必须含 observed 证据节点、in_scope 范围判定、target_native 或已解释来源。
3. worker_created/platform_created/unknown 制品只能支持过程事实，不能单独证明目标完成。
4. 输出 confirmed/excluded/inconclusive/blocked 与 cheapest_next_test；目标未闭合时不得 prove_goal。
5. 结束时写 handoff_update，让下一棒直接接续证据链。
