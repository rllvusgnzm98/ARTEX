---
name: hunt-business-logic
description: 业务逻辑漏洞：价格/数量/状态机/多租户边界/工作流顺序；用业务语义破，不是靠 payload 集。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt Business Logic

## Crown jewels
- 价格/数量/折扣/税率字段可改、负值/零值绕过
- 状态机跳变：draft→paid、pending→approved、cancel 后仍执行
- 多租户边界：tenant_id/org_id 可换、跨租户资源引用
- 工作流顺序：先做后验证、退款后仍可用余额、免费试玩转正式

## Hard evidence gate
- 必须证明业务规则被违反（拿到了不该拿到的资源/权益）；边界值返回异常不算
- 用真实业务语义测，不是 payload fuzz

## Methodology
1. 画业务流：哪些字段是客户端提交但服务端该算的（价格、积分、角色、状态）
2. 枚举每个状态迁移：跳过/重放/逆序/并发
3. 多租户：把所有 id/org/tenant 参数换到别的租户
4. 数值边界：负数、零、超大数、小数精度、类型混淆
5. 时间相关：超时仍可用、试用期过期、双花
6. 审批/审计流程的越级操作

## Evidence
- 被违反的业务规则、资源差异、可复现的步骤序列
