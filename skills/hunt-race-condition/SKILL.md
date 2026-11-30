---
name: hunt-race-condition
description: 竞态条件：转账/兑换/限购/验证码/一次性操作全试并发；只有状态真的被超额推进才算洞。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt Race Condition

## Crown jewels
- 资金类：转账、充值、兑换、提现、退款
- 限购/限量：库存、券码、投票、抽奖
- 一次性操作：验证码、reset token、单用邀请码
- TOCTOU：检查后使用（额度校验→扣款）

## Hard evidence gate
- 需要真实超额结果（余额为负、库存为负、一次性 token 复用成功）；响应一样不算
- 单包重复成功可能只是幂等设计，需确认语义上确实该互斥

## Methodology
1. 找出语义上必须互斥的操作（一次只能做一次/额度有限）
2. last-byte sync / single-packet attack 并发 20-50 个相同请求
3. HTTP/2 单连接多路复用减少网络抖动；HTTP/1.1 用 last-byte 对齐
4. 变体：不同参数同一资源（同账户两卡转账）、加锁粒度测试
5. 幂等键/replay 与 race 区分：幂等设计允许同请求重放返回同结果——要测的是并发不一致

## Evidence
- 并发前后状态差异（余额/库存/计数）、窗口时间、并发数
