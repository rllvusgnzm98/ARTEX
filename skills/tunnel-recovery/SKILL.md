---
name: tunnel-recovery
description: 隧道与链路恢复：用端到端 route_probe 判定入口、传输、目标可达性，限制恢复次数与冷却时间，dead 路由不再派普通攻击意图。
---

# Tunnel Recovery

1. 分层验证：本地 listener 入口 → 隧道协议握手 → 目的 host:port → 受控 marker。
2. 每次成功/失败都调用 route_probe；三次连续失败自动 dead。
3. dead 后只派 recovery/offline/cleanup；route_recovery 有 max_attempts 与 cooldown。
4. 恢复尝试必须写 handoff：已试入口、失败层、下一跳建议、是否需要重建隧道。
5. 台账里的 alive 不等于端到端可用；以 route_health 为准。
