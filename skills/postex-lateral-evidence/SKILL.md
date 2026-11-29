---
name: postex-lateral-evidence
description: 后渗透横向证据：在企业内网中按最小动作验证权限、凭据、路径与域控影响，记录每一跳的 route、证据、范围与清理状态，避免把可达误写成可控。
---

# Post-ex Lateral Evidence

- 先证明当前身份、主机、权限上下文；再证明目标服务和动作是否成功。
- 横向每一步绑定 route_health：入口、传输、目的 host:port、连续失败与恢复状态。
- 凭据使用遵守 engagement_policy；不主动扩大 scope，pending_scope 未批准不做目标访问。
- 区分 proof_of_access、proof_of_control、proof_of_impact；SMB 列共享不等于域控。
- 所有后门、计划任务、portproxy、监听器登记 artifact provenance 与 cleanup_state。
