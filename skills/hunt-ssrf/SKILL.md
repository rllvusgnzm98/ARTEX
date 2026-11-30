---
name: hunt-ssrf
description: SSRF 狩猎：云元数据/内网管理面/URL 拉取类功能优先；盲打必须 OOB 回调确认，回调归因到单个参数后才能上报。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt SSRF

## Crown jewels
- 云上 SaaS：AWS IMDSv1 `169.254.169.254`、GCP `metadata.google.internal`、Azure IMDS
- K8s/编排：apiserver、metrics-server、kubelet 端点
- 内部开发者工具：CI/CD、工作流、管理面板
- link preview / URL fetch / 文件导入 / PDF 渲染管线

## Hard evidence gate
- 盲 SSRF 无 OOB 回调不得上报：错误信息回显 URL、内外 URL 状态码不同、响应延迟都不算确认
- 确认标准：你控制的 listener 收到 DNS 查询或 HTTP 请求
- 每个候选参数生成独立 payload ID，先把回调归因到单个参数再写 finding
- 先区分 blind vs full-read：能拉回已知 body 的是 full-read，价值高一档

## Methodology
1. 找出所有接受 URL/host 的参数：fetch、webhook、import、preview、redirect_to、image_url
2. JS 里 grep `fetch(`,`axios`,`http.get`,`url:` 找隐藏 sink
3. 先放 OOB 探针确认外联，再打内网段/元数据/协议走私（gopher/dict/file）
4. 云环境优先级：metadata → IAM 临时凭据 → 内网管理面
5. 无回调时如实记 negative，不得用回显文字冒充证据

## Evidence & cleanup
- OOB 回调记录进 objective_evidence，provenance=target_native（回调来自目标服务器）
- 上报写清：参数、payload、回调源 IP/UA、可达内网资产、影响链
