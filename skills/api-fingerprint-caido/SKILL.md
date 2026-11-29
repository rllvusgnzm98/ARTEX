---
name: api-fingerprint-caido
description: API 指纹与流量复核：用既有请求响应特征识别框架、鉴权方式、对象模型与版本线索；优先复用已采集流量，不依赖特定外部代理工具。
---

# API Fingerprint

- 先读任务流量记录与 JS 端点结果；没有证据时才发少量只读探测。
- 指纹维度：框架/版本、认证、租户/对象ID、错误格式、限流/WAF、分页、上传、GraphQL/gRPC。
- 所有判断区分 observed/inferred；证据不足标 inconclusive。
- 输出 coverage 与 hypothesis；禁止把“没有响应”推断成“接口不存在”。
