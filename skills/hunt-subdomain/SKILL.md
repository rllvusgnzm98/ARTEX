---
name: hunt-subdomain
description: 子域接管与枚举：CNAME 悬空、服务退役指纹、接管验证三步走；解析 NXDOMAIN+服务指纹才算候选。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt Subdomain Takeover & Enum

## Crown jewels
- 悬空 CNAME 指向已退役服务（S3/Azure/Heroku/Github Pages/Shopify/Fastly）
- 测试/旧版子域跑老代码
- 多证书日志挖隐藏资产

## Hard evidence gate
- 候选 = NXDOMAIN/404 + 服务指纹双确认；只有 CNAME 指向不算
- 接管要在平台侧真实注册到该资源或证明其可注册

## Methodology
1. 枚举：cert.sh/CT logs、被动 DNS、字典爆破、VHOST fuzz
2. 解析出 CNAME 后查服务指纹（herokudns、github.io、s3.amazonaws、azurewebsites、cloudfront、shopify 等接管列表）
3. NXDOMAIN/未认领页面双确认后，到对应平台尝试注册同名资源
4. 接管后评估 cookie 域/SSO 信任影响
5. 老资产子域跑 hunt-source-leak + 指纹 CVE

## Evidence
- DNS 链、平台指纹、接管可注册证明或成功接管截图
