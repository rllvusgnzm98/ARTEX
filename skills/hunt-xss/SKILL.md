---
name: hunt-xss
description: XSS 狩猎：reflected/stored/DOM 分类打，盲 XSS 靠 canary 回调确认；Self-XSS 无影响链不算洞。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt XSS

## Crown jewels
- 管理员可见的存储点：工单、审核队列、用户名/UA/Referer 显示位
- 富文本/文件渲染：markdown、PDF、SVG 上传
- OAuth/登录回跳参数、错误页反射

## Hard evidence gate
- Blind/stored：只有 canary 回调（image/beacon 打到你的 listener）才算确认；弹窗截图需真实渲染证据
- Self-XSS 不算洞：必须给出影响链（+CSRF 触发→stored、+缓存投毒→CDN 放大）
- DOM XSS 必须定位 source→sink 对，不能只靠 payload 没过滤

## Methodology
1. 反射点：所有回显参数先试探针字符 `<>'"` 看转义上下文（html/attr/js/url/css）
2. 存储点：低权限可写、高权限可见的位置优先种 canary
3. DOM：grep `innerHTML|document.write|location.hash|postMessage|eval` 找 sink，回溯 source
4. 编码面：charset 混淆、大小写/实体/模板分隔符、`javascript:` 协议
5. CSP 不是免责：先测 nonce 泄漏、jsonp 白名单、base-uri

## Evidence
- 记 execution context、渲染截图或 canary 回调、影响链（能偷什么）
