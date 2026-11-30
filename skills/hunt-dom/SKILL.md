---
name: hunt-dom
description: DOM 类漏洞：postMessage 缺 origin 校验、DOM clobbering、client-side prototype pollution、SPA 路由注入。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt DOM

## Crown jewels
- postMessage listener 不校验 `e.origin` → 跨站注入 DOM/凭据
- DOM clobbering：通过注入属性覆盖 `document.x`/`window.x` 改逻辑
- Client-side prototype pollution：`__proto__`/`constructor.prototype` 经 hash/query 注入
- SPA 路由/模板渲染注入、jQuery sink

## Hard evidence gate
- 需要 source→sink 完整链路，并在浏览器环境真实执行（不能只靠代码审计）

## Methodology
1. grep `addEventListener("message"`/`onmessage` 找 postMessage 处理，检查 origin 校验
2. 注入 `name`/`id` 属性试 clobbering 覆盖变量
3. query/hash/deep-object merge 里注 `__proto__`
4. SPA：`ng-template`/`{{constructor}}`/客户端模板里打 SSTI/DOM
5. jQuery：`$()`/`html()`/`append()` sink 回溯

## Evidence
- source→sink 对、浏览器执行证据、跨站可控证明
