---
name: hunt-ssti
description: SSTI 狩猎：{{7*7}}类多引擎探针先定位引擎，再按引擎给 RCE payload；盲打靠 OOB。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt SSTI

## Crown jewels
- 模板编辑类管理面（CMS/邮件模板/通知模板）
- 用户名/显示名/主题等回显字段
- 错误页反射输入

## Hard evidence gate
- `{{7*7}}`→`49` 才算注入；原样回显是 negative
- RCE 级 claim 需要命令输出或 OOB 回调，不能只靠引擎指纹

## Methodology
1. 多引擎探针：`{{7*7}}` `${7*7}` `<%= 7*7 %>` `#{7*7}` `*{7*7}`（Tornado）
2. 定位引擎：Jinja2/Twig/Freemarker/Pebble/Velocity/Smarty/ERB/Go template
3. 按引擎走 RCE 链：Jinja `{{config.__class__.__init__.__globals__}}`、Freemarker `Execute`、Velocity ClassTool
4. 长度受限字段用短链 payload：`{{self}}`/`{{request}}` 找可用对象
5. 盲打：模板里发起 fetch/curl 到你的 listener

## Evidence
- 记引擎、payload、计算结果或命令输出
