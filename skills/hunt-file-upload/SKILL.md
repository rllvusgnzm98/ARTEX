---
name: hunt-file-upload
description: 文件上传攻击：Content-Type/扩展名/魔数多层绕、路径注入、SVG/XXE 二次利用；落地执行或可读回才算确认。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt File Upload

## Crown jewels
- 头像/附件/导入导出/文档预览管线
- 反代后静态目录（上传→可访问 URL 是同一路径）
- 二次处理管线：ImageMagick、解压、CSV 解析、渲染服务

## Hard evidence gate
- 上传成功≠可利用：必须证明文件可访问、被解析或被执行；存储成功但不可达记 inconclusive
- webshell/RCE 级 claim 需执行证据，低权限环境按 RoE 选无害探针（如 phpinfo 等效回显）

## Methodology
1. 校验层识别：Content-Type、扩展名黑名单/白名单、魔数、图片重渲染
2. 绕过集：`.pHp`、`.php5`、`.phtml`、`.phar`、双扩展、null byte `%00`、分号、路径 `../`
3. 魔数混淆：GIF89a 头 + PHP 后缀过图片校验
4. SVG→XSS/XXE、HTML→XSS、ZIP→解压穿越、CSV→公式注入
5. 二次管线：ImageMagick CVE、解压目录穿越、预签名 URL 覆盖

## Evidence
- 文件可访问 URL、解析行为（执行/渲染/XXE 回调）、影响面
