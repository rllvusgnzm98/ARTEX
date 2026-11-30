---
name: hunt-sqli
description: SQLi 狩猎：error/time/boolean/oob 分层确认；拿数据或延时曲线才算证据，报错信息回显不算注入成功。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt SQLi

## Crown jewels
- 认证/搜索/筛选/排序端点、报表导出、API filter/order 参数
- 二次注入点：存储字段被后端拼进查询（名字、地址、UA）

## Hard evidence gate
- 报错回显 payload ≠ 注入：必须布尔差异、时间曲线（多组 N 均值）或 OOB 外带
- time-based 至少 3 次显著差异且可复现，网络抖动先排除
- UNION 型要能控制回显列数和类型才算 confirmed

## Methodology
1. 参数分类：数字型直接试，字符串型先闭合引号，JSON body 也要打
2. 检测顺序：单引号/双引号 → 布尔（AND 1=1/1=2）→ 时间（SLEEP/pg_sleep/WAITFOR）→ UNION → OOB
3. 换编码：注释变体、大小写、内联注释 `/*!and*/`、参数污染、数组参数 `id[]`
4. 只读到 PoC 级：current_user/db 名/版本即可，未授权不倒库
5. sqlmap 只用于确认后的高效枚举，拿 auth cookie 时注意 --csrf-token

## Evidence
- 记录注入点、payload 族、布尔/时间差异数据、回显控制证明
