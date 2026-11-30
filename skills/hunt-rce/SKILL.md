---
name: hunt-rce
description: RCE 狩猎：模板注入/反序列化/路径穿越/CGI 换行/SpEL 分面打；命令输出或 OOB 交互才算确认，不回显就 OOB 化。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt RCE

## Crown jewels
- 模板/表达式求值点、序列化入口、文件上传→可执行路径
- Debug/actuator/console 暴露、CI webhook、任务调度参数
- 已知框架的 CVE 面：Spring SpEL、Log4j JNDI、Apache alias traversal

## Hard evidence gate
- 必须拿到命令输出、`id`/`hostname` 回显、或 OOB 回调；response 时间差/错误栈不算
- 盲 RCE：`curl/wget/ping/nslookup` 外联你的 listener 是唯一确认

## Methodology
1. 分类打：SSTI（见 hunt-ssti）、EL/SpEL（`${T(java.lang.Runtime)}`）、OGNL、命令拼接参数
2. 路径类：`--path-as-is` + `%2e`/`..;/` 打 Apache traversal、CGI 换行 `%0a` 注入
3. 反序列化入口接 hunt-deserialization；JNDI 面接 LDAP/DNS OOB
4. 拿到盲执行先回传 `id;hostname;pwd` 定位权限和落点
5. 授权边界：只读命令验证即可，不写文件不改配置（除非 engagement 允许且记 artifact）

## Evidence
- 命令输出、OOB 命中、执行上下文（用户/容器/宿主）
