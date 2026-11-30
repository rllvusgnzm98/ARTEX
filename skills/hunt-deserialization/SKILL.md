---
name: hunt-deserialization
description: 反序列化狩猎：Java ACED/Shiro rememberMe、PHP O:、pickle \x80、.NET LosFormatter 指纹先行，盲链用 OOB gadget 确认。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt Deserialization

## Crown jewels
- Java：`AC ED 00 05` / `rO0A` base64 对象（cookie、body、viewstate）
- Apache Shiro `rememberMe`（默认 AES key 可打 gadget）
- PHP `unserialize()` 参数、c pickle 反序列化、.NET `LosFormatter`/`__VIEWSTATE`
- JNDI 面（Log4j/fastjson/Jackson polymorphic）

## Hard evidence gate
- 必须用 OOB gadget 确认（URLDNS/DNSLOG），解析报错不等于可利用
- Gadget 链要和 classpath 对上，报错"类不存在"记录后换链别硬怼

## Methodology
1. 指纹先行：magic bytes、cookie 名、Content-Type、框架特征（Shiro/JSF/.NET）
2. Java：ysoserial URLDNS 先探；再按指纹试 CommonsBeanutils/CommonsCollections
3. Shiro：rememberMe 换已知 key 跑检测插件
4. PHP：`O:8:"stdClass":1:{s:4:"a";s:1:"b";}` 触发 PHP 原生链（monolog/guzzle）
5. .NET：ysoserial.net 打 ViewState/TextFormattingRunProperties
6. JNDI：LDAP/RMI/DNS 三层 OOB 探测（fastjson `{"@type":"java.net.Inet4Address","val":"you.dns"}`）

## Evidence
- OOB 命中、回显错误栈中的 gadget 类、受影响组件版本
