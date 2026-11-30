---
name: hunt-saml
description: SAML/SSO 攻击：XSW 签名包装、comment 注入、签名剥离、NameID 篡改、SAML 内 XXE；伪造断言登入才算闭环。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt SAML

## Crown jewels
- `/saml/acs`、`/sso/saml`、`/auth/saml/callback` 断言消费端点
- 企业 SSO 接入口：Okta/Entra/Ping/Shibboleth 集成点

## Hard evidence gate
- 篡改后的断言必须真正登入目标账户；验签错误回显不算洞
- 操作仅限你有授权的测试账户身份伪造，不得伪造他人

## Methodology
1. XSW：把原断言复制进新元素，签名放原位置，改新元素内容——断言签名仍然有效但取值变了
2. Comment 注入：NameID 里 `user@x.com<!---->evil.com` 让解析器截断
3. Signature stripping：整段删签名看是否跳过验证
4. XXE in SAMLResponse（接 hunt-xxe）
5. NameID/Attribute 篡改：改 user/group/role 字段
6. 工具：SAMLRaider 做 XSW 变体，手编后必须 URL-encode 再发

## Evidence
- 伪造断言、登入成功会话、角色提升差异
