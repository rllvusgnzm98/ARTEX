---
name: hunt-jwt-crypto
description: JWT 攻击：alg:none、RS256→HS256 混淆、kid 注入、弱 secret 爆破；伪造成功要打到 admin 级才算完整链。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt JWT Crypto

## Crown jewels
- RS256/HS256 算法混淆、alg:none、空签名段
- kid 注入（路径穿越到空文件/SQLi kid）
- jku/jwk 头指向你控制的 JWKS
- 弱 HMAC secret（字典可破）

## Hard evidence gate
- 伪造的 token 必须真的拿到更高权限资源（admin 端点/他人数据），解码差异不算
- 用 JWT 工具签名验证，别手搓 base64

## Methodology
1. 指纹：`eyJ` 开头的三段 token，解 header 看 alg/kid/jku
2. 算法混淆：公钥能拿到时 RS256→HS256 用公钥当 HMAC key
3. alg:none、`alg:"none"`、`"None"`、`"NONE"` 全试
4. kid：`../../dev/null`、SQLi、命令注入三种打
5. jku：把 header jku 指向你的 JWKS 自签
6. 弱 secret：hashcat -m 16500 或 jwt_tool 字典破
7. 过期/aud/iss/nbf 各字段单独试放宽

## Evidence
- 伪造前后响应差异、拿到的高权限数据、使用的密钥/算法细节
