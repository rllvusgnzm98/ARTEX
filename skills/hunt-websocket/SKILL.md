---
name: hunt-websocket
description: WebSocket 攻击：握手 CSWSH、消息注入、授权逐帧、跨站劫持全测。
source: elementalsouls/Claude-BugHunter (CC-BY-4.0), distilled
---

# Hunt WebSocket

## Crown jewels
- CSWSH：握手只校验 cookie → 跨站劫持会话读敏感流
- 每帧无授权：改 channel/user/id 拿到他人数据
- 消息注入：JSON/SSTI/命令注入帧
- 服务端广播信息泄漏

## Hard evidence gate
- 必须证明跨站会话能被劫持或越权帧被执行；握手成功不算洞

## Methodology
1. 握手阶段：改 Origin、删 Origin、CSWSH PoC 站自动连发读
2. 每帧检查：不加授权帧直接订阅敏感 channel；改 user_id/room/id
3. 注入：消息字段打 XSS/SQLi/SSTI/命令注入（走对应 hunt-* payload 集）
4. 压缩扩展 permessage-deflate 和 CRIME 类边信道
5. 断线/重连/竞态：重连接管他人订阅

## Evidence
- 跨站劫持读到的消息、越权帧响应、注入执行结果
