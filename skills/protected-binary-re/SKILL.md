---
name: protected-binary-re
description: 受保护二进制/.NET逆向分诊：按元数据、运行时、加密资源、IPC协议、内存dump分层取证，使用稳定脚本入口，避免临场编写一次性分析器。
---

# Protected Binary RE

优先使用本技能脚本入口：

- `python3 ${SKILL_DIR}/scripts/protected_dotnet_metadata.py <binary-or-dump>`：识别 CLR 元数据、packer 特征、资源与模块名。
- `python3 ${SKILL_DIR}/scripts/dotnet_dump_extract.py <process-or-dump>`：提取模块/内存 region 线索与候选 CLR dump。
- `python3 ${SKILL_DIR}/scripts/memory_triage.py <dump>`：分类代码段、字符串、配置、密钥模式与可疑 region。
- `python3 ${SKILL_DIR}/scripts/ipc_probe.py <channel>`：记录 named pipe/socket IPC 协议观测，不默认假设其携带目标秘密。
- `python3 ${SKILL_DIR}/scripts/artifact_hash_scan.py <path...>`：登记 hash/entropy/provenance 辅助判源。

纪律：先 artifact_origin；未知机制记录 hypothesis，不把 IPC、计划任务、我方脚本直接解释为任务目标机制。
