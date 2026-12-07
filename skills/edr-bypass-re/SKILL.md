---
name: edr-bypass-re
description: 授权紫队/对抗模拟与终端防御遥测盘点：逆向梳理目标 EDR/AV 实际监控的四类遥测面（用户态 ntdll inline hook、内核回调、ETW 提供者、AMSI 扫描），在隔离 Windows 实验室中分层评估对抗手段组合与检测盲区，并映射到 MITRE ATT&CK T1562。
---

# EDR 防御遥测逆向与评估（edr-bypass-re）

先逆向摸清防御方的监控边界，再在隔离实验室验证对抗手段组合与检测覆盖率。本技能涵盖“防御遥测面盘点”与“检测盲区量化评估”两部分，核心映射至 MITRE ATT&CK **T1562（Impair Defenses）**、**T1562.001**、**T1562.006**，并关联 **T1055** 与 **T1027**。

> 参考来源：核心方法论改写自 `zhaoxuya520/reverse-skill`（MIT License）的 `edr-bypass-re` 剧本。

## 授权红线与边界（执行前必读）

- **仅限书面授权环境**：只允许在自有隔离实验机/虚拟机，或明确写入授权范围书（SoW / 测试合同 / 项目范围声明）的目标主机上开展；严禁用于未授权或超范围系统。
- **交付物是度量与检测差距报告**：核心产出是“哪类遥测源在哪个阶段以何种保真度捕获了哪种技术”以及对应的检测盲区清单，供蓝队/产品侧修复。
- **实验环境前置校验**：ARTEX 任务默认运行在 Linux 容器内；本技能的动态步骤要求具备从任务环境可达的授权 Windows 实验机。若未提供可达实验机，应直接汇报环境缺口（或通过 `ask_operator` 说明）并停止，**严禁编造或模拟未实测的观测结果**。
- **报告脱敏**：对外报告一律使用 `{target_ip}`、`{hostname}`、`{user}` 等占位符，不泄露真实主机信息。

## 适用场景

1. **紫队与检测盲区评估**：实测已部署 EDR/Sysmon 实际能否捕获已知绕过技术类别。
2. **终端安全产品自测**：对照四类遥测面验证自研或采购终端防护产品的检测覆盖度。
3. **授权演练与加固主机靶场**：在明确演练规则内完成加固 Windows 主机检测验证。

不适用：针对无书面授权系统的规避、编写大规模传播恶意代码、以非评估为目的的入侵活动。

## 四大遥测面与对抗评估维度

```text
EDR 监控遥测面                      隔离实验室评估手段类别
──────────────────────────          ───────────────────────────────────────
用户态 ntdll inline hooks       <-> 从磁盘加载干净 ntdll 副本（unhook）
                                    动态解析 SSN 的直接/间接系统调用（syscall）
                                    硬件断点（HWBP）重定向

内核回调（进程/线程/镜像/注册表） <-> 调用栈伪造（call-stack spoofing）
                                    经由合法触发链间接调用，避开直调特征

ETW 遥测（Threat-Intelligence等）<-> EtwEventWrite 入口修补
                                    经 NtTraceControl 停用/卸载提供者

AMSI 扫描（amsi.dll）           <-> AmsiScanBuffer 修补
                                    硬件断点重定向 / 加载干净 amsi.dll 副本
```

关键工程认知：

- **EDR 不是黑盒**：其用户态注入 DLL 与提供者可像常规 PE 一样送入 IDA / Ghidra 做静态结构分析。
- **手段必须按序组合**：单一对抗无法覆盖全部遥测面，且顺序关键——例如若未先处置遥测上报就直接 unhook，unhook 行为本身可能率先触发告警。
- **现代 EDR 主战场已转移**：ETW（尤其 ETW-TI）与内核回调是当前核心防线，仅做用户态 ntdll unhook 已明显滞后。

## 标准化工作流

### Step 1：盘点实验主机现有防御与内核回调基线

```powershell
Get-Service | Where-Object {$_.Name -match 'CSAgent|SentinelAgent|elasticendpoint|esets|ekrn|MsMpEng|wdsvc|cyserver|sysmon|aswbidsagent'}
fltmc filters
```

内核回调（Process/Thread/Image/Registry/Object）枚举需在隔离实验机通过 WinDbg 或驱动检查工具完成。将观测到的每一类服务、微过滤驱动与回调登记为**基线遥测清单**。

### Step 2：测绘用户态 Hook 点

从已注入 EDR DLL 的目标进程内存中转储 `ntdll.dll` 的 `.text` 节，与磁盘原版 `C:\Windows\System32\ntdll.dll` 逐字节比对，将所有差异偏移登记为 Hook 位点。可使用自动化工具扫描并留档：

```powershell
pe-sieve64.exe /pid <pid> /shellc 3 /modules 3 /dir hooks_dump
```

保存转储产物并在报告中引用具体 Hook 偏移与受影响导出函数。

### Step 3：确定组合验证矩阵

| 遥测面 | 实验室待评估对抗类别 |
|---|---|
| `ntdll` inline hooks | 动态 SSN 解析 + 间接 syscall |
| ETW-TI 提供者 | `EtwEventWrite` 头部修补 / 提供者控制 |
| AMSI（PowerShell / .NET） | `AmsiScanBuffer` 修补或 HWBP 重定向 |
| 内核回调 | 基于合法 gadget 的调用栈伪造 |
| Sysmon ProcessCreate | PPID 伪造 + 非文件映射内存执行 |

### Step 4：在测试框架中受控实现

各类公开参考实现（如 SysWhispers3 系统调用桩、Hell's Gate / Halo's Gate 动态 SSN 解析、Ekko 休眠内存混淆）仅用于搭建可复现的实验室测试桩；必须标明引用出处，严禁将未经审查的代码直接贴入实验主机。

### Step 5：隔离实验室实测与全量告警采集

在隔离 VM 中部署目标 EDR 试用版（默认基线可采用 Windows Defender + Sysmon），运行测试桩并逐一记录各告警源是否命中：AMSI、ETW-TI、Sysmon Event ID 1/7/8/10、EDR 控制台告警。**“被检测到”同样是关键有效结果**，必须如实写入评估表。

### Step 6：输出 ATT&CK 映射与检测盲区报告

将每条实测结果映射至 MITRE ATT&CK（T1562.001 / T1562.006 / T1055 / T1027），整理检出阶段、保真度与加固建议交付给项目负责人。

## 常用工具清单

| 工具 | 用途 | 获取方式 |
|---|---|---|
| `pe-sieve` | 进程内存 Hook 与注入测绘 | `github.com/hasherezade/pe-sieve` |
| `SysWhispers3` | 系统调用桩代码生成 | 官方仓库 + Python |
| `API Monitor` | 动态 API 调用观测 | 官方渠道下载 |
| `WinDbg` + `IDA` / `Ghidra` | EDR 用户态 DLL 与内核驱动静态分析 | 官方/授权安装 |
| `Sysmon` | 实验室事件遥测基线 | Microsoft Sysinternals 官方 |

使用前务必确认实验环境中工具可用；缺失时如实报告缺口，禁止从不可信源随意下载二进制。

## 交付自检清单

- [ ] 实验室执行的每项技术均记录了明确观测结果（是否触发告警及具体遥测源名称）。
- [ ] 报告仅包含占位符（`{target_ip}` / `{hostname}` / `{user}`），无真实主机名或 IP 泄露。
- [ ] 全程未在书面授权的隔离实验机之外执行任何操作。
