# ARTEX

ARTEX 是一个供本地学习和研究的 AI 渗透测试系统源码备份，使用 Go 后端、Next.js 前端和 PostgreSQL。界面集中展示任务、资产、证据与审批记录。

**[在线 Demo](https://artex-demo.vercel.app/)** · **[从原始基线到当前版本的更新](CHANGELOG.md#从原始基线到当前-main)** · [安全模型](SECURITY_MODEL.md)

> 本仓库不提供可用的预构建 Docker 镜像。只想了解界面，优先看 Demo 或在本地使用模拟数据。

## 快速预览

需要 Node.js 22 和 npm。在仓库根目录执行：

```bash
cd web
npm ci
NEXT_PUBLIC_MOCK=1 npm run dev -- --hostname 127.0.0.1
```

打开终端输出的本地地址。模拟模式不需要 Go 后端、数据库或模型密钥，不会向真实目标发起探测。

![ARTEX 仪表盘](screenshots/dashboard.png)

## 从源码构建

需要 Go 1.26.3 或更新版本、Node.js 22、npm 和 `rsync`；打包还需 `zip`。在仓库根目录执行：

```bash
./build.sh           # 当前平台的二进制
./build.sh --release # 各支持平台的 ZIP 包
```

产物默认写入 `dist/`。脚本先运行前端静态构建（`npm run build:static`），再用 Go 的 `-tags embedui` 将前端嵌入单个二进制；直接用 `go build` 且不带该标签时，二进制不含 UI。

## 配置参考

- **数据库**：程序将 [`config.example.json`](config.example.json) 所示的 `database` 配置读自 `config.json`；`ARTEX_PG_DSN` 优先于文件配置。
- **模型**：服务端的模型配置与数据库配置分开，在界面「LLM 配置」中管理；模拟预览不使用模型。
- **首次设置**：`/setup` 需要一次性初始化令牌；令牌由服务端生成，设置管理员密码后即失效。
- **安全边界**：范围控制、工具审批和服务信任边界见 [安全模型](SECURITY_MODEL.md)；不要把实例暴露到公网。

## 架构一览

| 层 | 职责 |
| --- | --- |
| [`web/`](web/) | Next.js 界面：任务、资产、发现与活动流。 |
| [`server/`](server/) | Go API、任务状态与调度、实时事件。 |
| [`agent/`](agent/) | Planner 维护目标与待办；Worker 记录结果与证据。 |
| [`db/`](db/) | 全局资产图保存共享资产；任务级探索图记录目标、意图、事实和发现，两图通过资产锚点关联。 |
| [`guard/`](guard/) · [`intercept/`](intercept/) | 范围与出口检查、工具调用审批。 |

延伸阅读：[漏洞流量证据](docs/漏洞流量证据.md) · [更新日志（含历史版本）](CHANGELOG.md) · [Cairn](https://github.com/oritera/Cairn)

## 许可与使用限制

本项目采用 [AGPL-3.0](LICENSE)。以下为作者声明的使用限制，独立于开源协议条款：仅供个人学习、源码研究和本地隔离环境中的非攻击性技术验证。不得对任何线上或联网系统发起扫描、探测、利用或攻击，即使目标属于自己或已取得授权；不得用于实际渗透测试、攻防对抗、生产环境或任何违法活动。

软件按现状提供，不附带担保。使用者须遵守当地法律并自行承担使用后果；作者与贡献者不对由此产生的损失或纠纷承担责任。
