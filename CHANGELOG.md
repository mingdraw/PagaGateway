# 更新记录

## 0.1.6

### 命令行更新

- 新增 `pagagateway update --check`，查看当前版本和 GitHub 最新稳定版。仅检查时不会下载安装包。
- 运行 `pagagateway update` 可按当前系统和处理器架构下载新版。安装前核对发布包的大小、SHA-256 和程序版本。已是相同或更高版本时跳过安装。
- 更新只替换当前程序，保留配置、证书和实例状态。日常启动和转发不会触发更新检查。若下载期间其他进程已替换程序，本次安装会停止。

### 升级说明

从 v0.1.5 或更早版本升级时，请先手动下载适合本机的压缩包并安装 v0.1.6。此后可以使用 `update` 命令升级。

Server 和 Client 使用同一个可执行文件。在各自部署的机器上更新后，请在维护窗口重启相应实例以使用新版。已有进程和隧道不会因运行更新命令而被主动关闭。

[安装与更新](https://github.com/mingdraw/PagaGateway/blob/v0.1.6/README.md#检查与更新) · [完整变更 v0.1.5…v0.1.6](https://github.com/mingdraw/PagaGateway/compare/v0.1.5...v0.1.6)

## 0.1.5 — 2026-12-15

### UDP 转发

- PagaShell 虚拟网卡可通过 Page 网关转发指定目标的 UDP 流量。Server 沿用原有 TCP 端口，无需额外开放 UDP 端口。
- Client 使用独立的 `allowed_udp_targets` 允许列表。UDP 默认关闭，已有的 TCP 规则不会自动放行 UDP。
- 每个 UDP 会话只访问一个目标，双向连续空闲 90 秒后自动回收。网关不支持 UDP 或拒绝目标时，PagaShell 不会改用本地直连。

### 升级说明

只使用 TCP 时可沿用现有配置。启用 UDP 需要将 Server 和 Client 升级到 v0.1.5，并使用支持 Page UDP 转发的 PagaShell。在 Client 配置中添加 `allowed_udp_targets` 后重启 Client。

[配置示例](https://github.com/mingdraw/PagaGateway/blob/v0.1.5/README.md) · [完整变更 v0.1.4…v0.1.5](https://github.com/mingdraw/PagaGateway/compare/v0.1.4...v0.1.5)

## 0.1.4 — 2026-12-12

- Client 启动时为目标地址、网段、域名后缀和端口范围建立索引。在 4,096 条规则的本机基准中，精确 IPv4、IPv4 网段和通配域名匹配分别提速约 107、230 和 345 倍。连续传输吞吐变化在 −1.9% 到 +2.1% 之间。
- Server 启动时对路由排序，减少查询客户端列表的开销。同一 Client ID 的并发重连共用一次探活，排队和配对共用超时预算。
- 减少控制队列和 TLS 转发缓冲区的内存占用。Client 可复用连接同一 Server 的 TLS 会话，恢复会话时仍校验证书指纹。
- 缩短后台服务启动、重启和停止时的等待时间，统一前后台配置校验。

沿用 Page v1 协议和现有配置，可先升级 Server。更新 Client 后即可使用新的目标规则索引和 TLS 会话复用。

[性能实测与逐轮数据](https://github.com/mingdraw/PagaGateway/blob/v0.1.4/docs/performance.md) · [完整变更 v0.1.3…v0.1.4](https://github.com/mingdraw/PagaGateway/compare/v0.1.3...v0.1.4)

## 0.1.3 — 2026-11-26

- Server 对暂时的接入错误实施有上限的退避重试。控制连接的读写分离，优先处理心跳等控制消息。
- 新版 Server 和 Client 协商主动探活。同 ID 重连时可更快清理静默失联的旧连接，存活的连接仍拒绝重复注册。旧版 Client 沿用原有握手和心跳流程。
- 转发复用缓冲区。保留 TCP 半关闭行为，反向数据持续 30 秒没有进展时回收半关闭连接。
- Client 的 `allowed_targets` 增加 CIDR、域名后缀通配、端口范围和端口通配，并缓存到 Server 的地址解析结果。

可以先升级 Server。旧 Client 可继续使用现有配置，新增的目标规则需要新版 Client。

[完整变更 v0.1.2…v0.1.3](https://github.com/mingdraw/PagaGateway/compare/v0.1.2...v0.1.3)

## 0.1.2 — 2026-11-24

- `pagagateway server clients` 新增 `CLIENT_VERSION` 列，`-json` 输出新增 `client_version`。
- 新版 Client 注册时自动上报程序版本。旧版 Client 无需修改配置，在线且没有上报版本时显示 `0.1.0`。离线行在表格中显示 `-`，JSON 中省略版本字段。

可以先升级 Server，再按需升级 Client。只有带版本上报的 Client 才会显示其实际版本。

[完整变更 v0.1.1…v0.1.2](https://github.com/mingdraw/PagaGateway/compare/v0.1.1...v0.1.2)

## 0.1.1 — 2026-11-24

- Server 为已接纳的访问预留工作连接。额度满时尽快返回繁忙，已有隧道继续转发。
- Client 状态和日志显示最近一次重连失败的原因。新增活动及待配对隧道数、拨号耗时和隧道失败原因，便于区分目标、工作连接和控制连接问题。
- 新版 Server 与 Client 共享剩余建连预算，并在控制连接上快速反馈工作失败。Client 重试加入随机抖动。
- 减少转发时常驻的 goroutine，优化路由查找和控制帧写入，保留 TLS 证书指纹校验及 TCP 半关闭。

可以先升级 Server。v0.1.0 Client 保留现有配置即可继续使用。为旧 Client 在 Server 的 `routes[].max_tunnels` 选填并发上限后，Server 也能提前返回繁忙。

[完整变更 v0.1.0…v0.1.1](https://github.com/mingdraw/PagaGateway/compare/v0.1.0...v0.1.1)

## 0.1.0 — 2026-10-29

- 首次发布 Page 自定义网关。同一个可执行文件提供 Server 和 Client，支持 Linux、macOS 和 Windows 的 amd64、arm64。
- Client 主动连接 Server，为 PagaShell 提供通往内网 SSH、SFTP 和 RDP 服务的 TCP 转发。支持令牌鉴权、目标访问限制和 TLS 证书指纹校验。
- 支持前台运行、后台实例管理和查询在线客户端。

[首次发布](https://github.com/mingdraw/PagaGateway/releases/tag/v0.1.0)
