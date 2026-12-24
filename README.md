# PagaGateway

[下载最新版](https://github.com/mingdraw/PagaGateway/releases/latest) · [更新记录](CHANGELOG.md) · [线协议](docs/protocol.md) · [性能实测](docs/performance.md)

[PagaShell](https://github.com/mingdraw/PagaShell) 的 **Page 自定义网关**，基于零外部依赖的 Go 标准库实现。单个可执行文件同时包含 **Server（中转端）** 与 **Client（内网端）**，支持 **Linux、macOS 和 Windows** 的 `amd64`、`arm64` 架构。

## 目录

- [与 PagaShell 的关系与架构](#与-pagashell-的关系与架构)
- [快速部署](#快速部署)
- [目标访问控制（TCP 与可选 UDP 隧道）](#目标访问控制tcp-与可选-udp-隧道)
- [运行模式与后台实例管理](#运行模式与后台实例管理)
- [检查与更新](#检查与更新)
- [信任模型与资源边界](#信任模型与资源边界)
- [命令行速查](#命令行速查)
- [构建、验证与发布](#构建验证与发布)

---

## 与 PagaShell 的关系与架构

```mermaid
flowchart LR
  A[PagaShell 本机] -->|TLS 1.3 或 TCP| S[PagaGateway Server 中转]
  C[PagaGateway Client 内网跳板] -->|主动外连 TLS 1.3 或 TCP| S
  C -->|内网 TCP 或可选 UDP| T[内网目标服务]
```

- **角色分工**：
  - **PagaGateway Server**：部署在本机与内网跳板都能访问的中转机器，仅开放单个 TCP 端口（示例 `7443`）。
  - **PagaGateway Client**：部署在可达目标内网的机器上，主动连接 Server 并在内网拨号目标服务；**无需开放入站端口，也不要求安装 SSH 服务**。
  - **PagaShell**：已内置 Page 协议，用户本机无需另跑 Go Client；在隧道内仍由 PagaShell 独立核验目标主机 SSH 密钥与 RDP 证书。
- **独立 Page v1 协议**：借鉴 [frp](https://github.com/fatedier/frp) 的反向连接与工作通道思路设计独立线协议，**不兼容 `frps` / `frpc` 的线协议与配置文件**。
- **适用边界**：适合本机与内网不互通、双方共同可达中转机的场景；缺乏共同可达 Server 时无法建立通道。默认转发 TCP，配合 PagaShell 虚拟网卡可通过同一 TCP 端口为指定目标转发 UDP，Server 无需额外开放 UDP 端口。

---

## 快速部署

从 [GitHub Releases](https://github.com/mingdraw/PagaGateway/releases/latest) 下载对应系统的可执行包，或从源码构建（要求 Go 1.24+，CI 使用 Go 1.27）：

```sh
go build -trimpath -o pagagateway ./cmd/pagagateway
./pagagateway version
```

> 配置文件中的相对证书路径以**启动命令所在的工作目录**为基准；后台进程会继承该工作目录。

### 1. 中转机器启动 Server

```sh
./pagagateway certificate -host relay.example.com
cp examples/server.json server.json
# 编辑 server.json，直接填入不同的 client_token 与 access_token
./pagagateway server start -config server.json
```

`certificate` 命令生成 `server.crt`、`server.key` 并打印公开的 `SHA256:...` 指纹（若文件已存在不会覆盖）。Server 防火墙只需放行 TCP `7443`，无需对外暴露各目标端口。

| 配置字段 | 对应方 | 职责 |
| --- | --- | --- |
| `routes[].client_token` = Client `token` | Server ↔ 内网 Client | 校验内网跳板注册与工作回连 |
| `routes[].access_token` = PagaShell 访问令牌 | Server ↔ PagaShell | 授权访问该 Client 后的内网目标 |

> 令牌直接保存在 JSON 配置中（不读取环境变量），仅校验非空，同一 `route` 的两枚令牌**必须不同**；请使用高强度随机值并通过安全渠道分发。多个内网跳板可配置独立 `route`、`id` 与令牌，修改后重启对应实例生效。

### 2. 内网跳板启动 Client

复制 `examples/client.json` 为 `client.json` 并填入对应参数：

```json
{
  "server": "relay.example.com:7443",
  "server_fingerprint": "SHA256:替换为证书命令输出的64位十六进制指纹",
  "id": "office",
  "token": "替换为 Server routes 中的 client_token 值",
  "allowed_targets": ["10.0.0.10:22", "10.0.0.20:3389"],
  "max_tunnels": 128
}
```

```sh
./pagagateway client start -config client.json
```

日志输出 `Page client registered` 即表示注册成功：

- **自动保活与重连**：Client 持续维护心跳与重连，退避基准由 `1s` 增长至 `30s` 并带有随机抖动。控制连接断开后清理所属隧道，恢复后由 PagaShell 重新建连，不重放旧会话。
- **同 ID 唯一在线**：同一 Client ID 同时只允许一条存活的控制连接，重复注册会被拒绝。
- **兼容与并发上限**：升级时可先升级 Server，旧版 Page v1 Client 无需改配置即可接入；新版 Client 会主动上报 `max_tunnels`，也可在 Server `route` 中选填 `max_tunnels` 作为双端约束上限（取较小值）。

### 3. 在 PagaShell 配置 Page 网关

1. 在 PagaShell「网关」中新建，类型选择 **Page**。
2. 中转 Server 地址填写 `relay.example.com`，端口 `7443`。
3. Client ID 填写 `office`（需与 Server route 及 Client `id` 一致）。
4. 证书指纹填入 Server 输出的 `SHA256:...`（若运行无证书 TCP 模式则留空）。
5. 访问令牌填入 Server 对应 route 的 **`access_token`**，由本机凭据库加密保存。
6. 在目标 SSH / RDP / VNC 服务的「高级选项 → 网关」中选用此网关，目标地址填写 Client 内网可达的地址（如 `10.0.0.10:22`、`10.0.0.20:3389`）。

> 目标机器的登录用户名、密码或私钥仍属于 PagaShell，Server 与 Client 均不代管目标凭据；SSH 终端、SFTP、状态采集、本地端口转发与 RDP 共用同一网关传输。

### Windows PowerShell 快速命令

```powershell
# 编辑 client.json 填入 token 后启动内网跳板：
.\pagagateway.exe client start -config client.json

# 编辑 server.json 填入 client_token 与 access_token 后启动中转端：
.\pagagateway.exe server start -config server.json
```

---

## 目标访问控制（TCP 与可选 UDP 隧道）

### TCP 规则（`allowed_targets`）

`allowed_targets` 为 Client **必填**字段：空列表不会放行任何目标；列表中只要包含 `"*"` 即放行该 Client 网络可达的所有 TCP 地址与端口（否则按以下四类规则匹配，v0.1.4 起启动时建立索引加速匹配）：

| 规则类型 | 示例 | 匹配说明 |
| --- | --- | --- |
| **精确地址与端口** | `10.0.0.10:22`、`db.internal:5432`、`[::1]:443` | 支持 IPv4、域名（大小写不敏感）与 `[IPv6]:端口` |
| **IPv4 / IPv6 CIDR** | `10.0.0.0/8:22`、`192.168.1.0/24:*`、`[fd00::/8]:443` | 仅匹配字面 IP 目标，不会为 CIDR 规则触发额外 DNS 解析 |
| **域名后缀通配** | `*.internal:443`、`*.corp.example.com:8000-8099` | 仅匹配子域名，不支持中间通配符 |
| **端口通配与范围** | `127.0.0.1:*`、`*:443`、`10.0.0.0/8:8000-8080` | 支持单端口、`起始-结束` 或 `*`；端口 `0` 始终拒绝 |

### 可选 UDP 转发（`allowed_udp_targets`）

配合 PagaShell 虚拟网卡通过 Page 网关转发指定 UDP 目标时，需**同步升级 PagaShell、Server 与 Client 至支持 UDP 的版本（v0.1.5+）**：

- 在 Client 配置中增加独立的 `"allowed_udp_targets"` 字段（语法与 `allowed_targets` 完全相同），修改后重启 Client。例如仅开放内网媒体/业务端口 UDP 443：

```json
"allowed_udp_targets": ["media.internal:443"]
```

- **默认关闭**：省略或留空即禁用 UDP，即使 `allowed_targets` 配置为 `["*"]` 也不会放行 UDP。
- **行为与回收**：每个 UDP 会话仅对应一个目标，双向持续空闲 **90 秒**后自动回收；拒绝或不支持 UDP 时，PagaShell 遵循失败封闭原则，绝不回退直连（SSH 本地转发仍受目标 SSH 服务本身限制）。

---

## 运行模式与后台实例管理

### 无证书 TCP 模式（IP 直连）

当无需配置域名证书、仅在可信隔离网段使用 IP 直连时，在 Server 配置中**同时省略或置空** `cert_file` 和 `key_file`（仅缺少其中一项将报错），Client 的 `server_fingerprint` 同样留空或省略（参见 [examples/server-tcp.json](examples/server-tcp.json) 与 [examples/client-tcp.json](examples/client-tcp.json)）：

```sh
./pagagateway server run -config examples/server-tcp.json
./pagagateway client run -config examples/client-tcp.json
```

在 PagaShell 添加 Page 网关时将中转地址填为 Server IP 并保持证书指纹为空。Server 在无证书模式启动时会在控制台/启动输出与 `server.log` 中打印以下风险警告：

> WARNING: TLS is disabled. Traffic and tokens are sent in plaintext, and the server identity is not verified. Use only on trusted networks.

两条连接必须使用相同安全模式；PagaShell 填写指纹后的 TLS 连接失败不会静默降级为明文，目标服务自身的 SSH 密钥与 RDP 证书校验依然有效。

### 前台运行

适用于调试终端或交由 `systemd` / `supervisord` 等进程管理器托管：

```sh
./pagagateway server run -config server.json   # 或省略 run：./pagagateway server -config server.json
./pagagateway client run -config client.json   # 或省略 run：./pagagateway client -config client.json
```

日志直接写向标准错误（不生成默认日志或状态文件）；`Ctrl+C` 或 `SIGTERM`（Linux/macOS）触发连接清理并正常返回退出码 `0`，配置或监听失败返回非零退出码。

### 后台运行与免参数管理

Linux、macOS 与 Windows 均原生支持 `start`、`status`、`restart`、`stop`（无需 `nohup` 或 `&`）：

```sh
# Server（中转端）
./pagagateway server start -config server.json
./pagagateway server status
./pagagateway server clients
./pagagateway server restart
./pagagateway server stop

# Client（内网跳板）
./pagagateway client start -config client.json
./pagagateway client status
./pagagateway client restart
./pagagateway client stop
```

- **日志查看**：默认在配置文件旁生成追加日志 `server.log` / `client.log`（Linux/macOS 用 `tail -f server.log`，Windows 用 `Get-Content .\client.log -Tail 50 -Wait`）、运行状态 `<配置文件>.pid` 与锁文件 `<配置文件>.pid.lock`；亦可通过 `-log` 与 `-pidfile` 指定现有目录路径。
- **自动定位与多实例选择**：使用启动实例的同一系统用户与同一路径可执行文件时，`status`、`restart`、`stop` 与 `server clients` **无需 `-config` 且支持跨目录执行**；若同机同程序启动了多个后台实例，命令会列出各 PID 与路径，提示通过 `-pidfile` 精确指定。
- **安全重启与状态诊断**：
  - `restart` 沿用启动时记录的原工作目录、配置文件与日志路径，先预检 JSON、字段、指纹并加载证书/私钥，**预检失败时保持原进程继续运行**。
  - `client status` 展示连接阶段（连接中 / 已连接 / 重连中）、最近重连失败原因与时间、活动及待配对隧道数、并发上限、最近目标/拨号耗时及最近隧道错误；`server status` 展示已占用连接额度、活动与待配对隧道数。
  - 从缺少自动定位记录的旧版升级后，需先用原 `-config` / `-pidfile` 执行 `stop`，再由新版 `start` 重新托管。

### 查看 Server 在线客户端（`server clients`）

```sh
./pagagateway server clients                 # 按 CLIENT_ID 排序的表格输出（本地时区）
./pagagateway server clients -json           # 脚本友好的 JSON 数组（时间字段为 UTC RFC 3339）
./pagagateway server clients -pidfile /var/run/pagagateway.pid
```

| 列名 | 含义 |
| --- | --- |
| `CLIENT_ID` | 已配置 route 的 Client ID |
| `STATUS` | `online`（已建立认证控制连接）或 `offline`（离线） |
| `ADDRESS` | Server 观察到的 Client 来源 IP:端口（NAT 后为转换地址；离线显示 `-`，JSON 为空字符串） |
| `CONNECTED_AT` | 本次上线时间（离线显示 `-`，JSON 为 `null`） |
| `LAST_HEARTBEAT` | 最近心跳时间（未收到时为 `-`，JSON 为 `null`） |
| `ACTIVE` / `PENDING` | 当前活动与待配对隧道数量 |
| `LIMIT` | Client 上报或 route 配置的并发上限（未知时为 `-`） |
| `BUSY_REJECTS` | 本次 Server 运行期间该 route 的繁忙拒绝计数 |
| `CLIENT_VERSION` | Client 上报版本（老 Client 未上报显示 `0.1.0`，离线表格显示 `-`，JSON 省略该字段） |

控制连接断开或约 **35 秒**未收到心跳后状态转为 `offline`；管理查询走仅监听本机回环地址且带实例身份认证的管理接口，绝不返回任何令牌或后台管理密钥。修改 `routes` 后需执行 `server restart` 使列表刷新。

---

## 检查与更新

自 **v0.1.6** 起，可在部署 Server 或 Client 的机器上直接使用 `update` 子命令检查并安装来自 GitHub Releases 的稳定版本（Windows 请替换 `./pagagateway` 为 `.\pagagateway.exe`）：

```sh
./pagagateway update --check   # 仅查看当前版本与最新稳定版，不下载或改写文件
./pagagateway update           # 存在更新时下载、校验并原子替换当前可执行文件
./pagagateway version
```

- **安全与升级约束**：仅在显式执行 `update` 时连接 GitHub；自动匹配系统与架构，核对下载地址、字节数、SHA-256 及试运行新版 `version`，已处于相同或更高版本时自动跳过（无版本号 `dev` 构建可用 `--check` 查看，源码自行发布建议通过 `-ldflags "-X main.version=vX.Y.Z"` 注入版本）。
- **无中断配置保留**：仅替换当前二进制文件（需要安装目录写权限），完整保留配置、证书和运行状态；既有连接继续运行，随后请在维护窗口执行 `server restart` / `client restart` 切换新版（Windows 若提示旧程序仍在使用，待退出后清理提示中的备份文件）。
- **早期版本迁移**：从 `v0.1.5` 及更早版本升级时，请先手动从 GitHub Releases 下载并安装 `v0.1.6`，之后即可直接使用 `update`。

---

## 信任模型与资源边界

- **传输安全与证书固定**：配置证书后两条到 Server 的链路均采用 **TLS 1.3**，先验证证书 DER 的 **SHA-256 固定指纹**再发送令牌（替代 CA、域名与有效期校验，需通过可信渠道分发核对；更换证书后须同步更新 Client 与 PagaShell，私钥只保留在 Server）。
- **中转节点信任边界**：Server 能观测到 Client ID、目标地址以及 SSH/RDP 密文字节流（若业务载荷未在应用层加密，中转端可见；Page 协议不额外附加端到端加密）。令牌绝不写入日志或错误返回。
- **默认容量与超时限制**：

| 项目 | 默认上限 / 超时 | 说明 |
| --- | --- | --- |
| Server 总连接额度 (`max_connections`) | `1024` | 在线 Client 占 1 槽；每条活动或待配对隧道占 2 槽 |
| Server 短期首帧认证槽 | `128` | 认证访问并接收预留工作连接；耗尽时直接关闭未认证新连接 |
| Client 并发目标通道 (`max_tunnels`) | `128` | 超过上限返回繁忙 |
| JSON 配置 / 控制帧上限 | `1 MiB` / `8 KiB` | 严格单 JSON 对象并拒绝未知字段 |
| 单 UDP 数据报载荷上限 | `65507` 字节 | — |
| 目标拨号 / 首帧配对超时 | `10s` / `15s`（共享） | TLS 复用或错误均严格执行失败不回退 |
| TCP 半关闭 / UDP 会话空闲回收 | `30s` / `90s` | 反向无进展或双向空闲达到阈值后自动释放 |

---

## 命令行速查

| 命令 | 说明 |
| --- | --- |
| `pagagateway certificate [-host name] [-cert file] [-key file]` | 生成 Server 自签证书与私钥并输出 `SHA256:...` 指纹（默认 `localhost`、`server.crt`、`server.key`） |
| `pagagateway server <run\|start\|status\|stop\|restart\|clients> [参数]` | 管理中转端实例（支持 `-config`、`-pidfile`、`-log`、`clients -json`） |
| `pagagateway client <run\|start\|status\|stop\|restart> [参数]` | 管理内网端实例与连接状态（支持 `-config`、`-pidfile`、`-log`） |
| `pagagateway update [--check]` | 检查或从 GitHub Releases 自更新当前程序 |
| `pagagateway version` | 显示当前版本号 |
| `pagagateway help [server\|client\|certificate\|update]` | 查看总览或子命令帮助（等价于 `-h` / `--help`） |

---

## 构建、验证与发布

规则索引、建连、回显与连续传输的对照测试数据参见 [性能实测](docs/performance.md)。

```sh
go vet ./...
go test -race ./...
bash scripts/build-release.sh v0.1.6
```

`build-release.sh` 在 `CGO_ENABLED=0` 下生成 `dist/` 目录内的 6 个跨平台压缩包（Linux / macOS `.tar.gz`、Windows `.zip`）及汇总 `checksums.txt`。

- **自动化验证覆盖**：测试套件覆盖直接配置的短令牌与 >256 字节令牌、双令牌隔离、TLS 指纹固定与无证书明文警告、规则匹配（精确/`*`/CIDR/通配/UDP）、并发隧道与 ~1.2 MB 二进制传输、TCP 半关闭及断线清理、前后台 CLI（免 `-config` 自动定位、多实例 `-pidfile`、跨目录与错误配置回退安全）、`server clients` 表格/JSON 输出及不泄漏密钥的实例管理认证。
- **PagaShell 跨仓库集成测试**：

```sh
go build -o /tmp/pagagateway ./cmd/pagagateway
# 在 PagaShell/rust 目录运行：
PAGAGATEWAY_BIN=/tmp/pagagateway cargo test --lib page_go_relay -- --ignored
# 可选：补充 PAGAGATEWAY_CLIENT_BIN 指向旧版本 Client 验证兼容
```

- **发布规范**：GitHub Actions CI 按需手动触发，推送 `v*` 标签自动构建并发布 Release（从 [CHANGELOG.md](CHANGELOG.md) 对应版本的二级标题章节提取发行说明，并将完整更新日志打包入各平台压缩包）。

协议细节参阅 [docs/protocol.md](docs/protocol.md) · 本项目基于 [MIT](LICENSE) 许可证开源。

## 社区

欢迎前往 [LINUX DO](https://linux.do/) 社区分享与交流使用体验，或通过 [GitHub Issues](https://github.com/mingdraw/PagaGateway/issues) 提交缺陷报告与功能建议。
