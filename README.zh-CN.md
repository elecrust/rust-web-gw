# rust-web-gw 使用指南

[English](README.md) | **简体中文**

基于 Rust（`Pingora` + `Axum` + `SQLite`）构建的轻量级**单二进制** Web 反向代理、四层端口转发与内网穿透网关。内置中英文双语可视化管理后台，无需外部依赖或配置文件即可开箱即用。

---

## 1. 核心特性

- **单一可执行文件**：Pingora 代理引擎、Axum 控制面、嵌入式双语管理后台（中/英）、SQLite 存储、ACME 证书签发、四层端口转发、GeoIP 引擎、内网穿透服务端与客户端全部打包在同一个二进制文件中。
- **HTTP/HTTPS 反向代理**：支持多域名、通配符域名（`*.example.com`）、HTTP/2、WebSocket 策略（允许 / 拒绝 / 仅 WebSocket 并重定向）、静态资源缓存、防常见攻击、自定义请求/响应 Header，以及主机/Location 级高级选项（XFF 处理模式、受信任上游代理、`Host` 覆盖、超时、最大请求体限制、上游 TLS 证书校验）。
- **灵活子路径代理 (Location)、子路径适配与静态页面**：
  - 按最长前缀匹配转发，可选剥离前缀（`strip_prefix`）、重写前缀（`rewrite_prefix`）及透传 `X-Forwarded-Prefix`。
  - **子路径适配**（`标准` / `完整`）：让仅支持根路径的后端应用挂在 `/app` 等子路径下正常运行（自动改写 `Location`、`Set-Cookie` 及 HTML/CSS 路径，可选注入浏览器端脚本和 JS 路径改写）。
  - **内置静态页面**：可在控制台直接编写并预览 HTML / 文本 / JSON 页面，无需后端即可对外提供服务。
- **内置内网穿透（类似 FRP）**：服务端集中管理节点与端口映射规则，内网客户端使用同一个二进制执行一行命令即可连接，无需配置文件且断线自动重连。
- **四层端口转发 (Streams)**：支持 `TCP` / `UDP` / `TCP+UDP` 动态端口转发与 IP 黑白名单访问控制。
- **域名重定向 (Redirection Hosts)**：支持 `301` / `302` / `307` / `308` 域名跳转、协议跟随、路径参数保留、SSL 证书与强制 HTTPS。
- **统一安全认证（通信规则与多用户管理）**：
  - **IP 黑白名单**：支持单 IP 与 CIDR 网段按序匹配。
  - **GeoIP 国家/地区过滤**：基于 DB-IP Lite 或 MaxMind GeoLite2 实现按国家允许或拒绝访问。
  - **通用网关网页登录 (Web Portal)**：为任意无鉴权后端一键加上双语统一登录页（支持 TOTP 两步验证与恢复码），认证后向后端透传 `X-Forwarded-User`，并可选注入悬浮用户/注销条。
  - **HTTP Basic 认证**：浏览器原生弹窗认证，可选隐藏认证头不透传给后端。
  - **“满足任一条件即可放行”模式**：可灵活组合规则（例如内网 IP 免登直接访问，外网 IP 自动弹出网关登录页 + 2FA）。
- **404 自动封禁 IP (IP Banning)**：按滑动时间窗口统计单 IP 的 404 频率，自动封禁扫描器；支持手动临时/永久封禁、CIDR 白名单、内网 IP 豁免以及搜索引擎爬虫真伪验证（FCrDNS）。
- **免费 SSL 证书管理 (ACME)**：内置 Let's Encrypt 与 ZeroSSL 自动签发与到期续期，支持 `HTTP-01` 及 `DNS-01` 通配符证书（已内置 **7 家 DNS 服务商**：Cloudflare、DigitalOcean、Gandi、Porkbun、GoDaddy、阿里云 DNS、腾讯云 DNSPod），支持单证书配置 HTTP/SOCKS5 代理，也支持上传自定义 PEM 证书。
- **仪表盘、GeoIP 访客地图与日志**：实时流量统计、交互式全球访客分布地图、可检索的访问日志与操作审计日志，支持自动日志保留清理。
- **全局条目备注**：所有核心资源条目均支持独立的多行文本备注、圆点高亮提示与悬停预览。

---

## 2. 快速启动

### 平台支持说明
- **Linux（`x86_64` / `aarch64`，musl 静态编译）**：完整支持网关服务端 + 内网穿透客户端。
- **Windows（`x86_64`）**：**仅支持作为内网穿透客户端（`client` 模式）使用**（由于 Pingora 代理引擎仅支持 Unix 平台，Windows 版本不包含服务端功能）。

### 下载预编译包或源码编译
可直接前往 GitHub **Releases** 页面下载对应平台的预编译包，或从源码编译：
```bash
cargo build --release
```
生成的可执行文件位于 `target/release/rust-web-gw`（Windows 下为 `target/release/rust-web-gw.exe`）。

### 启动服务端
```bash
./rust-web-gw
```
首次启动会自动创建 `data/gw.db` 数据库，并在终端日志中打印初始管理员账号（`admin`）与随机密码：
```text
Default admin created.  username: admin  password: <随机16位密码>
```
浏览器访问 `http://<服务器IP>:28082` 登录管理后台（首次登录会引导修改默认密码）。

### Docker 运行（支持 `linux/amd64` 与 `linux/arm64`）
```bash
docker run -d --name rust-web-gw \
  -p 80:28080 \
  -p 443:28443 \
  -p 28082:28082 \
  -p 28083:28083 \
  -v $(pwd)/data:/app/data \
  --restart unless-stopped \
  <你的DockerHub用户名>/rust-web-gw:latest
```
首次启动后可通过 `docker logs rust-web-gw` 查看初始管理员密码；也可以直接在项目根目录运行 `docker build -t rust-web-gw .` 本地构建镜像。

### 环境变量（可选）

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `GW_DATABASE` | `sqlite://data/gw.db` | SQLite 数据库文件路径 |
| `GW_ADMIN_ADDR` | `0.0.0.0:28082` | Web 管理后台监听地址（生产环境建议设为 `127.0.0.1:28082` 并通过 HTTPS 反代） |
| `GW_HTTP_ADDR` | `0.0.0.0:28080` | HTTP 代理监听地址（生产环境可设为 `0.0.0.0:80`） |
| `GW_HTTPS_ADDR` | `0.0.0.0:28443` | HTTPS 代理监听地址（生产环境可设为 `0.0.0.0:443`） |
| `GW_TUNNEL_ADDR` | `0.0.0.0:28083` | 内网穿透服务端控制与数据监听地址 |
| `GW_TUNNEL_SERVER` | _(空)_ | `client` 模式默认服务端地址（可被 `-s` / `--server` 覆盖） |
| `GW_TUNNEL_TOKEN` | _(空)_ | `client` 模式默认节点 Token（可被 `-t` / `--token` 覆盖） |
| `GW_ACME_DIRECTORY` | _(CA 默认)_ | 自定义 ACME 目录地址（如测试环境 Staging 地址） |
| `GW_ZEROSSL_EAB_URL` | ZeroSSL API | 自定义 ZeroSSL EAB 自动获取接口地址 |
| `GW_ACME_DNS_WAIT` | `120` | DNS-01 验证等待 TXT 记录生效的最大秒数 |
| `RUST_LOG` | `info` | 日志级别（`error`, `warn`, `info`, `debug`, `trace`） |

### Systemd 服务配置示例
由于 Pingora 的优雅关闭机制可能导致 `systemctl stop` 等待较长时间，建议增加 `KillSignal=SIGINT` 以便快速停止：

```ini
[Unit]
Description=Rust Web Gateway
After=network.target

[Service]
User=root
WorkingDirectory=/opt/rust-web-gw
ExecStart=/opt/rust-web-gw/rust-web-gw
Restart=always
Environment="GW_ADMIN_ADDR=127.0.0.1:28082"
Environment="GW_HTTP_ADDR=0.0.0.0:80"
Environment="GW_HTTPS_ADDR=0.0.0.0:443"
Environment="GW_TUNNEL_ADDR=0.0.0.0:28083"
KillSignal=SIGINT

[Install]
WantedBy=multi-user.target
```

---

## 3. 功能使用说明

### 3.1 代理服务 (Proxy Hosts)
1. **基础反向代理**：填写域名（多个用逗号分隔，支持通配符）及后端目标协议、IP、端口。若该主机已通过内网穿透映射到本地端口，可直接从**“选择内网穿透映射自动填入”**下拉框一键选择。
2. **自定义 Location（子路径代理）**：
   - 自动转发该路径前缀下的所有子路径（最长前缀优先）。
   - **剥离/重写前缀**：如匹配 `/api`、请求 `/api/v1/users`，开启剥离前缀后转发给后端 `/v1/users`；若同时填写重写前缀 `/v2`，则转发为 `/v2/v1/users`。按需勾选透传 `X-Forwarded-Prefix`。
   - **静态页面**：在「静态页面」标签页中编写 HTML / 文本 / JSON（支持预览）；在代理服务或 Location 中将上游协议选为 `static` 并选择页面，网关将直接返回该内容（仅 `GET`/`HEAD`），无需后端服务。被引用中的页面不可删除。
   - **子路径适配**（开启后自动启用剥离前缀并传递 `X-Forwarded-Prefix`）：
     - **标准**：访问 `/abc` 自动 301 到 `/abc/`；改写上游 `Location` 响应头和 `Set-Cookie` 的 `Path=`。
     - **完整**：在标准基础上改写 HTML/CSS 中以 `/` 开头的 `href/src/action/srcset/url()` 等路径（缓冲上限 5MB）；可选「注入浏览器端脚本」修正 `fetch/XHR/WebSocket/pushState/动态 href·src`，可选「改写 JS 文件中的路径字符串」。
3. **自定义 Header 与高级选项**：
   - 支持设置、追加、删除请求头与响应头（网关托管的协议级 Header 受保护）。
   - 支持配置标准 `X-Forwarded-*` 透传、`X-Forwarded-For` 模式（`auto` / `append` / `overwrite`）与受信任上游代理 CIDR、自定义发送 `Host`、连接/读写超时、最大请求体限制（`max_body_size`）、上游 TLS 证书校验，以及 WebSocket 策略（允许 / 拒绝 / 仅 WebSocket 并对普通请求 302 重定向）。
4. **安全与加速选项**：
   - **阻止常见攻击**：拦截路径穿越（`../`）、空字节注入、敏感文件探测（`/.git`, `/.env`, `/.htaccess` 等）、常见 SQLi/XSS 查询特征及扫描器 User-Agent。
   - **缓存静态资源**：对后端返回 `200 OK` 的静态后缀文件（js/css/图片/字体等，≤ 1MB）进行内存缓存（TTL 10 分钟）。

### 3.2 内网穿透 (Reverse Tunnels)
服务端与客户端共用同一个 `rust-web-gw` 二进制文件：
1. **添加客户端节点**：在管理后台 **“内网穿透”** 页面点击“添加客户端节点”，创建后直接点击**“复制命令”**。
2. **启动内网客户端**：将 `rust-web-gw`（Windows 下为 `rust-web-gw.exe`）拷贝到内网机器，执行复制的命令（无需配置文件，断线自动重连）：
   ```bash
   # Linux
   ./rust-web-gw client -s <网关公网IP>:28083 -t gwt_xxxxxxxxxxxxxxxx

   # Windows（仅支持客户端模式）
   .\rust-web-gw.exe client -s <网关公网IP>:28083 -t gwt_xxxxxxxxxxxxxxxx
   ```
   - **可选 TLS 加密**：在管理后台 **“内网穿透”** 页面可直接开关 **启用 TLS 加密** 并选择「证书管理」中的已签发证书（热生效无需重启，ACME 续期自动刷新；无可用证书时禁止开启，默认保持明文 TCP）。后台展示的客户端命令会自动替换为证书域名并附带 `--tls`，直接复制即可运行。
3. **配置穿透端口映射**：
   - **仅用于域名反代（推荐 Web 服务）**：网关监听地址填 `127.0.0.1`（如 `127.0.0.1:18080`），穿透内网目标填内网服务地址（如 `127.0.0.1:8080`），随后在**“代理服务”**中绑定域名、SSL 证书与通信规则。
   - **公网直连端口（如 SSH / RDP / 数据库）**：网关监听地址填 `0.0.0.0`，并可绑定通信规则限制允许访问的来源 IP。

### 3.3 端口转发 (Streams)
- 用于网关直接可达目标机器的四层转发（支持 `TCP`、`UDP`、`TCP+UDP`）。
- 可绑定通信规则（仅校验其中的 IP 黑白名单）。

### 3.4 域名重定向 (Redirection Hosts)
- 将旧域名或裸域名重定向到新域名，支持 `301`、`302`、`307`、`308` 状态码。
- 支持选择目标协议（`auto` / `http` / `https`）、保留原始路径与查询参数（`Preserve Path`），以及挂载 SSL 证书与强制 HTTPS。

### 3.5 通信规则与用户管理 (Access Lists & Users)
1. **用户管理**：
   - **管理员 (`admin`)**：可登录网关管理后台，也可通过网关网页门户访问受保护站点。
   - **访问用户 (`member`)**：仅用于访问开启了“通用网关网页登录”的代理站点，无权进入管理后台。
   - 每个用户均可独立开启 **TOTP 两步验证 (2FA)** 并生成 10 个一次性恢复码。
2. **通信规则**：
   - 可组合配置 **IP 访问规则**、**GeoIP 国家/地区规则**、**通用网关网页登录**（可配置会话时长、自定义标题与悬浮用户注销条）与 **HTTP Basic 认证**。
   - 勾选 **“满足任一条件即可放行”** 时，可实现“公司内网 IP 直接免登访问，外网 IP 自动弹出网关统一登录页（支持密码 + 2FA）”。

### 3.6 IP 封禁（404 自动封禁）
- 在可配置的滑动时间窗口内统计单 IP 的 404 次数，超过阈值自动封禁并持久化到 SQLite。
- 自动豁免常见无害探测路径（`/favicon.ico`、`/robots.txt`、`/sitemap.xml`、`/.well-known/`）、内网/回环 IP（可配置）、白名单 CIDR 以及通过 FCrDNS 校验的正规搜索引擎爬虫（Googlebot、Bingbot、Baiduspider 等）。
- 支持手动添加临时或永久封禁记录。

### 3.7 GeoIP 与流量仪表盘
- 支持 **DB-IP Lite**（免费无需 Key）与 **MaxMind GeoLite2**（需 License Key）自动按月更新，也支持手动上传 `.mmdb`、`.mmdb.gz` 或 `.tar.gz`。
- 为通信规则中的国家/地区过滤以及仪表盘中的全球访客热力地图、热门域名/状态码统计、访问日志与操作审计日志提供支持。

### 3.8 证书管理 (Certificates)
- **申请 ACME 免费证书**：支持 **Let's Encrypt** 与 **ZeroSSL**（支持邮箱自动获取或手动填写 EAB 凭证），到期前 30 天自动续期。
  - `HTTP-01`：需公网 80 端口指向本网关 HTTP 监听端口。
  - `DNS-01`：支持签发 `*.example.com` 通配符证书，内置 **Cloudflare、DigitalOcean、Gandi、Porkbun、GoDaddy、阿里云 DNS、腾讯云 DNSPod**。
  - 支持为单个证书配置独立的 `socks5://` 或 `http://` 出站代理。
- **上传自定义证书**：直接粘贴 PEM 格式证书链与私钥即可。

### 3.9 备注功能
- 在 **代理服务、端口转发、内网穿透、域名重定向、通信规则、用户管理、证书、静态页面** 列表中均提供 **`备注`** 按钮，支持多行记录、圆点高亮提示与鼠标悬停预览。

---

## 4. 安全部署建议

- **限制管理后台访问**：生产环境建议将 `GW_ADMIN_ADDR` 设为 `127.0.0.1:28082`，仅通过绑定 HTTPS 证书、IP 白名单与 2FA 的代理服务对外暴露。
- **开启内网穿透 TLS 加密**：在公网暴露 `GW_TUNNEL_ADDR` 时，建议先在「证书管理」中签发域名证书，再在「内网穿透」页面开启 **启用 TLS 加密**。
- **保护与备份 `data/gw.db`**：所有配置、用户凭据与证书私钥均保存在 `data/gw.db` 中，建议限制文件权限（`chmod 600 data/gw.db`）并定期备份。

## 5. 待完成工作
- DNS服务商待完整验证