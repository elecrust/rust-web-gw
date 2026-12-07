# rust-web-gw

**English** | [简体中文](README.zh-CN.md)

A lightweight, **single-binary** Web Reverse Proxy, Layer-4 Port Forwarder, and Reverse Tunnel Gateway built with Rust (`Pingora` + `Axum` + `SQLite`). It ships with a built-in bilingual (English / Chinese) Web Management Console and works out of the box with zero external dependencies or configuration files.

---

## 1. Key Features

- **Single Executable**: Bundles the Pingora data plane, Axum control plane, embedded Web UI (EN/ZH), SQLite storage, ACME client, L4 streams, GeoIP engine, and reverse tunnel server/client into one binary.
- **HTTP/HTTPS Reverse Proxy**: Multi-domain and wildcard (`*.example.com`) routing, HTTP/2, WebSocket policies (`allow` / `deny` / `only` with redirect), static asset caching, common exploit blocking, custom request/response headers, and per-host/per-location advanced options (XFF handling, trusted upstreams, `Host` override, timeouts, max body size, upstream TLS verification).
- **Flexible Locations, Subpath Adaptation & Static Pages**:
  - Longest-prefix path routing with optional `strip_prefix`, `rewrite_prefix`, and `X-Forwarded-Prefix`.
  - **Subpath Adaptation** (`basic` / `rewrite`) to host root-path web apps under a subpath like `/app` (rewriting `Location`, `Set-Cookie`, HTML/CSS URLs, with optional browser-side shim and JS rewriting).
  - **Built-in Static Pages**: Author and preview HTML / text / JSON pages directly in the console and serve them without an upstream server.
- **Built-in Reverse Tunnels (FRP-like NAT Traversal)**: Centrally manage nodes and port mappings on the gateway; internal clients connect with a single command using the same binary—no client config file needed, with automatic reconnect.
- **Layer-4 Port Forwarding (Streams)**: Dynamic `TCP`, `UDP`, and `TCP+UDP` port forwarding with IP allow/deny access control.
- **Redirection Hosts**: Domain redirection (`301` / `302` / `307` / `308`) with scheme control, path/query preservation, SSL certificates, and Force HTTPS.
- **Unified Access Control & Multi-User Auth**:
  - **IP Allow/Deny Lists**: Ordered IP and CIDR matching.
  - **GeoIP Country Filtering**: Country-level `allow` or `deny` rules powered by DB-IP Lite or MaxMind GeoLite2.
  - **Gateway Web Portal Login**: Protect any unauthenticated upstream with a unified bilingual login page (supports TOTP 2FA + recovery codes), passes `X-Forwarded-User` upstream, and optionally injects a floating user/logout widget.
  - **HTTP Basic Auth**: Native browser authentication with optional header stripping.
  - **`Satisfy Any` Mode**: Combine rules freely (e.g., bypass login on LAN IPs, require Portal + 2FA from the public internet).
- **Automatic 404 IP Banning**: Tracks 404 spikes per IP in a sliding window and automatically bans scanners, with configurable thresholds, manual ban management, CIDR whitelists, private IP exemption, and verified search-engine crawler exemption (FCrDNS).
- **Free SSL Certificates (ACME)**: Built-in Let's Encrypt and ZeroSSL issuance & automatic renewal, supporting `HTTP-01` and `DNS-01` wildcard certificates across **7 DNS providers** (Cloudflare, DigitalOcean, Gandi, Porkbun, GoDaddy, Aliyun DNS, Tencent DNSPod), per-certificate HTTP/SOCKS5 proxy, and custom PEM uploads.
- **Dashboard, GeoIP World Map & Logs**: Real-time traffic analytics, interactive visitor world map, searchable access logs, audit logs, and automatic log retention.
- **Per-Item Notes**: Attach multi-line notes with visual indicators to any host, stream, tunnel, redirect, access list, user, certificate, or static page.

---

## 2. Quick Start

### Platform Support
- **Linux (`x86_64` / `aarch64`, static musl binaries)**: Full Gateway Server + Reverse Tunnel Client.
- **Windows (`x86_64`)**: **Reverse Tunnel Client only** (`client` mode), because the Pingora proxy engine only supports Unix platforms.

### Download or Build from Source
Download prebuilt binaries from the GitHub **Releases** page, or build from source:
```bash
cargo build --release
```
The compiled binary will be at `target/release/rust-web-gw` (or `target/release/rust-web-gw.exe` on Windows).

### Run the Server
```bash
./rust-web-gw
```
On first startup, `data/gw.db` is created automatically and an initial `admin` account with a random password is printed to the terminal:
```text
Default admin created.  username: admin  password: <random-16-char-password>
```
Open `http://<server-ip>:28082` in your browser to sign in (you will be prompted to change the default password on first login).

### Run with Docker (`linux/amd64` & `linux/arm64`)
```bash
docker run -d --name rust-web-gw \
  -p 80:28080 \
  -p 443:28443 \
  -p 28082:28082 \
  -p 28083:28083 \
  -v $(pwd)/data:/app/data \
  --restart unless-stopped \
  <your-dockerhub-username>/rust-web-gw:latest
```
Check the initial admin password with `docker logs rust-web-gw`. You can also build the image locally with `docker build -t rust-web-gw .`.

### Environment Variables (Optional)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `GW_DATABASE` | `sqlite://data/gw.db` | SQLite database path |
| `GW_ADMIN_ADDR` | `0.0.0.0:28082` | Management console listen address (bind to `127.0.0.1` in production if proxied via HTTPS) |
| `GW_HTTP_ADDR` | `0.0.0.0:28080` | HTTP proxy listen address (e.g. `0.0.0.0:80` in production) |
| `GW_HTTPS_ADDR` | `0.0.0.0:28443` | HTTPS proxy listen address (e.g. `0.0.0.0:443` in production) |
| `GW_TUNNEL_ADDR` | `0.0.0.0:28083` | Reverse tunnel server listen address |
| `GW_TUNNEL_SERVER` | _(empty)_ | Default server address for `client` mode (overridden by `-s` / `--server`) |
| `GW_TUNNEL_TOKEN` | _(empty)_ | Default node token for `client` mode (overridden by `-t` / `--token`) |
| `GW_ACME_DIRECTORY` | _(CA default)_ | Override ACME directory URL (e.g. staging endpoint for testing) |
| `GW_ZEROSSL_EAB_URL` | ZeroSSL API | Override ZeroSSL EAB auto-fetch endpoint |
| `GW_ACME_DNS_WAIT` | `120` | Max seconds to wait for DNS-01 TXT propagation before CA validation |
| `RUST_LOG` | `info` | Log level (`error`, `warn`, `info`, `debug`, `trace`) |

### Systemd Service Example
Pingora's graceful shutdown may wait for active connections when running `systemctl stop`. Setting `KillSignal=SIGINT` allows faster termination:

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

## 3. Feature Guide

### 3.1 Proxy Hosts
1. **Basic Reverse Proxy**: Configure one or more domains (comma-separated, wildcards supported) and the upstream scheme, host, and port. If an internal service is already exposed via a Reverse Tunnel, use the **"Pick from tunnel forward"** dropdown to auto-fill it.
2. **Custom Locations**:
   - Routes all subpaths under the configured prefix (longest prefix wins).
   - **Strip / Rewrite Prefix**: E.g., matching `/api` on `/api/v1/users` forwards `/v1/users` when `strip_prefix` is enabled, or `/v2/v1/users` with `rewrite_prefix = /v2`. Optionally pass `X-Forwarded-Prefix`.
   - **Static Pages**: Create HTML / text / JSON pages under **Static Pages** (with live preview), then select `static` as the upstream scheme on a host or location to serve them directly (`GET`/`HEAD`) without a backend. Pages in use cannot be deleted.
   - **Subpath Adaptation** (automatically enables `strip_prefix` and `X-Forwarded-Prefix`):
     - **Basic**: Redirects `/app` -> `/app/` (`301`) and rewrites upstream `Location` headers and `Set-Cookie` `Path=` attributes.
     - **Rewrite**: Additionally rewrites root-relative URLs in HTML/CSS (`href`, `src`, `action`, `srcset`, `url()`, up to 5 MB), with optional browser-side script injection (patches `fetch`, `XHR`, `WebSocket`, `history.pushState`, dynamic `href`/`src`) and optional JS path rewriting.
3. **Custom Headers & Advanced Options**:
   - Add, append, or remove request and response headers (gateway-managed hop-by-hop headers are protected).
   - Configure standard `X-Forwarded-*` headers, `X-Forwarded-For` mode (`auto` / `append` / `overwrite`) with trusted upstream CIDRs, `Host` override, connect/read/write timeouts, `max_body_size`, `verify_upstream_tls`, and WebSocket policy (`allow` / `deny` / `only` with fallback redirect).
4. **Protection & Acceleration**:
   - **Block Common Exploits**: Blocks path traversal (`../`), null bytes, sensitive file probes (`/.git`, `/.env`, `/.htaccess`, etc.), common SQLi/XSS query patterns, and known scanner User-Agents.
   - **Cache Static Assets**: In-memory cache (10-minute TTL, up to 1 MB per asset) for static file extensions (`.js`, `.css`, images, fonts, etc.).

### 3.2 Reverse Tunnels
Both server and client share the same `rust-web-gw` binary:
1. **Create a Node**: In **Tunnels**, click **Add Node** and copy the generated command.
2. **Start the Client**: Copy `rust-web-gw` (or `rust-web-gw.exe` on Windows) to the internal machine and run:
   ```bash
   # Linux
   ./rust-web-gw client -s <gateway-public-ip>:28083 -t gwt_xxxxxxxxxxxxxxxx

   # Windows (client mode only)
   .\rust-web-gw.exe client -s <gateway-public-ip>:28083 -t gwt_xxxxxxxxxxxxxxxx
   ```
   - **Optional TLS Encryption**: Enable **TLS Encryption** directly in the **Tunnels** page and pick an issued certificate from **Certificates** (hot-reloads with no restart and auto-updates on ACME renewal; disabled when no certificates are available, defaulting to plain TCP). The copied client command automatically uses the certificate's domain with `--tls` and is ready to paste directly.
3. **Add Port Mappings**:
   - **For Web Services (recommended)**: Listen on `127.0.0.1` (e.g. `127.0.0.1:18080`) targeting the internal service (e.g. `127.0.0.1:8080`), then bind a **Proxy Host** with domain, SSL, and Access List.
   - **For Direct TCP Ports (SSH / RDP / DB)**: Listen on `0.0.0.0` and optionally attach an Access List to restrict allowed client IPs.

### 3.3 L4 Port Forwarding (Streams)
- Forward `TCP`, `UDP`, or `TCP+UDP` ports directly to reachable upstream hosts.
- Supports attaching an Access List (evaluates IP allow/deny rules).

### 3.4 Redirection Hosts
- Redirect legacy or apex domains using `301`, `302`, `307`, or `308`.
- Supports `auto` / `http` / `https` target scheme, path & query preservation (`Preserve Path`), SSL certificates, and Force HTTPS.

### 3.5 Access Lists & Users
1. **Users**:
   - **`admin`**: Full access to the management console and protected portal sites.
   - **`member`**: Portal-only user for accessing protected proxy hosts; cannot sign in to the management console.
   - Every user can enable **TOTP 2FA** (QR code + 10 recovery codes).
2. **Access Lists**:
   - Combine **IP Rules**, **GeoIP Country Rules**, **Gateway Web Portal Login** (with configurable session duration, custom title, and optional floating user/logout bar), and **HTTP Basic Auth**.
   - Enable **`Satisfy Any`** to allow access if any rule matches (e.g., passwordless access from office IPs, Portal + 2FA from external IPs).

### 3.6 IP Banning (404 Auto-Ban)
- Automatically bans IPs that trigger too many `404` responses within a configurable sliding window.
- Exempts benign paths (`/favicon.ico`, `/robots.txt`, `/sitemap.xml`, `/.well-known/`), private/loopback IPs (configurable), whitelisted CIDRs, and verified search-engine crawlers via FCrDNS (Googlebot, Bingbot, Baiduspider, etc.).
- Supports manual temporary or permanent bans persisted in SQLite.

### 3.7 GeoIP & Traffic Dashboard
- Supports **DB-IP Lite** (free, no key required) and **MaxMind GeoLite2** (requires license key) with monthly auto-updates, or manual upload of `.mmdb`, `.mmdb.gz`, or `.tar.gz` files.
- Powers both country-level Access List filtering and the Dashboard's interactive visitor world map, top hosts/status charts, and searchable access/audit logs.

### 3.8 SSL Certificates
- **ACME Free Certificates**: Supports **Let's Encrypt** and **ZeroSSL** (auto-fetched or manual EAB credentials) with automatic renewal 30 days before expiry.
  - `HTTP-01`: Requires public port 80 routed to the gateway's HTTP listener.
  - `DNS-01`: Supports wildcard (`*.example.com`) certificates with **Cloudflare, DigitalOcean, Gandi, Porkbun, GoDaddy, Aliyun DNS, and Tencent DNSPod**.
  - Supports per-certificate `http://` or `socks5://` outbound proxy for ACME/DNS API calls.
- **Custom Certificates**: Paste PEM certificate chain and private key directly.

### 3.9 Notes
- Every resource table (Proxy Hosts, Streams, Tunnel Nodes/Forwards, Redirects, Access Lists, Users, Certificates, Static Pages) includes a **Note** button for multi-line annotations with a visual dot indicator and hover preview.

---

## 4. Security Deployment Tips

- **Restrict Admin Console Access**: In production, set `GW_ADMIN_ADDR=127.0.0.1:28082` and expose it only over HTTPS through a Proxy Host with an IP allowlist and 2FA enabled.
- **Enable Tunnel TLS**: When exposing `GW_TUNNEL_ADDR` over public networks, issue a domain certificate in **Certificates** and enable **TLS Encryption** in the **Tunnels** page.
- **Back Up `data/gw.db`**: All configuration, users, certificates, and keys are stored in `data/gw.db`. Restrict file permissions (`chmod 600 data/gw.db`).
