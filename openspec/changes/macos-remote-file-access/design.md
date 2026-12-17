# 设计

## 背景

项目使用 Tauri、Rust 和 TypeScript 创建 macOS 桌面应用。功能行为见 `specs/remote-file-access/spec.md`。

## 目标与非目标

**目标：**

- 用一个桌面应用管理授权文件夹、访问密钥和远程连接。
- 将 MCP 服务和文件权限检查放在本机 Rust 后端，界面只通过明确的 Tauri 命令调用。
- 支持第三方托管隧道和用户自备公网服务器两种远程连接方式。

**非目标：**

- 跨平台支持、远程聊天工作台、智能体会话编排、命令行或桌面自动化工具。
- 让云端 AI 访问授权文件夹以外的本机文件。

## 设计决定

### 使用 Tauri、Rust 和 TypeScript

桌面界面使用 TypeScript，Tauri 后端使用 Rust。Rust 后端负责本机 MCP 服务、文件操作、授权目录检查、密钥和隧道管理。Electron 可以复用 Node.js MCP SDK，但应用体积和运行占用更大。纯 SwiftUI 更贴合 macOS，但需要在 Swift 中实现或集成 MCP 与隧道功能。

### MCP 服务通过 Streamable HTTP 提供

云端客户端通过 MCP 的 Streamable HTTP 连接本机服务。服务只监听本机回环地址，远程流量经选定的隧道入口转发。Rust MCP SDK 使用官方 `rmcp` crate，版本固定为 `3.15.0`。服务采用无状态 JSON 响应模式（关闭 `legacy_session_mode` 与 `sse_retry`，开启 `json_response`），对 `initialize`、`tools/list` 和 `tools/call` 直接返回 `application/json`，避免 `rmcp 3.15.0` 默认发送的 SEP-1699 空 `data:` SSE 预热帧导致未实现该扩展的云端客户端（如 Gemini Connected Apps）JSON 解析失败，同时避免跨请求或隧道重连时丢失内存会话。

### Rust 后端作为唯一文件权限边界

界面通过 Tauri 命令提交用户操作，不能直接访问文件系统或持有长期访问密钥。MCP 文件工具使用绝对路径。Rust 后端将用户选择的目录作为根范围，剥离根目录后用 `cap-std` 的目录句柄执行相对文件操作，并拒绝包含 `..` 的越界路径。这个边界也会阻止指向授权目录外的符号链接逃逸。文件删除调用 macOS 废纸篓能力。

### 使用 macOS 钥匙串保存可轮换密钥

后端生成并保存访问密钥，只有用户主动查看或复制时才将密钥交给界面。轮换时先更新 macOS 钥匙串，再同步更新本机 MCP 服务当前使用的密钥。MCP 客户端通过 `Authorization: Bearer <key>` 请求头提交密钥。目录授权与隧道设置保存在应用配置中。

### 通过 SSH 反向转发支持两种隧道来源

本机 MCP 服务继续只监听回环地址。托管方式使用 localhost.run 提供的 HTTPS 转发，macOS 自带的 OpenSSH 通过反向端口转发连接服务，应用固定校验其 ED25519 主机指纹。后台读取线程在首次握手后继续监听 SSH 输出流，一旦托管服务在线轮换临时域名，立即同步更新 `RemoteHostAllowlist` 与当前展示的远程端点地址。免费临时域名轮换或断开重连后，用户仍需更新云端 MCP 配置。该服务在边缘节点终止 HTTPS，再通过 SSH 加密连接转发到 Mac。

自备服务器方式使用系统 OpenSSH 建立仅绑定远端回环地址的反向端口转发。用户在服务器上用 Caddy 将自己的 HTTPS 域名反向代理到该远端端口。服务器需允许 SSH 反向转发，并能从互联网接收 SSH、HTTP 和 HTTPS 流量。应用使用系统 SSH 密钥或 SSH Agent 鉴权，不保存服务器密码或私钥。

应用先通过公网 HTTPS 请求确认隧道确实通到当前运行的本机 MCP，再显示远程地址。检查请求使用服务实例标识，无需传送用户访问密钥。应用退出时关闭隧道进程。远程工具请求仍须携带 Bearer 密钥。托管服务可以读取转发的 HTTP 请求内容和 Bearer 密钥，自备服务器方式则由用户自己的服务器接收 TLS。

### 使用 OAuth 兼容 Gemini Connected Apps

应用保留现有 Bearer 密钥方式，并为 Gemini 提供 OAuth 2.1 授权码流程。服务同时在 `/.well-known/oauth-protected-resource/mcp`（路径级，RFC 9728）与 `/.well-known/oauth-protected-resource`（根路径兼容）发布受保护资源元数据，并在 `/mcp` 未鉴权 `401` 的 `WWW-Authenticate` 头中指向路径级元数据；同时发布 OAuth 授权服务器发现元数据和动态客户端注册端点，只允许 Gemini 官方回调地址注册。动态注册按 RFC 7591 默认使用 `client_secret_basic`，令牌与撤销端点同时支持 `client_secret_basic`、`client_secret_post` 和 `none`，公共客户端（`none`）注册响应省略 `client_secret` 与 `client_secret_expires_at` 字段。授权码必须绑定 PKCE S256 挑战、客户端、回调地址和有效期。OAuth 端点与 MCP 路径通过同一个隧道主机提供。

授权页由本机应用服务生成。用户明确批准后，服务发放短期不透明访问令牌和长期刷新令牌。客户端刷新访问令牌时保留相同的刷新令牌以支持持久连接。动态客户端和刷新令牌摘要保存在应用数据目录，授权码和访问令牌仅在内存中保存。解除连接会撤销关联令牌。为便于排查远程握手失败，服务在应用数据目录写入大小受限、权限 `0600` 的脱敏请求日志（`requests.log`），仅记录时间戳、HTTP 方法、请求路径和响应状态码，不记录查询参数、请求头、授权码、令牌或密钥。

## 风险与取舍

- 隧道凭证泄露可能让外部调用者操作授权文件。系统将文件范围限制在用户授权目录，并提供密钥轮换。
- 第三方隧道服务会承载远程流量。远程入口使用 HTTPS，接入前确认 TLS 终止位置和自建模式证书配置。
- OAuth 授权页面会经隧道由用户浏览器访问。用户必须检查授权页面显示的客户端和访问权限后再批准。
- Rust MCP SDK 或隧道实现可能无法满足所需传输。先验证组件，再确定依赖或服务商。
- Tauri 与 macOS 文件授权集成需要处理用户授予的目录访问权限，并确认应用重启后仍能访问。

## 部署与回退

首版以 macOS 应用包交付。隧道连接失败时，本机文件服务保持在本机回环地址，界面显示未连接状态；用户可重新连接或切换隧道配置。
