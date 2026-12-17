# Share File MCP

Share File MCP 是一款 macOS 桌面应用。它在本机运行 MCP 文件服务，只允许访问用户明确授权的文件夹。云端 MCP 客户端通过 HTTPS 隧道连接应用。

## 开发和构建

安装 Node.js、Rust 和 Tauri 所需的 macOS 构建工具，然后在项目根目录运行：

```sh
npm install
npm run tauri dev
```

构建 macOS 应用包：

```sh
npm run tauri build
```

Tauri 会将应用包和磁盘映像写入 `src-tauri/target/release/bundle/`。当前构建使用本机测试用的临时签名。通过互联网分发给其他用户需要 Apple 开发者签名和公证。

## 首次连接

1. 启动应用并添加要分享的文件夹。AI 只能访问列出的文件夹。
2. 如只需让 AI 查阅资料而不修改文件，可在“授权文件夹”右上角或 macOS 顶部菜单栏开启**只读保护模式**。
3. 在“远程连接”中选择一种方式开启 HTTPS 隧道（推荐 Cloudflare 临时隧道、Cloudflare 固定域名隧道或自备服务器，也可使用 `localhost.run` 托管通道）。出现“已连接”后，复制应用显示的 HTTPS MCP 地址。
4. 在支持 OAuth 的云端 MCP 客户端（包括 Gemini Connected Apps）中添加该 HTTPS MCP 地址，并按提示在浏览器中批准文件访问。Gemini 通过 OAuth 登录时不需要手动填写访问密钥。

旧版或支持自定义请求头的 MCP 客户端仍可使用应用显示的访问密钥（保存在 macOS 钥匙串中，轮换后旧密钥立即失效），并设置请求头 `Authorization: Bearer <访问密钥>`。

云端客户端需要支持 MCP Streamable HTTP（通过 HTTP 发送工具调用的连接方式）。Mac 主动连到隧道服务器，因此家用路由器保持默认设置即可。

## 文件工具与只读保护

MCP 服务基于 `cap-std` 目录句柄隔离，仅在已授权根目录内提供以下工具（自动拒绝越界路径与符号链接逃逸）：

- **读取与检索**：`list_authorized_directories`（列出已授权根目录）、`list_directory`（支持 `max_depth` 1–3 层递归及文件大小/修改时间元数据）、`read_file`（支持 `start_line`/`end_line` 按行分段读取，单次上限 256 KiB UTF-8 安全截断）、`search_files`（按文件名搜索）、`grep_files`（全文按行搜索 UTF-8 文本，自动跳过二进制与超大文件）。
- **写入与变更**：`create_file`（新建不覆盖）、`write_file`（覆写已有文件）、`edit_file`（精确匹配片段替换，支持 `replace_all`）、`create_directory`（递归创建子目录）、`copy_file`（在授权目录间复制文件且不覆盖已有目标）、`move_path`（重命名或跨授权目录移动）、`delete_file`（移入 macOS 废纸篓而非直接永久删除）。
- **只读保护模式**：开启后所有 7 个写入/变更类工具会立即被服务端拦截，只保留读取与检索能力；主窗口开关与菜单栏勾选状态实时双向同步，并持久化保存在应用配置中。

## Cloudflare 隧道（零端口映射）

安装 `cloudflared` 后即可直接通过 Cloudflare 边缘网络暴露 HTTPS MCP 地址：

```sh
brew install cloudflared
```

- **Cloudflare 临时隧道**：无需注册账号或配置域名，点击“Cloudflare 临时隧道”即可获得临时 `https://*.trycloudflare.com/mcp` 地址。断开或重连后域名会变化。
- **Cloudflare 固定域名**：在 Cloudflare Zero Trust 创建 Tunnel 并将你的域名转发到本机 HTTP 地址（或由 Tunnel Token 接管路由），在应用中填写公网域名与 Tunnel Token。Token 以 `0600` 权限保存在本机配置目录并通过环境变量传递给 `cloudflared`（不出现在进程命令行参数中），重连时地址保持不变，适合长期绑定 OAuth 客户端。

托管通道也可使用免安装的 `localhost.run`（通过系统 SSH 建立临时域名，免费域名在重连后可能变化）。无论使用哪种第三方隧道，HTTPS 都在隧道边缘终止。

## 使用自己的服务器和域名

自备服务器需要运行 OpenSSH 和 Caddy。为域名配置指向服务器的 A 或 AAAA 记录，并允许服务器从互联网接收 SSH、HTTP 和 HTTPS 连接。SSH 用户需要能够建立远程端口转发。服务器的 `sshd_config` 中应使用 `GatewayPorts no`，让远程转发端口仅供服务器本机访问。

在服务器上安装 Caddy，并加入应用根据域名和远程转发端口显示的配置。默认配置如下：

```caddyfile
files.example.com {
    reverse_proxy 127.0.0.1:18273
}
```

Caddy 会在服务器上接收 HTTPS，然后把请求转给服务器自身的回环端口。Mac 到服务器使用 OpenSSH 加密的反向转发，远程转发端口只绑定服务器的回环地址，不需要向公网开放。

在应用的“使用自己的服务器和域名”区域填写服务器地址、SSH 用户、SSH 端口、HTTPS 域名和远程转发端口。Mac 使用系统 SSH 密钥或 SSH Agent（替应用管理 SSH 密钥的系统进程）登录服务器。应用会通过你填的 HTTPS 域名检查请求能否到达本机 MCP。出现“已连接”后，把应用显示的地址添加到支持 OAuth 的云端 MCP 客户端，并按提示授权。旧版客户端可继续使用访问密钥。

OpenSSH 会读取你已有的服务器指纹，并把首次见到的指纹写入应用数据目录。应用保留服务器地址、域名和端口配置。SSH 密钥由系统 OpenSSH 管理。

## 安全治理与访问审计

- **OAuth 客户端管理**：在“安全与访问记录”面板可查看所有已注册并授权的 OAuth 客户端及有效会话数，支持随时单独撤销某个客户端或**全部撤销**（立即吊销其访问令牌、刷新令牌及授权记录）。
- **实时访问审计**：应用自动记录到达本机 MCP 与 OAuth 端点的 HTTP 请求（时间、方法、路径与状态码，支持日志轮转），可在面板中实时查看、刷新或一键清空。

## 菜单栏后台驻留

点击主窗口左上角关闭按钮不会中断 MCP 服务或远程隧道，而是将窗口隐藏至后台继续轻量驻留。你可以通过：

- 点击 macOS 顶部菜单栏中的 **Share File MCP** 图标快速打开主窗口、切换**只读保护模式**、**断开远程隧道**或**退出 Share File MCP**；
- 点击 Dock 栏图标重新唤起主窗口。

## 本机连接

同一台 Mac 上的 MCP 客户端可以直接使用应用显示的 `http://127.0.0.1:<端口>/mcp` 地址。此地址只在本机可达。云端客户端需要使用应用生成的 HTTPS 隧道地址。
