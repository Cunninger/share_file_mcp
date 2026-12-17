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
2. 复制应用显示的访问密钥。该密钥保存在 macOS 钥匙串中，轮换后旧密钥会立即失效。
3. 在“远程连接”里点击托管通道的“连接”。出现“已连接”后，复制应用显示的 HTTPS MCP 地址。
4. 在支持 OAuth 的云端 MCP 客户端（包括 Gemini Connected Apps）中添加该 HTTPS MCP 地址，并按提示在浏览器中批准文件访问。Gemini 通过 OAuth 登录时不需要手动填写访问密钥。

旧版或支持自定义请求头的 MCP 客户端仍可使用应用显示的访问密钥，并设置请求头 `Authorization: Bearer <访问密钥>`。

云端客户端需要支持 MCP Streamable HTTP（通过 HTTP 发送工具调用的连接方式）和自定义请求头。Mac 主动连到隧道服务器，所以家用路由器保持默认设置即可。

托管通道使用 localhost.run。它会在服务端终止 HTTPS，因此可以读取转发的请求内容和访问密钥。免费临时域名可能变化，断开或重连后需要把新的 MCP 地址更新到云端客户端。localhost.run 的免费服务也可能降低带宽。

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

## 本机连接

同一台 Mac 上的 MCP 客户端可以直接使用应用显示的 `http://127.0.0.1:<端口>/mcp` 地址。此地址只在本机可达。云端客户端需要使用应用生成的 HTTPS 隧道地址。
