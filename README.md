# Share File MCP

Share File MCP 是一款驻留 macOS 菜单栏的轻量桌面应用。它在本机运行受沙箱隔离的 MCP（Model Context Protocol）文件服务，**只允许访问你明确授权的本地文件夹**，并通过一键 HTTPS 隧道让 Gemini、ChatGPT、Claude 等云端 AI 安全读写本机目录。

## 安装与首次启动（macOS）

若你下载的是开源 Release 构建或本地自行构建的 `.app`（默认使用本机临时签名 Ad-hoc Signing，未附带 Apple 付费开发者公证），首次从浏览器下载并拖入 `/Applications` 后若遇到 macOS 提示“无法打开”或“已损坏”，请在终端执行一次以下命令清除下载隔离属性：

```sh
xattr -cr "/Applications/Share File MCP.app"
```

之后即可正常启动并常驻菜单栏。

## 连接云端 AI（3 步直连）

启动应用后，先在 **共享目录** 添加允许 AI 访问的文件夹（如仅允许查阅资料，可开启 **只读保护模式**），再切换到 **远程连接** 开启任一 HTTPS 隧道（推荐 **Cloudflare 临时隧道** 或固定域名）。状态变为“公网已连通”后，按你使用的平台连接：

### 1. Gemini Web（Connected Apps）

1. 在应用顶部地址栏点击 **复制地址**（获取 `https://.../mcp` 标准地址；也可点击 **复制免密链接** 免授权直连）。
2. 打开 Gemini 网页端自定义 MCP / Connected Apps 设置，粘贴复制的 HTTPS 地址。
3. 若使用标准地址，按浏览器弹窗提示点击批准授权即可；若使用免密链接可直接连通。

### 2. ChatGPT Web（支持 `No Auth` 免密直连 & OAuth 两种方式）

**方式 A：`No Auth` 免密链接直连（推荐临时隧道 / 零配置快速使用）**

1. 隧道连通后，点击应用顶部的 **复制免密链接**（自动拼接 `?secret-key=<访问密钥>`，界面上不会明文暴露密钥）。
2. 打开 ChatGPT 网页端 **Settings → Connectors → Create**（新建自定义 MCP 连接器），将链接粘贴到 MCP Server URL。
3. Authentication（认证方式）选择 **`No Auth`** 并保存，即可立即调用文件工具。（在“安全与记录”重置密钥后，旧免密链接会立即失效。）

**方式 B：OAuth 浏览器授权（推荐固定域名长期绑定）**

1. 点击应用顶部的 **复制地址**（干净的 `https://.../mcp` 地址）。
2. 在 ChatGPT 新建连接器中粘贴该 URL，Authentication 选择 **OAuth**（服务端支持 OAuth 动态客户端注册，无需手动填写 Client ID / Secret）。
3. 按浏览器跳转提示确认批准访问；授权会话可在应用“安全与记录”面板随时查看或一键撤销。

### 3. Claude Web / Claude Desktop

1. 点击应用顶部的 **复制地址**（获取 `https://.../mcp`；或按需使用 **复制免密链接**）。
2. 打开 Claude Web 或 Claude Desktop 的 **Settings → Integrations → Add Integration**，填入该 HTTPS MCP 地址。
3. 在弹出的浏览器授权页点击批准即可完成绑定。

> **本机客户端直连**：同一台 Mac 上的 Claude Code、Cursor 等本地 MCP 客户端无需开启公网隧道，直接点击应用顶部的本机地址（`http://127.0.0.1:<端口>/mcp`）即可连接。至于自定义请求头客户端，也可在“安全与记录”复制访问密钥并配置 `Authorization: Bearer <访问密钥>`。

## 文件工具与只读保护

MCP 服务基于 `cap-std` 目录句柄隔离，仅在已授权根目录内提供以下工具（自动拒绝越界路径与符号链接逃逸）：

- **读取与检索**：`list_authorized_directories`（列出已授权根目录）、`list_directory`（支持 `max_depth` 1–3 层递归及文件大小/修改时间元数据）、`read_file`（支持 `start_line`/`end_line` 按行分段读取，单次上限 256 KiB UTF-8 安全截断）、`search_files`（按文件名搜索）、`grep_files`（全文按行搜索 UTF-8 文本，自动跳过二进制与超大文件）。
- **写入与变更**：`create_file`（新建不覆盖）、`write_file`（覆写已有文件）、`edit_file`（精确匹配片段替换，支持 `replace_all`）、`create_directory`（递归创建子目录）、`copy_file`（在授权目录间复制文件且不覆盖已有目标）、`move_path`（重命名或跨授权目录移动）、`delete_file`（移入 macOS 废纸篓而非直接永久删除）。
- **只读保护模式**：开启后所有 7 个写入/变更类工具会立即被服务端拦截，只保留读取与检索能力；主窗口开关与菜单栏勾选状态实时双向同步，并持久化保存在应用配置中。

## HTTPS 隧道方案

Mac 主动向外连接隧道边缘节点，家用或办公路由器无需做任何端口映射：

### Cloudflare 隧道（零端口映射 · 免 Homebrew 自动管理）

无需预先通过 Homebrew 安装 `cloudflared`：首次点击连接或在 **通用设置** 点击“一键安装”时，应用会自动从 Cloudflare 官方 GitHub Release 下载对应架构组件、校验 SHA-256 摘要并托管于应用目录（若系统已安装 `brew install cloudflared` 也会自动识别复用）。

- **Cloudflare 临时隧道**：无需注册账号或配置域名，点击“连接”即可获得临时 `https://*.trycloudflare.com/mcp` 地址（重连后域名会变化，配合 **复制免密链接** 最为省心）。
- **Cloudflare 固定域名**：在 Cloudflare Zero Trust 创建 Tunnel 并将域名指向本机服务，在应用弹窗中填入域名与 Tunnel Token。Token 以 `0600` 权限保存在本机应用目录并通过环境变量传递给 `cloudflared`（不暴露于进程命令行参数），重连后域名不变，适合长期绑定 OAuth 客户端。
- **托管通道 · `localhost.run`**：无需安装额外工具，直接通过系统 OpenSSH 获取临时 HTTPS 地址（通道服务方可见转发流量）。
- **休眠唤醒与网络波动自动重连**：所有隧道均由后台守护协程监控；当 Mac 休眠唤醒或网络短暂中断导致进程退出时，应用会按指数退避（2s → 30s）自动恢复连接并实时同步地址状态，也可随时点击“取消重连”。

### 自备 SSH + Caddy 服务器

自备服务器需运行 OpenSSH 与 Caddy，并将域名 A / AAAA 记录指向服务器（开放 22 / 80 / 443 端口，`sshd_config` 保持 `GatewayPorts no` 以确保转发端口仅绑定服务器回环地址）。在服务器 Caddyfile 中加入应用自动生成的反代片段：

```caddyfile
files.example.com {
    reverse_proxy 127.0.0.1:18273
}
```

在应用“自备 SSH + Caddy 服务器”弹窗中填写服务器地址、SSH 用户名、端口与 HTTPS 域名，应用会复用系统 SSH 密钥 / SSH Agent 建立加密反向转发，并在校验公网 HTTPS 连通后切换至就绪状态。

## 安全治理、通用设置与软件更新

- **OAuth 客户端与密钥治理**：访问密钥保存在 macOS 钥匙串中，轮换后旧密钥与旧免密链接立即失效；“安全与记录”面板展示所有已授权 OAuth 客户端及活跃会话数，支持单条撤销或**全部撤销**。
- **实时访问记录**：自动记录到达本机 MCP 与 OAuth 端点的最近 HTTP 请求（时间、方法、路径与状态码），支持随时刷新与清空。
- **开机自动启动与纯菜单栏模式**：在 **通用设置** 开启“开机自动启动”会写入 `~/Library/LaunchAgents/com.sharefilemcp.app.plist` 并以 `--background` 静默驻留启动；开启“纯菜单栏模式”后，关闭主窗口会自动隐藏程序坞（Dock）与 `Cmd+Tab` 图标（切换为 `Accessory` 模式），从菜单栏重新打开窗口时自动恢复。
- **菜单栏后台驻留与应用内更新**：关闭主窗口不会中断 MCP 服务或远程隧道。点击顶部菜单栏图标可随时唤起主窗口、切换**只读保护模式**、**断开远程隧道**、**检查更新…** 或退出应用；发现 GitHub Release 新版本时，支持在应用内一键下载对应架构 `.dmg`、自动校验 `SHA256SUMS.txt` 并在访达中定位安装包。

## 本地开发、构建与版本发布

安装 Node.js、Rust 工具链与 Xcode Command Line Tools，在项目根目录执行：

```sh
npm install
npm run tauri dev
```

构建 macOS 应用包与 DMG 镜像（输出至 `src-tauri/target/release/bundle/`）：

```sh
npm run tauri build
```

推送版本标签即可触发 GitHub Actions 自动构建 Apple Silicon（`aarch64`）与 Intel（`x64`）双架构 `.dmg`、生成 `SHA256SUMS.txt` 并发布 GitHub Release：

```sh
git tag v0.1.0 && git push origin v0.1.0
```
