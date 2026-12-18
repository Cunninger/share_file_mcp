<p align="center">
  <img src="src-tauri/icons/128x128@2x.png" width="84" height="84" alt="Share File MCP" />
</p>

<h1 align="center">Share File MCP</h1>

<p align="center">
  <strong>轻量、克制的 macOS 菜单栏 / Windows 系统托盘文件 MCP 服务 —— 让 ChatGPT、Gemini、Claude 安全读写你明确授权的本机文件夹。</strong>
</p>

<p align="center">
  <a href="https://github.com/Cunninger/share_file_mcp/releases/latest"><img src="https://img.shields.io/badge/Release-v0.2.1-262523?style=flat-square" alt="Latest Release v0.2.1" /></a>
  <img src="https://img.shields.io/badge/Platform-macOS%20%C2%B7%20Windows-52504B?style=flat-square" alt="Platform macOS · Windows" />
  <img src="https://img.shields.io/badge/Size-~3.5%20MB-2E9E62?style=flat-square" alt="Installer Size ~3.5 MB" />
  <img src="https://img.shields.io/badge/Stack-Tauri%20v2%20%C2%B7%20Rust-7C7972?style=flat-square" alt="Stack Tauri v2 · Rust" />
  <a href="https://github.com/Cunninger/share_file_mcp/actions/workflows/ci.yml"><img src="https://github.com/Cunninger/share_file_mcp/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
</p>

<p align="center">
  <a href="#下载安装">下载安装</a> ·
  <a href="#三步接入云端-ai">三步接入云端 AI</a> ·
  <a href="#界面预览">界面预览</a> ·
  <a href="#核心特性">核心特性</a> ·
  <a href="#内置-mcp-工具">内置 MCP 工具</a> ·
  <a href="#自备服务器">自备服务器</a> ·
  <a href="#本地构建">本地构建</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="docs/images/hero-light.webp" />
    <img src="docs/images/hero-light.webp" width="840" alt="Share File MCP 主界面预览" />
  </picture>
</p>

## 核心特性

- **目录级句柄沙箱**：基于 `cap-std` 目录句柄限定访问根目录，从底层拦截 `..` 路径穿越与符号链接越界；文件删除统一移入系统废纸篓 / 回收站以便恢复；支持一键开启**只读保护模式**（主窗口与菜单栏/托盘实时同步）。
- **云端 AI 双模式接入**：既支持一键复制 `?secret-key=` 免密链接在 ChatGPT（`No Auth`）或 Gemini 中直接连通，也内置标准 **OAuth 2.1 + PKCE** 动态客户端注册与浏览器授权确认页，适配 Gemini、ChatGPT、Claude 并支持按客户端独立撤销会话。
- **四种公网通道与自动重连**：无需配置路由器端口映射。应用内置 `cloudflared` 自动下载与 SHA-256 校验（macOS 优先走清华 TUNA 国内镜像，Windows 自动感知系统代理并回退直连），提供 **Cloudflare 临时隧道**、**Cloudflare 固定域名**、**`localhost.run` 托管通道**与**自备 SSH + Caddy 服务器**；休眠唤醒或网络波动断线后按指数退避（`2s → 30s`）自动恢复连接。
- **原生轻量常驻**：安装包约 `3.5 MB`，适配亮/暗双色外观。支持登录静默自启、关闭窗口自动隐藏 Dock / 任务栏图标的**纯菜单栏 / 纯托盘驻留模式**，以及应用内版本检查与安装包 `SHA256SUMS.txt` 校验更新。

## 下载安装

| 适用系统 | 安装包架构 | 体积 | 下载地址 |
| :--- | :--- | :--- | :--- |
| **macOS Apple Silicon**（`M1` – `M4`） | `aarch64` (`.dmg`) | `~3.8 MB` | [前往 GitHub Releases 下载最新版](https://github.com/Cunninger/share_file_mcp/releases/latest) |
| **macOS Intel** | `x86_64` (`.dmg`) | `~4.1 MB` | [前往 GitHub Releases 下载最新版](https://github.com/Cunninger/share_file_mcp/releases/latest) |
| **Windows 10 / 11**（64-bit） | `x64` (`*-setup.exe`) | `~3.5 MB` | [前往 GitHub Releases 下载最新版](https://github.com/Cunninger/share_file_mcp/releases/latest) |

> **首次启动提示**：开源构建未附带商业代码签名证书。
> - **macOS**：将应用拖入 `/Applications` 后，如遇提示“无法打开”或“已损坏”，在终端执行一次以下命令清除下载隔离属性即可正常打开：
>   ```sh
>   xattr -cr "/Applications/Share File MCP.app"
>   ```
> - **Windows**：双击运行 `*-setup.exe` 时若弹出 SmartScreen“Windows 已保护你的电脑”提示，点击 **更多信息 → 仍要运行** 即可完成安装。

## 三步接入云端 AI

1. 在 **共享目录** 点击 `+ 添加文件夹` 选择允许 AI 访问的本机目录（仅允许查阅资料时，打开 **只读保护模式**）。
2. 切换到 **远程连接**，点击 **Cloudflare 临时隧道**（或固定域名）右侧的 `连接`，等待顶部状态变为 **公网已连通**。
3. 按平台和使用习惯任选一种授权方式接入：

### 方式 A：免密链接直连（最快 · 推荐临时隧道）

适合每次域名变化的临时隧道，无需走浏览器弹窗：

- 点击应用顶部状态卡的 **复制免密链接**（自动在剪贴板拼接 `https://.../mcp?secret-key=<访问密钥>`，界面不暴露明文）。
- **ChatGPT Web**：打开 `Settings → Connectors → Create`，粘贴链接，Authentication 选择 **`No Auth`** 保存即可。
- **Gemini Web**：打开 Connected Apps / 自定义 MCP 设置，直接粘贴该免密链接即可连通。
- 如需吊销旧链接，在 **安全与记录** 点击远程访问密钥右侧的 `重置`，此前发出的免密链接立即失效。

### 方式 B：OAuth 浏览器授权（推荐固定域名长期绑定）

适合 Cloudflare 固定域名或自备域名，可在应用内按客户端查看活跃会话并单独撤销：

- 点击应用顶部状态卡的 **复制地址**（干净的 `https://.../mcp` 标准端点）。
- 在 **ChatGPT**（Authentication 选 `OAuth`，支持动态注册免填 Client ID）、**Gemini** 或 **Claude Web / Claude Desktop**（`Settings → Integrations → Add Integration`）中填入该地址。
- 在自动弹出的浏览器确认页核对已授权目录与读写权限，点击 **允许访问** 完成绑定：

<p align="center">
  <img src="docs/images/oauth-consent.webp" width="680" alt="OAuth 浏览器授权确认页" />
</p>

### 同一台 Mac 本机直连（Claude Code · Codex · Cursor）

同一台电脑上的本地 CLI 或 IDE 客户端**无需开启公网隧道**，直接点击顶部状态卡右上角的本机芯片复制 `http://127.0.0.1:<端口>/mcp` 即可接入：

```json
{
  "mcpServers": {
    "share-file": {
      "type": "http",
      "url": "http://127.0.0.1:54128/mcp"
    }
  }
}
```

> 若客户端通过公网地址并使用自定义 HTTP 头鉴权，也可在 **安全与记录** 复制远程访问密钥，配置请求头 `Authorization: Bearer <访问密钥>`。

## 界面预览

| 远程连接（四类公网通道） | 自备服务器与隧道配置弹窗 |
| :---: | :---: |
| <img src="docs/images/view-tunnel.webp" width="420" alt="远程连接面板" /> | <img src="docs/images/view-sheet.webp" width="420" alt="SSH + Caddy 配置弹窗" /> |
| 一键连接 Cloudflare 临时/固定域名、`localhost.run` 或自备节点 | 自动生成服务端 Caddyfile 反代片段，复用系统 SSH 密钥连接 |
| **安全与记录（密钥 · OAuth · 审计）** | **通用设置（自启 · 纯菜单栏 · 更新）** |
| <img src="docs/images/view-security.webp" width="420" alt="安全与记录面板" /> | <img src="docs/images/view-settings.webp" width="420" alt="通用设置面板" /> |
| 钥匙串密钥轮换、OAuth 客户端单条撤销与最近 HTTP 请求日志 | 开机静默自启、隐藏 Dock 纯菜单栏驻留、内置组件与 SHA-256 更新 |

## 内置 MCP 工具

所有工具调用均限制在已授权目录句柄范围内；开启**只读保护模式**后，服务端会直接拦截全部写入与变更操作。

| 工具名称 | 功能说明 | 只读模式放行 |
| :--- | :--- | :---: |
| `list_authorized_directories` | 列出当前已授权的所有本机根目录绝对路径 | 是 |
| `list_directory` | 列出目录内容，支持 `max_depth`（`1`–`3` 层）递归及文件大小、修改时间元数据 | 是 |
| `read_file` | 读取 UTF-8 文本文件，支持 `start_line` / `end_line` 按行分段读取（单次上限 `256 KiB`） | 是 |
| `search_files` | 在已授权目录内按文件名大小写不敏感递归搜索 | 是 |
| `grep_files` | 在已授权目录内按行搜索 UTF-8 文本内容，自动跳过二进制与超大文件 | 是 |
| `create_file` | 创建新文本文件（目标已存在时拒绝覆盖） | 否 |
| `write_file` | 覆写已有文本文件完整内容 | 否 |
| `edit_file` | 精确匹配字符串片段替换，支持 `replace_all` 批量替换 | 否 |
| `create_directory` | 在已授权目录内递归创建子目录 | 否 |
| `copy_file` | 在已授权目录间复制普通文件（目标已存在时不覆盖） | 否 |
| `move_path` | 在已授权目录内重命名或移动文件与文件夹（不覆盖已有目标） | 否 |
| `delete_file` | 将已授权目录内的文件移入系统废纸篓 / 回收站（可恢复） | 否 |

## 自备服务器

除内置的 Cloudflare 隧道与 `localhost.run` 外，如果你拥有自己的云服务器和域名，也可以通过系统原生 OpenSSH 反向转发配合 Caddy 自动签发 HTTPS 证书，完全自主掌控转发链路。

<details>
<summary><strong>展开查看 OpenSSH + Caddy 服务端配置步骤</strong></summary>

<br />

1. **准备域名与防火墙**：将域名（如 `mcp.example.com`）的 A / AAAA 记录指向你的服务器，放行 `22`、`80`、`443` 端口，并在服务器上安装 OpenSSH 与 [Caddy](https://caddyserver.com/)。
2. **保持回环隔离**：确认服务器 `/etc/ssh/sshd_config` 保持默认的 `GatewayPorts no`，使反向转发端口仅监听在服务器 `127.0.0.1`，不直接暴露在公网网卡上。
3. **配置 Caddy 反向代理**：在应用 **远程连接 → 自备 SSH + Caddy 服务器 → 配置...** 中填入信息，复制弹窗自动生成的 `Caddyfile` 片段写入服务器并重载 Caddy：

```caddyfile
mcp.example.com {
    reverse_proxy 127.0.0.1:18273
}
```

4. **建立连接**：点击 **连接服务器**。应用会复用本机 `~/.ssh` 密钥或系统 SSH Agent 建立加密隧道（首次连接自动按 `accept-new` 记录主机指纹），并在校验公网 HTTPS 端点可达后切换为就绪状态。

</details>

## 本地构建

环境要求：macOS 或 Windows 10/11、Node.js（`>= 20`）、Rust 稳定版工具链（macOS 需 Xcode Command Line Tools，Windows 需 Visual Studio C++ Build Tools 与 WebView2）。

```sh
# 安装前端依赖并启动开发热重载窗口
npm install
npm run tauri dev

# 构建 Release 应用包与 DMG 安装镜像（输出至 src-tauri/target/release/bundle/）
npm run tauri build

# 运行 Rust 后端测试与静态检查
cd src-tauri && cargo clippy --all-targets && cargo test
```
