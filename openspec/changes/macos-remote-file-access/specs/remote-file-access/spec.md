# Spec Delta

## Purpose

让用户从云端 AI 通过互联网安全地访问 macOS 上明确授权的文件夹，并在这些文件夹中执行文件管理操作。

## ADDED Requirements

### Requirement: 文件操作限制在授权文件夹内
系统 MUST 仅允许 MCP 文件工具访问用户明确授权的文件夹及其子目录。解析后的目标路径超出授权范围时，系统 MUST 拒绝操作。

#### Scenario: 访问授权文件夹中的文件
- **WHEN** MCP 客户端请求访问授权文件夹内的文件
- **THEN** 系统按请求执行相应的文件操作

#### Scenario: 访问授权范围之外的路径
- **WHEN** MCP 客户端请求访问解析后位于授权文件夹之外的路径
- **THEN** 系统拒绝请求且不读取或修改目标

### Requirement: 列出、读取和搜索授权文件
系统 MUST 通过 MCP 工具支持列出授权文件夹内容、读取文件和按文件名搜索文件。搜索 MUST 递归匹配授权范围内的文件名，采用不区分大小写的子串匹配，不搜索文件内容。请求未指定目录时，系统 MUST 搜索全部授权文件夹。

#### Scenario: 列出授权目录内容
- **WHEN** MCP 客户端请求列出一个授权目录
- **THEN** 系统返回该目录中可访问的条目

#### Scenario: 读取授权文件
- **WHEN** MCP 客户端请求读取授权范围内的文件
- **THEN** 系统返回文件内容

#### Scenario: 搜索授权文件名
- **WHEN** MCP 客户端提交不区分大小写的文件名子串搜索请求，且未指定目录
- **THEN** 系统递归搜索全部授权文件夹，并只返回文件名匹配的结果，不检查文件内容

### Requirement: 创建和修改授权文件
系统 MUST 允许经鉴权的 MCP 客户端在授权文件夹内创建文件和修改已有文件。

#### Scenario: 创建新文件
- **WHEN** MCP 客户端在授权文件夹内请求创建文件
- **THEN** 系统创建该文件并报告操作结果

#### Scenario: 修改已有文件
- **WHEN** MCP 客户端请求修改授权范围内的已有文件
- **THEN** 系统保存修改后的内容并报告操作结果

### Requirement: 删除文件时移入废纸篓
系统 MUST 将用户授权范围内被删除的文件移入 macOS 废纸篓，以便用户恢复误删文件。

#### Scenario: 删除授权文件
- **WHEN** MCP 客户端请求删除授权范围内的文件
- **THEN** 系统将文件移入 macOS 废纸篓并报告操作结果

### Requirement: 使用可轮换密钥鉴权远程访问
系统 MUST 要求远程 MCP 请求提供当前有效的访问密钥或已授权的 OAuth 访问令牌。轮换访问密钥后，旧密钥 MUST 立即失效。

#### Scenario: 使用有效密钥访问
- **WHEN** 远程 MCP 客户端提交当前有效的访问密钥
- **THEN** 系统允许其调用授权范围内的文件工具

#### Scenario: 缺少或密钥无效
- **WHEN** 远程 MCP 客户端未提交密钥或提交了无效密钥
- **THEN** 系统拒绝请求且不执行文件操作

#### Scenario: 轮换密钥后使用旧密钥
- **WHEN** 用户轮换密钥后，客户端继续提交旧密钥
- **THEN** 系统拒绝请求

### Requirement: 支持云端客户端 OAuth 2.1 授权与发现
系统 MUST 支持 OAuth 2.1 授权码流程、PKCE 与刷新令牌，提供授权服务器元数据、路径级受保护资源元数据（`/.well-known/oauth-protected-resource/mcp` 及兼容根路径）和动态客户端注册。未鉴权 `/mcp` 的 `401` `WWW-Authenticate` 头 MUST 指向路径级受保护资源元数据。动态注册省略认证方式时 MUST 默认使用 `client_secret_basic`；令牌与撤销接口 MUST 支持 `client_secret_basic`、`client_secret_post` 和 `none`；`none` 注册响应 MUST 省略密钥相关字段。用户批准前 MUST 拒绝 MCP 工具访问。

#### Scenario: Gemini 动态注册 OAuth 客户端
- **WHEN** Gemini 请求受保护资源元数据或 OAuth 授权服务器元数据并注册客户端（含使用默认 `client_secret_basic`、`client_secret_post` 或 `none` 认证方式）
- **THEN** 系统返回可用的授权端点、令牌端点、PKCE S256 能力及已注册的客户端标识，且公共客户端（`none`）注册响应不包含空密钥字段

#### Scenario: 用户批准 OAuth 授权
- **WHEN** 用户在授权页确认 Gemini 请求访问文件服务
- **THEN** 系统按 PKCE 校验授权码并向 Gemini 发放有时限的访问令牌和可刷新的令牌

#### Scenario: 未授权的 Gemini 客户端访问文件工具
- **WHEN** Gemini 未完成用户授权或提交无效令牌
- **THEN** 系统拒绝其 MCP 工具请求

### Requirement: 支持两种远程连接来源
系统 MUST 支持通过第三方托管隧道和用户自备的公网服务器与域名，将本机 MCP 服务提供给云端 AI。当第三方托管隧道在连接存活期间轮换公网域名时，系统 MUST 同步更新当前远程端点状态与允许访问的 `Host` 白名单。

#### Scenario: 使用第三方托管隧道连接
- **WHEN** 用户选择第三方托管隧道并建立连接
- **THEN** 云端 MCP 客户端可通过该隧道访问本机服务

#### Scenario: 托管隧道在线轮换临时域名
- **WHEN** 第三方托管隧道在现有 SSH 连接上输出新的公网 HTTPS 域名
- **THEN** 系统同步更新允许访问的远程主机白名单与当前显示的远程 MCP 地址

#### Scenario: 使用用户自备服务器连接
- **WHEN** 用户配置自己的公网服务器与域名并建立连接
- **THEN** 云端 MCP 客户端可通过该连接访问本机服务
