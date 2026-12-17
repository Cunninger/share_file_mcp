import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";

const folderList = document.querySelector<HTMLUListElement>("#folder-list")!;
const addFolderButton = document.querySelector<HTMLButtonElement>("#add-folder")!;
const readOnlyToggle = document.querySelector<HTMLButtonElement>("#readonly-toggle")!;
const readOnlyPill = document.querySelector<HTMLElement>("#readonly-pill")!;
const message = document.querySelector<HTMLElement>("#message")!;
const endpoint = document.querySelector<HTMLElement>("#endpoint")!;
const accessKey = document.querySelector<HTMLElement>("#access-key")!;
const toggleKeyButton = document.querySelector<HTMLButtonElement>("#toggle-key")!;
const copyKeyButton = document.querySelector<HTMLButtonElement>("#copy-key")!;
const rotateKeyButton = document.querySelector<HTMLButtonElement>("#rotate-key")!;
const tunnelStatusLabel = document.querySelector<HTMLElement>("#tunnel-status")!;
const remoteAddress = document.querySelector<HTMLElement>("#remote-address")!;
const remoteEndpoint = document.querySelector<HTMLElement>("#remote-endpoint")!;
const tunnelError = document.querySelector<HTMLElement>("#tunnel-error")!;
const startHostedTunnelButton = document.querySelector<HTMLButtonElement>("#start-hosted-tunnel")!;
const startCfQuickButton = document.querySelector<HTMLButtonElement>("#start-cf-quick-tunnel")!;
const cfNamedForm = document.querySelector<HTMLFormElement>("#cf-named-form")!;
const startCfNamedButton = document.querySelector<HTMLButtonElement>("#start-cf-named-tunnel")!;
const cfDomainInput = document.querySelector<HTMLInputElement>("#cf-domain")!;
const cfTokenInput = document.querySelector<HTMLInputElement>("#cf-token")!;
const stopTunnelButton = document.querySelector<HTMLButtonElement>("#stop-tunnel")!;
const selfHostedForm = document.querySelector<HTMLFormElement>("#self-hosted-form")!;
const startSelfHostedButton = selfHostedForm.querySelector<HTMLButtonElement>("button[type=submit]")!;
const copyRemoteEndpointButton = document.querySelector<HTMLButtonElement>("#copy-remote-endpoint")!;
const sshHostInput = document.querySelector<HTMLInputElement>("#ssh-host")!;
const sshUserInput = document.querySelector<HTMLInputElement>("#ssh-user")!;
const sshPortInput = document.querySelector<HTMLInputElement>("#ssh-port")!;
const remotePortInput = document.querySelector<HTMLInputElement>("#remote-port")!;
const publicDomainInput = document.querySelector<HTMLInputElement>("#public-domain")!;
const caddyConfig = document.querySelector<HTMLElement>("#caddy-config")!;
const oauthClientList = document.querySelector<HTMLUListElement>("#oauth-client-list")!;
const revokeAllOAuthButton = document.querySelector<HTMLButtonElement>("#revoke-all-oauth")!;
const requestLogList = document.querySelector<HTMLUListElement>("#request-log-list")!;
const refreshLogsButton = document.querySelector<HTMLButtonElement>("#refresh-logs")!;
const clearLogsButton = document.querySelector<HTMLButtonElement>("#clear-logs")!;

let revealedKey = "";
let keyIsVisible = false;
let readOnlyMode = false;
let tunnelConnected = false;
let tunnelBusy = false;
let oauthActionBusy = false;

type TunnelStatus = {
  connected: boolean;
  provider: string | null;
  endpoint: string | null;
  error: string | null;
};

type SelfHostedConfig = {
  sshHost: string;
  sshUser: string;
  sshPort: number;
  domain: string;
  remotePort: number;
};

type CloudflareNamedConfig = {
  domain: string;
  token: string;
};

type CloudflareNamedConfigView = {
  domain: string;
  hasToken: boolean;
};

type OAuthClientSummary = {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  activeSessions: number;
  lastExpiresAt: number | null;
};

type RequestLogEntry = {
  timestamp: number;
  method: string;
  path: string;
  status: number;
};

function showMessage(text: string, isError = false) {
  message.textContent = text;
  message.dataset.state = isError ? "error" : "";
}

function renderReadOnlyMode(enabled: boolean) {
  readOnlyMode = enabled;
  readOnlyToggle.setAttribute("aria-checked", String(enabled));
  readOnlyPill.textContent = enabled ? "开启" : "关闭";
  readOnlyPill.dataset.active = String(enabled);
}

function renderFolders(folders: string[]) {
  folderList.replaceChildren();

  if (folders.length === 0) {
    const empty = document.createElement("li");
    empty.className = "empty-state";
    empty.textContent = "还没有授权文件夹";
    folderList.append(empty);
    return;
  }

  for (const path of folders) {
    const row = document.createElement("li");
    row.className = "folder-row";

    const icon = document.createElement("span");
    icon.className = "folder-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = "▰";

    const name = document.createElement("span");
    name.className = "folder-path";
    name.textContent = path;
    name.title = path;

    const removeButton = document.createElement("button");
    removeButton.className = "icon-button";
    removeButton.type = "button";
    removeButton.textContent = "移除";
    removeButton.setAttribute("aria-label", `移除授权文件夹 ${path}`);
    removeButton.addEventListener("click", async () => {
      removeButton.disabled = true;
      try {
        const updatedFolders = await invoke<string[]>("remove_authorized_directory", { path });
        renderFolders(updatedFolders);
        showMessage("已移除文件夹授权");
      } catch (error) {
        showMessage(String(error), true);
        removeButton.disabled = false;
      }
    });

    row.append(icon, name, removeButton);
    folderList.append(row);
  }
}

function renderTunnelStatus(status: TunnelStatus) {
  tunnelConnected = status.connected;
  tunnelStatusLabel.textContent = status.connected ? "已连接" + (status.provider ? " · " + status.provider : "") : "未连接";
  tunnelStatusLabel.dataset.state = status.connected ? "connected" : "";
  remoteAddress.hidden = !status.endpoint;
  remoteEndpoint.textContent = status.endpoint ?? "";
  tunnelError.textContent = status.error ?? "";
  updateTunnelButtons();
}

function updateTunnelButtons() {
  const disableConnect = tunnelBusy || tunnelConnected;
  startHostedTunnelButton.disabled = disableConnect;
  startCfQuickButton.disabled = disableConnect;
  startCfNamedButton.disabled = disableConnect;
  startSelfHostedButton.disabled = disableConnect;
  stopTunnelButton.disabled = tunnelBusy;
}

function updateCaddyConfig() {
  const domain = publicDomainInput.value.trim() || "files.example.com";
  const port = remotePortInput.value || "18273";
  caddyConfig.textContent = `${domain} {\n    reverse_proxy 127.0.0.1:${port}\n}`;
}

function renderOAuthClients(clients: OAuthClientSummary[]) {
  oauthClientList.replaceChildren();
  revokeAllOAuthButton.disabled = oauthActionBusy || clients.length === 0;

  if (clients.length === 0) {
    const empty = document.createElement("li");
    empty.className = "empty-state compact-empty";
    empty.textContent = "暂无已授权的 OAuth 客户端";
    oauthClientList.append(empty);
    return;
  }

  for (const client of clients) {
    const row = document.createElement("li");
    row.className = "oauth-client-row";

    const info = document.createElement("div");
    info.className = "oauth-client-info";

    const primary = document.createElement("div");
    primary.className = "oauth-client-primary";

    const name = document.createElement("span");
    name.className = "oauth-client-name";
    name.textContent = client.clientName || "未命名客户端";

    const shortId = document.createElement("code");
    shortId.className = "oauth-client-id";
    shortId.textContent = client.clientId.slice(0, 10) + "…";
    shortId.title = client.clientId;

    const badge = document.createElement("span");
    badge.className = "session-badge";
    badge.textContent = `${client.activeSessions} 个有效授权`;

    primary.append(name, shortId, badge);
    info.append(primary);

    const revokeButton = document.createElement("button");
    revokeButton.className = "icon-button";
    revokeButton.type = "button";
    revokeButton.textContent = "撤销";
    revokeButton.disabled = oauthActionBusy;
    revokeButton.setAttribute("aria-label", `撤销客户端 ${client.clientName || client.clientId}`);
    revokeButton.addEventListener("click", async () => {
      oauthActionBusy = true;
      revokeButton.disabled = true;
      revokeAllOAuthButton.disabled = true;
      try {
        await invoke<boolean>("revoke_oauth_client", { clientId: client.clientId });
        oauthActionBusy = false;
        await refreshOAuthClients();
        showMessage("已撤销 OAuth 客户端授权");
      } catch (error) {
        oauthActionBusy = false;
        revokeButton.disabled = false;
        showMessage(String(error), true);
      }
    });

    row.append(info, revokeButton);
    oauthClientList.append(row);
  }
}

function formatLogTimestamp(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function getStatusGroup(status: number): "ok" | "warn" | "err" {
  if (status >= 500) return "err";
  if (status >= 400) return "warn";
  return "ok";
}

function renderRequestLogs(entries: RequestLogEntry[]) {
  const previousScrollTop = requestLogList.scrollTop;
  requestLogList.replaceChildren();

  if (entries.length === 0) {
    const empty = document.createElement("li");
    empty.className = "empty-state compact-empty";
    empty.textContent = "暂无请求记录";
    requestLogList.append(empty);
    return;
  }

  for (const entry of entries) {
    const row = document.createElement("li");
    row.className = "request-log-row";

    const time = document.createElement("span");
    time.className = "log-time";
    time.textContent = formatLogTimestamp(entry.timestamp);

    const method = document.createElement("span");
    method.className = "log-method";
    method.textContent = entry.method;

    const path = document.createElement("span");
    path.className = "log-path";
    path.textContent = entry.path;
    path.title = entry.path;

    const status = document.createElement("span");
    status.className = "log-status";
    status.dataset.statusGroup = getStatusGroup(entry.status);
    status.textContent = String(entry.status);

    row.append(time, method, path, status);
    requestLogList.append(row);
  }

  if (previousScrollTop > 0) {
    requestLogList.scrollTop = previousScrollTop;
  }
}

async function refreshOAuthClients(reportError = false) {
  try {
    const clients = await invoke<OAuthClientSummary[]>("list_oauth_clients");
    renderOAuthClients(clients);
  } catch (error) {
    if (reportError) showMessage(String(error), true);
  }
}

async function refreshRequestLogs(reportError = false): Promise<boolean> {
  try {
    const logs = await invoke<RequestLogEntry[]>("get_request_logs", { limit: 50 });
    renderRequestLogs(logs);
    return true;
  } catch (error) {
    if (reportError) showMessage(String(error), true);
    return false;
  }
}

async function refreshCloudflareNamedConfig() {
  try {
    const config = await invoke<CloudflareNamedConfigView>("get_cloudflare_named_config");
    cfDomainInput.value = config.domain;
    if (config.hasToken) {
      cfTokenInput.required = false;
      cfTokenInput.placeholder = "已保存 Token（留空直接复用，输入新值则覆盖）";
    } else {
      cfTokenInput.required = true;
      cfTokenInput.placeholder = "粘贴 Cloudflare Zero Trust Tunnel Token";
    }
  } catch (error) {
    tunnelError.textContent = String(error);
  }
}

async function load() {
  try {
    const [folders, localEndpoint, readOnly] = await Promise.all([
      invoke<string[]>("list_authorized_directories"),
      invoke<string>("get_mcp_endpoint"),
      invoke<boolean>("get_read_only_mode"),
    ]);
    renderFolders(folders);
    endpoint.textContent = localEndpoint;
    renderReadOnlyMode(readOnly);
    showMessage("MCP 服务正在本机运行");
  } catch (error) {
    showMessage(String(error), true);
  }

  await Promise.all([refreshOAuthClients(), refreshRequestLogs()]);
}

async function refreshTunnelStatus() {
  try {
    const status = await invoke<TunnelStatus>("get_tunnel_status");
    if (!tunnelBusy) renderTunnelStatus(status);
  } catch (error) {
    tunnelError.textContent = String(error);
  }
}

window.setInterval(() => {
  if (tunnelConnected && !tunnelBusy) {
    void refreshTunnelStatus();
  }
  if (document.visibilityState === "visible") {
    if (!oauthActionBusy) {
      void refreshOAuthClients();
    }
    void refreshRequestLogs();
  }
}, 5000);

readOnlyToggle.addEventListener("click", async () => {
  readOnlyToggle.disabled = true;
  try {
    const applied = await invoke<boolean>("set_read_only_mode", { readOnly: !readOnlyMode });
    renderReadOnlyMode(applied);
    showMessage(applied ? "已开启只读保护模式" : "已关闭只读保护模式");
  } catch (error) {
    showMessage(String(error), true);
  } finally {
    readOnlyToggle.disabled = false;
  }
});

void listen<boolean>("read-only-changed", (event) => {
  renderReadOnlyMode(event.payload);
  showMessage(event.payload ? "已开启只读保护模式" : "已关闭只读保护模式");
});

addFolderButton.addEventListener("click", async () => {
  addFolderButton.disabled = true;
  showMessage("请选择要授权的文件夹");
  try {
    const folders = await invoke<string[]>("choose_authorized_directory");
    renderFolders(folders);
    showMessage("文件夹授权已保存");
  } catch (error) {
    showMessage(String(error), true);
  } finally {
    addFolderButton.disabled = false;
  }
});

async function changeTunnel(command: string, config?: SelfHostedConfig | CloudflareNamedConfig) {
  tunnelBusy = true;
  updateTunnelButtons();
  tunnelStatusLabel.textContent = command === "stop_tunnel" ? "正在断开…" : "正在连接…";
  tunnelError.textContent = "";
  try {
    const args = config !== undefined ? { config } : undefined;
    renderTunnelStatus(await invoke<TunnelStatus>(command, args));
  } catch (error) {
    const status = await invoke<TunnelStatus>("get_tunnel_status");
    renderTunnelStatus(status);
    tunnelError.textContent = String(error);
  } finally {
    tunnelBusy = false;
    updateTunnelButtons();
  }
}

startHostedTunnelButton.addEventListener("click", () => {
  void changeTunnel("start_hosted_tunnel");
});

startCfQuickButton.addEventListener("click", () => {
  void changeTunnel("start_cloudflare_quick_tunnel");
});

cfNamedForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  await changeTunnel("start_cloudflare_named_tunnel", {
    domain: cfDomainInput.value,
    token: cfTokenInput.value,
  });
  cfTokenInput.value = "";
  await refreshCloudflareNamedConfig();
});

selfHostedForm.addEventListener("submit", (event) => {
  event.preventDefault();
  void changeTunnel("start_self_hosted_tunnel", {
    sshHost: sshHostInput.value,
    sshUser: sshUserInput.value,
    sshPort: sshPortInput.valueAsNumber,
    remotePort: remotePortInput.valueAsNumber,
    domain: publicDomainInput.value,
  });
});

for (const input of [publicDomainInput, remotePortInput]) {
  input.addEventListener("input", updateCaddyConfig);
}

stopTunnelButton.addEventListener("click", () => {
  void changeTunnel("stop_tunnel");
});

copyRemoteEndpointButton.addEventListener("click", async () => {
  try {
    await writeText(remoteEndpoint.textContent ?? "");
    showMessage("远程 MCP 地址已复制");
  } catch (error) {
    showMessage(String(error), true);
  }
});

revokeAllOAuthButton.addEventListener("click", async () => {
  if (!window.confirm("撤销后，所有已授权客户端都需要重新登录批准。继续吗？")) {
    return;
  }

  oauthActionBusy = true;
  revokeAllOAuthButton.disabled = true;
  try {
    const revokedCount = await invoke<number>("revoke_all_oauth_clients");
    oauthActionBusy = false;
    await refreshOAuthClients(true);
    showMessage(`已撤销全部 OAuth 客户端授权（共 ${revokedCount} 项）`);
  } catch (error) {
    oauthActionBusy = false;
    await refreshOAuthClients();
    showMessage(String(error), true);
  }
});

refreshLogsButton.addEventListener("click", async () => {
  refreshLogsButton.disabled = true;
  try {
    if (await refreshRequestLogs(true)) {
      showMessage("已刷新访问记录");
    }
  } finally {
    refreshLogsButton.disabled = false;
  }
});

clearLogsButton.addEventListener("click", async () => {
  clearLogsButton.disabled = true;
  try {
    await invoke<void>("clear_request_logs");
    renderRequestLogs([]);
    showMessage("已清空访问记录");
  } catch (error) {
    showMessage(String(error), true);
  } finally {
    clearLogsButton.disabled = false;
  }
});

void load();
void refreshTunnelStatus();
void refreshCloudflareNamedConfig();
void invoke<SelfHostedConfig>("get_self_hosted_tunnel_config").then((config) => {
  sshHostInput.value = config.sshHost;
  sshUserInput.value = config.sshUser;
  sshPortInput.value = String(config.sshPort);
  publicDomainInput.value = config.domain;
  remotePortInput.value = String(config.remotePort);
  updateCaddyConfig();
}).catch((error: unknown) => {
  tunnelError.textContent = String(error);
});

toggleKeyButton.addEventListener("click", async () => {
  try {
    if (!revealedKey) {
      revealedKey = await invoke<string>("get_access_key");
    }
    keyIsVisible = !keyIsVisible;
    accessKey.textContent = keyIsVisible ? revealedKey : "••••••••••••••••••••••••";
    toggleKeyButton.textContent = keyIsVisible ? "隐藏" : "显示";
  } catch (error) {
    showMessage(String(error), true);
  }
});

copyKeyButton.addEventListener("click", async () => {
  try {
    revealedKey ||= await invoke<string>("get_access_key");
    await writeText(revealedKey);
    showMessage("访问密钥已复制");
  } catch (error) {
    showMessage(String(error), true);
  }
});

rotateKeyButton.addEventListener("click", async () => {
  if (!window.confirm("重新生成后，旧密钥会立即失效。继续吗？")) {
    return;
  }

  rotateKeyButton.disabled = true;
  try {
    revealedKey = await invoke<string>("rotate_access_key");
    keyIsVisible = true;
    accessKey.textContent = revealedKey;
    toggleKeyButton.textContent = "隐藏";
    showMessage("访问密钥已轮换");
  } catch (error) {
    showMessage(String(error), true);
  } finally {
    rotateKeyButton.disabled = false;
  }
});
