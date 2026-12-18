import { getVersion } from "@tauri-apps/api/app";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { openUrl } from "@tauri-apps/plugin-opener";

type TabId = "folders" | "tunnel" | "security" | "settings";
type SheetId = "cf" | "ssh" | "update";

type TunnelStatus = {
  connected: boolean;
  reconnecting?: boolean;
  provider: string | null;
  endpoint: string | null;
  error: string | null;
};

type CloudflaredStatus = {
  installed: boolean;
  path: string | null;
  managed: boolean;
};

type AppPreferences = {
  launchAtLogin: boolean;
  hideDockOnClose: boolean;
};

type UpdateInfo = {
  currentVersion: string;
  latestVersion: string;
  hasUpdate: boolean;
  releaseUrl: string;
  releaseNotes: string;
  assetName: string | null;
  assetUrl: string | null;
  sha256Url: string | null;
};

type UpdateDownloadResult = {
  filePath: string;
  sha256Verified: boolean;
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

const IS_TAURI_RUNTIME = "__TAURI_INTERNALS__" in window || "__TAURI__" in window;
const BROWSER_DEMO_PARAMS = !IS_TAURI_RUNTIME ? new URLSearchParams(window.location.search) : null;
const IS_BROWSER_DEMO = !IS_TAURI_RUNTIME && BROWSER_DEMO_PARAMS?.get("demo") === "1";
const DEMO_OS_OVERRIDE = BROWSER_DEMO_PARAMS?.get("os");
const IS_WINDOWS =
  DEMO_OS_OVERRIDE === "win" ||
  DEMO_OS_OVERRIDE === "windows" ||
  (DEMO_OS_OVERRIDE !== "mac" &&
    /Win/i.test(navigator.userAgent || navigator.platform || ""));

const tabButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".tab-pill[data-tab]"));
const tabPanels: Record<TabId, HTMLElement> = {
  folders: document.querySelector<HTMLElement>("#panel-folders")!,
  tunnel: document.querySelector<HTMLElement>("#panel-tunnel")!,
  security: document.querySelector<HTMLElement>("#panel-security")!,
  settings: document.querySelector<HTMLElement>("#panel-settings")!,
};

const updateBadge = document.querySelector<HTMLButtonElement>("#update-badge")!;
const updateBadgeText = document.querySelector<HTMLElement>("#update-badge-text")!;
const liveDot = document.querySelector<HTMLElement>("#live-dot")!;
const message = document.querySelector<HTMLElement>("#message")!;
const endpointCard = document.querySelector<HTMLElement>("#endpoint-card")!;
const endpointDot = document.querySelector<HTMLElement>("#endpoint-dot")!;
const localEndpointTrigger = document.querySelector<HTMLButtonElement>("#local-endpoint-trigger")!;
const localActions = document.querySelector<HTMLElement>("#local-actions")!;
const openTunnelTabButton = document.querySelector<HTMLButtonElement>("#open-tunnel-tab")!;
const copyLocalEndpointButton = document.querySelector<HTMLButtonElement>("#copy-local-endpoint")!;
const endpoint = document.querySelector<HTMLElement>("#endpoint")!;
const tunnelStatusLabel = document.querySelector<HTMLElement>("#tunnel-status")!;
const remoteAddress = document.querySelector<HTMLElement>("#remote-address")!;
const remoteEndpoint = document.querySelector<HTMLElement>("#remote-endpoint")!;
const reconnectDetail = document.querySelector<HTMLElement>("#reconnect-detail")!;
const copyDirectEndpointButton = document.querySelector<HTMLButtonElement>("#copy-direct-endpoint")!;
const copyRemoteEndpointButton = document.querySelector<HTMLButtonElement>("#copy-remote-endpoint")!;
const stopTunnelButton = document.querySelector<HTMLButtonElement>("#stop-tunnel")!;

const folderList = document.querySelector<HTMLUListElement>("#folder-list")!;
const addFolderButton = document.querySelector<HTMLButtonElement>("#add-folder")!;
const readOnlyToggle = document.querySelector<HTMLButtonElement>("#readonly-toggle")!;
const permissionRow = readOnlyToggle.closest<HTMLElement>(".permission-row")!;

const tunnelErrorBar = document.querySelector<HTMLElement>("#tunnel-error-bar")!;
const tunnelError = document.querySelector<HTMLElement>("#tunnel-error")!;
const startCfQuickButton = document.querySelector<HTMLButtonElement>("#start-cf-quick-tunnel")!;
const startHostedTunnelButton = document.querySelector<HTMLButtonElement>("#start-hosted-tunnel")!;
const openCfSheetButton = document.querySelector<HTMLButtonElement>("#open-cf-sheet")!;
const openSshSheetButton = document.querySelector<HTMLButtonElement>("#open-ssh-sheet")!;
const quickCfNamedButton = document.querySelector<HTMLButtonElement>("#quick-cf-named")!;
const quickSelfHostedButton = document.querySelector<HTMLButtonElement>("#quick-self-hosted")!;
const cfQuickSummary = document.querySelector<HTMLElement>("#cf-quick-summary")!;
const cfNamedSummary = document.querySelector<HTMLElement>("#cf-named-summary")!;
const selfHostedSummary = document.querySelector<HTMLElement>("#self-hosted-summary")!;

const activeProviderPills: Record<string, HTMLElement> = {
  "Cloudflare 临时隧道": document.querySelector<HTMLElement>("#active-cf-quick")!,
  "localhost.run": document.querySelector<HTMLElement>("#active-hosted")!,
  "Cloudflare 固定域名": document.querySelector<HTMLElement>("#active-cf-named")!,
  "自备服务器": document.querySelector<HTMLElement>("#active-self-hosted")!,
};

const sheetBackdrops: Record<SheetId, HTMLElement> = {
  cf: document.querySelector<HTMLElement>("#sheet-cf")!,
  ssh: document.querySelector<HTMLElement>("#sheet-ssh")!,
  update: document.querySelector<HTMLElement>("#sheet-update")!,
};
const cfSheetError = document.querySelector<HTMLElement>("#cf-sheet-error")!;
const sshSheetError = document.querySelector<HTMLElement>("#ssh-sheet-error")!;
const updateSheetError = document.querySelector<HTMLElement>("#update-sheet-error")!;

const cfNamedForm = document.querySelector<HTMLFormElement>("#cf-named-form")!;
const startCfNamedButton = document.querySelector<HTMLButtonElement>("#start-cf-named-tunnel")!;
const cfDomainInput = document.querySelector<HTMLInputElement>("#cf-domain")!;
const cfTokenInput = document.querySelector<HTMLInputElement>("#cf-token")!;

const selfHostedForm = document.querySelector<HTMLFormElement>("#self-hosted-form")!;
const startSelfHostedButton = document.querySelector<HTMLButtonElement>("#start-self-hosted-tunnel")!;
const sshHostInput = document.querySelector<HTMLInputElement>("#ssh-host")!;
const sshUserInput = document.querySelector<HTMLInputElement>("#ssh-user")!;
const sshPortInput = document.querySelector<HTMLInputElement>("#ssh-port")!;
const remotePortInput = document.querySelector<HTMLInputElement>("#remote-port")!;
const publicDomainInput = document.querySelector<HTMLInputElement>("#public-domain")!;
const caddyConfig = document.querySelector<HTMLElement>("#caddy-config")!;
const copyCaddyConfigButton = document.querySelector<HTMLButtonElement>("#copy-caddy-config")!;

const accessKey = document.querySelector<HTMLElement>("#access-key")!;
const toggleKeyButton = document.querySelector<HTMLButtonElement>("#toggle-key")!;
const copyKeyButton = document.querySelector<HTMLButtonElement>("#copy-key")!;
const rotateKeyButton = document.querySelector<HTMLButtonElement>("#rotate-key")!;

const oauthClientList = document.querySelector<HTMLUListElement>("#oauth-client-list")!;
const revokeAllOAuthButton = document.querySelector<HTMLButtonElement>("#revoke-all-oauth")!;
const requestLogList = document.querySelector<HTMLUListElement>("#request-log-list")!;
const refreshLogsButton = document.querySelector<HTMLButtonElement>("#refresh-logs")!;
const clearLogsButton = document.querySelector<HTMLButtonElement>("#clear-logs")!;

const autostartToggle = document.querySelector<HTMLButtonElement>("#autostart-toggle")!;
const autostartDesc = document.querySelector<HTMLElement>("#autostart-desc");
const hideDockToggle = document.querySelector<HTMLButtonElement>("#hide-dock-toggle")!;
const hideDockLabel = document.querySelector<HTMLElement>("#hide-dock-label");
const hideDockDesc = document.querySelector<HTMLElement>("#hide-dock-desc");
const readOnlyDesc = document.querySelector<HTMLElement>("#readonly-desc");
const workspaceFooterText = document.querySelector<HTMLElement>("#workspace-footer-text");
const cloudflaredStatusText = document.querySelector<HTMLElement>("#cloudflared-status-text")!;
const installCloudflaredButton = document.querySelector<HTMLButtonElement>("#install-cloudflared-btn")!;
const appVersionText = document.querySelector<HTMLElement>("#app-version-text")!;
const checkUpdateButton = document.querySelector<HTMLButtonElement>("#check-update-btn")!;

const sheetUpdateTitle = document.querySelector<HTMLElement>("#sheet-update-title")!;
const sheetUpdateSubtitle = document.querySelector<HTMLElement>("#sheet-update-subtitle")!;
const updateReleaseNotes = document.querySelector<HTMLElement>("#update-release-notes")!;
const openReleaseUrlButton = document.querySelector<HTMLButtonElement>("#open-release-url-btn")!;
const downloadUpdateButton = document.querySelector<HTMLButtonElement>("#download-update-btn")!;

const MASKED_ACCESS_KEY = "••••••••••••••••••••";
const DEMO_ACCESS_KEY = "sfmcp_live_9k3vQ8mN2xR7pL4wT6yH";
const DEMO_UPDATE_INFO: UpdateInfo = {
  currentVersion: "0.2.1",
  latestVersion: "0.3.0",
  hasUpdate: true,
  releaseUrl: "https://github.com/cunninger/share_file_mcp/releases/tag/v0.3.0",
  releaseNotes:
    "• 原生支持 macOS 菜单栏与 Windows 10/11 系统托盘双平台常驻\n• 内置 Cloudflare 隧道组件免手动配置一键下载与 SHA-256 校验\n• 支持公网隧道意外断线后的指数退避自动重连\n• 应用内版本检查与安装包 SHA-256 自动校验",
  assetName: IS_WINDOWS
    ? "Share.File.MCP_0.3.0_x64-setup.exe"
    : "Share.File.MCP_0.3.0_aarch64.dmg",
  assetUrl: IS_WINDOWS
    ? "https://github.com/cunninger/share_file_mcp/releases/download/v0.3.0/Share.File.MCP_0.3.0_x64-setup.exe"
    : "https://github.com/cunninger/share_file_mcp/releases/download/v0.3.0/Share.File.MCP_0.3.0_aarch64.dmg",
  sha256Url:
    "https://github.com/cunninger/share_file_mcp/releases/download/v0.3.0/SHA256SUMS.txt",
};

let currentLocalEndpoint = "";
let activeProvider: string | null = null;
let revealedKey = "";
let keyIsVisible = false;
let readOnlyMode = false;
let tunnelConnected = false;
let tunnelReconnecting = false;
let tunnelBusy = false;
let oauthActionBusy = false;
let appPreferences: AppPreferences = {
  launchAtLogin: false,
  hideDockOnClose: false,
};
let cloudflaredStatus: CloudflaredStatus = {
  installed: false,
  path: null,
  managed: false,
};
let cloudflaredBusy = false;
let nativeAppVersion = "0.2.1";
let updateInfo: UpdateInfo | null = null;
let updateCheckBusy = false;
let updateDownloadBusy = false;
let cfHasSavedToken = false;
let cfSavedDomain = "";
let selfHostedSaved: SelfHostedConfig = {
  sshHost: "",
  sshUser: "",
  sshPort: 22,
  domain: "",
  remotePort: 18273,
};
let activeSheet: SheetId | null = null;
let currentTab: TabId = "folders";
let messageResetTimer: number | undefined;

const SVG_NS = "http://www.w3.org/2000/svg";

function createFolderSvg(size = 18, withPlus = false): SVGSVGElement {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("width", String(size));
  svg.setAttribute("height", String(size));
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.6");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");

  const folderPath = document.createElementNS(SVG_NS, "path");
  folderPath.setAttribute(
    "d",
    "M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z",
  );
  svg.append(folderPath);

  if (withPlus) {
    const plusPath = document.createElementNS(SVG_NS, "path");
    plusPath.setAttribute("d", "M12 10.5v6M9 13.5h6");
    svg.append(plusPath);
  }
  return svg;
}

function getFolderBasename(fullPath: string): string {
  const trimmed = fullPath.replace(/[/\\]+$/, "");
  const parts = trimmed.split(/[/\\]/).filter(Boolean);
  return parts[parts.length - 1] || fullPath;
}

function formatCompactLocalUrl(url: string): string {
  return url.replace(/^https?:\/\//i, "");
}

function formatVersionTag(version: string): string {
  const trimmed = version.trim();
  if (!trimmed) return "v0.2.1";
  return trimmed.startsWith("v") || trimmed.startsWith("V")
    ? `v${trimmed.slice(1)}`
    : `v${trimmed}`;
}

function applyPlatformCopy() {
  if (!IS_WINDOWS) return;
  if (readOnlyDesc) {
    readOnlyDesc.textContent =
      "仅允许 AI 浏览、读取与搜索文件，禁止创建、修改或移入系统回收站";
  }
  if (autostartDesc) {
    autostartDesc.textContent = "登录 Windows 时静默启动并驻留右下角系统托盘";
  }
  if (hideDockLabel) {
    hideDockLabel.textContent = "纯托盘驻留模式";
  }
  if (hideDockDesc) {
    hideDockDesc.textContent =
      "关闭主窗口时同时隐藏底部任务栏图标，仅保留右下角系统托盘图标";
  }
  if (workspaceFooterText) {
    workspaceFooterText.textContent =
      "正在本机运行 · 关闭窗口后驻留系统托盘后台服务";
  }
  if (!tunnelConnected && !tunnelReconnecting) {
    tunnelStatusLabel.textContent =
      "仅本机访问 · 同一台电脑上的 AI 客户端可直接连接";
  }
  if (!cloudflaredStatus.installed) {
    cloudflaredStatusText.textContent =
      "未安装 · 首次连接时自动下载官方组件（自动 SHA-256 校验）";
  }
}

async function openExternalUrl(url: string): Promise<void> {
  const trimmed = url.trim();
  if (!trimmed) return;
  applyPlatformCopy();

if (IS_BROWSER_DEMO) {
    window.open(trimmed, "_blank", "noopener,noreferrer");
    return;
  }
  await openUrl(trimmed);
}

async function copyToClipboard(text: string): Promise<void> {
  if (!text) return;
  applyPlatformCopy();

if (IS_BROWSER_DEMO) {
    await navigator.clipboard?.writeText(text);
    return;
  }
  await writeText(text);
}

async function ensureAccessKey(): Promise<string> {
  revealedKey ||= IS_BROWSER_DEMO
    ? DEMO_ACCESS_KEY
    : await invoke<string>("get_access_key");
  return revealedKey;
}

function switchTab(nextTab: TabId) {
  currentTab = nextTab;
  for (const btn of tabButtons) {
    const isTarget = btn.dataset.tab === nextTab;
    btn.classList.toggle("is-active", isTarget);
    btn.setAttribute("aria-selected", String(isTarget));
  }
  (Object.keys(tabPanels) as TabId[]).forEach((id) => {
    tabPanels[id].hidden = id !== nextTab;
  });
  openTunnelTabButton.hidden = currentTab === "tunnel";
}

function openSheet(sheet: SheetId) {
  closeSheet();
  if (sheet === "cf") {
    applyCloudflareNamedConfigView({
      domain: cfSavedDomain,
      hasToken: cfHasSavedToken,
    });
    cfTokenInput.value = "";
  } else if (sheet === "ssh") {
    applySelfHostedConfigView(selfHostedSaved);
  } else if (sheet === "update") {
    syncUpdateSheetView();
  }

  activeSheet = sheet;
  cfSheetError.hidden = true;
  cfSheetError.textContent = "";
  sshSheetError.hidden = true;
  sshSheetError.textContent = "";
  updateSheetError.hidden = true;
  updateSheetError.textContent = "";
  sheetBackdrops[sheet].hidden = false;

  const emptyRequiredInput = Array.from(
    sheetBackdrops[sheet].querySelectorAll<HTMLInputElement>("input[required]"),
  ).find((input) => !input.value.trim());
  if (emptyRequiredInput) {
    window.requestAnimationFrame(() => {
      emptyRequiredInput.focus();
    });
  }
}

function closeSheet() {
  if (!activeSheet) return;
  const closingSheet = activeSheet;
  sheetBackdrops[closingSheet].hidden = true;
  activeSheet = null;
  if (!IS_BROWSER_DEMO) {
    if (closingSheet === "cf") {
      void refreshCloudflareNamedConfig();
    } else if (closingSheet === "ssh") {
      void refreshSelfHostedConfig();
    }
  }
}

function showMessage(text: string, isError = false, persistent = false) {
  if (messageResetTimer !== undefined) {
    window.clearTimeout(messageResetTimer);
    messageResetTimer = undefined;
  }

  message.textContent = text;
  message.dataset.state = isError ? "error" : "";
  message.dataset.highlight = !persistent && !isError ? "true" : "";
  liveDot.dataset.state = isError ? "error" : "";

  if (!persistent && !isError) {
    messageResetTimer = window.setTimeout(() => {
      message.textContent = "运行中";
      message.dataset.highlight = "";
      message.dataset.state = "";
      liveDot.dataset.state = "";
    }, 2600);
  }
}

function syncEndpointDisplay() {
  const isRemoteConnected = tunnelConnected && Boolean(remoteEndpoint.textContent);
  const isRemoteSlotActive = isRemoteConnected || tunnelReconnecting;

  endpointCard.dataset.connected = String(isRemoteConnected);
  endpointCard.dataset.reconnecting = String(tunnelReconnecting);
  endpointDot.dataset.state = tunnelReconnecting ? "reconnecting" : "";

  localActions.hidden = isRemoteSlotActive;
  remoteAddress.hidden = !isRemoteSlotActive;
  remoteEndpoint.hidden = !isRemoteConnected;
  reconnectDetail.hidden = !tunnelReconnecting;
  copyDirectEndpointButton.hidden = !isRemoteConnected;
  copyRemoteEndpointButton.hidden = !isRemoteConnected;
  stopTunnelButton.textContent = tunnelReconnecting ? "取消重连" : "断开";

  if (currentLocalEndpoint) {
    endpoint.textContent = isRemoteSlotActive
      ? formatCompactLocalUrl(currentLocalEndpoint)
      : currentLocalEndpoint;
  }
}

function setTunnelErrorText(errorText: string | null, isReconnecting = false) {
  const clean = (errorText ?? "").trim();
  tunnelError.textContent = isReconnecting ? "" : clean;
  tunnelErrorBar.hidden = isReconnecting || clean.length === 0;

  if (!isReconnecting) {
    if (activeSheet === "cf") {
      cfSheetError.textContent = clean;
      cfSheetError.hidden = clean.length === 0;
    } else if (activeSheet === "ssh") {
      sshSheetError.textContent = clean;
      sshSheetError.hidden = clean.length === 0;
    }
  }
}

function renderReadOnlyMode(enabled: boolean) {
  readOnlyMode = enabled;
  readOnlyToggle.setAttribute("aria-checked", String(enabled));
  permissionRow.dataset.readonly = String(enabled);
}

async function handleChooseFolder() {
  addFolderButton.disabled = true;
  showMessage("请选择要授权的文件夹", false, true);
  try {
    const folders = IS_BROWSER_DEMO
      ? [
          "/Users/kingston/Documents/Specs",
          "/Users/kingston/Developer/share-notes",
          "/Users/kingston/Desktop/Design-Assets",
        ]
      : await invoke<string[]>("choose_authorized_directory");
    renderFolders(folders);
    showMessage("已更新文件夹授权");
  } catch (error) {
    showMessage(String(error), true);
  } finally {
    addFolderButton.disabled = false;
  }
}

function renderFolders(folders: string[]) {
  folderList.replaceChildren();

  if (folders.length === 0) {
    const empty = document.createElement("li");
    empty.className = "empty-state-folder";

    const iconWrap = document.createElement("span");
    iconWrap.className = "empty-folder-icon";
    iconWrap.append(createFolderSvg(22, true));

    const title = document.createElement("p");
    title.className = "empty-title";
    title.textContent = "还没有授权文件夹";

    const desc = document.createElement("p");
    desc.className = "empty-desc";
    desc.textContent = "添加后 AI 仅能访问列表内的目录";

    const action = document.createElement("button");
    action.className = "pill-btn pill-secondary";
    action.type = "button";
    action.textContent = "添加文件夹";
    action.addEventListener("click", () => {
      void handleChooseFolder();
    });

    empty.append(iconWrap, title, desc, action);
    folderList.append(empty);
    return;
  }

  for (const path of folders) {
    const row = document.createElement("li");
    row.className = "list-row folder-row";

    const icon = document.createElement("span");
    icon.className = "row-icon";
    icon.append(createFolderSvg(18, false));

    const copy = document.createElement("div");
    copy.className = "row-copy";

    const basename = document.createElement("span");
    basename.className = "row-title";
    basename.textContent = getFolderBasename(path);

    const fullPath = document.createElement("span");
    fullPath.className = "row-subtitle folder-path-sub mono";
    fullPath.textContent = path;
    fullPath.title = path;

    copy.append(basename, fullPath);

    const removeButton = document.createElement("button");
    removeButton.className = "pill-btn row-hover-btn";
    removeButton.type = "button";
    removeButton.textContent = "移除";
    removeButton.setAttribute("aria-label", `移除授权文件夹 ${path}`);
    removeButton.addEventListener("click", async () => {
      removeButton.disabled = true;
      try {
        const updatedFolders = IS_BROWSER_DEMO
          ? folders.filter((item) => item !== path)
          : await invoke<string[]>("remove_authorized_directory", { path });
        renderFolders(updatedFolders);
        showMessage("已移除文件夹授权");
      } catch (error) {
        showMessage(String(error), true);
        removeButton.disabled = false;
      }
    });

    row.append(icon, copy, removeButton);
    folderList.append(row);
  }
}

function updateCustomProviderSummaries() {
  const cfConfigured = Boolean(cfSavedDomain.trim()) && cfHasSavedToken;
  if (cfConfigured) {
    cfNamedSummary.textContent = `${cfSavedDomain} · 已保存 Tunnel Token`;
  } else if (cfSavedDomain.trim()) {
    cfNamedSummary.textContent = `${cfSavedDomain} · 待填入 Tunnel Token`;
  } else {
    cfNamedSummary.textContent = "绑定 Cloudflare Zero Trust 固定域名与 Tunnel Token";
  }

  const sshConfigured = Boolean(
    selfHostedSaved.sshHost.trim() &&
      selfHostedSaved.sshUser.trim() &&
      selfHostedSaved.domain.trim(),
  );
  if (sshConfigured) {
    selfHostedSummary.textContent = `${selfHostedSaved.sshUser}@${selfHostedSaved.sshHost} → ${selfHostedSaved.domain}`;
  } else {
    selfHostedSummary.textContent = "通过自有服务器 SSH 远程转发与 Caddy 反代提供固定域名";
  }

  const cfIsEngaged =
    (tunnelConnected || tunnelReconnecting) && activeProvider === "Cloudflare 固定域名";
  const sshIsEngaged =
    (tunnelConnected || tunnelReconnecting) && activeProvider === "自备服务器";
  quickCfNamedButton.hidden = !cfConfigured || cfIsEngaged;
  quickSelfHostedButton.hidden = !sshConfigured || sshIsEngaged;
}

function updateTunnelButtons() {
  const disableConnect = tunnelBusy || tunnelConnected || tunnelReconnecting;

  const cfQuickEngaged =
    (tunnelConnected || tunnelReconnecting) && activeProvider === "Cloudflare 临时隧道";
  const hostedEngaged =
    (tunnelConnected || tunnelReconnecting) && activeProvider === "localhost.run";

  startCfQuickButton.hidden = cfQuickEngaged;
  startHostedTunnelButton.hidden = hostedEngaged;

  startCfQuickButton.disabled = disableConnect;
  startHostedTunnelButton.disabled = disableConnect;
  startCfNamedButton.disabled = disableConnect;
  startSelfHostedButton.disabled = disableConnect;
  quickCfNamedButton.disabled = disableConnect;
  quickSelfHostedButton.disabled = disableConnect;
  stopTunnelButton.disabled = tunnelBusy;

  for (const [providerName, pill] of Object.entries(activeProviderPills)) {
    const isProviderConnected = tunnelConnected && activeProvider === providerName;
    const isProviderReconnecting = tunnelReconnecting && activeProvider === providerName;
    pill.hidden = !(isProviderConnected || isProviderReconnecting);
    pill.dataset.state = isProviderReconnecting ? "reconnecting" : "connected";
    const textEl = pill.querySelector<HTMLElement>(".active-pill-text");
    if (textEl) {
      textEl.textContent = isProviderReconnecting ? "正在重连" : "已连接";
    }
  }

  updateCustomProviderSummaries();
}

function renderTunnelStatus(status: TunnelStatus) {
  tunnelConnected = status.connected;
  tunnelReconnecting = Boolean(status.reconnecting) && !status.connected;
  activeProvider = status.connected || tunnelReconnecting ? status.provider : null;

  if (status.connected) {
    tunnelStatusLabel.textContent = status.provider
      ? `公网已连通 · ${status.provider}`
      : "公网已连通";
    tunnelStatusLabel.dataset.state = "connected";
    reconnectDetail.textContent = "";
    reconnectDetail.title = "";
  } else if (tunnelReconnecting) {
    tunnelStatusLabel.textContent = status.provider
      ? `连接中断 · 正在自动重连（${status.provider}）`
      : "连接中断 · 正在自动重连";
    tunnelStatusLabel.dataset.state = "reconnecting";
    const detail =
      (status.error ?? "").trim() || "网络波动导致隧道中断，正在后台自动恢复连接…";
    reconnectDetail.textContent = detail;
    reconnectDetail.title = detail;
  } else {
    tunnelStatusLabel.textContent = IS_WINDOWS
      ? "仅本机访问 · 同一台电脑上的 AI 客户端可直接连接"
      : "仅本机访问 · 同一台 Mac 上的 AI 客户端可直接连接";
    tunnelStatusLabel.dataset.state = "";
    reconnectDetail.textContent = "";
    reconnectDetail.title = "";
  }

  remoteEndpoint.textContent = status.endpoint ?? "";
  syncEndpointDisplay();
  setTunnelErrorText(status.error, tunnelReconnecting);
  updateTunnelButtons();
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
    empty.className = "empty-row";
    empty.textContent = "暂无通过浏览器授权的云端客户端";
    oauthClientList.append(empty);
    return;
  }

  for (const client of clients) {
    const row = document.createElement("li");
    row.className = "list-row oauth-client-row";

    const copy = document.createElement("div");
    copy.className = "row-copy";

    const metaLine = document.createElement("div");
    metaLine.className = "oauth-meta-line";

    const name = document.createElement("span");
    name.className = "oauth-client-name";
    name.textContent = client.clientName || "未命名客户端";

    const shortId = document.createElement("code");
    shortId.className = "oauth-client-id mono";
    shortId.textContent =
      client.clientId.length > 12 ? `${client.clientId.slice(0, 10)}…` : client.clientId;
    shortId.title = client.clientId;

    const sessionInfo = document.createElement("span");
    sessionInfo.className = "oauth-session-text";
    sessionInfo.textContent = `${client.activeSessions} 个活跃会话`;

    metaLine.append(name, shortId, sessionInfo);
    copy.append(metaLine);

    const revokeButton = document.createElement("button");
    revokeButton.className = "pill-btn row-hover-btn";
    revokeButton.type = "button";
    revokeButton.textContent = "撤销";
    revokeButton.disabled = oauthActionBusy;
    revokeButton.setAttribute("aria-label", `撤销客户端 ${client.clientName || client.clientId}`);
    revokeButton.addEventListener("click", async () => {
      oauthActionBusy = true;
      revokeButton.disabled = true;
      revokeAllOAuthButton.disabled = true;
      try {
        applyPlatformCopy();

if (IS_BROWSER_DEMO) {
          oauthActionBusy = false;
          renderOAuthClients(clients.filter((item) => item.clientId !== client.clientId));
        } else {
          await invoke<boolean>("revoke_oauth_client", { clientId: client.clientId });
          oauthActionBusy = false;
          await refreshOAuthClients();
        }
        showMessage("已撤销客户端授权");
      } catch (error) {
        oauthActionBusy = false;
        revokeButton.disabled = false;
        showMessage(String(error), true);
      }
    });

    row.append(copy, revokeButton);
    oauthClientList.append(row);
  }
}

function formatLogTimeShort(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

function formatLogTimeFull(unixSeconds: number): string {
  const date = new Date(unixSeconds * 1000);
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${formatLogTimeShort(unixSeconds)}`;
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
    empty.className = "empty-row";
    empty.textContent = "暂无请求记录";
    requestLogList.append(empty);
    return;
  }

  for (const entry of entries) {
    const row = document.createElement("li");
    row.className = "request-log-row";

    const time = document.createElement("span");
    time.className = "log-time";
    time.textContent = formatLogTimeShort(entry.timestamp);
    time.title = formatLogTimeFull(entry.timestamp);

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
  if (IS_BROWSER_DEMO) return;
  try {
    const clients = await invoke<OAuthClientSummary[]>("list_oauth_clients");
    renderOAuthClients(clients);
  } catch (error) {
    if (reportError) showMessage(String(error), true);
  }
}

async function refreshRequestLogs(reportError = false): Promise<boolean> {
  if (IS_BROWSER_DEMO) return true;
  try {
    const logs = await invoke<RequestLogEntry[]>("get_request_logs", { limit: 50 });
    renderRequestLogs(logs);
    return true;
  } catch (error) {
    if (reportError) showMessage(String(error), true);
    return false;
  }
}

function applyCloudflareNamedConfigView(config: CloudflareNamedConfigView) {
  cfSavedDomain = config.domain;
  cfHasSavedToken = config.hasToken;
  cfDomainInput.value = config.domain;
  if (config.hasToken) {
    cfTokenInput.required = false;
    cfTokenInput.placeholder = "已保存 Token（留空直接复用，输入新值覆盖）";
  } else {
    cfTokenInput.required = true;
    cfTokenInput.placeholder = "粘贴 Cloudflare Zero Trust Tunnel Token";
  }
  updateCustomProviderSummaries();
}

async function refreshCloudflareNamedConfig() {
  if (IS_BROWSER_DEMO) return;
  try {
    const config = await invoke<CloudflareNamedConfigView>("get_cloudflare_named_config");
    applyCloudflareNamedConfigView(config);
  } catch (error) {
    setTunnelErrorText(String(error));
  }
}

function applySelfHostedConfigView(config: SelfHostedConfig) {
  selfHostedSaved = { ...config };
  sshHostInput.value = config.sshHost;
  sshUserInput.value = config.sshUser;
  sshPortInput.value = String(config.sshPort);
  publicDomainInput.value = config.domain;
  remotePortInput.value = String(config.remotePort);
  updateCaddyConfig();
  updateCustomProviderSummaries();
}

async function refreshSelfHostedConfig() {
  if (IS_BROWSER_DEMO) return;
  try {
    const config = await invoke<SelfHostedConfig>("get_self_hosted_tunnel_config");
    applySelfHostedConfigView(config);
  } catch (error) {
    setTunnelErrorText(String(error));
  }
}

function renderAppPreferences(prefs: AppPreferences) {
  appPreferences = { ...prefs };
  autostartToggle.setAttribute("aria-checked", String(prefs.launchAtLogin));
  hideDockToggle.setAttribute("aria-checked", String(prefs.hideDockOnClose));
}

async function refreshAppPreferences() {
  if (IS_BROWSER_DEMO) return;
  try {
    const prefs = await invoke<AppPreferences>("get_app_preferences");
    renderAppPreferences(prefs);
  } catch (error) {
    showMessage(String(error), true);
  }
}

function renderCloudflaredStatus(status: CloudflaredStatus) {
  cloudflaredStatus = { ...status };
  if (status.managed) {
    cloudflaredStatusText.textContent = "已就绪 · 应用内置管理";
  } else if (status.installed) {
    cloudflaredStatusText.textContent = "已就绪 · 系统环境";
  } else {
    cloudflaredStatusText.textContent = IS_WINDOWS
      ? "未安装 · 首次连接时自动下载官方组件（自动 SHA-256 校验）"
      : "未安装 · 优先通过清华 TUNA 国内镜像高速下载（自动 SHA-256 校验）";
  }
  cloudflaredStatusText.title = status.path ?? "";

  cfQuickSummary.textContent = status.installed
    ? "通过本机 cloudflared 建立免费 HTTPS 隧道，无需账号"
    : "免账号免费 HTTPS 隧道，首次点击将自动下载官方组件";

  if (cloudflaredBusy) {
    installCloudflaredButton.hidden = false;
    installCloudflaredButton.disabled = true;
    installCloudflaredButton.textContent = "正在下载…";
  } else if (status.managed) {
    installCloudflaredButton.hidden = false;
    installCloudflaredButton.disabled = false;
    installCloudflaredButton.textContent = "重新下载";
  } else if (status.installed) {
    installCloudflaredButton.hidden = true;
    installCloudflaredButton.disabled = false;
    installCloudflaredButton.textContent = "一键安装";
  } else {
    installCloudflaredButton.hidden = false;
    installCloudflaredButton.disabled = false;
    installCloudflaredButton.textContent = "一键安装";
  }
}

async function refreshCloudflaredStatus() {
  if (IS_BROWSER_DEMO) return;
  try {
    const status = await invoke<CloudflaredStatus>("get_cloudflared_status");
    renderCloudflaredStatus(status);
  } catch {
    // Keep fallback cloudflared UI state if status query fails during startup
  }
}

function syncCheckUpdateButton() {
  if (updateCheckBusy) {
    checkUpdateButton.disabled = true;
    checkUpdateButton.className = "pill-btn pill-secondary";
    checkUpdateButton.textContent = "正在检查…";
    return;
  }

  checkUpdateButton.disabled = false;
  if (updateInfo?.hasUpdate) {
    checkUpdateButton.className = "pill-btn pill-primary";
    checkUpdateButton.textContent = `更新至 ${formatVersionTag(updateInfo.latestVersion)}`;
  } else {
    checkUpdateButton.className = "pill-btn pill-secondary";
    checkUpdateButton.textContent = "检查更新";
  }
}

function syncUpdateSheetView() {
  const currentVer = formatVersionTag(updateInfo?.currentVersion ?? nativeAppVersion);
  const latestVer = formatVersionTag(updateInfo?.latestVersion ?? nativeAppVersion);
  sheetUpdateTitle.textContent = `发现新版本 ${latestVer}`;
  sheetUpdateSubtitle.textContent = IS_WINDOWS
    ? `当前版本 ${currentVer} · 下载后自动校验 SHA-256 并在资源管理器中定位`
    : `当前版本 ${currentVer} · 下载后自动校验 SHA-256 并在访达中定位`;

  const notes = (updateInfo?.releaseNotes ?? "").trim();
  updateReleaseNotes.textContent = notes || "包含稳定性改进与体验优化。";
  openReleaseUrlButton.hidden = !updateInfo?.releaseUrl?.trim();

  const hasDirectAsset = Boolean(updateInfo?.assetUrl && updateInfo?.assetName);
  if (hasDirectAsset) {
    downloadUpdateButton.disabled = updateDownloadBusy;
    downloadUpdateButton.textContent = updateDownloadBusy ? "正在下载校验…" : "下载安装包";
  } else {
    downloadUpdateButton.disabled = false;
    downloadUpdateButton.textContent = "前往下载";
  }
}

function renderUpdateInfo(info: UpdateInfo) {
  updateInfo = { ...info };
  appVersionText.textContent = formatVersionTag(info.currentVersion);

  if (info.hasUpdate) {
    updateBadgeText.textContent = `新版本 ${formatVersionTag(info.latestVersion)}`;
    updateBadge.hidden = false;
  } else {
    updateBadge.hidden = true;
  }

  syncCheckUpdateButton();
  syncUpdateSheetView();
}

async function syncNativeAppVersion() {
  try {
    const ver = (await getVersion()).trim();
    if (!ver) return;
    nativeAppVersion = ver;
    if (updateInfo) {
      updateInfo.currentVersion = ver;
    }
    appVersionText.textContent = formatVersionTag(ver);
    syncUpdateSheetView();
  } catch {
    // keep compile-time fallback
  }
}

async function checkAppUpdate(interactive: boolean) {
  if (updateCheckBusy) return;
  applyPlatformCopy();

if (IS_BROWSER_DEMO) {
    updateCheckBusy = true;
    syncCheckUpdateButton();
    await new Promise((resolve) => window.setTimeout(resolve, 260));
    updateCheckBusy = false;
    renderUpdateInfo(DEMO_UPDATE_INFO);
    if (interactive) {
      openSheet("update");
    }
    return;
  }

  if (interactive) {
    updateCheckBusy = true;
    syncCheckUpdateButton();
  }

  try {
    const info = await invoke<UpdateInfo>("check_app_update");
    updateCheckBusy = false;
    renderUpdateInfo(info);
    if (interactive) {
      if (info.hasUpdate) {
        openSheet("update");
      } else {
        showMessage(`当前已是最新版本 ${formatVersionTag(info.currentVersion)}`);
      }
    }
  } catch (error) {
    updateCheckBusy = false;
    syncCheckUpdateButton();
    if (interactive) {
      showMessage(String(error), true);
    }
  }
}

async function load() {
  if (IS_BROWSER_DEMO) return;
  try {
    const [folders, localEndpoint, readOnly] = await Promise.all([
      invoke<string[]>("list_authorized_directories"),
      invoke<string>("get_mcp_endpoint"),
      invoke<boolean>("get_read_only_mode"),
    ]);
    renderFolders(folders);
    currentLocalEndpoint = localEndpoint;
    syncEndpointDisplay();
    renderReadOnlyMode(readOnly);
    showMessage("运行中", false, true);
  } catch (error) {
    showMessage(String(error), true);
  }

  await Promise.all([refreshOAuthClients(), refreshRequestLogs()]);
}

async function refreshTunnelStatus() {
  if (IS_BROWSER_DEMO) return;
  try {
    const status = await invoke<TunnelStatus>("get_tunnel_status");
    if (!tunnelBusy) renderTunnelStatus(status);
  } catch (error) {
    setTunnelErrorText(String(error));
  }
}

async function changeTunnel(
  command: string,
  config?: SelfHostedConfig | CloudflareNamedConfig,
): Promise<boolean> {
  const wasReconnecting = tunnelReconnecting;
  applyPlatformCopy();

if (IS_BROWSER_DEMO) {
    if (command === "stop_tunnel") {
      renderTunnelStatus({ connected: false, provider: null, endpoint: null, error: null });
      showMessage(wasReconnecting ? "已取消自动重连" : "已断开远程隧道");
      return true;
    }
    const providerMap: Record<string, string> = {
      start_cloudflare_quick_tunnel: "Cloudflare 临时隧道",
      start_hosted_tunnel: "localhost.run",
      start_cloudflare_named_tunnel: "Cloudflare 固定域名",
      start_self_hosted_tunnel: "自备服务器",
    };
    const domain =
      config && "domain" in config && config.domain
        ? config.domain
        : "misty-meadow-8492.trycloudflare.com";
    renderTunnelStatus({
      connected: true,
      provider: providerMap[command] ?? "Cloudflare 临时隧道",
      endpoint: `https://${domain}/mcp`,
      error: null,
    });
    closeSheet();
    showMessage("已连接公网隧道");
    return true;
  }

  tunnelBusy = true;
  updateTunnelButtons();
  tunnelStatusLabel.textContent =
    command === "stop_tunnel"
      ? wasReconnecting
        ? "正在取消自动重连…"
        : "正在断开公网隧道…"
      : "正在建立公网隧道…";
  tunnelStatusLabel.dataset.state = "";
  setTunnelErrorText(null);

  try {
    if (command === "start_cloudflare_quick_tunnel") {
      showMessage("正在申请 Cloudflare 临时域名并等待 DNS 生效（首次约需 10–25 秒）…", false, true);
    }
    const args = config !== undefined ? { config } : undefined;
    const status = await invoke<TunnelStatus>(command, args);
    renderTunnelStatus(status);
    if (
      command === "start_cloudflare_quick_tunnel" ||
      command === "start_cloudflare_named_tunnel"
    ) {
      void refreshCloudflaredStatus();
    }
    if (command === "stop_tunnel") {
      showMessage(wasReconnecting ? "已取消自动重连" : "已断开远程隧道");
      return true;
    }
    if (status.connected && !status.error) {
      closeSheet();
      showMessage("公网隧道已连接");
      return true;
    }
    if (command === "start_cloudflare_quick_tunnel") {
      showMessage("运行中", false, true);
    }
    return false;
  } catch (error) {
    try {
      const status = await invoke<TunnelStatus>("get_tunnel_status");
      renderTunnelStatus(status);
    } catch {
      // Keep existing UI state if fallback status check also fails
    }
    if (
      command === "start_cloudflare_quick_tunnel" ||
      command === "start_cloudflare_named_tunnel"
    ) {
      void refreshCloudflaredStatus();
    }
    if (command === "start_cloudflare_quick_tunnel") {
      showMessage("运行中", false, true);
    }
    setTunnelErrorText(String(error));
    return false;
  } finally {
    tunnelBusy = false;
    updateTunnelButtons();
  }
}

/* === Event Wiring === */
for (const btn of tabButtons) {
  btn.addEventListener("click", () => {
    const tab = btn.dataset.tab as TabId | undefined;
    if (tab) switchTab(tab);
  });
}

openTunnelTabButton.addEventListener("click", () => {
  switchTab("tunnel");
});

async function handleCopyLocalEndpoint() {
  if (!currentLocalEndpoint) return;
  try {
    await copyToClipboard(currentLocalEndpoint);
    showMessage("本机 MCP 地址已复制");
  } catch (error) {
    showMessage(String(error), true);
  }
}

localEndpointTrigger.addEventListener("click", () => {
  void handleCopyLocalEndpoint();
});

copyLocalEndpointButton.addEventListener("click", () => {
  void handleCopyLocalEndpoint();
});

copyDirectEndpointButton.addEventListener("click", async () => {
  const baseEndpoint = (remoteEndpoint.textContent ?? "").trim();
  if (!baseEndpoint) return;
  try {
    const key = await ensureAccessKey();
    const separator = baseEndpoint.includes("?") ? "&" : "?";
    const directEndpoint = `${baseEndpoint}${separator}secret-key=${encodeURIComponent(key)}`;
    await copyToClipboard(directEndpoint);
    showMessage("免密直连地址已复制（适用 ChatGPT No Auth / Gemini）");
  } catch (error) {
    showMessage(String(error), true);
  }
});

copyRemoteEndpointButton.addEventListener("click", async () => {
  try {
    await copyToClipboard(remoteEndpoint.textContent ?? "");
    showMessage("公网 MCP 地址已复制");
  } catch (error) {
    showMessage(String(error), true);
  }
});

addFolderButton.addEventListener("click", () => {
  void handleChooseFolder();
});

readOnlyToggle.addEventListener("click", async () => {
  readOnlyToggle.disabled = true;
  try {
    const applied = IS_BROWSER_DEMO
      ? !readOnlyMode
      : await invoke<boolean>("set_read_only_mode", { readOnly: !readOnlyMode });
    renderReadOnlyMode(applied);
    showMessage(applied ? "已开启只读保护模式" : "已关闭只读保护模式");
  } catch (error) {
    showMessage(String(error), true);
  } finally {
    readOnlyToggle.disabled = false;
  }
});

openCfSheetButton.addEventListener("click", () => {
  openSheet("cf");
});

openSshSheetButton.addEventListener("click", () => {
  openSheet("ssh");
});

for (const closeEl of document.querySelectorAll<HTMLElement>("[data-close-sheet]")) {
  closeEl.addEventListener("click", () => {
    closeSheet();
  });
}

(Object.keys(sheetBackdrops) as SheetId[]).forEach((sheetId) => {
  const backdrop = sheetBackdrops[sheetId];
  backdrop.addEventListener("mousedown", (event) => {
    if (event.target === backdrop) {
      closeSheet();
    }
  });
});

window.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && activeSheet) {
    event.preventDefault();
    closeSheet();
  }
});

startHostedTunnelButton.addEventListener("click", () => {
  void changeTunnel("start_hosted_tunnel");
});

startCfQuickButton.addEventListener("click", () => {
  void changeTunnel("start_cloudflare_quick_tunnel");
});

quickCfNamedButton.addEventListener("click", async () => {
  await changeTunnel("start_cloudflare_named_tunnel", {
    domain: cfSavedDomain,
    token: "",
  });
  await refreshCloudflareNamedConfig();
});

quickSelfHostedButton.addEventListener("click", () => {
  void changeTunnel("start_self_hosted_tunnel", selfHostedSaved);
});

cfNamedForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const ok = await changeTunnel("start_cloudflare_named_tunnel", {
    domain: cfDomainInput.value,
    token: cfTokenInput.value,
  });
  if (ok) {
    cfTokenInput.value = "";
    await refreshCloudflareNamedConfig();
  }
});

selfHostedForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const payload: SelfHostedConfig = {
    sshHost: sshHostInput.value,
    sshUser: sshUserInput.value,
    sshPort: sshPortInput.valueAsNumber,
    remotePort: remotePortInput.valueAsNumber,
    domain: publicDomainInput.value,
  };
  const ok = await changeTunnel("start_self_hosted_tunnel", payload);
  if (ok) {
    selfHostedSaved = { ...payload };
    updateCustomProviderSummaries();
  }
});

for (const input of [publicDomainInput, remotePortInput]) {
  input.addEventListener("input", updateCaddyConfig);
}

copyCaddyConfigButton.addEventListener("click", async () => {
  try {
    await copyToClipboard(caddyConfig.textContent ?? "");
    showMessage("Caddy 配置片段已复制");
  } catch (error) {
    showMessage(String(error), true);
  }
});

stopTunnelButton.addEventListener("click", () => {
  void changeTunnel("stop_tunnel");
});

toggleKeyButton.addEventListener("click", async () => {
  try {
    const key = await ensureAccessKey();
    keyIsVisible = !keyIsVisible;
    accessKey.textContent = keyIsVisible ? key : MASKED_ACCESS_KEY;
    toggleKeyButton.textContent = keyIsVisible ? "隐藏" : "显示";
  } catch (error) {
    showMessage(String(error), true);
  }
});

copyKeyButton.addEventListener("click", async () => {
  try {
    const key = await ensureAccessKey();
    await copyToClipboard(key);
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
    revealedKey = IS_BROWSER_DEMO
      ? "sfmcp_live_4z8wB1cM7qP9xK2vR5nJ"
      : await invoke<string>("rotate_access_key");
    keyIsVisible = true;
    accessKey.textContent = revealedKey;
    toggleKeyButton.textContent = "隐藏";
    showMessage("访问密钥已重置");
  } catch (error) {
    showMessage(String(error), true);
  } finally {
    rotateKeyButton.disabled = false;
  }
});

revokeAllOAuthButton.addEventListener("click", async () => {
  if (!window.confirm("撤销后，所有已授权客户端都需要重新登录批准。继续吗？")) {
    return;
  }

  oauthActionBusy = true;
  revokeAllOAuthButton.disabled = true;
  try {
    applyPlatformCopy();

if (IS_BROWSER_DEMO) {
      oauthActionBusy = false;
      renderOAuthClients([]);
      showMessage("已撤销全部客户端授权");
      return;
    }
    const revokedCount = await invoke<number>("revoke_all_oauth_clients");
    oauthActionBusy = false;
    await refreshOAuthClients(true);
    showMessage(`已撤销全部授权（${revokedCount} 项）`);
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
    if (!IS_BROWSER_DEMO) {
      await invoke<void>("clear_request_logs");
    }
    renderRequestLogs([]);
    showMessage("已清空访问记录");
  } catch (error) {
    showMessage(String(error), true);
  } finally {
    clearLogsButton.disabled = false;
  }
});

autostartToggle.addEventListener("click", async () => {
  autostartToggle.disabled = true;
  const nextEnabled = !appPreferences.launchAtLogin;
  try {
    const updated = IS_BROWSER_DEMO
      ? { ...appPreferences, launchAtLogin: nextEnabled }
      : await invoke<AppPreferences>("set_launch_at_login", { enabled: nextEnabled });
    renderAppPreferences(updated);
    showMessage(updated.launchAtLogin ? "已开启开机自动启动" : "已关闭开机自动启动");
  } catch (error) {
    showMessage(String(error), true);
  } finally {
    autostartToggle.disabled = false;
  }
});

hideDockToggle.addEventListener("click", async () => {
  hideDockToggle.disabled = true;
  const nextEnabled = !appPreferences.hideDockOnClose;
  try {
    const updated = IS_BROWSER_DEMO
      ? { ...appPreferences, hideDockOnClose: nextEnabled }
      : await invoke<AppPreferences>("set_hide_dock_on_close", { enabled: nextEnabled });
    renderAppPreferences(updated);
    showMessage(
      updated.hideDockOnClose
        ? IS_WINDOWS
          ? "已开启纯托盘驻留模式"
          : "已开启纯菜单栏模式"
        : IS_WINDOWS
          ? "已恢复显示任务栏图标"
          : "已恢复显示 Dock 图标",
    );
  } catch (error) {
    showMessage(String(error), true);
  } finally {
    hideDockToggle.disabled = false;
  }
});

installCloudflaredButton.addEventListener("click", async () => {
  if (cloudflaredBusy) return;
  cloudflaredBusy = true;
  renderCloudflaredStatus(cloudflaredStatus);
  showMessage("正在下载官方 Cloudflare 隧道组件…", false, true);
  try {
    const status = IS_BROWSER_DEMO
      ? await new Promise<CloudflaredStatus>((resolve) =>
          window.setTimeout(
            () =>
              resolve({
                installed: true,
                path: "/Users/kingston/Library/Application Support/com.kingston.share-file-mcp/bin/cloudflared",
                managed: true,
              }),
            420,
          ),
        )
      : await invoke<CloudflaredStatus>("install_cloudflared");
    cloudflaredBusy = false;
    renderCloudflaredStatus(status);
    showMessage("Cloudflare 隧道组件已就绪");
  } catch (error) {
    cloudflaredBusy = false;
    renderCloudflaredStatus(cloudflaredStatus);
    showMessage(String(error), true);
  }
});

checkUpdateButton.addEventListener("click", () => {
  if (updateInfo?.hasUpdate) {
    openSheet("update");
    return;
  }
  void checkAppUpdate(true);
});

updateBadge.addEventListener("click", () => {
  if (updateInfo?.hasUpdate) {
    openSheet("update");
  }
});

openReleaseUrlButton.addEventListener("click", async () => {
  if (!updateInfo?.releaseUrl) return;
  try {
    await openExternalUrl(updateInfo.releaseUrl);
  } catch (error) {
    showMessage(String(error), true);
  }
});

downloadUpdateButton.addEventListener("click", async () => {
  if (!updateInfo || updateDownloadBusy) return;

  if (!updateInfo.assetUrl || !updateInfo.assetName) {
    try {
      await openExternalUrl(updateInfo.releaseUrl);
      closeSheet();
    } catch (error) {
      updateSheetError.textContent = String(error);
      updateSheetError.hidden = false;
    }
    return;
  }

  updateDownloadBusy = true;
  updateSheetError.hidden = true;
  updateSheetError.textContent = "";
  syncUpdateSheetView();

  try {
    const result = IS_BROWSER_DEMO
      ? await new Promise<UpdateDownloadResult>((resolve) =>
          window.setTimeout(
            () =>
              resolve({
                filePath: `/Users/kingston/Downloads/${updateInfo?.assetName ?? "ShareFileMCP.dmg"}`,
                sha256Verified: true,
              }),
            480,
          ),
        )
      : await invoke<UpdateDownloadResult>("download_app_update", {
          assetUrl: updateInfo.assetUrl,
          assetName: updateInfo.assetName,
          sha256Url: updateInfo.sha256Url,
        });
    updateDownloadBusy = false;
    syncUpdateSheetView();
    closeSheet();
    showMessage(
      result.sha256Verified
        ? IS_WINDOWS
          ? "已下载并通过 SHA-256 校验，已在资源管理器中定位安装包"
          : "已下载并通过 SHA-256 校验，已在访达中定位安装包"
        : IS_WINDOWS
          ? "安装包已下载并在资源管理器中定位"
          : "安装包已下载并在访达中定位",
    );
  } catch (error) {
    updateDownloadBusy = false;
    syncUpdateSheetView();
    updateSheetError.textContent = String(error);
    updateSheetError.hidden = false;
  }
});

/* === Runtime Initialization (Strict Tauri vs Browser-Only Preview Guard) === */
function initBrowserDemoPreview() {
  if (IS_TAURI_RUNTIME || !IS_BROWSER_DEMO || !BROWSER_DEMO_PARAMS) return;

  const theme = BROWSER_DEMO_PARAMS.get("theme");
  if (theme === "dark" || theme === "light") {
    document.documentElement.dataset.theme = theme;
  }

  const tab = BROWSER_DEMO_PARAMS.get("tab");
  if (tab === "folders" || tab === "tunnel" || tab === "security" || tab === "settings") {
    switchTab(tab);
  }

  currentLocalEndpoint = "http://127.0.0.1:54128/mcp";
  renderFolders([
    "/Users/kingston/Documents/Specs",
    "/Users/kingston/Developer/share-notes",
    "/Users/kingston/Desktop/Design-Assets",
  ]);
  renderReadOnlyMode(true);
  renderAppPreferences({
    launchAtLogin: true,
    hideDockOnClose: false,
  });

  const cfMode = BROWSER_DEMO_PARAMS.get("cf");
  if (cfMode === "missing") {
    renderCloudflaredStatus({
      installed: false,
      path: null,
      managed: false,
    });
  } else if (cfMode === "system") {
    renderCloudflaredStatus({
      installed: true,
      path: "/opt/homebrew/bin/cloudflared",
      managed: false,
    });
  } else {
    renderCloudflaredStatus({
      installed: true,
      path: "/Users/kingston/Library/Application Support/com.kingston.share-file-mcp/bin/cloudflared",
      managed: true,
    });
  }

  const sheet = BROWSER_DEMO_PARAMS.get("sheet");
  const hasDemoUpdate = BROWSER_DEMO_PARAMS.get("update") === "1" || sheet === "update";
  renderUpdateInfo(
    hasDemoUpdate
      ? DEMO_UPDATE_INFO
      : {
          ...DEMO_UPDATE_INFO,
          latestVersion: "0.2.1",
          hasUpdate: false,
        },
  );

  applyCloudflareNamedConfigView({
    domain: "files.kingston.dev",
    hasToken: true,
  });
  applySelfHostedConfigView({
    sshHost: "edge.kingston.dev",
    sshUser: "deploy",
    sshPort: 22,
    domain: "mcp.kingston.dev",
    remotePort: 18273,
  });

  const isReconnecting = BROWSER_DEMO_PARAMS.get("reconnecting") === "1";
  const isConnected = BROWSER_DEMO_PARAMS.get("connected") === "1";
  if (isReconnecting) {
    renderTunnelStatus({
      connected: false,
      reconnecting: true,
      provider: "Cloudflare 临时隧道",
      endpoint: null,
      error: "隧道连接意外中断，3 秒后尝试第 2 次自动重连…",
    });
  } else if (isConnected) {
    renderTunnelStatus({
      connected: true,
      provider: "Cloudflare 临时隧道",
      endpoint: "https://misty-meadow-8492.trycloudflare.com/mcp",
      error: null,
    });
  } else {
    renderTunnelStatus({
      connected: false,
      provider: null,
      endpoint: null,
      error: null,
    });
  }

  renderOAuthClients([
    {
      clientId: "claude_mcp_94f8a21c3b",
      clientName: "Claude Desktop",
      redirectUris: ["https://claude.ai/api/mcp/auth_callback"],
      activeSessions: 2,
      lastExpiresAt: null,
    },
    {
      clientId: "chatgpt_conn_72d19e4a",
      clientName: "ChatGPT Connector",
      redirectUris: ["https://chatgpt.com/connector_platform_oauth_redirect"],
      activeSessions: 1,
      lastExpiresAt: null,
    },
  ]);

  const baseTs = Math.floor(new Date(2026, 11, 17, 18, 44, 51).getTime() / 1000);
  renderRequestLogs([
    { timestamp: baseTs, method: "POST", path: "/mcp", status: 200 },
    { timestamp: baseTs - 14, method: "POST", path: "/mcp", status: 200 },
    { timestamp: baseTs - 49, method: "GET", path: "/.well-known/oauth-authorization-server", status: 200 },
    { timestamp: baseTs - 93, method: "POST", path: "/mcp", status: 401 },
  ]);

  showMessage("运行中", false, true);

  if (sheet === "cf" || sheet === "ssh" || sheet === "update") {
    openSheet(sheet);
  }
}

applyPlatformCopy();

if (IS_BROWSER_DEMO) {
  initBrowserDemoPreview();
} else {
  void listen<boolean>("read-only-changed", (event) => {
    renderReadOnlyMode(event.payload);
    showMessage(event.payload ? "已开启只读保护模式" : "已关闭只读保护模式");
  });

  void listen<AppPreferences>("preferences-changed", (event) => {
    renderAppPreferences(event.payload);
  });

  void listen<UpdateInfo>("update-checked", (event) => {
    renderUpdateInfo(event.payload);
    if (event.payload.hasUpdate) {
      openSheet("update");
    } else {
      showMessage(`当前已是最新版本 ${formatVersionTag(event.payload.currentVersion)}`);
    }
  });

  void listen<TunnelStatus>("tunnel-changed", (event) => {
    const wasConnected = tunnelConnected;
    const wasReconnecting = tunnelReconnecting;
    renderTunnelStatus(event.payload);
    if (wasReconnecting && event.payload.connected) {
      showMessage("公网隧道已恢复连接");
    } else if (
      (wasConnected || wasReconnecting) &&
      !event.payload.connected &&
      !event.payload.reconnecting &&
      !event.payload.error
    ) {
      showMessage("已断开远程隧道");
    }
  });

  window.setInterval(() => {
    if ((tunnelConnected || tunnelReconnecting) && !tunnelBusy) {
      void refreshTunnelStatus();
    }
    if (document.visibilityState === "visible") {
      if (!oauthActionBusy) {
        void refreshOAuthClients();
      }
      void refreshRequestLogs();
    }
  }, 5000);

  window.setTimeout(() => {
    void checkAppUpdate(false);
  }, 2000);

  void syncNativeAppVersion();
  void load();
  void refreshTunnelStatus();
  void refreshCloudflareNamedConfig();
  void refreshSelfHostedConfig();
  void refreshAppPreferences();
  void refreshCloudflaredStatus();
}
