import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";

const folderList = document.querySelector<HTMLUListElement>("#folder-list")!;
const addFolderButton = document.querySelector<HTMLButtonElement>("#add-folder")!;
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
let revealedKey = "";
let keyIsVisible = false;
let tunnelConnected = false;
let tunnelBusy = false;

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

function showMessage(text: string, isError = false) {
  message.textContent = text;
  message.dataset.state = isError ? "error" : "";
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
        const folders = await invoke<string[]>("remove_authorized_directory", { path });
        renderFolders(folders);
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
  startHostedTunnelButton.disabled = tunnelBusy || tunnelConnected;
  startSelfHostedButton.disabled = tunnelBusy || tunnelConnected;
  stopTunnelButton.disabled = tunnelBusy;
}

function updateCaddyConfig() {
  const domain = publicDomainInput.value.trim() || "files.example.com";
  const port = remotePortInput.value || "18273";
  caddyConfig.textContent = `${domain} {\n    reverse_proxy 127.0.0.1:${port}\n}`;
}

async function load() {
  try {
    const [folders, localEndpoint] = await Promise.all([
      invoke<string[]>("list_authorized_directories"),
      invoke<string>("get_mcp_endpoint"),
    ]);
    renderFolders(folders);
    endpoint.textContent = localEndpoint;
    showMessage("MCP 服务正在本机运行");
  } catch (error) {
    showMessage(String(error), true);
  }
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
}, 5000);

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

async function changeTunnel(command: string, config?: SelfHostedConfig) {
  tunnelBusy = true;
  updateTunnelButtons();
  tunnelStatusLabel.textContent = command === "stop_tunnel" ? "正在断开…" : "正在连接…";
  tunnelError.textContent = "";
  try {
    renderTunnelStatus(await invoke<TunnelStatus>(command, { config }));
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

void load();
void refreshTunnelStatus();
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
