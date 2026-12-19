// SPDX-License-Identifier: GPL-3.0-or-later
// Popup UI: vault onboarding/unlock, site match autofill, search, save login,
// TOTP copy and encrypted backup export/import.

import { base64ToBytes, bytesToBase64 } from "./shared/base64";
import { applyTheme, isTheme, loadTheme, saveTheme } from "./shared/theme";
import type {
  ApiResult,
  BackgroundRequest,
  CandidateView,
  CreateResponse,
  DesktopBridgeStatus,
  DesktopBridgeSyncResult,
  FillResult,
  ItemSummary,
  LoginCredentials,
  LoginMatch,
  PasskeyView,
  StatusData,
  Theme,
  VaultSummary,
} from "./shared/types";

const api: any = (globalThis as any).browser ?? (globalThis as any).chrome;
const storage = api.storage.local;

function byId<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (!node) throw new Error(`missing element #${id}`);
  return node as T;
}

const themeSelect = byId<HTMLSelectElement>("theme-select");
const vaultLabel = byId<HTMLSpanElement>("vault-label");
const screens = {
  loading: byId<HTMLElement>("screen-loading"),
  setup: byId<HTMLElement>("screen-setup"),
  locked: byId<HTMLElement>("screen-locked"),
  vault: byId<HTMLElement>("screen-vault"),
} as const;
const toast = byId<HTMLDivElement>("toast");

const createForm = byId<HTMLFormElement>("create-form");
const createName = byId<HTMLInputElement>("create-name");
const createPassphrase = byId<HTMLInputElement>("create-passphrase");
const createPassphraseConfirm = byId<HTMLInputElement>("create-passphrase-confirm");
const createError = byId<HTMLParagraphElement>("create-error");
const recoveryPanel = byId<HTMLDivElement>("recovery-panel");
const recoveryCode = byId<HTMLElement>("recovery-code");
const copyRecovery = byId<HTMLButtonElement>("copy-recovery");
const confirmRecovery = byId<HTMLButtonElement>("confirm-recovery");

const unlockForm = byId<HTMLFormElement>("unlock-form");
const unlockPassphrase = byId<HTMLInputElement>("unlock-passphrase");
const unlockError = byId<HTMLParagraphElement>("unlock-error");

const vaultName = byId<HTMLElement>("vault-name");
const lockButton = byId<HTMLButtonElement>("lock-button");
const siteInfo = byId<HTMLDivElement>("site-info");
const candidatePanel = byId<HTMLDivElement>("candidate-panel");
const candidateUsername = byId<HTMLDivElement>("candidate-username");
const candidateTitle = byId<HTMLInputElement>("candidate-title");
const candidateError = byId<HTMLParagraphElement>("candidate-error");
const saveCandidateButton = byId<HTMLButtonElement>("save-candidate");
const dismissCandidateButton = byId<HTMLButtonElement>("dismiss-candidate");
const bridgeStatusNode = byId<HTMLDivElement>("bridge-status");
const bridgeErrorNode = byId<HTMLParagraphElement>("bridge-error");
const bridgeCheckButton = byId<HTMLButtonElement>("bridge-check");
const bridgeSyncButton = byId<HTMLButtonElement>("bridge-sync");
const matchesList = byId<HTMLUListElement>("matches-list");
const noMatches = byId<HTMLParagraphElement>("no-matches");
const saveForm = byId<HTMLFormElement>("save-form");
const saveTitle = byId<HTMLInputElement>("save-title");
const saveUsername = byId<HTMLInputElement>("save-username");
const savePassword = byId<HTMLInputElement>("save-password");
const saveTotp = byId<HTMLInputElement>("save-totp");
const saveError = byId<HTMLParagraphElement>("save-error");
const searchInput = byId<HTMLInputElement>("search-input");
const itemsList = byId<HTMLUListElement>("items-list");
const exportBackup = byId<HTMLButtonElement>("export-backup");
const platformNote = byId<HTMLElement>("platform-note");
const passkeysList = byId<HTMLUListElement>("passkeys-list");
const passkeyItemSelect = byId<HTMLSelectElement>("passkey-item");
const addPasskeyForm = byId<HTMLFormElement>("add-passkey-form");
const passkeyRp = byId<HTMLInputElement>("passkey-rp");
const passkeyUsername = byId<HTMLInputElement>("passkey-username");
const passkeyCredentialId = byId<HTMLInputElement>("passkey-credential-id");
const passkeyPrivateKey = byId<HTMLInputElement>("passkey-private-key");
const passkeyUserHandle = byId<HTMLInputElement>("passkey-user-handle");
const passkeyAlgorithm = byId<HTMLInputElement>("passkey-algorithm");
const passkeySignCount = byId<HTMLInputElement>("passkey-sign-count");
const passkeyTransports = byId<HTMLInputElement>("passkey-transports");
const addPasskeyError = byId<HTMLParagraphElement>("add-passkey-error");

let currentTabId: number | undefined;
let currentTabUrl: string | undefined;
let pendingRecoverySummary: VaultSummary | null = null;
let currentMatches: LoginMatch[] = [];
let matchDeadlines = new Map<string, number>();
let refreshTimer: number | undefined;
let countdownTimer: number | undefined;
let refreshingMatches = false;
let toastTimer: number | undefined;

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  if (typeof error === "string" && error) return error;
  return "Unbekannter Fehler";
}

function showToast(message: string): void {
  toast.textContent = message;
  toast.hidden = false;
  if (toastTimer !== undefined) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    toast.hidden = true;
  }, 3500);
}

function showError(node: HTMLElement, message: string): void {
  node.textContent = message;
  node.hidden = false;
}

function hideError(node: HTMLElement): void {
  node.textContent = "";
  node.hidden = true;
}

function showScreen(name: keyof typeof screens): void {
  for (const [key, section] of Object.entries(screens)) {
    section.hidden = key !== name;
  }
}

async function send<T>(request: BackgroundRequest): Promise<T> {
  const response = (await api.runtime.sendMessage(request)) as ApiResult<T> | undefined;
  if (!response || typeof response !== "object") {
    throw new Error("Keine Antwort vom Hintergrunddienst");
  }
  if (!response.ok) throw new Error(response.error || "Anfrage fehlgeschlagen");
  return response.data;
}

function isHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

async function copyText(text: string, clearAfterMs = 0): Promise<void> {
  if (!text) {
    showToast("Nichts zu kopieren");
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    showToast(clearAfterMs > 0 ? "Kopiert – Zwischenablage wird best effort geleert" : "Kopiert");
    if (clearAfterMs > 0) {
      window.setTimeout(() => {
        void navigator.clipboard.writeText("").catch(() => undefined);
      }, clearAfterMs);
    }
  } catch {
    showToast("Kopieren nicht möglich");
  }
}

function makeButton(label: string, className: string, action: () => Promise<void>): HTMLButtonElement {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = label;
  button.className = className;
  button.addEventListener("click", () => {
    void action().catch((error) => showToast(errorMessage(error)));
  });
  return button;
}

function clearNode(node: HTMLElement): void {
  node.replaceChildren();
}

async function refreshActiveTab(): Promise<void> {
  const tabs = await api.tabs.query({ active: true, currentWindow: true });
  const tab = Array.isArray(tabs) ? tabs[0] : undefined;
  currentTabId = typeof tab?.id === "number" ? tab.id : undefined;
  currentTabUrl = typeof tab?.url === "string" ? tab.url : undefined;
}

function renderSiteInfo(): void {
  const url = currentTabUrl ?? "";
  const submit = saveForm.querySelector<HTMLButtonElement>("button[type=submit]");
  if (!currentTabId || !isHttpUrl(url)) {
    siteInfo.textContent = "Autofill ist nur auf http(s)-Seiten verfügbar.";
    if (submit) submit.disabled = true;
    return;
  }
  if (submit) submit.disabled = false;
  try {
    const parsed = new URL(url);
    siteInfo.textContent = `Aktuelle Seite: ${parsed.origin}`;
  } catch {
    siteInfo.textContent = "Aktuelle Seite ist ungültig.";
  }
}

function renderDesktopBridgeStatus(status: DesktopBridgeStatus): void {
  hideError(bridgeErrorNode);
  if (!status.hostInstalled) {
    bridgeStatusNode.textContent = "Native Host nicht installiert.";
    if (status.error) showError(bridgeErrorNode, status.error);
    return;
  }
  if (!status.desktopReachable || !status.desktop) {
    bridgeStatusNode.textContent = "Native Host installiert, Desktop-App nicht erreichbar.";
    if (status.error) showError(bridgeErrorNode, status.error);
    return;
  }
  const desktop = status.desktop;
  bridgeStatusNode.textContent = [
    `Desktop verbunden: ${desktop.vault_name ?? "kein Vault"}`,
    desktop.unlocked ? "entsperrt" : "gesperrt",
    `${desktop.items_count} Einträge`,
    `${desktop.devices_count} Geräte`,
    desktop.syncing ? "Synchronisation läuft" : null,
    desktop.last_sync && typeof desktop.last_sync === "object"
      ? `letzter Sync: ${(desktop.last_sync as { message?: string }).message ?? "ok"}`
      : null,
  ]
    .filter(Boolean)
    .join(" · ");
}

async function checkDesktopBridge(): Promise<void> {
  const status = await send<DesktopBridgeStatus>({ type: "bridgeStatus" });
  renderDesktopBridgeStatus(status);
}

function hideCandidatePanel(): void {
  candidatePanel.hidden = true;
  candidateUsername.textContent = "";
  candidateTitle.value = "";
  hideError(candidateError);
}

async function loadCandidate(): Promise<void> {
  if (currentTabId === undefined || !isHttpUrl(currentTabUrl ?? "")) {
    hideCandidatePanel();
    return;
  }
  const candidate = await send<CandidateView | null>({
    type: "getCandidate",
    tabId: currentTabId,
  });
  if (!candidate) {
    hideCandidatePanel();
    return;
  }
  hideError(candidateError);
  candidateUsername.textContent = `Benutzername: ${candidate.username || "(leer)"}`;
  candidatePanel.hidden = false;
}

function renderMatches(): void {
  clearNode(matchesList);
  matchDeadlines = new Map();
  noMatches.hidden = currentMatches.length > 0;
  for (const match of currentMatches) {
    const li = document.createElement("li");
    const head = document.createElement("div");
    head.className = "item-head";
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = match.title;
    head.appendChild(title);
    if (match.totp) {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = "TOTP";
      head.appendChild(badge);
    }
    li.appendChild(head);

    const user = document.createElement("div");
    user.className = "muted";
    user.textContent = match.username || "(kein Benutzername)";
    li.appendChild(user);

    if (match.totp) {
      const totpRow = document.createElement("div");
      totpRow.className = "row";
      const code = document.createElement("span");
      code.className = "totp";
      code.textContent = match.totp.code;
      const countdown = document.createElement("span");
      countdown.className = "muted";
      countdown.dataset.countdownFor = match.id;
      countdown.textContent = `noch ${match.totp.seconds_remaining} s`;
      totpRow.append(code, countdown);
      li.appendChild(totpRow);
      matchDeadlines.set(match.id, Date.now() + match.totp.seconds_remaining * 1000);
    }

    const actions = document.createElement("div");
    actions.className = "row";
    actions.appendChild(
      makeButton("Ausfüllen", "primary small", async () => {
        if (currentTabId === undefined) throw new Error("Kein aktiver Tab");
        const result = await send<FillResult>({
          type: "fill",
          tabId: currentTabId,
          itemId: match.id,
        });
        if (result.filled) {
          showToast("Zugangsdaten eingefügt");
        } else {
          showToast(`Nicht ausgefüllt (${result.reason ?? "kein Passwortfeld"})`);
        }
      }),
    );
    actions.appendChild(
      makeButton("Benutzer kopieren", "small", async () => {
        const credentials = await send<LoginCredentials>({
          type: "credentials",
          itemId: match.id,
        });
        await copyText(credentials.username);
      }),
    );
    actions.appendChild(
      makeButton("Passwort kopieren", "small", async () => {
        const credentials = await send<LoginCredentials>({
          type: "credentials",
          itemId: match.id,
        });
        await copyText(credentials.password, 30_000);
      }),
    );
    if (match.totp) {
      actions.appendChild(
        makeButton("TOTP kopieren", "small", async () => {
          const credentials = await send<LoginCredentials>({
            type: "credentials",
            itemId: match.id,
          });
          await copyText(credentials.totp?.code ?? "", 30_000);
        }),
      );
    }
    li.appendChild(actions);
    matchesList.appendChild(li);
  }
}

async function loadMatches(): Promise<void> {
  if (refreshingMatches) return;
  if (currentTabId === undefined || !isHttpUrl(currentTabUrl ?? "")) {
    currentMatches = [];
    renderMatches();
    return;
  }
  refreshingMatches = true;
  try {
    currentMatches = await send<LoginMatch[]>({ type: "match", tabId: currentTabId });
    renderMatches();
  } catch (error) {
    showToast(errorMessage(error));
  } finally {
    refreshingMatches = false;
  }
}

function renderPasskeyItemOptions(items: ItemSummary[]): void {
  const previous = passkeyItemSelect.value;
  clearNode(passkeyItemSelect);
  for (const item of items) {
    if (item.kind !== "login") continue;
    const option = document.createElement("option");
    option.value = item.id;
    option.textContent = `${item.title || "(ohne Titel)"}${item.username ? ` · ${item.username}` : ""}`;
    passkeyItemSelect.appendChild(option);
  }
  if (previous && Array.from(passkeyItemSelect.options).some((option) => option.value === previous)) {
    passkeyItemSelect.value = previous;
  }
}

function renderPasskeys(passkeys: PasskeyView[]): void {
  clearNode(passkeysList);
  if (passkeys.length === 0) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "Keine Passkeys gespeichert.";
    passkeysList.appendChild(li);
    return;
  }
  for (const passkey of passkeys) {
    const li = document.createElement("li");
    const head = document.createElement("div");
    head.className = "item-head";
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = passkey.rp_id;
    const algorithm = document.createElement("span");
    algorithm.className = "badge";
    algorithm.textContent = passkey.algorithm === -7 ? "ES256" : `Alg ${passkey.algorithm}`;
    head.append(title, algorithm);
    li.appendChild(head);

    const details = document.createElement("div");
    details.className = "muted";
    details.textContent = [
      passkey.username ? `Benutzer: ${passkey.username}` : "ohne Benutzername",
      `Login: ${passkey.item_title || "(ohne Titel)"}`,
      `Credential: ${passkey.credential_id.slice(0, 16)}…`,
      `Counter: ${passkey.sign_count}`,
      passkey.transports.length > 0 ? `Transports: ${passkey.transports.join(", ")}` : null,
    ]
      .filter(Boolean)
      .join(" · ");
    li.appendChild(details);

    const actions = document.createElement("div");
    actions.className = "row";
    actions.appendChild(
      makeButton("Entfernen", "small danger", async () => {
        if (!window.confirm(`Passkey für „${passkey.rp_id}“ entfernen?`)) return;
        const updated = await send<PasskeyView[]>({
          type: "removePasskey",
          itemId: passkey.item_id,
          index: passkey.index,
        });
        renderPasskeys(updated);
        await loadItems(searchInput.value);
        showToast("Passkey entfernt");
      }),
    );
    li.appendChild(actions);
    passkeysList.appendChild(li);
  }
}

async function loadPasskeys(): Promise<void> {
  const passkeys = await send<PasskeyView[]>({ type: "listPasskeys" });
  renderPasskeys(passkeys);
}

function renderItems(items: ItemSummary[]): void {
  renderPasskeyItemOptions(items);
  clearNode(itemsList);
  if (items.length === 0) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "Keine Einträge gefunden.";
    itemsList.appendChild(li);
    return;
  }
  for (const item of items) {
    const li = document.createElement("li");
    const head = document.createElement("div");
    head.className = "item-head";
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = item.title || "(ohne Titel)";
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent =
      item.kind === "login"
        ? "Login"
        : item.kind === "secure_note"
          ? "Notiz"
          : item.kind === "card"
            ? "Karte"
            : "Identität";
    head.append(title, badge);
    if (item.kind === "login" && item.passkey_count > 0) {
      const passkeyBadge = document.createElement("span");
      passkeyBadge.className = "badge";
      passkeyBadge.textContent = `${item.passkey_count} Passkey${item.passkey_count === 1 ? "" : "s"}`;
      head.appendChild(passkeyBadge);
    }
    li.appendChild(head);

    if (item.username) {
      const user = document.createElement("div");
      user.className = "muted";
      user.textContent = item.username;
      li.appendChild(user);
    }
    if (item.urls.length > 0) {
      const urls = document.createElement("div");
      urls.className = "muted";
      urls.textContent = item.urls.join(", ");
      li.appendChild(urls);
    }
    if (item.kind === "login") {
      const actions = document.createElement("div");
      actions.className = "row";
      actions.appendChild(
        makeButton("Benutzer kopieren", "small", async () => {
          const credentials = await send<LoginCredentials>({
            type: "credentials",
            itemId: item.id,
          });
          await copyText(credentials.username);
        }),
      );
      actions.appendChild(
        makeButton("Passwort kopieren", "small", async () => {
          const credentials = await send<LoginCredentials>({
            type: "credentials",
            itemId: item.id,
          });
          await copyText(credentials.password, 30_000);
        }),
      );
      if (item.has_totp) {
        actions.appendChild(
          makeButton("TOTP kopieren", "small", async () => {
            const credentials = await send<LoginCredentials>({
              type: "credentials",
              itemId: item.id,
            });
            await copyText(credentials.totp?.code ?? "", 30_000);
          }),
        );
      }
      li.appendChild(actions);
    }
    itemsList.appendChild(li);
  }
}

async function loadItems(query: string): Promise<void> {
  const items = await send<ItemSummary[]>({ type: "list", query });
  renderItems(items);
}

function stopVaultTimers(): void {
  if (refreshTimer !== undefined) window.clearInterval(refreshTimer);
  if (countdownTimer !== undefined) window.clearInterval(countdownTimer);
  refreshTimer = undefined;
  countdownTimer = undefined;
}

function startVaultTimers(): void {
  stopVaultTimers();
  refreshTimer = window.setInterval(() => {
    void loadMatches();
  }, 10_000);
  countdownTimer = window.setInterval(() => {
    let expired = false;
    for (const match of currentMatches) {
      if (!match.totp) continue;
      const deadline = matchDeadlines.get(match.id);
      if (deadline === undefined) continue;
      const remaining = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      document
        .querySelectorAll<HTMLElement>(`[data-countdown-for="${match.id}"]`)
        .forEach((node) => {
          node.textContent = `noch ${remaining} s`;
        });
      if (remaining <= 0) expired = true;
    }
    if (expired && !refreshingMatches) void loadMatches();
  }, 1000);
}

async function enterVault(summary: VaultSummary): Promise<void> {
  vaultLabel.textContent = `${summary.name} · ${summary.item_count} Einträge`;
  vaultName.textContent = summary.name;
  showScreen("vault");
  await refreshActiveTab();
  renderSiteInfo();
  await Promise.all([
    loadMatches(),
    loadItems(searchInput.value),
    loadPasskeys(),
    loadCandidate(),
    checkDesktopBridge().catch(() => undefined),
  ]);
  startVaultTimers();
}

function updatePlatformNote(): void {
  const isFirefox = String(api.runtime.getURL("")).startsWith("moz-extension://");
  platformNote.textContent = isFirefox
    ? "Firefox: Lokaler Vault ohne P2P-Sync (Desktop-Brücke folgt). Passkeys können gespeichert/verwaltet werden; kein Provider-Login für fremde Websites, da die Browser-API fehlt."
    : "Chrome: Lokaler Vault ohne P2P-Sync (Desktop-Brücke folgt). Passkey-Provider-Beta (nur ES256, ohne UV-Flag) ist in den Erweiterungseinstellungen zuschaltbar.";
}

async function handleImport(
  fileInput: HTMLInputElement,
  passphraseInput: HTMLInputElement,
  errorNode: HTMLElement,
  confirmReplace: boolean,
): Promise<void> {
  hideError(errorNode);
  const file = fileInput.files?.[0];
  if (!file) {
    showError(errorNode, "Bitte eine .safeky-Backup-Datei auswählen");
    return;
  }
  if (confirmReplace && !window.confirm("Der lokale Vault wird durch das Backup ersetzt. Fortfahren?")) {
    return;
  }
  const buffer = await file.arrayBuffer();
  const bytesBase64 = bytesToBase64(new Uint8Array(buffer));
  const summary = await send<VaultSummary>({
    type: "import",
    bytesBase64,
    passphrase: passphraseInput.value,
  });
  passphraseInput.value = "";
  fileInput.value = "";
  await enterVault(summary);
  showToast("Backup wiederhergestellt");
}

function wireEvents(): void {
  createForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      hideError(createError);
      if (createPassphrase.value !== createPassphraseConfirm.value) {
        showError(createError, "Die Passphrasen stimmen nicht überein");
        return;
      }
      if (createPassphrase.value.length < 12) {
        showError(createError, "Die Master-Passphrase muss mindestens 12 Zeichen lang sein");
        return;
      }
      const response = await send<CreateResponse>({
        type: "create",
        passphrase: createPassphrase.value,
        name: createName.value,
      });
      createPassphrase.value = "";
      createPassphraseConfirm.value = "";
      createForm.hidden = true;
      recoveryCode.textContent = response.recovery_code;
      recoveryPanel.hidden = false;
      pendingRecoverySummary = response.summary;
    })().catch((error) => showError(createError, errorMessage(error)));
  });

  copyRecovery.addEventListener("click", () => {
    void copyText(recoveryCode.textContent ?? "");
  });

  confirmRecovery.addEventListener("click", () => {
    void (async () => {
      recoveryCode.textContent = "";
      recoveryPanel.hidden = true;
      const summary = pendingRecoverySummary;
      pendingRecoverySummary = null;
      if (summary) await enterVault(summary);
    })().catch((error) => showToast(errorMessage(error)));
  });

  unlockForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      hideError(unlockError);
      const summary = await send<VaultSummary>({
        type: "unlock",
        passphrase: unlockPassphrase.value,
      });
      unlockPassphrase.value = "";
      await enterVault(summary);
    })().catch((error) => showError(unlockError, errorMessage(error)));
  });

  lockButton.addEventListener("click", () => {
    void (async () => {
      await send<null>({ type: "lock" });
      stopVaultTimers();
      currentMatches = [];
      clearNode(matchesList);
      clearNode(itemsList);
      clearNode(passkeysList);
      clearNode(passkeyItemSelect);
      hideCandidatePanel();
      savePassword.value = "";
      saveTotp.value = "";
      passkeyPrivateKey.value = "";
      passkeyUserHandle.value = "";
      passkeyCredentialId.value = "";
      vaultLabel.textContent = "Lokaler Vault";
      showScreen("locked");
      unlockPassphrase.focus();
    })().catch((error) => showToast(errorMessage(error)));
  });

  saveForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      hideError(saveError);
      if (currentTabId === undefined || !isHttpUrl(currentTabUrl ?? "")) {
        showError(saveError, "Speichern ist nur auf http(s)-Seiten möglich");
        return;
      }
      if (saveUsername.value.trim() === "" && savePassword.value === "") {
        showError(saveError, "Bitte Benutzername oder Passwort eingeben");
        return;
      }
      const totpSecret = saveTotp.value.trim();
      await send<ItemSummary>({
        type: "save",
        tabId: currentTabId,
        username: saveUsername.value,
        password: savePassword.value,
        title: saveTitle.value,
        ...(totpSecret ? { totpSecret } : {}),
      });
      savePassword.value = "";
      saveTotp.value = "";
      showToast("Login gespeichert");
      await Promise.all([loadMatches(), loadItems(searchInput.value)]);
    })().catch((error) => showError(saveError, errorMessage(error)));
  });

  searchInput.addEventListener("input", () => {
    void loadItems(searchInput.value).catch((error) => showToast(errorMessage(error)));
  });

  exportBackup.addEventListener("click", () => {
    void (async () => {
      const data = await send<{ bytesBase64: string }>({ type: "export" });
      const bytes = base64ToBytes(data.bytesBase64);
      const blob = new Blob([bytes.slice().buffer], { type: "application/octet-stream" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      const stamp = new Date().toISOString().slice(0, 10);
      anchor.href = url;
      anchor.download = `safeky-backup-${stamp}.safeky`;
      anchor.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      showToast("Backup exportiert");
    })().catch((error) => showToast(errorMessage(error)));
  });

  bridgeCheckButton.addEventListener("click", () => {
    void checkDesktopBridge().catch((error) => {
      bridgeStatusNode.textContent = "Status nicht verfügbar.";
      showError(bridgeErrorNode, errorMessage(error));
    });
  });

  bridgeSyncButton.addEventListener("click", () => {
    void (async () => {
      hideError(bridgeErrorNode);
      bridgeStatusNode.textContent = "Synchronisation über Desktop wird angestoßen …";
      const result = await send<DesktopBridgeSyncResult>({ type: "bridgeSync" });
      if (result.ok && result.desktop) {
        renderDesktopBridgeStatus({
          hostInstalled: true,
          desktopReachable: true,
          desktop: result.desktop,
        });
        showToast("Desktop-Sync abgeschlossen");
      } else {
        bridgeStatusNode.textContent = result.desktopReachable
          ? "Desktop-Sync fehlgeschlagen."
          : "Desktop-App nicht erreichbar.";
        if (result.error) showError(bridgeErrorNode, result.error);
      }
    })().catch((error) => showError(bridgeErrorNode, errorMessage(error)));
  });

  saveCandidateButton.addEventListener("click", () => {
    void (async () => {
      hideError(candidateError);
      if (currentTabId === undefined) throw new Error("Kein aktiver Tab");
      await send<ItemSummary>({
        type: "saveCandidate",
        tabId: currentTabId,
        title: candidateTitle.value,
      });
      hideCandidatePanel();
      showToast("Login gespeichert");
      await Promise.all([loadMatches(), loadItems(searchInput.value)]);
    })().catch((error) => showError(candidateError, errorMessage(error)));
  });

  dismissCandidateButton.addEventListener("click", () => {
    void (async () => {
      if (currentTabId !== undefined) {
        await send<null>({ type: "dismissCandidate", tabId: currentTabId });
      }
      hideCandidatePanel();
    })().catch((error) => showError(candidateError, errorMessage(error)));
  });

  addPasskeyForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void (async () => {
      hideError(addPasskeyError);
      const itemId = passkeyItemSelect.value;
      if (!itemId) {
        showError(addPasskeyError, "Bitte zuerst einen Login-Eintrag anlegen oder auswählen");
        return;
      }
      const updated = await send<PasskeyView[]>({
        type: "addPasskey",
        itemId,
        rpId: passkeyRp.value,
        username: passkeyUsername.value,
        credentialIdHex: passkeyCredentialId.value.trim(),
        privateKeyHex: passkeyPrivateKey.value.trim(),
        userHandleHex: passkeyUserHandle.value.trim(),
        algorithm: Number.parseInt(passkeyAlgorithm.value, 10) || -7,
        signCount: Math.max(0, Number.parseInt(passkeySignCount.value, 10) || 0),
        transports: passkeyTransports.value,
      });
      passkeyCredentialId.value = "";
      passkeyPrivateKey.value = "";
      passkeyUserHandle.value = "";
      renderPasskeys(updated);
      await loadItems(searchInput.value);
      showToast("Passkey gespeichert");
    })().catch((error) => showError(addPasskeyError, errorMessage(error)));
  });

  const importSetupForm = byId<HTMLFormElement>("import-setup-form");
  importSetupForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const fileInput = byId<HTMLInputElement>("import-setup-file");
    const passphraseInput = byId<HTMLInputElement>("import-setup-passphrase");
    const errorNode = byId<HTMLElement>("import-setup-error");
    void handleImport(fileInput, passphraseInput, errorNode, false).catch((error) =>
      showError(errorNode, errorMessage(error)),
    );
  });

  const importLockedForm = byId<HTMLFormElement>("import-locked-form");
  importLockedForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const fileInput = byId<HTMLInputElement>("import-locked-file");
    const passphraseInput = byId<HTMLInputElement>("import-locked-passphrase");
    const errorNode = byId<HTMLElement>("import-locked-error");
    void handleImport(fileInput, passphraseInput, errorNode, true).catch((error) =>
      showError(errorNode, errorMessage(error)),
    );
  });

  const importVaultForm = byId<HTMLFormElement>("import-vault-form");
  importVaultForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const fileInput = byId<HTMLInputElement>("import-vault-file");
    const passphraseInput = byId<HTMLInputElement>("import-vault-passphrase");
    const errorNode = byId<HTMLElement>("import-vault-error");
    void handleImport(fileInput, passphraseInput, errorNode, true).catch((error) =>
      showError(errorNode, errorMessage(error)),
    );
  });

  themeSelect.addEventListener("change", () => {
    const value = themeSelect.value;
    if (!isTheme(value)) return;
    void saveTheme(storage, value as Theme).catch(() => applyTheme(value as Theme));
  });
}

async function boot(): Promise<void> {
  wireEvents();
  updatePlatformNote();
  const theme = await loadTheme(storage);
  themeSelect.value = theme;
  applyTheme(theme);

  const status = await send<StatusData>({ type: "status" });
  if (!status.hasVault) {
    showScreen("setup");
    createName.focus();
    return;
  }
  if (!status.unlocked) {
    showScreen("locked");
    unlockPassphrase.focus();
    return;
  }
  if (status.summary) {
    await enterVault(status.summary);
  } else {
    showScreen("locked");
  }
}

void boot().catch((error) => {
  showScreen("loading");
  const loading = screens.loading;
  clearNode(loading);
  const message = document.createElement("p");
  message.className = "error";
  message.textContent = errorMessage(error);
  loading.appendChild(message);
});
