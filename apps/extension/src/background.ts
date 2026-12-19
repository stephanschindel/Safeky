// SPDX-License-Identifier: GPL-3.0-or-later
// Extension service worker / background page: owns the unlocked WASM vault
// session in memory and persists only the encrypted `.safeky` container in
// chrome.storage.local. A service-worker restart or timeout locks the vault.

import init, { WasmVault } from "./generated/safeky_wasm/safeky_wasm.js";
import { base64ToBytes, bytesToBase64 } from "./shared/base64";
import { CandidateStore } from "./shared/candidates";
import {
  AUTO_LOCK_MS,
  BRIDGE_HOST_NAME,
  STORAGE_PASSKEY_PROVIDER_KEY,
  STORAGE_VAULT_KEY,
  type ApiResult,
  type BackgroundRequest,
  type CandidateView,
  type CaptureCandidateMessage,
  type CreateResponse,
  type DesktopBridgeStatus,
  type DesktopBridgeSyncResult,
  type DesktopStatus,
  type FillResult,
  type ItemSummary,
  type LoginCredentials,
  type LoginMatch,
  type PasskeyProviderStatus,
  type PasskeyView,
  type StatusData,
  type VaultSummary,
} from "./shared/types";

const api: any = (globalThis as any).browser ?? (globalThis as any).chrome;

let wasmReady: Promise<void> | null = null;
let vault: WasmVault | null = null;
let lockTimer: ReturnType<typeof setTimeout> | null = null;
let passkeyProviderAttached = false;
let passkeyProviderLastError: string | undefined;
const candidates = new CandidateStore();
let bridgeRequestId = 0;

async function ensureWasm(): Promise<void> {
  if (!wasmReady) {
    wasmReady = init().then(
      () => undefined,
      (error) => {
        wasmReady = null;
        throw error;
      },
    );
  }
  await wasmReady;
}

function nowSecs(): bigint {
  return BigInt(Math.floor(Date.now() / 1000));
}

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  if (typeof error === "string" && error) return error;
  return "Unbekannter Fehler";
}

async function getStoredVault(): Promise<Uint8Array | null> {
  const stored = await api.storage.local.get([STORAGE_VAULT_KEY]);
  const value = stored?.[STORAGE_VAULT_KEY];
  if (typeof value !== "string" || value.length === 0) return null;
  try {
    return base64ToBytes(value);
  } catch {
    return null;
  }
}

async function persistVault(active: WasmVault): Promise<void> {
  const bytes = active.export_backup();
  await api.storage.local.set({ [STORAGE_VAULT_KEY]: bytesToBase64(bytes) });
}

function requireUnlocked(): WasmVault {
  if (!vault || !vault.is_unlocked()) {
    throw new Error("Vault ist gesperrt");
  }
  return vault;
}

function lockNow(): void {
  if (lockTimer !== null) {
    clearTimeout(lockTimer);
    lockTimer = null;
  }
  candidates.clearAll();
  if (vault) {
    vault.lock();
    vault = null;
  }
}

function touch(): void {
  if (lockTimer !== null) clearTimeout(lockTimer);
  lockTimer = setTimeout(lockNow, AUTO_LOCK_MS);
}

async function getTabUrl(tabId: number): Promise<string> {
  const tab = await api.tabs.get(tabId);
  if (!tab || typeof tab.url !== "string") {
    throw new Error("Tab-URL ist nicht verfügbar");
  }
  return tab.url;
}

async function getActiveTabUrl(): Promise<string> {
  const tabs = await api.tabs.query({ active: true, lastFocusedWindow: true });
  const tab = Array.isArray(tabs) ? tabs[0] : undefined;
  if (!tab || typeof tab.url !== "string") {
    throw new Error("Aktive Tab-URL ist nicht verfügbar");
  }
  return tab.url;
}

async function isPasskeyProviderSupported(): Promise<boolean> {
  return Boolean(api.webAuthenticationProxy);
}

async function isPasskeyProviderEnabled(): Promise<boolean> {
  const stored = await api.storage.local.get([STORAGE_PASSKEY_PROVIDER_KEY]);
  return stored?.[STORAGE_PASSKEY_PROVIDER_KEY] === true;
}

async function passkeyProviderStatus(): Promise<PasskeyProviderStatus> {
  const status: PasskeyProviderStatus = {
    supported: await isPasskeyProviderSupported(),
    enabled: await isPasskeyProviderEnabled(),
    attached: passkeyProviderAttached,
  };
  if (passkeyProviderLastError) status.lastError = passkeyProviderLastError;
  return status;
}

async function attachPasskeyProvider(): Promise<void> {
  if (!api.webAuthenticationProxy) {
    throw new Error("chrome.webAuthenticationProxy ist nicht verfügbar");
  }
  try {
    const result = await api.webAuthenticationProxy.attach();
    if (typeof result === "string" && result.length > 0) {
      throw new Error(result);
    }
    passkeyProviderAttached = true;
    passkeyProviderLastError = undefined;
  } catch (error) {
    passkeyProviderAttached = false;
    passkeyProviderLastError = errorMessage(error);
    throw error;
  }
}

async function detachPasskeyProvider(): Promise<void> {
  if (!api.webAuthenticationProxy) {
    passkeyProviderAttached = false;
    return;
  }
  try {
    await api.webAuthenticationProxy.detach();
  } catch {
    // Already detached or extension reload; state is reset below.
  }
  passkeyProviderAttached = false;
  passkeyProviderLastError = undefined;
}

async function syncPasskeyProviderFromStorage(): Promise<void> {
  if (!(await isPasskeyProviderSupported())) return;
  if (await isPasskeyProviderEnabled()) {
    if (!passkeyProviderAttached) {
      try {
        await attachPasskeyProvider();
      } catch {
        // lastError recorded for the options page.
      }
    }
  } else if (passkeyProviderAttached) {
    await detachPasskeyProvider();
  }
}

function passkeyErrorName(error: unknown): string {
  const text = errorMessage(error);
  if (/not allowed|gesperrt|locked|is not allowed/i.test(text)) return "NotAllowedError";
  if (/not supported|unterstützt|unsupported/i.test(text)) return "NotSupportedError";
  if (/invalid|ungültig/i.test(text)) return "NotAllowedError";
  return "NotAllowedError";
}

async function handleCreateRequest(request: any): Promise<void> {
  const proxy = api.webAuthenticationProxy;
  try {
    await ensureWasm();
    const active = requireUnlocked();
    const origin = await getActiveTabUrl();
    const responseJson = active.webauthn_create(
      origin,
      String(request.requestDetailsJson ?? ""),
      nowSecs(),
    );
    await persistVault(active);
    touch();
    await proxy.completeCreateRequest({ requestId: request.requestId, responseJson });
  } catch (error) {
    await proxy
      .completeCreateRequest({
        requestId: request.requestId,
        error: { name: passkeyErrorName(error), message: errorMessage(error) },
      })
      .catch(() => undefined);
  }
}

async function handleGetRequest(request: any): Promise<void> {
  const proxy = api.webAuthenticationProxy;
  try {
    await ensureWasm();
    const active = requireUnlocked();
    const origin = await getActiveTabUrl();
    const responseJson = active.webauthn_get(
      origin,
      String(request.requestDetailsJson ?? ""),
      nowSecs(),
    );
    await persistVault(active);
    touch();
    await proxy.completeGetRequest({ requestId: request.requestId, responseJson });
  } catch (error) {
    await proxy
      .completeGetRequest({
        requestId: request.requestId,
        error: { name: passkeyErrorName(error), message: errorMessage(error) },
      })
      .catch(() => undefined);
  }
}

function installPasskeyProxyListeners(): void {
  const proxy = api.webAuthenticationProxy;
  if (!proxy) return;
  proxy.onCreateRequest?.addListener((request: any) => {
    void handleCreateRequest(request);
  });
  proxy.onGetRequest?.addListener((request: any) => {
    void handleGetRequest(request);
  });
  proxy.onIsUvpaaRequest?.addListener((request: any) => {
    void proxy
      .completeIsUvpaaRequest({ requestId: request.requestId, isUvpaa: false })
      .catch(() => undefined);
  });
  proxy.onRemoteSessionStateChange?.addListener(() => {
    void syncPasskeyProviderFromStorage();
  });
}

function isHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function parseWasmJson<T>(value: string): T {
  return JSON.parse(value) as T;
}

async function matchForTab(tabId: number): Promise<{ url: string; matches: LoginMatch[] }> {
  const active = requireUnlocked();
  const url = await getTabUrl(tabId);
  if (!isHttpUrl(url)) {
    return { url, matches: [] };
  }
  const matches = parseWasmJson<LoginMatch[]>(active.match_logins(url, nowSecs()));
  return { url, matches };
}

async function sendNativeBridgeMessage(message: Record<string, unknown>): Promise<any> {
  if (!api.runtime?.sendNativeMessage) {
    throw new Error("Native Messaging ist nicht verfügbar");
  }
  if ((globalThis as any).browser) {
    return await api.runtime.sendNativeMessage(BRIDGE_HOST_NAME, message);
  }
  return await new Promise((resolve, reject) => {
    try {
      api.runtime.sendNativeMessage(BRIDGE_HOST_NAME, message, (response: any) => {
        const lastError = api.runtime.lastError;
        if (lastError) reject(new Error(lastError.message));
        else resolve(response);
      });
    } catch (error) {
      reject(error);
    }
  });
}

interface NativeBridgeCall {
  hostOk: boolean;
  desktopOk: boolean;
  data?: unknown;
  error?: string;
}

async function callNativeBridge(
  method: string,
  params?: Record<string, unknown>,
): Promise<NativeBridgeCall> {
  bridgeRequestId += 1;
  try {
    const response = await sendNativeBridgeMessage({
      id: bridgeRequestId,
      method,
      params: params ?? null,
    });
    if (response && response.ok === true) {
      return { hostOk: true, desktopOk: true, data: response.data };
    }
    const error = String(response?.error ?? "Desktop-Bridge meldet einen Fehler");
    const desktopIssue = /nicht erreichbar|nicht bereit|Token|Broker|Pipe|socket/i.test(error);
    return { hostOk: true, desktopOk: !desktopIssue, error };
  } catch (error) {
    return { hostOk: false, desktopOk: false, error: errorMessage(error) };
  }
}

async function desktopBridgeStatus(): Promise<DesktopBridgeStatus> {
  const ping = await callNativeBridge("ping");
  if (!ping.hostOk) {
    return {
      hostInstalled: false,
      desktopReachable: false,
      error: ping.error ?? "Native Host nicht installiert",
    };
  }
  const status = await callNativeBridge("status");
  if (status.desktopOk && status.data) {
    return {
      hostInstalled: true,
      desktopReachable: true,
      desktop: status.data as DesktopStatus,
    };
  }
  return {
    hostInstalled: true,
    desktopReachable: false,
    error: status.error ?? "Desktop-App nicht erreichbar",
  };
}

async function desktopBridgeSync(): Promise<DesktopBridgeSyncResult> {
  const result = await callNativeBridge("sync_now");
  if (result.desktopOk && result.data) {
    return {
      ok: true,
      desktopReachable: true,
      desktop: result.data as DesktopStatus,
    };
  }
  return {
    ok: false,
    desktopReachable: result.hostOk && result.desktopOk,
    error: result.error ?? "Synchronisation über Desktop fehlgeschlagen",
  };
}

async function captureCandidate(
  message: CaptureCandidateMessage,
  sender: any,
): Promise<void> {
  if (!vault || !vault.is_unlocked()) return;
  const tabId = sender?.tab?.id;
  if (typeof tabId !== "number") return;
  let url = sender?.tab?.url;
  if (typeof url !== "string") {
    try {
      url = (await api.tabs.get(tabId))?.url;
    } catch {
      return;
    }
  }
  if (typeof url !== "string" || !isHttpUrl(url)) return;
  candidates.set(
    tabId,
    url,
    typeof message.username === "string" ? message.username : "",
    typeof message.password === "string" ? message.password : "",
  );
}

async function handle(request: BackgroundRequest): Promise<unknown> {
  await ensureWasm();
  switch (request.type) {
    case "status": {
      const stored = await getStoredVault();
      const unlocked = Boolean(vault && vault.is_unlocked());
      const data: StatusData = {
        hasVault: stored !== null || unlocked,
        unlocked,
      };
      if (unlocked && vault) {
        data.summary = parseWasmJson<VaultSummary>(vault.summary());
      }
      return data;
    }
    case "create": {
      if ((await getStoredVault()) !== null) {
        throw new Error("Es existiert bereits ein Vault; bitte entsperren oder Backup importieren");
      }
      if (request.passphrase.length < 12) {
        throw new Error("Die Master-Passphrase muss mindestens 12 Zeichen lang sein");
      }
      const name = request.name.trim() || "Mein Vault";
      const engine = new WasmVault();
      const response = parseWasmJson<CreateResponse>(engine.create(request.passphrase, name));
      await persistVault(engine);
      vault = engine;
      touch();
      return response;
    }
    case "unlock": {
      const bytes = await getStoredVault();
      if (!bytes) throw new Error("Kein lokaler Vault gefunden");
      const engine = new WasmVault();
      const summary = parseWasmJson<VaultSummary>(engine.unlock(bytes, request.passphrase));
      vault = engine;
      touch();
      return summary;
    }
    case "lock": {
      lockNow();
      return null;
    }
    case "list": {
      const active = requireUnlocked();
      touch();
      return parseWasmJson<ItemSummary[]>(active.list_items(request.query ?? ""));
    }
    case "match": {
      const result = await matchForTab(request.tabId);
      touch();
      return result.matches;
    }
    case "credentials": {
      const active = requireUnlocked();
      touch();
      return parseWasmJson<LoginCredentials>(
        active.get_credentials(request.itemId, nowSecs()),
      );
    }
    case "fill": {
      const active = requireUnlocked();
      const { matches } = await matchForTab(request.tabId);
      if (!matches.some((match) => match.id === request.itemId)) {
        throw new Error("Login passt nicht zur aktuellen Seite");
      }
      const credentials = parseWasmJson<LoginCredentials>(
        active.get_credentials(request.itemId, nowSecs()),
      );
      let result: FillResult | undefined;
      try {
        result = (await api.tabs.sendMessage(request.tabId, {
          type: "safeky:fill",
          credentials,
        })) as FillResult | undefined;
      } catch {
        await api.scripting.executeScript({
          target: { tabId: request.tabId },
          files: ["content.js"],
        });
        result = (await api.tabs.sendMessage(request.tabId, {
          type: "safeky:fill",
          credentials,
        })) as FillResult | undefined;
      }
      touch();
      return result ?? { filled: false, reason: "no-response" };
    }
    case "save": {
      const active = requireUnlocked();
      const url = await getTabUrl(request.tabId);
      if (!isHttpUrl(url)) {
        throw new Error("Logins können nur für http(s)-Seiten gespeichert werden");
      }
      const item = parseWasmJson<ItemSummary>(
        active.save_login(
          url,
          request.username,
          request.password,
          request.title ?? "",
          nowSecs(),
        ),
      );
      const totpSecret = (request.totpSecret ?? "").trim();
      if (totpSecret.length > 0) {
        active.set_totp(
          item.id,
          totpSecret,
          request.totpAlgorithm ?? "sha1",
          request.totpDigits ?? 6,
          request.totpPeriod ?? 30,
          nowSecs(),
        );
        item.has_totp = true;
      }
      await persistVault(active);
      touch();
      return item;
    }
    case "export": {
      const active = requireUnlocked();
      touch();
      return { bytesBase64: bytesToBase64(active.export_backup()) };
    }
    case "import": {
      const bytes = base64ToBytes(request.bytesBase64);
      const engine = new WasmVault();
      const summary = parseWasmJson<VaultSummary>(engine.unlock(bytes, request.passphrase));
      await persistVault(engine);
      if (vault && vault !== engine) vault.lock();
      vault = engine;
      touch();
      return summary;
    }
    case "listPasskeys": {
      const active = requireUnlocked();
      touch();
      return parseWasmJson<PasskeyView[]>(active.list_passkeys());
    }
    case "addPasskey": {
      const active = requireUnlocked();
      active.add_passkey(
        request.itemId,
        request.rpId,
        request.username,
        request.credentialIdHex,
        request.privateKeyHex,
        request.userHandleHex,
        BigInt(request.algorithm),
        request.signCount,
        request.transports,
        nowSecs(),
      );
      await persistVault(active);
      touch();
      return parseWasmJson<PasskeyView[]>(active.list_passkeys());
    }
    case "removePasskey": {
      const active = requireUnlocked();
      active.remove_passkey(request.itemId, request.index, nowSecs());
      await persistVault(active);
      touch();
      return parseWasmJson<PasskeyView[]>(active.list_passkeys());
    }
    case "passkeyProviderStatus": {
      return passkeyProviderStatus();
    }
    case "setPasskeyProvider": {
      if (request.enabled) {
        if (!(await isPasskeyProviderSupported())) {
          throw new Error("chrome.webAuthenticationProxy ist nicht verfügbar");
        }
        await attachPasskeyProvider();
        await api.storage.local.set({ [STORAGE_PASSKEY_PROVIDER_KEY]: true });
      } else {
        await detachPasskeyProvider();
        await api.storage.local.set({ [STORAGE_PASSKEY_PROVIDER_KEY]: false });
      }
      return passkeyProviderStatus();
    }
    case "getCandidate": {
      const candidate = candidates.get(request.tabId);
      if (!candidate) return null;
      const view: CandidateView = {
        username: candidate.username,
        hasPassword: candidate.password.length > 0,
        capturedAt: candidate.capturedAt,
      };
      return view;
    }
    case "saveCandidate": {
      const active = requireUnlocked();
      const candidate = candidates.get(request.tabId);
      if (!candidate) {
        throw new Error("Kein gespeicherter Login-Kandidat für diesen Tab vorhanden");
      }
      const url = await getTabUrl(request.tabId);
      if (!isHttpUrl(url)) {
        throw new Error("Logins können nur für http(s)-Seiten gespeichert werden");
      }
      const item = parseWasmJson<ItemSummary>(
        active.save_login(
          url,
          candidate.username,
          candidate.password,
          request.title ?? "",
          nowSecs(),
        ),
      );
      await persistVault(active);
      candidates.dismiss(request.tabId);
      touch();
      return item;
    }
    case "dismissCandidate": {
      candidates.dismiss(request.tabId);
      return null;
    }
    case "bridgeStatus": {
      return desktopBridgeStatus();
    }
    case "bridgeSync": {
      return desktopBridgeSync();
    }
    default: {
      const unreachable: never = request;
      throw new Error(`Unbekannte Anfrage: ${JSON.stringify(unreachable)}`);
    }
  }
}

installPasskeyProxyListeners();
void syncPasskeyProviderFromStorage();
api.runtime.onInstalled?.addListener(() => {
  void syncPasskeyProviderFromStorage();
});
api.runtime.onStartup?.addListener(() => {
  void syncPasskeyProviderFromStorage();
});

api.tabs.onRemoved?.addListener((tabId: number) => {
  candidates.clearTab(tabId);
});
api.tabs.onUpdated?.addListener((tabId: number, changeInfo: any) => {
  if (changeInfo?.status === "loading" || typeof changeInfo?.url === "string") {
    candidates.clearTab(tabId);
  }
});

api.runtime.onMessage.addListener(
  (
    request: BackgroundRequest | CaptureCandidateMessage,
    sender: any,
    sendResponse: (result: ApiResult<unknown>) => void,
  ) => {
    if (request && request.type === "safeky:candidate") {
      void captureCandidate(request, sender);
      return false;
    }
    handle(request as BackgroundRequest).then(
      (data) => sendResponse({ ok: true, data }),
      (error) => sendResponse({ ok: false, error: errorMessage(error) }),
    );
    return true;
  },
);
