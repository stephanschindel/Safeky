// SPDX-License-Identifier: GPL-3.0-or-later
import { applyTheme, isTheme, loadTheme, saveTheme } from "./shared/theme";
import type {
  ApiResult,
  BackgroundRequest,
  PasskeyProviderStatus,
  Theme,
} from "./shared/types";

const api: any = (globalThis as any).browser ?? (globalThis as any).chrome;
const storage = api.storage.local;

const themeSelect = document.getElementById("theme-select") as HTMLSelectElement | null;
const platformNote = document.getElementById("platform-note");
const versionNode = document.getElementById("extension-version");
const passkeyToggle = document.getElementById(
  "passkey-provider-toggle",
) as HTMLInputElement | null;
const passkeyStatusNode = document.getElementById("passkey-provider-status");

async function send<T>(request: BackgroundRequest): Promise<T> {
  const response = (await api.runtime.sendMessage(request)) as ApiResult<T> | undefined;
  if (!response || typeof response !== "object") {
    throw new Error("Keine Antwort vom Hintergrunddienst");
  }
  if (!response.ok) throw new Error(response.error || "Anfrage fehlgeschlagen");
  return response.data;
}

function renderPasskeyStatus(status: PasskeyProviderStatus): void {
  if (passkeyToggle) {
    passkeyToggle.checked = status.enabled;
    passkeyToggle.disabled = !status.supported;
  }
  if (!passkeyStatusNode) return;
  if (!status.supported) {
    passkeyStatusNode.textContent =
      "Nicht verfügbar: chrome.webAuthenticationProxy gibt es nur in Chrome/Chromium.";
    return;
  }
  const parts = [
    status.enabled ? "Provider aktiviert" : "Provider deaktiviert",
    status.attached ? "angehängt" : "nicht angehängt",
  ];
  if (status.lastError) parts.push(`Fehler: ${status.lastError}`);
  passkeyStatusNode.textContent = parts.join(" · ");
}

async function boot(): Promise<void> {
  const theme = await loadTheme(storage);
  applyTheme(theme);
  if (themeSelect) {
    themeSelect.value = theme;
    themeSelect.addEventListener("change", () => {
      const value = themeSelect.value;
      if (!isTheme(value)) return;
      void saveTheme(storage, value as Theme).catch(() => applyTheme(value as Theme));
    });
  }
  const isFirefox = String(api.runtime.getURL("")).startsWith("moz-extension://");
  if (platformNote) {
    platformNote.textContent = isFirefox
      ? "Firefox: Lokaler Vault, Autofill und TOTP; P2P-Sync über die Desktop-Brücke folgt. Passkeys können gespeichert und verwaltet werden, aber Firefox bietet derzeit keine Provider-API für fremde Websites."
      : "Chrome: Lokaler Vault, Autofill und TOTP; P2P-Sync über die Desktop-Brücke folgt. Die Passkey-Provider-Beta über webAuthenticationProxy (nur ES256, ohne UV-Flag) ist oben zuschaltbar.";
  }
  if (versionNode) {
    try {
      versionNode.textContent = String(api.runtime.getManifest().version ?? "0.1.0");
    } catch {
      versionNode.textContent = "0.1.0";
    }
  }
  try {
    const status = await send<PasskeyProviderStatus>({ type: "passkeyProviderStatus" });
    renderPasskeyStatus(status);
  } catch (error) {
    if (passkeyStatusNode) {
      passkeyStatusNode.textContent = `Status nicht verfügbar: ${
        error instanceof Error ? error.message : String(error)
      }`;
    }
  }
  passkeyToggle?.addEventListener("change", () => {
    const enabled = Boolean(passkeyToggle.checked);
    void send<PasskeyProviderStatus>({ type: "setPasskeyProvider", enabled })
      .then((status) => {
        renderPasskeyStatus(status);
      })
      .catch((error) => {
        if (passkeyToggle) passkeyToggle.checked = !enabled;
        if (passkeyStatusNode) {
          passkeyStatusNode.textContent = `Umschalten fehlgeschlagen: ${
            error instanceof Error ? error.message : String(error)
          }`;
        }
      });
  });
}

void boot();
