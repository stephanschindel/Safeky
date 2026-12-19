// SPDX-License-Identifier: GPL-3.0-or-later
// Shared message and data contracts between popup/options and the background
// service worker.

export type Theme = "system" | "light" | "dark" | "high-contrast";

export interface VaultSummary {
  name: string;
  vault_id: string;
  epoch: number;
  item_count: number;
}

export interface ItemSummary {
  id: string;
  title: string;
  kind: "login" | "secure_note" | "card" | "identity";
  username: string | null;
  urls: string[];
  favorite: boolean;
  has_totp: boolean;
  passkey_count: number;
  updated_at: number;
}

export interface PasskeyView {
  item_id: string;
  item_title: string;
  index: number;
  credential_id: string;
  rp_id: string;
  username: string | null;
  algorithm: number;
  sign_count: number;
  transports: string[];
  backup_eligible: boolean;
  backup_state: boolean;
  created_at: number | null;
}

export interface PasskeyProviderStatus {
  supported: boolean;
  enabled: boolean;
  attached: boolean;
  lastError?: string;
}

export interface CandidateView {
  username: string;
  hasPassword: boolean;
  capturedAt: number;
}

export interface CaptureCandidateMessage {
  type: "safeky:candidate";
  username: string;
  password: string;
}

export interface DesktopStatus {
  unlocked: boolean;
  vault_exists: boolean;
  vault_name: string | null;
  items_count: number;
  conflicts_count: number;
  devices_count: number;
  peers_count: number;
  syncing: boolean;
  last_sync?: unknown;
}

export interface DesktopBridgeStatus {
  hostInstalled: boolean;
  desktopReachable: boolean;
  error?: string;
  desktop?: DesktopStatus;
}

export interface DesktopBridgeSyncResult {
  ok: boolean;
  desktopReachable: boolean;
  error?: string;
  desktop?: DesktopStatus;
}

export interface TotpView {
  code: string;
  seconds_remaining: number;
}

export interface LoginMatch {
  id: string;
  title: string;
  username: string;
  urls: string[];
  totp: TotpView | null;
}

export interface LoginCredentials {
  username: string;
  password: string;
  totp: TotpView | null;
}

export interface CreateResponse {
  recovery_code: string;
  summary: VaultSummary;
}

export interface StatusData {
  hasVault: boolean;
  unlocked: boolean;
  summary?: VaultSummary;
}

export interface FillResult {
  filled: boolean;
  usernameFilled?: boolean;
  passwordFilled?: boolean;
  totpFilled?: boolean;
  reason?: string;
}

export type BackgroundRequest =
  | { type: "status" }
  | { type: "create"; passphrase: string; name: string }
  | { type: "unlock"; passphrase: string }
  | { type: "lock" }
  | { type: "list"; query: string }
  | { type: "match"; tabId: number }
  | { type: "credentials"; itemId: string }
  | { type: "fill"; tabId: number; itemId: string }
  | {
      type: "save";
      tabId: number;
      username: string;
      password: string;
      title: string;
      totpSecret?: string;
      totpAlgorithm?: string;
      totpDigits?: number;
      totpPeriod?: number;
    }
  | { type: "export" }
  | { type: "import"; bytesBase64: string; passphrase: string }
  | { type: "listPasskeys" }
  | {
      type: "addPasskey";
      itemId: string;
      rpId: string;
      username: string;
      credentialIdHex: string;
      privateKeyHex: string;
      userHandleHex: string;
      algorithm: number;
      signCount: number;
      transports: string;
    }
  | { type: "removePasskey"; itemId: string; index: number }
  | { type: "passkeyProviderStatus" }
  | { type: "setPasskeyProvider"; enabled: boolean }
  | { type: "getCandidate"; tabId: number }
  | { type: "saveCandidate"; tabId: number; title?: string }
  | { type: "dismissCandidate"; tabId: number }
  | { type: "bridgeStatus" }
  | { type: "bridgeSync" };

export type ApiResult<T> = { ok: true; data: T } | { ok: false; error: string };

export interface FillMessage {
  type: "safeky:fill";
  credentials: LoginCredentials;
}

export const STORAGE_VAULT_KEY = "safeky_vault_b64";
export const STORAGE_THEME_KEY = "safeky_theme";
export const STORAGE_PASSKEY_PROVIDER_KEY = "safeky_passkey_provider_enabled";
export const BRIDGE_HOST_NAME = "org.safeky.desktop.bridge";
export const MIN_PASSPHRASE_LEN = 12;
export const AUTO_LOCK_MS = 15 * 60 * 1000;
