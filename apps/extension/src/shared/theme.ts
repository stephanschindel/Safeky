// SPDX-License-Identifier: GPL-3.0-or-later
import type { Theme } from "./types";

export const THEMES: readonly Theme[] = ["system", "light", "dark", "high-contrast"];

export function isTheme(value: unknown): value is Theme {
  return typeof value === "string" && (THEMES as readonly string[]).includes(value);
}

export function applyTheme(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
}

export interface StorageAreaLike {
  get(keys: string | string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
}

export async function loadTheme(storage: StorageAreaLike): Promise<Theme> {
  try {
    const stored = await storage.get("safeky_theme");
    return isTheme(stored.safeky_theme) ? stored.safeky_theme : "system";
  } catch {
    return "system";
  }
}

export async function saveTheme(storage: StorageAreaLike, theme: Theme): Promise<void> {
  await storage.set({ safeky_theme: theme });
  applyTheme(theme);
}
