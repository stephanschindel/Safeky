// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict";
import test from "node:test";
import { isTheme, loadTheme, THEMES, type StorageAreaLike } from "../src/shared/theme";

function memoryStorage(initial: Record<string, unknown> = {}): StorageAreaLike {
  const data: Record<string, unknown> = { ...initial };
  return {
    async get(key: string | string[]) {
      const keys = Array.isArray(key) ? key : [key];
      const result: Record<string, unknown> = {};
      for (const k of keys) result[k] = data[k];
      return result;
    },
    async set(items: Record<string, unknown>) {
      Object.assign(data, items);
    },
  };
}

test("validates theme names", () => {
  for (const theme of THEMES) assert.equal(isTheme(theme), true);
  assert.equal(isTheme("neon"), false);
  assert.equal(isTheme(undefined), false);
  assert.equal(isTheme(1), false);
});

test("loads stored theme and falls back to system", async () => {
  assert.equal(await loadTheme(memoryStorage()), "system");
  assert.equal(await loadTheme(memoryStorage({ safeky_theme: "high-contrast" })), "high-contrast");
  assert.equal(await loadTheme(memoryStorage({ safeky_theme: "invalid" })), "system");
});
