// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict";
import test from "node:test";
import { base64ToBytes, bytesToBase64 } from "../src/shared/base64";

test("base64 roundtrips empty, small and chunked buffers", () => {
  const lengths = [0, 1, 2, 3, 31, 32_767, 32_768, 32_769, 100_000];
  for (const length of lengths) {
    const bytes = new Uint8Array(length);
    let state = 0x1234_5678;
    for (let index = 0; index < bytes.length; index += 1) {
      state = (state * 1_103_515_245 + 12_345) >>> 0;
      bytes[index] = state & 0xff;
    }
    const encoded = bytesToBase64(bytes);
    const decoded = base64ToBytes(encoded);
    assert.equal(decoded.length, bytes.length);
    assert.deepEqual(Array.from(decoded), Array.from(bytes));
  }
});

test("base64 matches known ASCII vector", () => {
  const bytes = new TextEncoder().encode("hello");
  assert.equal(bytesToBase64(bytes), "aGVsbG8=");
  assert.deepEqual(Array.from(base64ToBytes("aGVsbG8=")), Array.from(bytes));
});
