// SPDX-License-Identifier: GPL-3.0-or-later
import assert from "node:assert/strict";
import test from "node:test";
import {
  CANDIDATE_TTL_MS,
  CandidateStore,
  MAX_CANDIDATE_PASSWORD_LEN,
  MAX_CANDIDATE_USERNAME_LEN,
} from "../src/shared/candidates";

test("stores, returns copies and dismisses candidates per tab", () => {
  const store = new CandidateStore();
  assert.equal(store.set(1, "https://example.com/login", "alice", "secret", 1000), true);
  const candidate = store.get(1, 1500);
  assert.equal(candidate?.username, "alice");
  assert.equal(candidate?.password, "secret");
  assert.equal(candidate?.url, "https://example.com/login");
  // Mutating the returned copy must not change the stored candidate.
  if (candidate) candidate.password = "changed";
  assert.equal(store.get(1, 1600)?.password, "secret");
  assert.equal(store.size, 1);
  store.dismiss(1);
  assert.equal(store.get(1, 1600), undefined);
  assert.equal(store.size, 0);
});

test("expires candidates after the TTL and clears by tab/all", () => {
  const store = new CandidateStore();
  store.set(1, "https://a.example/", "a", "p1", 10_000);
  store.set(2, "https://b.example/", "b", "p2", 10_000);
  assert.equal(store.get(1, 10_000 + CANDIDATE_TTL_MS)?.username, "a");
  assert.equal(store.get(1, 10_000 + CANDIDATE_TTL_MS + 1), undefined);
  assert.equal(store.size, 1);
  store.clearTab(2);
  assert.equal(store.size, 0);
  store.set(3, "https://c.example/", "c", "p3", 1);
  store.clearAll();
  assert.equal(store.size, 0);
});

test("rejects empty passwords, oversized values and invalid tab ids", () => {
  const store = new CandidateStore();
  assert.equal(store.set(1, "https://example.com/", "alice", "", 1), false);
  assert.equal(
    store.set(1, "https://example.com/", "a".repeat(MAX_CANDIDATE_USERNAME_LEN + 1), "x", 1),
    false,
  );
  assert.equal(
    store.set(1, "https://example.com/", "alice", "x".repeat(MAX_CANDIDATE_PASSWORD_LEN + 1), 1),
    false,
  );
  assert.equal(store.set(-1, "https://example.com/", "alice", "x", 1), false);
  assert.equal(store.size, 0);
  // Empty username with password is allowed.
  assert.equal(store.set(1, "https://example.com/", "", "pw", 1), true);
});
