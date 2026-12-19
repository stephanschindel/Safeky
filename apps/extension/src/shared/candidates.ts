// SPDX-License-Identifier: GPL-3.0-or-later
// In-memory store for login candidates captured from submitted page forms.
// Candidates are keyed by tab id, never persisted, and expire automatically.

export const CANDIDATE_TTL_MS = 5 * 60 * 1000;
export const MAX_CANDIDATE_USERNAME_LEN = 1024;
export const MAX_CANDIDATE_PASSWORD_LEN = 16 * 1024;

export interface LoginCandidate {
  tabId: number;
  url: string;
  username: string;
  password: string;
  capturedAt: number;
}

export class CandidateStore {
  private readonly candidates = new Map<number, LoginCandidate>();

  set(
    tabId: number,
    url: string,
    username: string,
    password: string,
    now = Date.now(),
  ): boolean {
    if (!Number.isInteger(tabId) || tabId < 0) return false;
    if (username.length > MAX_CANDIDATE_USERNAME_LEN) return false;
    if (password.length === 0 || password.length > MAX_CANDIDATE_PASSWORD_LEN) return false;
    if (username.length === 0 && password.length === 0) return false;
    this.candidates.set(tabId, {
      tabId,
      url,
      username,
      password,
      capturedAt: now,
    });
    return true;
  }

  get(tabId: number, now = Date.now()): LoginCandidate | undefined {
    const candidate = this.candidates.get(tabId);
    if (!candidate) return undefined;
    if (now - candidate.capturedAt > CANDIDATE_TTL_MS) {
      this.candidates.delete(tabId);
      return undefined;
    }
    return { ...candidate };
  }

  dismiss(tabId: number): void {
    this.candidates.delete(tabId);
  }

  clearTab(tabId: number): void {
    this.candidates.delete(tabId);
  }

  clearAll(): void {
    this.candidates.clear();
  }

  get size(): number {
    return this.candidates.size;
  }
}
