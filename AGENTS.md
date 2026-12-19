# AGENTS.md

Safeky is an early-stage (M1/M2 draft) local-first, P2P password manager. Documentation and specs are in German; code, identifiers, and commit prefixes are English. There is no usable desktop/mobile app yet—only Rust core crates and M0 spikes.

## Commands

Run from the repository root (Rust workspace; edition 2024, MSRV 1.91):

- `cargo test --workspace` — full core test suite, fast (~2s), no external services or network required.
- Single crate: `cargo test -p safeky-vault`
- Single integration test: `cargo test -p safeky-vault --test vault_flow`
- Single test: `cargo test -p safeky-sync concurrent_field_updates_keep_both_values`
- Dev CLI: `cargo run -p safeky-cli -- <command>` (binary name `safeky`; passphrases/passwords use hidden interactive prompts via `rpassword`, so it is not unattended-friendly).
- Crypto benchmark: `cargo run --release -p safeky-crypto --example benchmark`
- Golden-vector inspection: `cargo run -p safeky-model --example encode_secure_note`

There is no CI workflow, rustfmt config, or clippy config in the repo; `cargo test --workspace` is the primary verification step.

## Workspace and spikes

- Only `crates/*` are workspace members. The root `Cargo.toml` explicitly excludes the spike crates; build/run them from their own directories.
  - `spikes/transport/iroh-spike` and `spikes/transport/libp2p-spike`: `cargo run --release` from the respective directory. Local iroh direct mode: `SAFEKY_SPIKE_LOCAL=1 cargo run --release` (disables relays; avoid calling `Endpoint::online()` in that mode).
  - `spikes/tauri-tray`: `npm install`, then `npx tauri build --debug` from that directory. Requires `src-tauri/icons/icon.ico` (generate with `npx tauri icon app-icon.png` if regenerating icons).
  - `spikes/passkey-chrome`: manually load `spikes/passkey-chrome/extension` in Chrome and serve `test-rp.html` via `http://localhost`, not `file://`.
- `apps/desktop` is a Tauri 2 desktop app (excluded from the root Cargo workspace via `exclude = ["apps/desktop/src-tauri"]`; has its own `Cargo.lock` and `package.json`). Build/verify from `apps/desktop`: `npm install`, `npx tauri build --debug --no-bundle`, `cd src-tauri && cargo test && cargo clippy --all-targets -- -D warnings`; platform build scripts/configs live in `scripts/`, `tauri.{windows,macos,linux}.conf.json`, `BUILDING.md`, and `.github/workflows/desktop-build.yml`. UI is static HTML/CSS/JS in `apps/desktop/ui` (strict CSP, `withGlobalTauri`, no plugins beyond `core:default`); Rust backend is in `apps/desktop/src-tauri/src/{backend.rs,main.rs}` with tray agent and long-lived iroh endpoint. Native file dialogs use `rfd` with the Linux GTK3 backend; Unix app-data dir/file permissions are `0700`/`0600`.
- No iOS/macOS/Android apps or browser extensions exist yet. `safeky-wasm` and `safeky-ffi` appear in architecture docs but are not implemented. The Windows passkey Provider/MSIX and macOS extension are not implemented.
- `safeky-p2p`: sync core (device identity, signed time-limited pairing offers with relay hints, 8-digit SAS, signed pairing bundle carrying RootKey/VaultKey/epoch/device list, monotone signed `DeviceList`, `EpochKeyGrant` with hybrid-KEM and list binding, revocation with epoch rotation and rollback, `safeky-model::Item` mapping with field/lifecycle conflicts, tombstone pruning, signed/encrypted sync bundles, 3-device in-memory sync, encrypted SQLite persistence via `SyncNode::save_sqlite`/`load_sqlite` with root-key verifier; RootKey/VaultKey are never stored). See `docs/adr/0006-pairing-device-list-revocation.md`.
- `safeky-p2p-iroh`: `iroh` transport adapter (`presets::Minimal`, disabled or explicit custom relays, mDNS lookup `safeky-sync`, no `N0` preset; sync over ALPN `safeky-sync/1` with list updates, stale-epoch key grants/snapshots and address-hint exchange; pairing over ALPN `safeky-pair/1` with invite text/QR, SAS confirmation on both sides and one-time bundle; persistent transport key via `bind_with_key`/`start_with_key`, `shutdown_into_node`, learned peer addresses). Local tests cover pairing, revocation/stale grant, relay-only sync with an in-process relay and MemoryLookup discovery; real cross-NAT field tests are still open. No external audit is commissioned (decision 2026-12-19); internal/AI review and accepted residual risks are in `docs/reviews/2026-12-19-internal-security-review.md` and `docs/reviews/2026-12-19-internal-deep-review.md`. See `docs/adr/0007-relay-discovery-strategy.md`.
- `apps/desktop`: Tauri 2 desktop alpha with vault UI (login/note/card/identity CRUD, folders with hierarchy/rename/delete, TOTP, password generator/history, passkey add/remove), encrypted `.safeky` backup/restore/merge including attachments, import (Bitwarden JSON unencrypted and password-protected, CSV, 1PUX, KDBX with folder hierarchy/history/timestamps/attachments) with preview and own folder, plaintext export after re-auth, attachment add/download/remove with 16 MiB per-file / 64 MiB total limits, QR/SAS pairing with commitment-reveal and typed SAS confirmation, device list/revocation, peer management, conflict resolution, epoch rotation, auto-lock, clipboard auto-clear, settings/themes and tray agent (background sync, lock, sync now, hide-to-tray); native file dialogs via `rfd` in the Rust host; folder metadata and attachment blobs sync through the P2P core and SQLite store; debug output redacts secrets. Backend tests cover address hints/QR/hex, CRUD+TOTP/folders/history/settings/peers, backup/restore/merge and import/export, the M2 gaps (folders, cards/identities, passkeys, attachments, import hierarchy), and a three-device pairing/sync/revocation flow; see `apps/desktop/README.md` for build steps and known gaps.

## Core crate map

- `safeky-crypto`: draft XChaCha20-Poly1305, Argon2id/HKDF, hybrid KEM (X25519 + ML-KEM-768), hybrid signatures (Ed25519 + ML-DSA-65), with KATs (ACVP FIPS 203/204, RFC 7748/8032, XChaCha20-Poly1305, Argon2id, HKDF-SHA-512, combiner reference vectors) and parser/crypto hardening tests. Not production-ready; no external audit commissioned (internal/AI deep review only, residual risk documented in `docs/reviews/2026-12-19-internal-deep-review.md`); hybrid combiners are isolated in `hybrid_kem.rs` and `hybrid_sig.rs`.
- `safeky-model`: strict canonical CBOR profile and item/folder schema v1. Wire format is specified in `docs/vault-format.md`.
- `safeky-vault`: single-file `.safeky` encrypted container (passphrase/recovery wrapping, RootKey/VaultKey/ItemKeys) with sync hooks `sync_keys`, `rotate_keys`, `from_paired`, `replace_items`. Not the sync format; every save rewrites and re-encrypts the entire container.
- `safeky-sync`: dependency-free causal multi-value-register merge logic; no I/O or serialization yet.
- `safeky-import` / `safeky-export`: Bitwarden JSON, flexible CSV, KeePass KDBX (password/keyfile), and 1Password 1PUX; plaintext export plus warnings. The 1PUX test uses `crates/safeky-import/tests/fixtures/sample.1pux`; export tests use `safeky-import` as a dev-dependency for roundtrips.
- `safeky-otp`: RFC 6238 TOTP / RFC 4226 HOTP.
- `safeky-cli`: development-only CLI with local vault operations plus experimental M3 sync commands (`sync-init`, `sync-invite`, `sync-join`, `sync-now`, `devices`, `revoke`).

## Invariants and conventions

- `safeky-model`'s golden vector (`minimal_secure_note_golden_bytes`) freezes canonical CBOR bytes. Map keys are sorted bytewise by their canonically encoded bytes, duplicate/unknown keys and non-canonical encodings are rejected, and `schema` is `1`; changing encoded fields/bytes requires a schema version bump per `docs/vault-format.md`. The v1 vault/crypto/sync wire formats are internally frozen per `docs/adr/0008-internal-format-freeze.md`; changes to bytes, fields, AADs, labels, transcripts or key derivations require a new format/suite/protocol version plus updated golden vectors/KATs.
- Core crates enforce `#![forbid(unsafe_code)]`. Errors and `Debug` output must not leak secrets/plaintext; secret types use `zeroize`.
- Never commit real passwords, keys, tokens, or Vault data; tests use synthetic data/fixtures. Vault tests use reduced Argon2 parameters, while production clients use `Argon2Params::calibrated()` (64 MiB basis, calibrated time cost 3..16; default fallback 64 MiB, t=3, p=1).
- License is GPL-3.0-or-later: add an SPDX header to new files (`// SPDX-License-Identifier: GPL-3.0-or-later` or the HTML-comment equivalent). Commits require DCO sign-off (`git commit -s`) and use prefixes like `feat:`, `fix:`, `docs:`, `test:`.
- Documentation is German, uses RFC 2119/8174 keywords in specs, and marks drafts with status `Entwurf`. Major decisions belong in a new ADR under `docs/adr/` (accepted ADRs are superseded, not silently edited). Security-critical docs (`docs/crypto-spec.md`, `docs/sync-protocol.md`, `docs/threat-model.md`) require justification; verify behavior against code because these specs are drafts.
- Report security issues privately per `SECURITY.md`, never in public issues/PRs.
