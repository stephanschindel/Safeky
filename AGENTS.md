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
- No iOS/macOS/Android apps exist yet. `safeky-wasm` and `safeky-ffi` appear in architecture docs but are not implemented.
- `safeky-p2p`: sync core (device identity, signed pairing offers, SAS, hybrid-KEM VaultKey transfer, signed/encrypted sync bundles, two-node `SyncNode::sync_with`, encrypted SQLite persistence via `SyncNode::save_sqlite`/`load_sqlite` with bundled rusqlite).
- `safeky-p2p-iroh`: `iroh` transport adapter (local/direct mode: `IrohSyncNode::bind_local`, `sync_with`, bundle exchange over ALPN `safeky-sync/1`). Discovery, relay-configured production preset, pairing over transport and real cross-network tests are still open.

## Core crate map

- `safeky-crypto`: draft XChaCha20-Poly1305, Argon2id/HKDF, hybrid KEM (X25519 + ML-KEM-768), hybrid signatures (Ed25519 + ML-DSA-65). Not production-ready/audited; hybrid combiners are isolated in `hybrid_kem.rs` and `hybrid_sig.rs`.
- `safeky-model`: strict canonical CBOR profile and item/folder schema v1. Wire format is specified in `docs/vault-format.md`.
- `safeky-vault`: single-file `.safeky` encrypted container (passphrase/recovery wrapping, RootKey/VaultKey/ItemKeys). Not the sync format; every save rewrites and re-encrypts the entire container.
- `safeky-sync`: dependency-free causal multi-value-register merge logic; no I/O or serialization yet.
- `safeky-import` / `safeky-export`: Bitwarden JSON, flexible CSV, KeePass KDBX (password/keyfile), and 1Password 1PUX; plaintext export plus warnings. The 1PUX test uses `crates/safeky-import/tests/fixtures/sample.1pux`; export tests use `safeky-import` as a dev-dependency for roundtrips.
- `safeky-otp`: RFC 6238 TOTP / RFC 4226 HOTP.
- `safeky-cli`: development-only local CLI.

## Invariants and conventions

- `safeky-model`'s golden vector (`minimal_secure_note_golden_bytes`) freezes canonical CBOR bytes. Map keys are sorted bytewise by their canonically encoded bytes, duplicate/unknown keys and non-canonical encodings are rejected, and `schema` is `1`; changing encoded fields/bytes requires a schema version bump per `docs/vault-format.md`.
- Core crates enforce `#![forbid(unsafe_code)]`. Errors and `Debug` output must not leak secrets/plaintext; secret types use `zeroize`.
- Never commit real passwords, keys, tokens, or Vault data; tests use synthetic data/fixtures. Vault tests use reduced Argon2 parameters, while `Argon2Params::default()` is production (64 MiB, t=3, p=1).
- License is GPL-3.0-or-later: add an SPDX header to new files (`// SPDX-License-Identifier: GPL-3.0-or-later` or the HTML-comment equivalent). Commits require DCO sign-off (`git commit -s`) and use prefixes like `feat:`, `fix:`, `docs:`, `test:`.
- Documentation is German, uses RFC 2119/8174 keywords in specs, and marks drafts with status `Entwurf`. Major decisions belong in a new ADR under `docs/adr/` (accepted ADRs are superseded, not silently edited). Security-critical docs (`docs/crypto-spec.md`, `docs/sync-protocol.md`, `docs/threat-model.md`) require justification; verify behavior against code because these specs are drafts.
- Report security issues privately per `SECURITY.md`, never in public issues/PRs.
