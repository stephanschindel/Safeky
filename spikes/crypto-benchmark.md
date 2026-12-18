<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# M0/M1-Spike: Krypto-Benchmark (Desktop)

Datum: 2026-12-18  
Umgebung: Windows 11 Build 26200, Intel Core Ultra 7 258V (8 Kerne), 32 GiB RAM, Rust 1.100.0, `x86_64-pc-windows-msvc`, Release-Profil.  
Code: [`../crates/safeky-crypto`](../crates/safeky-crypto/src/lib.rs), Benchmark: [`../crates/safeky-crypto/examples/benchmark.rs`](../crates/safeky-crypto/examples/benchmark.rs).

Ausführen:

```powershell
cargo run --release -p safeky-crypto --example benchmark
```

## Ergebnisse

Zwei Läufe am selben Tag; die Spannen zeigen die beobachtete Varianz. Einzelne Microbenchmarks (besonders ML-DSA-Signieren) schwanken auf diesem Laptop deutlich; für belastbare Zahlen braucht es einen wiederholten Benchmark mit festem CPU-Profil.

| Operation | Zeit (Spanne) | Anmerkung |
|---|---:|---|
| Argon2id (64 MiB, t=3, p=1) | 95,0–101,6 ms | Nur Desktop; Kalibrierung für Low-End-Android/WASM offen |
| XChaCha20-Poly1305 seal 1 KiB | 2,6–2,8 µs | inkl. Allocation und Nonce-Erzeugung |
| XChaCha20-Poly1305 open 1 KiB | 2,6–2,8 µs | |
| XChaCha20-Poly1305 seal 1 MiB | 1.120–1.286 µs | ca. 0,8–0,9 GiB/s auf einem Kern |
| Hybrid-KEM Keygen | 30,4–30,8 µs | X25519 + ML-KEM-768 |
| Hybrid-KEM Encapsulate | 66,8–70,7 µs | |
| Hybrid-KEM Decapsulate | 69,3–73,8 µs | |
| Hybrid-Signatur Keygen | 171–183 µs | Ed25519 + ML-DSA-65 |
| Hybrid-Signatur Sign 1 KiB | 0,47–2,12 ms | ML-DSA-65-dominiert; hohe Varianz zwischen den Läufen |
| Hybrid-Signatur Verify 1 KiB | 125–138 µs | |

## Größen

| Objekt | Bytes |
|---|---:|
| Hybrid-KEM Public Key | 1.216 |
| Hybrid-KEM Secret Key (X25519 Secret + ML-KEM-Seed) | 96 |
| Hybrid-KEM Ciphertext | 1.120 |
| Hybrid-Signatur Public Key | 1.984 |
| Hybrid-Signatur Secret Key (zwei Seeds) | 64 |
| Hybrid-Signatur | 3.373 |

## Erkenntnisse und offene Punkte

1. **Argon2id ist auf dem Desktop schnell** (ca. 95–102 ms bei 64 MiB, t=3, p=1). Auf Low-End-Android und im WASM-Kontext kann das deutlich länger dauern. Die Kalibrierung und eine mögliche Anpassung der Baseline sind in M1/M4 zu messen. Die OWASP-Mindestanforderung liegt niedriger (19 MiB, t=2, p=1); Safekys Baseline ist bewusst höher.
2. **Hybrid-KEM ist günstig:** Encaps/Decaps liegen unter 0,1 ms. Die KEM-Nutzlast von 1.120 Bytes ist für Pairing, Schlüsseltransfer und Widerruf unkritisch.
3. **Hybrid-Signaturen sind teuer und groß:** Eine Signatur belegt 3.373 Bytes, das Signieren dauert ca. 0,5–2,1 ms (hohe Varianz). Wenn jede einzelne Item-Änderung signiert wird, entsteht pro Record ein Overhead von über 3 KiB. Für persönliche Vaults ist das meist unkritisch, für große Vaults sollte das Sync-Protokoll aber **Batch-Signaturen oder eine Merkle-Root-Signatur pro Sync-Runde** prüfen. Das ist eine offene Review-Frage.
4. **Auditlage der RustCrypto-PQ-Crates:** Das `ml-kem`-README (0.3.8) warnt ausdrücklich: *„The implementation contained in this crate has never been independently audited!“* Für eine Produktionsversion müssen `ml-kem`, `ml-dsa` und die Hybrid-Kombiner unabhängig geprüft oder durch eine auditierte/verifizierte Implementierung (z. B. libcrux, sofern passend) ersetzt werden. Dieser Benchmark ist kein Sicherheitsnachweis.
5. **Nur Desktop x86_64 gemessen.** WASM (Extensions) und Android (ARM64) sowie optionale Hardwarebeschleunigung sind offen.
6. **Keine Testvektoren für die Hybrid-Kombiner:** Die Unit-Tests prüfen Roundtrips, Tampering, Kontextbindung und Serialisierung. Known-Answer-Tests und ein externes Krypto-Review stehen aus.

## Status der Implementierung

- `safeky-crypto` ist ein **Entwurf** gemäß `docs/crypto-spec.md` v0.1.
- 26 Unit-Tests (AEAD, KDF, Hybrid-KEM, Hybrid-Signatur) sind grün; `cargo clippy --workspace --all-targets -- -D warnings` ist sauber.
- Keine Produktionsfreigabe, keine Aussage „post-quantum-safe“ auf Basis dieses Spikes.
