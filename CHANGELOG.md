# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.7.0] - 2026-12-09

First public release of Oyster by [ABYSSS](https://abysss.io).

### Added
- **Private CA hierarchy** in one command: root CA → intermediate → separate server and client issuing CAs, with path lengths, name constraints and EKU-scoped issuers.
- **TLS server and mTLS client certificates**: `oyster server` and `oyster client` issue and export in one step (deploy folder with `fullchain.pem`, `key.pem` and `INSTALL.md`, or a password-protected `.p12`); CSR signing, bulk issuing from CSV, presets and workspace defaults.
- **Secure defaults**: ECDSA P-384/SHA-384 for CAs, ECDSA P-256/SHA-256 for leaves, 397-day server and 365-day client certificates, AES-256 PKCS#12, keys always encrypted; the recommended choice is labelled in every form. Rationale in `docs/architecture.md`.
- **Lifecycle**: expiry report (cron-friendly exit codes), renew (also in bulk), revoke with automatic CRL regeneration, chain verification, append-only audit log, `doctor`.
- **Encrypted vault** (AES-256-GCM, scrypt): root CA keys are sealed at setup; files and text secrets can be stored too. Optional unlock factors: split passphrase (Shamir M-of-N custodians), key file, authenticator app (QR code pairing) with recovery codes.
- **Algorithms**: RSA, ECDSA P-256/P-384/P-521, Ed25519/Ed448 and post-quantum ML-DSA (FIPS 204), with hybrid `X25519MLKEM768` TLS notes; pearl ratings (●) for strength, speed, size and compatibility.
- **Desktop app** for Linux and Windows: dashboard, certificate tree with header sorting and advanced filters, issuing with a settings preview, vault page, a **Settings** page (appearance and vault security), six themes (Light by default, Dark, Solarized Light, Nord, Dracula, High contrast; all WCAG AA), selectable and copyable values, `?` help on every field and an illustrated, searchable Guide.
- **Terminal UI and CLI** over the same core, with tab completion for bash, zsh, fish and PowerShell.
- **Release files** named for what they are (`Oyster-PKI-<version>-<platform>-installer.exe`, `-desktop-portable.zip`, `-desktop.tar.gz`, `-cli[.exe]`), built and smoke-tested in CI, with `SHA256SUMS` and a build-provenance attestation for every file.
