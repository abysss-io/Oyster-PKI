# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Certificates page: sort by clicking a column header (or the Sort box), with numeric and date columns sorted by value and a new Days left column; advanced Filters for type, status, key algorithm and expiry window, combined with the name search.
- Desktop app: values and labels can be selected and copied; tables and trees support Ctrl+C and a right-click Copy value / Copy row menu.
- Sidebar: a button next to the workspace opens its folder in the file manager.
- The authenticator setup dialog shows the `otpauth://` link as a QR code (pure-Python `segno`, black on white with a quiet zone, rendered in memory) so a phone can scan it.
- **Settings** page (gear icon, sidebar *System*, `Ctrl+7`) with a **Vault security** section.
- Vault page: a **Vault settings** button linking to Settings, and an empty state for no vault, locked vault and no entries.
- **Themes.** The desktop app starts in the Light theme whatever the OS colour scheme is. Choose Light, Dark, Solarized Light, Nord, Dracula or High contrast under **Settings → Appearance** or **View → Theme**; the choice is remembered and applies live. All themes meet WCAG AA contrast.
- The (?) help popups are now a designed dialog: title with icon, readable width, wrapped and selectable text, aligned file lists and a Close button. The (?) button is a round control with hover, focus, pressed and disabled states.

### Changed
- Release files say what they are: `Oyster-PKI-<version>-<platform>-installer.exe`, `-desktop-portable.zip`, `-desktop.tar.gz` and `-cli[.exe]`.
- Release builds Authenticode-sign the Windows CLI, desktop app and installer (Microsoft Artifact Signing, timestamped) and attach a build-provenance attestation to every release file.
- The About dialog and `--help` show ABYSSS, abysss.io, contact@abysss.io and the repository.
- Vault unlock factors moved from the Vault page to **Settings**.
- Branding is ABYSSS · abysss.io; the installer's support URL points to abysss.io.
- Algorithm ratings and the default-issuer mark use pearls (`●` / `○`) instead of stars, in the CLI, TUI and desktop app.
- Client certificates now default to 365 days instead of two years (existing certificates, workspace defaults and renewals, which keep the original lifetime, are untouched). All other defaults were audited and stay: ECDSA P-384/SHA-384 for CAs, ECDSA P-256/SHA-256 for leaves, 397-day servers, AES-256 PKCS#12, encrypted keys. The rationale is in `docs/architecture.md` under "Secure defaults".
- Guide redesign in the desktop app: icons per topic, a hero with an on-brand illustration, tip/note/warning callouts, numbered steps, styled tables and a readable column width, all drawn from the theme tokens. `guide.toml` gains optional `icon` and `illustration` fields and `[!TIP]`/`[!NOTE]`/`[!WARNING]` blockquotes; the TUI shows them as plain text.
- The desktop app and TUI label the preselected choices "(recommended)" and mark the recommended entry in the key and hash lists.

### Fixed
- Sidebar session box showed the whole workspace path (garbled on Windows); it now shows the folder name, with the full path in the tooltip.
- The Vault entries list no longer shows a stray header and collapsed area when empty (Windows).

## [0.6.0] - 2026-12-06

First public release of Oyster by [ABYSSS](https://abysss.io).

### Added
- **Private CA hierarchy** in one command: root CA → intermediate → separate server and client issuing CAs, with path lengths, name constraints and EKU-scoped issuers.
- **TLS server and mTLS client certificates**: `oyster server` and `oyster client` issue and export in one step (deploy folder with `fullchain.pem`, `key.pem` and `INSTALL.md`, or a password-protected `.p12`); CSR signing, bulk issuing from CSV, presets and workspace defaults.
- **Lifecycle**: expiry report (cron-friendly exit codes), renew (also in bulk), revoke with automatic CRL regeneration, chain verification, append-only audit log, `doctor`.
- **Encrypted vault** (AES-256-GCM, scrypt): root CA keys are sealed at setup; files and text secrets can be stored too. Optional unlock factors: split passphrase (Shamir M-of-N custodians), key file, authenticator app with recovery codes.
- **Algorithms**: RSA, ECDSA P-256/P-384/P-521, Ed25519/Ed448 and post-quantum ML-DSA (FIPS 204), with hybrid `X25519MLKEM768` TLS notes; ratings for strength, speed, size and compatibility.
- **Three interfaces over one core**: a scriptable CLI with tab completion, a terminal UI, and a desktop app for Linux and Windows with a searchable Guide.
- **Binaries**: Windows installer, portable Windows desktop app, Linux desktop bundle and single-file CLIs, built and smoke-tested in CI, with `SHA256SUMS`.
