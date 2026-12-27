# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- The release workflow can publish the wheel and sdist to PyPI with Trusted Publishing. It is off until the repository variable `PYPI_PUBLISH` is `true`.
- README: beta and audit status, a comparison with step-ca, easy-rsa and XCA, and a note on the project history.

### Changed
- README leads with the CA and the vault; the password manager and the TLS analyser come after them.
- SECURITY.md lists 0.9.x as the supported version, and the threat model's checks were repeated on 0.9.0 plus the changes below.
- **Desktop Vault page redesign.** One compact bar holds the vault picker, lock state, **Details** and a **Manage** menu (new, back up, restore, unlock factors, delete); entries get **New record…**, **Add** and **More** menus. The details panel shows only the actions and tabs that fit the selected entry, and locked, empty, no-vault, no-match and nothing-selected states each have their own message. In small windows the group tree becomes a drop-down and the table drops columns instead of squeezing names.
- Vault dialogs share one layout: wider passphrase prompts, a highlighted main button, a scrollable record editor and a larger journal. Yes/No questions now preselect **No**.
- **Settings → Vault security** fits the minimum window size.

### Fixed
- Desktop: clipped button labels and panels on the Vault and Settings pages at small window sizes; unstyled tabs and date field; disabled **Remove…** drawn as if active; missing keyboard-focus outline on coloured buttons; misplaced search icon; one-line Notes field in the record editor.
- Desktop: attachment and history counts of the previous record stayed on entries that have neither, and arrow keys stopped working in the entry list after each record loaded.
- Desktop: the entry buttons in the Vault details panel wrap onto a second line instead of being clipped by wider fonts, as on Windows.

## [0.9.0] - 2026-12-15

### Added
- **Security grade** for `oyster analyse url`, the desktop Analyse page and the TUI: A+ to F, with the reasons each finding capped it. TLS 1.0/1.1 or no forward secrecy caps at B, RC4/3DES at C; an untrusted, expired, mismatched or revoked certificate fails; A+ needs TLS 1.3 and HSTS of 180+ days.
- **Protocol scan**: TLS 1.0, 1.1, 1.2 and 1.3 are each tried on the analysed address.
- **Cipher-suite rating**: the negotiated suite is split into key exchange (forward secrecy), authentication, encryption (AEAD, CBC, RC4, 3DES, NULL, key size) and integrity, each rated; both OpenSSL and TLS 1.3 names are understood.
- `--deep`: also offers NULL, anonymous, export, RC4, 3DES, static-RSA and CBC cipher groups and reports which ones the server accepts.
- **HSTS** and **ALPN/HTTP/2**: one `HEAD /` request to the same address reads Strict-Transport-Security (`--no-http` skips it).
- `--revocation` (also on `analyse file`): asks the OCSP responder named in the leaf, verifying the responder signature (issuer or delegated OCSP signer), serial and freshness, then falls back to the CRL (signature and freshness checked). Only `http`/`https` URLs are fetched, with size limits and timeouts.
- **Certificate Transparency** (embedded SCTs; a warning for publicly trusted certificates without them) and **OCSP Must-Staple** findings.
- Checks the local OpenSSL cannot make are reported as *not tested*, counted next to the grade, and never count as passed.
- **Vault backup and restore**: `oyster vault backup DIR|FILE.tar` copies a vault, still encrypted, into one owner-only file with a SHA-256 manifest (no passphrase needed); `oyster vault verify-backup FILE` checks it; `oyster vault restore FILE [--as NAME]` restores it as a new vault and never replaces an existing one. Also **Back up…** / **Restore…** on the desktop Vault page and `b` / `r` in the TUI.
- **Certificate notes**: `oyster note NAME "text"` (show without text, `--clear` to remove); notes appear in `show`, `list` (a note column) and `list --tree`, in the desktop app (a Note column, an icon next to the name, an editor under the details, search matches notes) and in the TUI (`n` on the browse screen, ✎ in the tree). Changes are audited without the note text.

### Changed
- The workspace database moves to schema 3 (a `cert_notes` table); it is migrated on open.
- Analyse now opens more than two connections to the target (one per protocol and, with `--deep`, per cipher group), each with a 5 s timeout.
- Section titles on the desktop Analyse result are aligned with their content.

## [0.8.0] - 2026-12-12

### Added
- **Several vaults per workspace.** `oyster vaults create|list|delete` and `oyster vault --vault/-V NAME …`; each vault has its own passphrase, unlock factors, session and journal. CA keys can be sealed into any vault (`--seal-into` on `ca add-hierarchy`, `ca create-root` and `ca offline-import`); Oyster remembers which vault holds each key. The desktop app has a vault picker with New/Delete vault, and the TUI a vault selector and a New vault dialog.
- **Password-manager records.** KeePassXC-style entries with username, password, URL, notes, tags, custom and protected fields, a TOTP one-time code (base32 or `otpauth://`), an expiry date and file attachments; the last 10 versions are kept and can be restored. `oyster vault record add|edit|show|password|otp|attach|detach|save-attachment|history|restore`, `vault search`, `vault generate`, `vault expired`.
- **Vault journal.** An encrypted log of every change (created, updated, renamed, restored, deleted, extracted, protection); `oyster vault log`, **Journal** in the desktop app, `j` in the TUI.
- Desktop vault page redesign: group tree, search, a details panel with copy/reveal, a live one-time code, attachments and history tabs, and a record editor with a password generator and strength meter. TUI: search, a record view (copy username, password or code; reveal) and a record editor with a generator.
- **Analyse.** `oyster analyse url HOST[:PORT]` (optionally `--starttls smtp|imap|pop3|ftp|postgres`, `--sni`, `--no-system`, `--json`, `--details`) fetches a server's chain and checks trust against the workspace roots and the system store, host name, expiry, key and signature strength, CA flags, chain order, duplicates, key usage, lifetime and TLS version. `oyster analyse file` does the same offline for PEM, DER, PKCS#7, PKCS#12 and CSR files and matches a private key to its certificate. The desktop app's **Analyse** page draws the chain as clickable cards with fields, extensions and PEM; the TUI shows it as a tree (`n` on the home screen).

### Changed
- The workspace database moves to schema 2 (a `vault_keys` table); it is migrated on open.
- Desktop shortcuts: Analyse is `Ctrl+5`, so Vault, Guide and Settings move to `Ctrl+6` … `Ctrl+8`.
- Sidebar groups are now *PKI* (Dashboard, Certificates, Issue, New CA), *Tools* (Analyse, Vault) and *App* (Guide, Settings); the page list scrolls in short windows so the session box always stays whole.
- The vault index format gains optional fields (history, attachments, record info); vaults without records are written exactly as before and still open in 0.7.
- Analyse is the first feature that opens a network connection: outbound, only to the address you enter, only when you ask.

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
