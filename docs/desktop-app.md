# Desktop app

<img src="assets/gui-dashboard-dark.png" alt="Oyster desktop app: dashboard with certificate counts, quick actions, vault status and expiring certificates" width="100%">

The desktop app runs the same flows as `oyster` and `oyster tui`, through the same core and workspace. You can switch between the three at any time. It is a Qt 6 (PySide6) application for Linux and Windows. It starts in the Light theme; pick Dark, Solarized Light, Nord, Dracula or High contrast under **View → Theme** (remembered between runs). Every field has a `?` button with an explanation.

## Install

### Windows 10 and 11 (x64)

Download from the [releases page](https://github.com/abysss-io/Oyster-PKI/releases):

| File | What it is |
|---|---|
| `Oyster-PKI-<version>-windows-x64-installer.exe` | Installer. Installs per user, so no administrator rights are needed. It installs the desktop app with a Start menu entry and `oyster.exe` in `bin\`, and can add the CLI to your `PATH`. It uninstalls cleanly from *Settings → Apps*. |
| `Oyster-PKI-<version>-windows-x64-desktop-portable.zip` | Portable desktop app, no installation. Extract it anywhere and run `Oyster.exe`. |
| `Oyster-PKI-<version>-windows-x64-cli.exe` | The command-line tool as a single file (CLI and `oyster tui`). Rename it to `oyster.exe` and put it on your `PATH`. |

Signed Windows releases show *ABYSSS* as the verified publisher (right-click the file → *Properties → Digital Signatures*); until a release is signed, Windows SmartScreen may warn on first start (*More info → Run anyway*). Every file of a release also has a GitHub build-provenance attestation and a line in `SHA256SUMS`; see [Verifying a download](#verifying-a-download).

### Linux (x86_64)

```bash
tar xzf Oyster-PKI-<version>-linux-x86_64-desktop.tar.gz
cd Oyster-PKI-<version>-linux-x86_64-desktop
./install.sh               # ~/.local/opt/Oyster, a menu entry, an icon and ~/.local/bin/oyster-gui
./install.sh --uninstall   # removes the app; your workspaces are never touched
```

The bundle needs glibc 2.35 or newer (Ubuntu 22.04+, Debian 12+, Fedora 36+) and a graphical session (X11 or Wayland). `Oyster-PKI-<version>-linux-x86_64-cli` is the single-file CLI.

### Verifying a download

| Check | Command |
|---|---|
| Checksum (any file) | `sha256sum -c SHA256SUMS --ignore-missing` · Windows: `Get-FileHash .\Oyster-PKI-*-installer.exe` and compare |
| Built by the official workflow from the tagged source (any file) | `gh attestation verify <file> --repo abysss-io/Oyster-PKI` |
| Windows publisher signature | `Get-AuthenticodeSignature .\Oyster-PKI-*-installer.exe` shows `Valid` and the ABYSSS certificate |

### From source or with pip

```bash
pipx install "oyster-pki[gui] @ git+https://github.com/abysss-io/Oyster-PKI.git"
oyster-gui                  # or: oyster gui
```

Without the `gui` extra, `oyster gui` tells you how to add it. The CLI and TUI never need Qt.

## A tour

A sidebar groups the pages (Overview, Manage, Protect, Learn) and shows the session state at the bottom: how many keys are unlocked, the workspace folder name (full path in the tooltip) with a folder button that opens it in the file manager, and a **Lock** button.

| Page | What you can do |
|---|---|
| **Set up** (first run) | Organization, country, profile (classical, quantum-safe or both), optional domain restriction, CA passphrase and vault passphrase. Creates root → intermediate → server CA + client CA and seals the root key in the vault. |
| **Dashboard** | Certificate, CA, expiring and revoked counts. Quick actions. A security posture card (sealed root keys, how the vault unlocks, key file, authenticator). Certificates expiring within 30 days. |
| **Certificates** | The hierarchy as a tree. Click a column header to sort ascending or descending (numbers and dates sort by value, children stay under their parent); the **Sort** box does the same from the keyboard. **Filters** opens type, status (valid, expiring soon, expired, revoked), key algorithm and expires-within-N-days filters that combine with the name search and keep the parents of matches visible; **Clear filters** resets them. Full details of the selection (subject, SANs, validity, key storage, fingerprint, export folder). Actions: export again, renew, verify the chain, make a CA the default issuer, new sub-CA, seal or unseal a CA key, open the export folder, revoke (which regenerates the CRL). |
| **Issue certificate** | Server (TLS) or client (mTLS). Names, issuing CA, preset, key algorithm and hash with pearl ratings, validity, bundle format and password, hybrid post-quantum key-exchange notes. **Preview** shows every resolved setting and where it came from before anything is written. |
| **New CA** | A complete hierarchy or a single root, intermediate or issuing CA. Only valid parents are offered. Leave the passphrase blank to reuse the parent's. New roots are sealed in the vault. |
| **Analyse** (sidebar *Tools*) | **Server**: enter `host`, `host:port`, `[ipv6]:port` or a URL, optionally a STARTTLS protocol (SMTP, IMAP, POP3, FTP, PostgreSQL) and an SNI name, then **Analyse**. **Local file**: open a PEM, DER, PKCS#7, PKCS#12 or CSR file (with an optional host name to check and a password). The result shows a verdict, the TLS version, cipher and ALPN, the chain as linked cards from leaf to root (click one, or a finding, for its fields, extensions and PEM, which you can copy or save), and the findings: trust, expiry, host name, key and signature strength, CA flags, chain order, duplicates, key usage, lifetime, TLS version and whether this system's TLS stack accepts the server. |
| **Vault** | A vault picker with the lock state, **Details** (location, cipher, sealed CA keys; no passphrase needed) and a **Manage** menu: new vault, back up, restore, unlock factors, delete. Unlock to browse entries: a group tree (a drop-down in small windows), a search box and a table that shows username, URL, last change and kind as space allows. The details panel copies or reveals the username, password and protected fields, shows a live one-time code, opens http(s) URLs, offers only the actions that fit the entry, and has **Files** (add, save, remove) and **History** (view or restore a version) tabs. **New record…** opens an editor with a password generator and strength meter, tags, a one-time-code secret, an expiry date and custom fields. **Add** stores a file (optionally shredding the original) or a text secret; **More** checks integrity, shows the **Journal** of changes and seals root CA keys. Entries can be extracted, copied (text secrets) and removed. |
| **Settings** (gear, sidebar *App*) | Vault security: change the passphrase, split it between custodians (any M of N unlock together), require a key file, pair an authenticator app. The setup dialog shows the `otpauth://` link as a QR code (black on white, rendered in memory, never written to disk) next to the copyable key; recovery codes are shown once. |
| **Guide** | A searchable handbook: every page of the app, and the concepts behind it (chain of trust, CA hierarchy, TLS and mTLS, algorithms, renewal and revocation, bundles, the vault and its unlock factors). Sections have icons, an illustration, tip/note/warning callouts and numbered steps, retinted with the theme. The TUI shows the same text (`g` on the home screen). |

<table>
<tr>
<td width="50%"><img src="assets/gui-certificates-dark.png" alt="Certificates page with hierarchy tree, details and actions"></td>
<td width="50%"><img src="assets/gui-vault-dark.png" alt="Vault page with vault picker, group tree, entries and record details"></td>
</tr>
<tr>
<td width="50%"><img src="assets/gui-analyse-dark.png" alt="Analyse page with the chain as linked cards, findings and certificate details"></td>
<td width="50%"><img src="assets/gui-guide-dark.png" alt="Guide page with searchable topics"></td>
</tr>
<tr>
<td width="50%"><img src="assets/gui-dashboard-light.png" alt="Dashboard in the light theme"></td>
<td width="50%"><img src="assets/gui-issue-light.png" alt="Issue page in the light theme"></td>
</tr>
</table>

### Passphrases and secrets

- When the vault uses a split passphrase, a key file or an authenticator, one **Unlock vault** dialog asks for everything it needs: a field per custodian (leave absent ones empty), the key-file path with **Browse…**, and the code. A wrong entry is reported and asked again.
- You are asked for a passphrase only when a key is actually needed, for example to sign with a CA or to open the vault. A wrong passphrase is asked again, up to three times.
- Passphrases stay in memory for the session. **File → Lock** (`Ctrl+L`) forgets them, and so does quitting. On Linux, passphrases cached with `oyster unlock` (kernel keyring) are used too, and Lock clears them as well.
- A generated `.p12` password is shown once, with a **Copy** button. Anything you copy from the app is cleared from the clipboard after 45 seconds, unless you have copied something else since.
- Extracted vault files are written owner-only.

### Keyboard

| Key | Action |
|---|---|
| `Ctrl+C` | In a table or tree: copy the current row (tab-separated). Right-click a row for **Copy value** or **Copy row**. Text in labels and details can be selected and copied too |
| `Ctrl+1` … `Ctrl+8` | Dashboard, Certificates, Issue certificate, New CA, Analyse, Vault, Guide, Settings |
| `Ctrl+O` | Open or create another workspace (any folder) |
| `Ctrl+L` | Lock: forget all passphrases |
| `F1` | Guide |
| `Ctrl+Q` | Quit |
| `Enter` in the names field | Preview |

Long operations such as key generation and scrypt run in the background. The window stays responsive and is disabled until the operation finishes, so two operations never overlap.

## Windows notes

- The default workspace is `%LOCALAPPDATA%\oyster\default`. `--store` and `OYSTER_STORE` work as on Linux.
- Windows has no POSIX file modes. The workspace is inside your user profile, whose ACL already limits it to your account (and administrators). Use BitLocker on machines that hold a CA.
- Windows has no kernel keyring. `oyster unlock` and `oyster vault unlock` report that and exit. In the desktop app and the TUI, passphrases are remembered for the session anyway. For scripts, use `OYSTER_ISSUER_PASSPHRASE` and `OYSTER_VAULT_PASSPHRASE`.
- Workspaces are portable. You can copy a workspace between Linux and Windows and open it with either.

## Building the binaries

```bash
uv sync --extra gui --group package
uv run python scripts/build_binaries.py cli   # dist/binaries/Oyster-PKI-<version>-<platform>-cli[.exe]
uv run python scripts/build_binaries.py gui   # dist/binaries/Oyster-PKI-<version>-<platform>-desktop-portable.zip | -desktop.tar.gz
```

PyInstaller builds for the platform it runs on. The Windows installer is built with Inno Setup from `packaging/windows/oyster.iss`. [`binaries.yml`](../.github/workflows/binaries.yml) builds everything on `windows-2025` and `ubuntu-22.04` for every push to `main` and every pull request. It then smoke-tests the CLI (init, server, client, ML-DSA, vault check, verify), starts the desktop app, installs and uninstalls the Windows installer silently, and runs the Linux `install.sh`. A `v*` tag attaches every binary to the GitHub release.

The desktop bundle is a folder build: Qt stays as separate shared libraries, as the LGPL v3 that covers PySide6 expects, and the app starts faster than a single-file build.

## Code layout

```
src/oyster_pki/gui/
├── app.py            entry point (oyster-gui), QApplication, theme
├── main_window.py    window, page stack, menus, shortcuts, busy state
├── sidebar.py        brand block, grouped navigation, session footer
├── runner.py         one background job at a time; passphrase and factor prompts
├── dialogs.py        every modal (a port; tests swap in a scripted fake)
├── factor_dialogs.py unlock, split-passphrase, authenticator and recovery-code dialogs
├── help_dialog.py    the (?) help popup
├── tokens.py         design tokens: spacing, radii, type scale and the theme registry (palettes live in brand.py)
├── styles.py         the Qt stylesheet built from tokens
├── theme.py          palette, `available_themes()`, `saved_theme()`, `set_theme()`; `MainWindow.change_theme()` rebuilds the UI
├── icons.py          line icons (assets/icons/*.svg) tinted from tokens
├── widgets.py        cards, chips, facts, form rows with ? help, rated combos
├── wrap_layout.py    button row that wraps when it does not fit
└── pages/            setup, dashboard, certificates, issue, new_ca, vault (plus vault_overview, vault_browser, vault_table, vault_detail, vault_fields, vault_empty), settings, vault_security, guide, appearance (theme picker)
```

Pages only call `oyster_pki.facade.controller.Controller`, the same facade the TUI uses. No page touches cryptography, files or the database directly. The GUI tests (`tests/e2e/test_gui*.py`) drive the real window offscreen with pytest-qt, and `tests/unit/test_gui_theme.py` checks that every theme meets WCAG AA contrast.
